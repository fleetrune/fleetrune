// Command windowsbuild runs a Go command for Windows with the scanner's
// confined reader. The pinned x/sys/windows imports net for one unused
// method. Work on a private copy and leave the module cache alone.
package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func main() {
	arch := flag.String("arch", runtime.GOARCH, "Windows architecture")
	flag.Parse()
	if err := run(*arch, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "windowsbuild:", err)
		os.Exit(1)
	}
}

func run(arch string, args []string) error {
	if len(args) == 0 {
		return errors.New("give a go command, e.g. build -o fleetrune.exe ./cmd/fleetrune")
	}
	dir, err := os.MkdirTemp("", "fleetrune-windows-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if err := prepare(dir); err != nil {
		return err
	}
	// Inherit these in the tests that ask Go for the dependency graph.
	flags := fmt.Sprintf(`-tags=confinedwindows "-modfile=%s"`, filepath.ToSlash(filepath.Join(dir, "windows.mod")))
	env := append(os.Environ(), "GOFLAGS="+flags, "GOOS=windows", "GOARCH="+arch, "GOPROXY=off", "GOWORK=off")
	list := exec.Command("go", "list", "-deps", "./cmd/fleetrune")
	list.Env, list.Stderr = env, os.Stderr
	deps, err := list.Output()
	if err != nil {
		return err
	}
	for p := range strings.FieldsSeq(string(deps)) {
		if p == "net" || strings.HasPrefix(p, "net/") || p == "os/exec" || p == "plugin" || p == "crypto/tls" ||
			strings.Contains(p, "/internal/feed") || strings.Contains(p, "/internal/upload") {
			return fmt.Errorf("scanner depends on %s", p)
		}
	}
	cmd := exec.Command("go", args...)
	cmd.Env, cmd.Stdout, cmd.Stderr = env, os.Stdout, os.Stderr
	return cmd.Run()
}

func prepare(dir string) error {
	goTool := func(args ...string) (string, error) {
		cmd := exec.Command("go", args...)
		cmd.Env = append(os.Environ(), "GOPROXY=off", "GOWORK=off", "GOFLAGS=")
		cmd.Stderr = os.Stderr
		b, err := cmd.Output()
		return strings.TrimSpace(string(b)), err
	}
	if _, err := goTool("mod", "verify"); err != nil {
		return err
	}
	src, err := goTool("list", "-m", "-f", "{{.Dir}}", "golang.org/x/sys")
	if err != nil || src == "" {
		return errors.New("need the pinned golang.org/x/sys in the Go module cache")
	}
	dst := filepath.Join(dir, "sys")
	if err := os.CopyFS(dst, os.DirFS(src)); err != nil {
		return err
	}
	path := filepath.Join(dst, "windows", "types_windows.go")
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	data, err = fileTypes(data)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return err
	}
	mod, err := os.ReadFile("go.mod")
	if err != nil {
		return err
	}
	mod = fmt.Appendf(mod, "\nreplace golang.org/x/sys => %q\n", filepath.ToSlash(dst))
	return os.WriteFile(filepath.Join(dir, "windows.mod"), mod, 0o600)
}

// Drop exactly SocketAddress.IP and its import. On an upgrade, stop
// until the new source has been reviewed. The extra constant makes
// setting the build tag alone fail at compile time.
func fileTypes(data []byte) ([]byte, error) {
	const pinned = "97dfc2cc0606e42b3bec07fb8c669098cff7ac1a25441df4aafef27dc40fc886"
	if fmt.Sprintf("%x", sha256.Sum256(data)) != pinned {
		return nil, errors.New("unexpected x/sys/windows/types_windows.go")
	}
	before, rest, _ := bytes.Cut(data, []byte("// IP returns an IPv4"))
	_, after, _ := bytes.Cut(rest, []byte("\n}\n"))
	before = bytes.Replace(before, []byte("\t\"net\"\n"), nil, 1)
	return append(append(before, "const FleetRuneOffline = true\n"...), after...), nil
}
