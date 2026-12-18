package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// TestNoNetworkImports enforces the trust boundary (S-01 and S-11 in
// docs/security/threat-model.md): the scanner binary and everything it links must not contain
// networking, subprocess, feed-client or uploader code. os/exec is used only here, in a
// _test file, which `go list -deps` does not include.
func TestNoNetworkImports(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go list")
	}
	//lint:ignore SA1019 go test runs this binary on the build machine, so GOROOT is meaningful here.
	goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if _, err := exec.LookPath(goBin); err != nil {
		if goBin, err = exec.LookPath("go"); err != nil {
			t.Skip("go tool not found")
		}
	}
	out, err := exec.Command(goBin, "list", "-deps", ".").Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	deps := strings.Fields(string(out))
	if len(deps) < 20 {
		t.Fatalf("go list returned too little: %q", out)
	}
	seen := map[string]bool{}
	for _, d := range deps {
		seen[d] = true
		if d == "net" || strings.HasPrefix(d, "net/") || d == "os/exec" || d == "plugin" || d == "crypto/tls" ||
			strings.HasSuffix(d, "/internal/feed") || strings.Contains(d, "/internal/feed/") ||
			strings.HasSuffix(d, "/internal/upload") || strings.Contains(d, "/internal/upload/") {
			t.Errorf("cmd/fleetrune depends on forbidden package %s", d)
		}
	}
	// The list must be the real one: the scanner packages are in it.
	for _, want := range []string{"github.com/fleetrune/fleetrune/internal/scanner", "github.com/fleetrune/fleetrune/internal/fsread"} {
		if !seen[want] {
			t.Errorf("go list -deps is missing %s; the guard is not looking at the right package", want)
		}
	}
}

// TestNoRawSocketOrExecReachable is the link-level half of the guard: the
// linker's call graph (-ldflags=-dumpdep) for this platform must not reach
// a raw socket, connect or exec system call, which a package could call
// through syscall or golang.org/x/sys/unix without importing net or
// os/exec. tests/security/linkdeps_test.go runs the full check (linux and
// darwin, plus the rule that only internal/outdir writes files).
func TestNoRawSocketOrExecReachable(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the scanner")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not found")
	}
	raw := regexp.MustCompile(`^(syscall|golang\.org/x/sys/(unix|windows))\.(WSASocket|CreateProcess|CreateProcessAsUser|ShellExecute|Socket|Socketpair|Connect|Bind|Listen|Accept|Accept4|Sendto|Sendmsg|SendmsgN|Exec|ForkExec|StartProcess|forkExec|Fork|Vfork|socket|connect|bind|listen|sendto|sendmsg)( |$)|^(net|os/exec|plugin|crypto/tls)\.`)
	for _, target := range []struct {
		pkg     string
		control bool
	}{{".", false}, {"../fleetrune-advisories", true}, {"../fleetrune-upload", true}} {
		cmd := exec.Command(goBin, "build", "-buildvcs=false", "-o", filepath.Join(t.TempDir(), "bin"), "-ldflags=-dumpdep", target.pkg)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("build %s: %v", target.pkg, err)
		}
		var hits []string
		edges := 0
		for _, line := range strings.Split(string(out), "\n") {
			from, to, ok := strings.Cut(line, " -> ")
			if !ok {
				continue
			}
			edges++
			if raw.MatchString(to) {
				hits = append(hits, from+" -> "+to)
			}
		}
		if edges < 1000 {
			t.Fatalf("%s: dumpdep produced only %d edges; is -dumpdep still supported?", target.pkg, edges)
		}
		switch {
		case target.control && len(hits) == 0:
			t.Errorf("positive control: %s reaches no socket call; the check is broken", target.pkg)
		case !target.control && len(hits) > 0:
			t.Errorf("cmd/fleetrune reaches %d raw socket/exec calls, e.g. %q", len(hits), hits[:min(5, len(hits))])
		}
	}
}
