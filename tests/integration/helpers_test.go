// Package integration runs the built fleetrune, fleetrune-advisories and
// fleetrune-upload binaries as black boxes (acceptance tests A-01 to A-23, defined in
// tests/README.md).
//
// TestMain builds the binaries into a temporary directory with `go build`;
// every test then runs them with os/exec against the fixtures in
// testdata/sites or against modified copies of them in t.TempDir(). Tests that
// rely on file permissions skip when run as root.
package integration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/clock/clocktest"
)

const canary = "FLEETRUNE_CANARY_SECRET_DO_NOT_LEAK"

var (
	testNow   = clocktest.Now()
	repoRoot  string // absolute path of the module root
	scanBin   string // built fleetrune
	fetchBin  string // built fleetrune-advisories
	uploadBin string // built fleetrune-upload
	goBin     string
	sitesDir  string
	sampleDS  string
	scanAllow = runtime.GOOS == "linux" || runtime.GOOS == "darwin"
)

func TestMain(m *testing.M) {
	if form := os.Getenv("FLEETRUNE_TEST_SFTP_FORM"); form != "" && len(os.Args) > 1 && os.Args[1] == "form" {
		printListing(form, os.Getenv("FLEETRUNE_TEST_SFTP_ONLY"), os.Stdin, os.Stdout)
		return
	}
	if root := os.Getenv("FLEETRUNE_TEST_SFTP_ROOT"); root != "" {
		serveSFTP(root, os.Getenv("FLEETRUNE_TEST_SFTP_FAULT"), os.Stdin, os.Stdout)
		return
	}
	os.Exit(func() int {
		root, err := filepath.Abs(filepath.Join("..", ".."))
		if err != nil {
			fmt.Fprintln(os.Stderr, "integration: cannot resolve module root:", err)
			return 1
		}
		repoRoot = root
		sitesDir = filepath.Join(root, "testdata", "sites")
		sampleDS = filepath.Join(root, "testdata", "advisories", "sample-advisories.json")
		//lint:ignore SA1019 go test runs this binary on the build machine, so GOROOT is meaningful here.
		goBin = filepath.Join(runtime.GOROOT(), "bin", "go")
		if _, err := os.Stat(goBin); err != nil {
			if goBin, err = exec.LookPath("go"); err != nil {
				fmt.Fprintln(os.Stderr, "integration: go tool not found; skipping")
				return 0
			}
		}
		bin, err := os.MkdirTemp("", "fleetrune-integration-")
		if err != nil {
			fmt.Fprintln(os.Stderr, "integration:", err)
			return 1
		}
		defer os.RemoveAll(bin)
		if err := setClock(bin); err != nil {
			fmt.Fprintln(os.Stderr, "integration: test clock:", err)
			return 1
		}
		exe := ""
		if runtime.GOOS == "windows" {
			exe = ".exe"
		}
		scanBin = filepath.Join(bin, "fleetrune"+exe)
		fetchBin = filepath.Join(bin, "fleetrune-advisories"+exe)
		uploadBin = filepath.Join(bin, "fleetrune-upload"+exe)
		for out, pkg := range map[string]string{scanBin: "./cmd/fleetrune", fetchBin: "./cmd/fleetrune-advisories", uploadBin: "./cmd/fleetrune-upload"} {
			cmd := exec.Command(goBin, "build", "-tags=fleetrune_testclock", "-ldflags", "-X github.com/fleetrune/fleetrune/internal/buildinfo.Version=999.0.0-test", "-o", out, pkg)
			cmd.Dir = root
			if b, err := cmd.CombinedOutput(); err != nil {
				fmt.Fprintf(os.Stderr, "integration: go build %s failed: %v\n%s", pkg, err, b)
				return 1
			}
		}
		return m.Run()
	}())
}

type result struct {
	code           int
	stdout, stderr string
	elapsed        time.Duration // wall clock; only for logs, never asserted on
	cpu            time.Duration // user and system time of the program itself
}

// out is stdout and stderr together, for "never appears anywhere" checks.
func (r result) out() string { return r.stdout + "\n" + r.stderr }

// hangGuard is the timeout for a run that must end by the scanner's own
// limits. It only tells "blocked forever" from "finished": it is far above the
// 30 s scan deadline, so a slow or busy machine cannot trip it.
const hangGuard = 5 * time.Minute

type runOpts struct {
	env     []string // nil: the test process environment
	dir     string   // working directory; default the module root
	timeout time.Duration
}

func runBin(t *testing.T, bin string, o runOpts, args ...string) result {
	t.Helper()
	if o.timeout == 0 {
		o.timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), o.timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = o.dir
	if cmd.Dir == "" {
		cmd.Dir = repoRoot
	}
	if o.env != nil {
		cmd.Env = o.env
	} else {
		cmd.Env = cleanEnv()
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	start := time.Now()
	err := cmd.Run()
	r := result{stdout: stdout.String(), stderr: stderr.String(), elapsed: time.Since(start)}
	if cmd.ProcessState != nil {
		r.cpu = cmd.ProcessState.UserTime() + cmd.ProcessState.SystemTime()
	}
	if ctx.Err() != nil {
		t.Fatalf("%s %q did not finish within %s", filepath.Base(bin), args, o.timeout)
	}
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		r.code = ee.ExitCode()
	default:
		t.Fatalf("running %s: %v", filepath.Base(bin), err)
	}
	return r
}

// cleanEnv is the test environment without variables that change output.
func cleanEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		switch k {
		case "NOTIFY_SITES", "FLEETRUNE_NOTIFY_URL", "FLEETRUNE_NOTIFY_URL_FILE", "FLEETRUNE_NOTIFY_BASE_URL",
			"COLUMNS", "NO_COLOR", "TERM", "WORDFENCE_API_KEY", "FLEETRUNE_CLOUD_TOKEN", "GODEBUG", "SSL_CERT_FILE", "SSL_CERT_DIR",
			"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy":
			continue
		}
		env = append(env, kv)
	}
	return env
}

func scan(t *testing.T, args ...string) result {
	t.Helper()
	return runBin(t, scanBin, runOpts{}, append([]string{"scan"}, args...)...)
}

func fleetrune(t *testing.T, args ...string) result {
	t.Helper()
	return runBin(t, scanBin, runOpts{}, args...)
}

func needScan(t *testing.T) {
	t.Helper()
	if !scanAllow {
		t.Skip("scanning is supported on Linux and macOS only")
	}
}

func site(name string) string { return filepath.Join(sitesDir, name) }

// decodeOne parses stdout as exactly one JSON document.
func decodeOne(t *testing.T, s string) map[string]any {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(s))
	var v map[string]any
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%.300s", err, s)
	}
	if _, err := dec.Token(); err != io.EOF {
		t.Fatalf("stdout holds more than one JSON document")
	}
	return v
}

func check(inv map[string]any, id string) (status, reason string) {
	for _, c := range inv["checks"].([]any) {
		m := c.(map[string]any)
		if m["id"] == id {
			r, _ := m["reason"].(string)
			return m["status"].(string), r
		}
	}
	return "", ""
}

// copyTree copies regular files and directories, keeping modes.
func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			return os.MkdirAll(target, info.Mode().Perm()|0o700)
		case info.Mode().IsRegular():
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			return os.WriteFile(target, b, info.Mode().Perm())
		}
		return nil
	})
	if err != nil {
		t.Fatalf("copy %s: %v", src, err)
	}
}

func copySite(t *testing.T, name string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), name)
	copyTree(t, site(name), dst)
	return dst
}

// snapshot records content hash, mode, size and mtime of every entry, so
// any write, chmod, touch, create or delete changes it.
func snapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	m := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		v := fmt.Sprintf("%v|%d|%d", info.Mode(), info.Size(), info.ModTime().UnixNano())
		if info.Mode().IsRegular() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			h := sha256.Sum256(b)
			v += "|" + hex.EncodeToString(h[:])
		}
		if d.IsDir() {
			ents, err := os.ReadDir(p)
			if err != nil {
				return err
			}
			names := make([]string, len(ents))
			for i, e := range ents {
				names[i] = e.Name()
			}
			sort.Strings(names)
			v += "|" + strings.Join(names, "/")
		}
		m[p] = v
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	return m
}

func diffSnapshots(a, b map[string]string) []string {
	var out []string
	for k, v := range a {
		if b[k] != v {
			out = append(out, k)
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			out = append(out, k+" (new)")
		}
	}
	sort.Strings(out)
	return out
}

func mkfifo(t *testing.T, path string) {
	t.Helper()
	bin, err := exec.LookPath("mkfifo")
	if err != nil {
		t.Skip("mkfifo not available")
	}
	if b, err := exec.Command(bin, path).CombinedOutput(); err != nil {
		t.Fatalf("mkfifo: %v %s", err, b)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// noControl reports the first terminal control character in s, if any.
func noControl(s string) (rune, bool) {
	for _, r := range s {
		if r == 0x1b || r == 0x07 || r == 0x9b || (r < 0x20 && r != '\n' && r != '\t') || r == 0x7f ||
			(r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return r, false
		}
	}
	return 0, true
}

func jsonRoundTrip(v any) any {
	b, _ := json.Marshal(v)
	var out any
	json.Unmarshal(b, &out)
	return out
}
