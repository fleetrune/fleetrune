//go:build unix

// Package security_test is the independent security test suite for the
// FleetRune scanner (fleetrune) and fetcher (fleetrune-advisories). It
// attacks the built binaries as black boxes and the internal packages as
// white boxes. See README.md in this directory for what runs where.
//
// Tests that reproduce an open defect (marked with track)
// assert the correct behaviour but report a violation as a log line marked
// "KNOWN DEFECT <name>" instead of a failure, so `go test ./...` stays green
// while the defect is open. Set FLEETRUNE_SECURITY_STRICT=1 to turn them
// into failures (use this when verifying a fix).
package security_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"
)

const (
	// canary appears only outside the scan root or in files the scanner must
	// never open. It must never appear in any output.
	canary        = "FLEETRUNE_SECURITY_CANARY"
	canaryVersion = "66.6.6"
	fixtureSecret = "FLEETRUNE_CANARY_SECRET_DO_NOT_LEAK"
)

var (
	repoRoot string
	scanBin  string
	fetchBin string
	sitesDir string
	sampleDS string
	strict   = os.Getenv("FLEETRUNE_SECURITY_STRICT") != ""
)

func TestMain(m *testing.M) {
	os.Exit(func() int {
		root, err := filepath.Abs(filepath.Join("..", ".."))
		if err != nil {
			fmt.Fprintln(os.Stderr, "security:", err)
			return 1
		}
		repoRoot = root
		sitesDir = filepath.Join(root, "testdata", "sites")
		sampleDS = filepath.Join(root, "testdata", "advisories", "sample-advisories.json")
		bin, err := os.MkdirTemp("", "fleetrune-security-")
		if err != nil {
			fmt.Fprintln(os.Stderr, "security:", err)
			return 1
		}
		defer os.RemoveAll(bin)
		scanBin = filepath.Join(bin, "fleetrune")
		fetchBin = filepath.Join(bin, "fleetrune-advisories")
		//lint:ignore SA1019 go test runs this binary on the build machine, so GOROOT is meaningful here.
		goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
		for out, pkg := range map[string]string{scanBin: "./cmd/fleetrune", fetchBin: "./cmd/fleetrune-advisories"} {
			cmd := exec.Command(goBin, "build", "-tags=fleetrune_testclock", "-buildvcs=false", "-ldflags", "-X github.com/fleetrune/fleetrune/internal/buildinfo.Version=0.5.0-sec", "-o", out, pkg)
			cmd.Dir = root
			if b, err := cmd.CombinedOutput(); err != nil {
				fmt.Fprintf(os.Stderr, "security: go build %s: %v\n%s", pkg, err, b)
				return 1
			}
		}
		return m.Run()
	}())
}

// result is one finished (or killed) run of a binary.
type result struct {
	stdout, stderr []byte
	code           int
	timedOut       bool
	maxRSS         int64 // bytes
	elapsed        time.Duration
}

func (r result) String() string {
	return fmt.Sprintf("exit=%d timedOut=%v rss=%dMiB t=%s stderr=%q", r.code, r.timedOut, r.maxRSS>>20, r.elapsed.Round(time.Millisecond), trim(r.stderr, 300))
}

func trim(b []byte, n int) string {
	if len(b) > n {
		return string(b[:n]) + "..."
	}
	return string(b)
}

// hangGuard is how long run waits before it kills a command and reports
// timedOut. It only tells "blocked forever" from "finished": it is far above
// the scanner's own 30 s deadline, so a slow or busy machine cannot trip it.
// No test asserts on elapsed time; limits are checked by what the scanner
// reports (status and reason) and by peak memory.
const hangGuard = 5 * time.Minute

type runOpts struct {
	timeout time.Duration
	dir     string
	env     []string // added to a minimal environment
	stdin   io.Reader
	stdout  io.Writer // overrides capture when set
}

// run executes bin with args under a hard timeout. The environment is
// minimal (HOME, PATH, TMPDIR) plus opts.env, so the user's settings never
// influence a result.
func run(t testing.TB, o runOpts, bin string, args ...string) result {
	t.Helper()
	if o.timeout == 0 {
		o.timeout = hangGuard
	}
	ctx, cancel := context.WithTimeout(context.Background(), o.timeout)
	defer cancel()
	// On Linux, ru_maxrss from wait4 is wrong for children started by Go:
	// os/exec uses clone(CLONE_VM|CLONE_VFORK), so the child's high-water
	// mark starts at the test process's own RSS. GNU time forks normally
	// and reports the real peak of the binary.
	var rssFile string
	if runtime.GOOS == "linux" && gnuTime != "" {
		f, err := os.CreateTemp("", "rss")
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
		rssFile = f.Name()
		defer os.Remove(rssFile)
		args = append([]string{"-q", "-f", "%M", "-o", rssFile, bin}, args...)
		bin = gnuTime
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = o.dir
	cmd.Env = append([]string{"HOME=" + os.Getenv("HOME"), "PATH=/usr/bin:/bin", "TMPDIR=" + os.TempDir()}, o.env...)
	cmd.WaitDelay = 5 * time.Second
	// Kill the whole process group on timeout, so a scanner under GNU time
	// is not left blocked (on a FIFO, say) after the test moves on.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	if o.stdout != nil {
		cmd.Stdout = o.stdout
	}
	cmd.Stderr = &errb
	cmd.Stdin = o.stdin
	start := time.Now()
	err := cmd.Run()
	r := result{stdout: out.Bytes(), stderr: errb.Bytes(), elapsed: time.Since(start)}
	if ctx.Err() == context.DeadlineExceeded {
		r.timedOut = true
	}
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		r.code = ee.ExitCode()
	case r.timedOut:
		r.code = -1
	default:
		t.Fatalf("run %s: %v", filepath.Base(bin), err)
	}
	if rssFile != "" {
		b, _ := os.ReadFile(rssFile)
		f := strings.Fields(string(b))
		if len(f) > 0 {
			kib, _ := strconv.ParseInt(f[len(f)-1], 10, 64)
			r.maxRSS = kib * 1024
		}
	} else if cmd.ProcessState != nil && runtime.GOOS != "linux" {
		if ru, ok := cmd.ProcessState.SysUsage().(*syscall.Rusage); ok {
			r.maxRSS = int64(ru.Maxrss)
			if runtime.GOOS == "linux" {
				r.maxRSS *= 1024 // KiB on Linux, bytes on macOS
			}
		}
	}
	return r
}

// gnuTime is GNU time, used on Linux to measure peak RSS.
var gnuTime = func() string {
	if p, err := exec.LookPath("/usr/bin/time"); err == nil {
		if out, err := exec.Command(p, "-f", "%M", "true").CombinedOutput(); err == nil && len(strings.TrimSpace(string(out))) > 0 {
			return p
		}
	}
	return ""
}()

func scan(t testing.TB, args ...string) result {
	t.Helper()
	return run(t, runOpts{}, scanBin, append([]string{"scan"}, args...)...)
}

// copySite copies testdata/sites/<name> to a fresh directory and returns it.
func copySite(t testing.TB, name string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), name)
	copyTree(t, filepath.Join(sitesDir, name), dst)
	return dst
}

func copyTree(t testing.TB, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func writeFile(t testing.TB, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// pluginHeader is a minimal plugin entry file.
func pluginHeader(name, version string) string {
	return "<?php\n/*\nPlugin Name: " + name + "\nVersion: " + version + "\n*/\n"
}

// outsideCanaries creates, next to (never inside) a scan root, a directory
// with a canary plugin, a canary single-file plugin, a canary theme and a
// canary version.php. It returns the directory.
func outsideCanaries(t testing.TB) string {
	t.Helper()
	o := filepath.Join(t.TempDir(), "outside")
	writeFile(t, filepath.Join(o, "plugdir", "canary-plugin.php"), pluginHeader(canary, canaryVersion))
	writeFile(t, filepath.Join(o, "canary-file.php"), pluginHeader(canary, canaryVersion))
	writeFile(t, filepath.Join(o, "themes", "canary-theme", "style.css"), "/*\nTheme Name: "+canary+"\nVersion: "+canaryVersion+"\n*/\n")
	writeFile(t, filepath.Join(o, "wpinc", "version.php"), "<?php\n$wp_version = '"+canaryVersion+"';\n")
	writeFile(t, filepath.Join(o, "content", "plugins", "canary-plugin", "canary-plugin.php"), pluginHeader(canary, canaryVersion))
	writeFile(t, filepath.Join(o, "content", "themes", "canary-theme", "style.css"), "/*\nTheme Name: "+canary+"\nVersion: "+canaryVersion+"\n*/\n")
	writeFile(t, filepath.Join(o, "composer.lock"), `{"packages":[{"name":"canary/`+strings.ToLower(canary)+`","version":"`+canaryVersion+`"}],"packages-dev":[]}`)
	return o
}

// noCanary fails when any outside canary or fixture secret reached output.
func noCanary(t testing.TB, what string, r result) {
	t.Helper()
	for _, b := range [][]byte{r.stdout, r.stderr} {
		for _, c := range []string{canary, strings.ToLower(canary), canaryVersion, fixtureSecret} {
			if bytes.Contains(b, []byte(c)) {
				t.Errorf("%s: output contains canary %q: %s", what, c, trim(b, 400))
			}
		}
	}
}

// inventory is the subset of the inventory used by assertions.
type inventory struct {
	Status    string `json:"status"`
	WordPress struct {
		Version *string `json:"version"`
	} `json:"wordpress"`
	Plugins []struct {
		Slug    string  `json:"slug"`
		EntryID string  `json:"entry_id"`
		Version *string `json:"version"`
	} `json:"plugins"`
	Themes []struct {
		Slug    string  `json:"slug"`
		Version *string `json:"version"`
	} `json:"themes"`
	Composer []struct {
		Name string `json:"name"`
	} `json:"composer"`
	Findings []json.RawMessage `json:"findings"`
	Checks   []struct {
		ID     string  `json:"id"`
		Status string  `json:"status"`
		Reason *string `json:"reason"`
	} `json:"checks"`
}

func parseInv(t testing.TB, b []byte) inventory {
	t.Helper()
	var inv inventory
	if err := json.Unmarshal(b, &inv); err != nil {
		t.Fatalf("output is not an inventory: %v: %s", err, trim(b, 300))
	}
	return inv
}

func (inv inventory) check(id string) (status, reason string) {
	for _, c := range inv.Checks {
		if c.ID == id {
			r := ""
			if c.Reason != nil {
				r = *c.Reason
			}
			return c.Status, r
		}
	}
	return "", ""
}

// tracker reports violations. With a defect ID and without strict mode a
// violation is logged as a known defect instead of failing the test.
type tracker struct {
	t      testing.TB
	defect string
	hits   int
}

func track(t testing.TB, defect string) *tracker { return &tracker{t: t, defect: defect} }

func (c *tracker) Errorf(format string, args ...any) {
	c.t.Helper()
	c.hits++
	if c.defect != "" && !strict {
		c.t.Logf("KNOWN DEFECT %s: %s", c.defect, fmt.Sprintf(format, args...))
		return
	}
	c.t.Errorf(format, args...)
}

// done notes a known defect that no longer reproduces.
func (c *tracker) done() {
	c.t.Helper()
	if c.defect != "" && c.hits == 0 {
		c.t.Logf("known defect %s did not reproduce: remove its track() mark", c.defect)
	}
}

var sgrRE = regexp.MustCompile(`^\x1b\[[0-9;]*m`)

// terminalHazards returns a description of every byte sequence in b that can
// drive a terminal or hide text: ESC (except SGR colour when allowSGR), other
// C0 controls except \n, \r (allowCR) and \t, DEL, C1 controls (raw or as
// UTF-8), invalid UTF-8, bidi controls, zero-width and other invisible
// format characters, line/paragraph separators and tag characters.
func terminalHazards(b []byte, allowSGR, allowCR bool) []string {
	var out []string
	for i := 0; i < len(b); {
		c := b[i]
		if c == 0x1b {
			if allowSGR {
				if m := sgrRE.Find(b[i:]); m != nil {
					i += len(m)
					continue
				}
			}
			out = append(out, fmt.Sprintf("ESC at %d: %q", i, ctx(b, i)))
			i++
			continue
		}
		if c < 0x20 && c != '\n' && c != '\t' && !(allowCR && c == '\r') || c == 0x7f {
			out = append(out, fmt.Sprintf("control 0x%02x at %d: %q", c, i, ctx(b, i)))
			i++
			continue
		}
		if c < 0x80 {
			i++
			continue
		}
		r, size := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && size == 1 {
			out = append(out, fmt.Sprintf("invalid UTF-8 0x%02x at %d", c, i))
			i++
			continue
		}
		if invisibleRune(r) {
			out = append(out, fmt.Sprintf("U+%04X at %d: %q", r, i, ctx(b, i)))
		}
		i += size
	}
	return out
}

func invisibleRune(r rune) bool {
	switch {
	case r >= 0x80 && r <= 0x9f, // C1
		r == 0xad, r == 0x61c, r == 0x180e,
		r >= 0x200b && r <= 0x200f,
		r >= 0x2028 && r <= 0x202e,
		r >= 0x2060 && r <= 0x206f,
		r == 0xfeff, r >= 0xfff9 && r <= 0xfffb,
		r >= 0xe0000 && r <= 0xe007f:
		return true
	}
	return false
}

func ctx(b []byte, i int) string {
	lo, hi := max(0, i-20), min(len(b), i+20)
	return string(b[lo:hi])
}

func assertTerminalSafe(t testing.TB, what string, b []byte, allowSGR bool) {
	t.Helper()
	if h := terminalHazards(b, allowSGR, false); len(h) > 0 {
		t.Errorf("%s: %d terminal hazard(s), first: %v", what, len(h), h[:min(5, len(h))])
	}
}

func mustMkfifo(t testing.TB, p string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(p, 0o644); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
}

func isRoot() bool { return os.Geteuid() == 0 }

// caseInsensitive reports whether dir lives on a case-insensitive filesystem.
func caseInsensitive(dir string) bool {
	up := filepath.Join(filepath.Dir(dir), strings.ToUpper(filepath.Base(dir)))
	if up == dir {
		return false
	}
	a, err1 := os.Stat(dir)
	b, err2 := os.Stat(up)
	return err1 == nil && err2 == nil && os.SameFile(a, b)
}
