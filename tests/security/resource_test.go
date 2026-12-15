//go:build unix

package security_test

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// sparse creates a file of the given apparent size without writing data.
func sparse(t *testing.T, p string, head string, size int64) {
	t.Helper()
	os.RemoveAll(p)
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(head); err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
}

// TestSparseHugeFiles: huge files where the scanner reads headers. Only the
// documented prefix may be read (S-06). At 4 TiB no machine can read a whole
// file within the 30 s scan deadline, so a scanner that tried would report
// deadline_exceeded.
func TestSparseHugeFiles(t *testing.T) {
	const big = 4 << 40
	cases := []struct {
		name, site, rel, head string
		args                  []string
	}{
		{"version.php", "standard", "wp-includes/version.php", "<?php\n$wp_version = '6.4.2';\n", nil},
		{"plugin", "standard", "wp-content/plugins/akismet/akismet.php", pluginHeader("Akismet", "5.3.5"), nil},
		{"style.css", "standard", "wp-content/themes/agency-base/style.css", "/*\nTheme Name: X\nVersion: 1.0\n*/\n", nil},
		{"composer.lock", "bedrock", "composer.lock", `{"packages":[`, []string{"--include-composer"}},
		{"version.php no version", "standard", "wp-includes/version.php", "<?php\n", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			site := copySite(t, c.site)
			sparse(t, filepath.Join(site, c.rel), c.head, big)
			r := run(t, runOpts{}, scanBin, append([]string{"scan", site, "--format=json"}, c.args...)...)
			if r.timedOut || r.code > 3 {
				t.Fatalf("%s", r)
			}
			if r.maxRSS > 64<<20 {
				t.Errorf("4 TiB sparse %s: peak RSS %d MiB", c.rel, r.maxRSS>>20)
			}
			if out := string(r.stdout) + string(r.stderr); strings.Contains(out, "deadline_exceeded") || strings.Contains(out, "deadline") {
				t.Errorf("4 TiB sparse %s: hit the scan deadline: %s", c.rel, r)
			}
			t.Logf("%s: exit %d in %s, %d MiB", c.rel, r.code, r.elapsed.Round(time.Millisecond), r.maxRSS>>20)
		})
	}
}

// TestGrowingFile: a file that grows while it is read. The scanner reads a
// bounded prefix and finishes.
func TestGrowingFile(t *testing.T) {
	site := copySite(t, "standard")
	p := filepath.Join(site, "wp-content", "plugins", "akismet", "akismet.php")
	writeFile(t, p, pluginHeader("Akismet", "5.3.5"))
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			return
		}
		defer f.Close()
		chunk := []byte(strings.Repeat("// grow\n", 8192))
		for n := 0; n < 2000; n++ {
			select {
			case <-stop:
				return
			default:
			}
			f.Write(chunk)
		}
	}()
	defer func() { close(stop); <-done }()
	for i := 0; i < 20; i++ {
		r := run(t, runOpts{}, scanBin, "scan", site, "--format=json")
		if r.timedOut || r.code > 3 {
			t.Fatalf("%s", r)
		}
	}
}

// TestDeepRoot: a scan root nested so deep that its absolute path exceeds
// PATH_MAX. The scanner must fail cleanly or scan; it must not crash or hang.
func TestDeepRoot(t *testing.T) {
	base := t.TempDir()
	seg := strings.Repeat("d", 200)
	// Build with *at calls: path-based mkdir fails past PATH_MAX.
	fd, err := unix.Open(base, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	cur := base
	for i := 0; i < 25; i++ { // more than 5000 bytes
		if err := unix.Mkdirat(fd, seg, 0o755); err != nil {
			t.Fatal(err)
		}
		nfd, err := unix.Openat(fd, seg, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		unix.Close(fd)
		if err != nil {
			t.Fatal(err)
		}
		fd = nfd
		cur = filepath.Join(cur, seg)
	}
	if f, err := unix.Openat(fd, "wp-config.php", unix.O_CREAT|unix.O_WRONLY, 0o644); err == nil {
		unix.Close(f)
	}
	unix.Close(fd)
	r := run(t, runOpts{}, scanBin, "scan", cur, "--format=json")
	if r.timedOut || r.code == 0 || r.code > 4 {
		t.Fatalf("%s", r)
	}
	assertTerminalSafe(t, "stderr", r.stderr, false)
	t.Logf("deep root: %s", r)
}

// TestDeepPluginTree: deep nesting inside a plugin directory is never
// walked: only one level is listed, so plugin files further down are not
// reported and the check stays ok.
func TestDeepPluginTree(t *testing.T) {
	site := copySite(t, "standard")
	cur := filepath.Join(site, "wp-content", "plugins", "akismet")
	for i := 0; i < 300; i++ {
		cur = filepath.Join(cur, "n")
		if err := os.Mkdir(cur, 0o755); err != nil {
			break
		}
		if i == 0 || i == 200 {
			writeFile(t, filepath.Join(cur, "deep.php"), pluginHeader("Deep", "1.0"))
		}
	}
	r := scan(t, site, "--format=json")
	if r.timedOut || r.code > 1 {
		t.Fatalf("%s", r)
	}
	if st, reason := parseInv(t, r.stdout).check("plugins"); st != "ok" {
		t.Errorf("plugins check %s/%s, want ok", st, reason)
	}
	if bytes.Contains(r.stdout, []byte("deep.php")) {
		t.Error("a plugin file below the first level was reported")
	}
}

// TestHundredPlugins measures peak RSS for a 100-plugin, 20-theme site with
// the sample dataset, against a target of 128 MiB peak RSS.
func TestHundredPlugins(t *testing.T) {
	site := copySite(t, "standard")
	for i := 0; i < 100; i++ {
		writeFile(t, filepath.Join(site, "wp-content", "plugins", fmt.Sprintf("p%03d", i), fmt.Sprintf("p%03d.php", i)), pluginHeader("P", "1.0"))
	}
	for i := 0; i < 20; i++ {
		writeFile(t, filepath.Join(site, "wp-content", "themes", fmt.Sprintf("t%02d", i), "style.css"), "/*\nTheme Name: T\nVersion: 1.0\n*/\n")
	}
	ds := filepath.Join(repoRoot, "testdata", "advisories", "sample-advisories.json")
	r := run(t, runOpts{}, scanBin, "scan", site, "--advisories="+ds, "--format=json")
	if r.code > 3 {
		t.Fatalf("%s", r)
	}
	t.Logf("100 plugins + 20 themes: %s, peak RSS %d MiB", r.elapsed.Round(time.Millisecond), r.maxRSS>>20)
	if r.maxRSS > 128<<20 {
		t.Errorf("peak RSS %d MiB > 128 MiB", r.maxRSS>>20)
	}
}

// TestWhitespaceDatasetMemory: a dataset padded with
// whitespace inside "records" used to be buffered whole by encoding/json's
// Decoder (it does not discard leading whitespace while peeking), so a
// dataset under the 256 MiB cap drove RSS far past the 128 MiB target. The
// reader now refuses more than 4,096 bytes of whitespace between tokens;
// peak RSS must stay under 128 MiB.
func TestWhitespaceDatasetMemory(t *testing.T) {
	site := copySite(t, "standard")
	p := filepath.Join(t.TempDir(), "ws.json")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(dsHeader)
	pad := []byte(strings.Repeat(" ", 1<<20))
	const mib = 200
	for i := 0; i < mib; i++ {
		f.Write(pad)
	}
	f.WriteString("]}")
	f.Close()
	r := run(t, runOpts{}, scanBin, "scan", site, "--advisories="+p, "--format=json")
	t.Logf("%d MiB whitespace dataset: exit %d, %s, peak RSS %d MiB", mib, r.code, r.elapsed.Round(time.Millisecond), r.maxRSS>>20)
	c := track(t, "")
	if r.maxRSS > 128<<20 {
		c.Errorf("whitespace-padded dataset: peak RSS %d MiB > 128 MiB", r.maxRSS>>20)
	}
	c.done()
}
