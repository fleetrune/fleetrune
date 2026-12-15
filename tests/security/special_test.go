//go:build unix

package security_test

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestFIFOsNeverBlock puts FIFOs where the scanner reads files. Opening a
// FIFO for reading blocks until a writer appears, so a scanner that opens
// one hangs; every scan here has a hard timeout (S-05, S-06, A-08).
func TestFIFOsNeverBlock(t *testing.T) {
	cases := []struct {
		name, site, rel string
		args            []string
		want            int
	}{
		{"version.php", "standard", "wp-includes/version.php", nil, 3},
		{"plugin entry", "standard", "wp-content/plugins/akismet/akismet.php", nil, 1},
		{"single-file plugin", "standard", "wp-content/plugins/fifo.php", nil, 1},
		{"mu-plugin", "standard", "wp-content/mu-plugins/fifo.php", nil, 1},
		{"style.css", "standard", "wp-content/themes/agency-base/style.css", nil, 1},
		{"composer.lock", "bedrock", "composer.lock", []string{"--include-composer"}, 1},
		{"plugins dir", "standard", "wp-content/plugins", nil, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			site := copySite(t, c.site)
			p := filepath.Join(site, c.rel)
			if err := os.RemoveAll(p); err != nil {
				t.Fatal(err)
			}
			mustMkfifo(t, p)
			r := run(t, runOpts{}, scanBin, append([]string{"scan", site, "--format=json"}, c.args...)...)
			if r.timedOut || r.code != c.want {
				t.Fatalf("%s", r)
			}
		})
	}
}

// TestSpecialOnlyDirectory: a plugins directory holding only FIFOs and
// sockets makes the check partial (never "ok, no plugins") and never hangs.
func TestSpecialOnlyDirectory(t *testing.T) {
	site := copySite(t, "standard")
	plugins := filepath.Join(site, "wp-content", "plugins")
	os.RemoveAll(plugins)
	os.MkdirAll(plugins, 0o755)
	for _, n := range []string{"a.php", "b", "c.php"} {
		mustMkfifo(t, filepath.Join(plugins, n))
	}
	// Unix socket paths are limited to ~104 bytes; bind in a short dir and
	// move the socket in.
	sockDir, _ := os.MkdirTemp("/tmp", "frs")
	defer os.RemoveAll(sockDir)
	l, err := net.Listen("unix", filepath.Join(sockDir, "s"))
	if err == nil {
		defer l.Close()
		if err := os.Rename(filepath.Join(sockDir, "s"), filepath.Join(plugins, "sock.php")); err != nil {
			t.Logf("cannot move socket: %v", err)
		}
	}
	r := run(t, runOpts{}, scanBin, "scan", site, "--format=json")
	if r.timedOut || r.code != 1 {
		t.Fatalf("%s", r)
	}
	inv := parseInv(t, r.stdout)
	if st, reason := inv.check("plugins"); st != "partial" || reason != "special_file" {
		t.Errorf("plugins check %s/%s, want partial/special_file", st, reason)
	}
}

// TestDeviceNodesNeverOpened (Linux, root): device nodes named like the
// files the scanner reads are refused by type before any open. When strace
// is installed the test also proves that no open(2) reached them.
func TestDeviceNodesNeverOpened(t *testing.T) {
	if runtime.GOOS != "linux" || !isRoot() {
		t.Skip("needs Linux and root to create device nodes (run in the container)")
	}
	site := copySite(t, "bedrock")
	devs := map[string][2]uint32{
		"web/app/plugins/zero.php":                  {1, 5}, // /dev/zero
		"web/app/plugins/akismet/random.php":        {1, 8}, // /dev/random
		"web/app/mu-plugins/urandom.php":            {1, 9},
		"web/app/themes/twentytwentyfour/style.css": {1, 5},
		"composer.lock":                             {1, 5},
	}
	for rel, mm := range devs {
		p := filepath.Join(site, rel)
		os.RemoveAll(p)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := mknodChar(p, mm[0], mm[1]); err != nil {
			t.Skipf("mknod: %v", err)
		}
	}
	args := []string{"scan", site, "--format=json", "--include-composer"}
	r := run(t, runOpts{}, scanBin, args...)
	if r.timedOut || r.code != 1 {
		t.Fatalf("%s", r)
	}
	if _, err := exec.LookPath("strace"); err != nil {
		t.Log("strace not installed: type check verified, open not traced")
		return
	}
	trace := filepath.Join(t.TempDir(), "trace")
	cmd := exec.Command("strace", append([]string{"-f", "-qq", "-yy", "-e", "trace=open,openat,openat2", "-o", trace, scanBin}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil && cmd.ProcessState.ExitCode() != 1 {
		t.Skipf("strace failed: %v %s", err, out)
	}
	b, _ := os.ReadFile(trace)
	// With -yy, strace prints the directory handle's path: match the
	// device's own directory plus its base name, or its full path.
	for rel := range devs {
		full := filepath.Join(site, rel)
		dirFD := filepath.Dir(full) + `>, "` + filepath.Base(rel) + `"`
		for _, line := range strings.Split(string(b), "\n") {
			if strings.Contains(line, dirFD) || strings.Contains(line, `"`+full+`"`) || strings.Contains(line, full+">") {
				t.Errorf("device node %s was opened: %s", rel, line)
			}
		}
	}
}
