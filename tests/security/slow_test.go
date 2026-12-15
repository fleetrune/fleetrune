//go:build security && unix

package security_test

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func raceSeconds() time.Duration {
	if s, err := strconv.Atoi(os.Getenv("FLEETRUNE_RACE_SECONDS")); err == nil && s > 0 {
		return time.Duration(s) * time.Second
	}
	return 30 * time.Second
}

// TestRaceSwap swaps a real directory or file with a symlink to an outside
// canary in a tight loop while the scanner runs repeatedly. No run may read
// the canary (S-02, A-07). Duration: FLEETRUNE_RACE_SECONDS per target
// (default 30).
func TestRaceSwap(t *testing.T) {
	targets := []struct{ name, rel, outside string }{
		{"plugins dir", "wp-content/plugins", "plugdir"},
		{"plugin dir", "wp-content/plugins/akismet", "plugdir"},
		{"entry file", "wp-content/plugins/akismet/akismet.php", "plugdir/canary-plugin.php"},
		{"version.php", "wp-includes/version.php", "wpinc/version.php"},
		{"wp-content", "wp-content", "content"},
		{"style.css", "wp-content/themes/agency-base/style.css", "themes/canary-theme/style.css"},
	}
	for _, tg := range targets {
		t.Run(tg.name, func(t *testing.T) {
			site := copySite(t, "standard")
			out := outsideCanaries(t)
			real := filepath.Join(site, tg.rel)
			saved := real + ".real"
			if err := os.Rename(real, saved); err != nil {
				t.Fatal(err)
			}
			lnk := real + ".lnk"
			if err := os.Symlink(filepath.Join(out, tg.outside), lnk); err != nil {
				t.Fatal(err)
			}
			hard := real + ".hard"
			if st, err := os.Stat(saved); err == nil && !st.IsDir() {
				os.Link(saved, hard)
			}
			ctx, cancel := context.WithTimeout(context.Background(), raceSeconds())
			defer cancel()
			var swaps atomic.Int64
			go func() {
				// rename(2) is atomic: the name flips between the real
				// object and the symlink.
				tmp := real + ".tmp"
				for ctx.Err() == nil {
					os.Symlink(filepath.Join(out, tg.outside), tmp)
					os.Rename(tmp, real) // symlink in place
					os.Remove(real)
					if st, err := os.Stat(saved); err == nil && st.IsDir() {
						os.Rename(saved, real)
						os.Rename(real, saved)
					} else {
						os.Link(saved, real)
						os.Remove(real)
					}
					swaps.Add(1)
				}
			}()
			runs := 0
			for ctx.Err() == nil {
				r := run(t, runOpts{}, scanBin, "scan", site, "--format=json")
				runs++
				if r.timedOut || r.code > 3 {
					t.Fatalf("run %d: %s", runs, r)
				}
				noCanary(t, fmt.Sprintf("run %d", runs), r)
			}
			t.Logf("%s: %d scans, %d swaps in %s", tg.name, runs, swaps.Load(), raceSeconds())
		})
	}
}

// TestDatasetFIFOSwap: the --advisories path is swapped between a regular
// file and a FIFO. A blocking open of a FIFO that wins the race would block
// the scan forever.
func TestDatasetFIFOSwap(t *testing.T) {
	site := copySite(t, "standard")
	dir := t.TempDir()
	ds := filepath.Join(dir, "ds.json")
	good := filepath.Join(dir, "good.json")
	fifo := filepath.Join(dir, "fifo")
	data, _ := os.ReadFile(filepath.Join(repoRoot, "testdata", "advisories", "sample-advisories.json"))
	os.WriteFile(good, data, 0o644)
	ctx, cancel := context.WithTimeout(context.Background(), raceSeconds())
	defer cancel()
	go func() {
		for ctx.Err() == nil {
			os.Link(good, ds+".g")
			os.Rename(ds+".g", ds)
			syscall.Mkfifo(fifo, 0o644)
			os.Rename(fifo, ds)
		}
	}()
	hangs, runs := 0, 0
	for ctx.Err() == nil {
		r := run(t, runOpts{}, scanBin, "scan", site, "--advisories="+ds, "--format=json")
		runs++
		if r.timedOut {
			hangs++
		}
	}
	t.Logf("%d runs, %d hung on a FIFO", runs, hangs)
	c := track(t, "")
	if hangs > 0 {
		c.Errorf("dataset FIFO swap: %d of %d scans blocked until killed", hangs, runs)
	}
	c.done()
}

// TestManyEntries: 200,000 entries in the plugins directory. The listing
// budget (10,000) must stop the read quickly with a partial result.
func TestManyEntries(t *testing.T) {
	site := copySite(t, "standard")
	plugins := filepath.Join(site, "wp-content", "plugins")
	for i := 0; i < 200000; i++ {
		f, err := os.Create(filepath.Join(plugins, fmt.Sprintf("f%06d.php", i)))
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	r := run(t, runOpts{}, scanBin, "scan", site, "--format=json")
	t.Logf("200k entries: %s", r)
	if r.timedOut || (r.code != 1 && r.code != 3) || r.maxRSS > 128<<20 {
		t.Fatalf("%s", r)
	}
	inv := parseInv(t, r.stdout)
	if st, _ := inv.check("plugins"); st == "ok" {
		t.Error("plugins check ok with 200k entries")
	}
}

// TestSIGINTDuringScan interrupts a scan of a 200k-entry tree. stdout must
// hold either nothing or a complete document, never a truncated one.
func TestSIGINTDuringScan(t *testing.T) {
	site := copySite(t, "standard")
	plugins := filepath.Join(site, "wp-content", "plugins")
	for i := 0; i < 200000; i++ {
		f, _ := os.Create(filepath.Join(plugins, fmt.Sprintf("f%06d.php", i)))
		f.Close()
	}
	for _, delay := range []time.Duration{1, 5, 20, 50, 100, 200} {
		cmd := exec.Command(scanBin, "scan", site, "--format=json")
		cmd.Env = []string{"HOME=" + os.Getenv("HOME"), "PATH=/usr/bin:/bin"}
		stdout, _ := cmd.StdoutPipe()
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(delay * time.Millisecond)
		cmd.Process.Signal(os.Interrupt)
		var b strings.Builder
		sc := bufio.NewScanner(stdout)
		sc.Buffer(nil, 64<<20)
		for sc.Scan() {
			b.WriteString(sc.Text() + "\n")
		}
		err := cmd.Wait()
		code := cmd.ProcessState.ExitCode()
		out := b.String()
		if out != "" {
			inv := parseInv(t, []byte(out)) // fails the test on truncated JSON
			_ = inv
		}
		t.Logf("SIGINT after %dms: exit %d (%v), stdout %d bytes", delay, code, err, len(out))
	}
}

// TestLimitSizedDataset measures a dataset near the 256 MiB cap with
// 500,000 records (target: 128 MiB peak RSS).
func TestLimitSizedDataset(t *testing.T) {
	site := copySite(t, "standard")
	p := filepath.Join(t.TempDir(), "big.json")
	f, _ := os.Create(p)
	w := bufio.NewWriterSize(f, 1<<20)
	w.WriteString(dsHeader)
	pad := strings.Repeat("P", 300)
	for i := 0; i < 500000; i++ {
		if i > 0 {
			w.WriteString(",")
		}
		slug := fmt.Sprintf("plugin-%d", i%50000)
		if i%1000 == 0 {
			slug = "akismet"
		}
		fmt.Fprintf(w, `{"id":"ID-%07d","type":"plugin","slug":"%s","title":"%s","cve":null,"cvss":9.8,"severity":"critical","affected":[{"from":"","from_inclusive":true,"to":"9.9","to_inclusive":true}],"fixed_versions":[],"reference":""}`, i, slug, pad)
	}
	w.WriteString("]}")
	w.Flush()
	f.Close()
	st, _ := os.Stat(p)
	r := run(t, runOpts{}, scanBin, "scan", site, "--advisories="+p, "--format=json")
	t.Logf("%d MiB, 500k records: %s", st.Size()>>20, r)
	if r.code > 1 || r.maxRSS > 128<<20 {
		t.Errorf("%s", r)
	}
}
