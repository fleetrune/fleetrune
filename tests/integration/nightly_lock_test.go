//go:build unix

package integration

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Data that is too old and data with a date in the future are both no base for
// "nothing new". Each file is judged for itself, on every run.
func TestNightlyDataDates(t *testing.T) {
	names := map[string]string{"wordfence": "advisory dataset", "osv-packagist": "Composer advisory dataset", "cisa-kev": "list of known exploited vulnerabilities"}
	n := newNightly(t)
	data := filepath.Join(n.base, "data")
	n.list("shop " + site("bedrock"))
	sampleData(t, data, time.Hour)
	level := []string{"ALERT_ON=high,exploited"}
	n.check("first run", level, 5, nil, nil)
	n.next()
	for file, name := range names {
		for _, days := range []int{-40, 5} {
			path := filepath.Join(data, file+".json")
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			at := time.Now().UTC().AddDate(0, 0, days).Format(time.RFC3339)
			writeFile(t, path, dataDates.ReplaceAllString(string(raw), `"$1":"`+at+`"`))
			shown := strings.Replace(at[:16], "T", " ", 1) + " UTC"
			want, not := name+" is older than the allowed age (fetched "+shown, "IN THE FUTURE"
			if days > 0 {
				want, not = name+" (fetched "+shown, "DATA IS OLD"
			}
			nots := []string{not, "Only partly checked now"}
			for other, text := range names {
				if other != file {
					nots = append(nots, "\n  "+text+" ")
				}
			}
			for _, step := range []string{", the first day", ", the second day"} {
				n.check(file+" "+strconv.Itoa(days)+step, level, 3, []string{"THE VULNERABILITY DATA ", want}, nots)
				n.next()
			}
			writeFile(t, path, string(raw))
			n.check(file+" "+strconv.Itoa(days)+", good again", level, 0, nil, nil)
			n.next()
		}
	}
}

// What nightly.sh decides does not depend on the words of the program: with all
// of them changed, the exit codes are the same.
func TestNightlyDecidesWithoutWords(t *testing.T) {
	bin := t.TempDir()
	writeFile(t, filepath.Join(bin, "fleetrune"), "#!/bin/bash\nset -o pipefail\n\""+scanBin+"\" \"$@\" 2>&1 | sed 's/[a-z][a-z]/zz/g'\n")
	if err := os.Chmod(filepath.Join(bin, "fleetrune"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, words := range []bool{true, false} {
		n := newNightly(t)
		env := []string{"ALERT_ON=critical"}
		if !words {
			env = append(env, "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		}
		step := func(name string, want int) {
			t.Helper()
			n.check(fmt.Sprintf("%s, words %v", name, words), env, want, nil, nil)
			n.next()
		}
		shop, lock := filepath.Join(t.TempDir(), "shop"), `{"packages": [{"name": "wpackagist-plugin/shop-extra", "version": "1.0"}], "packages-dev": []}`
		emptySite(t, shop)
		writeFile(t, filepath.Join(shop, "composer.lock"), lock)
		n.list("S1 " + shop)
		sampleData(t, filepath.Join(n.base, "data"), time.Hour)
		step("a plugin only in composer.lock", 4)
		step("as before", 0)
		sampleData(t, filepath.Join(n.base, "data"), 9*24*time.Hour)
		step("old data", 3)
		sampleData(t, filepath.Join(n.base, "data"), -5*24*time.Hour)
		step("data from the future", 3)
		sampleData(t, filepath.Join(n.base, "data"), time.Hour)
		acmePremiumIn(t, shop)
		step("a finding", 5)
		if err := os.Remove(filepath.Join(shop, "composer.lock")); err != nil {
			t.Fatal(err)
		}
		step("no composer.lock", 4)
		n.list("S1 " + shop + "-moved")
		n.check(fmt.Sprintf("no site, words %v", words), env, 4, []string{"NOT CHECKED:", "S1"}, nil)
	}
}

func acmePremiumIn(t *testing.T, shop string) {
	writeFile(t, filepath.Join(shop, "wp-content", "plugins", "acme-premium", "acme-premium.php"), pluginHeader("3.1.0"))
}

// A composer.lock that is gone is said, whatever else of the site could not be
// checked before.
func TestNightlyLockGoneOnPartialSite(t *testing.T) {
	n := newNightly(t)
	shop := filepath.Join(t.TempDir(), "shop")
	emptySite(t, shop)
	writeFile(t, filepath.Join(shop, "wp-content", "plugins", "acme-premium", "acme-premium.php"), pluginHeader(""))
	writeFile(t, filepath.Join(shop, "composer.lock"), `{"packages": [{"name": "acme/lib", "version": "1.0"}], "packages-dev": []}`)
	n.list("shop " + shop)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	n.check("first run", nil, 4, []string{"Only partly checked"}, nil)
	n.next()
	if err := os.Remove(filepath.Join(shop, "composer.lock")); err != nil {
		t.Fatal(err)
	}
	n.check("composer.lock gone", nil, 4, []string{"Composer packages no longer checked: shop."}, nil)
	n.next()
	n.check("the day after", nil, 0, nil, nil)
}

// Two lines in cron for the same minute: each level gets its whole result, and
// nothing is left behind.
func TestNightlyTwoAtOnce(t *testing.T) {
	n := newNightly(t)
	shop := filepath.Join(t.TempDir(), "shop")
	emptySite(t, shop)
	n.list("shop "+shop, "bakery "+site("standard"))
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	levels := []string{"ALERT_ON=high,exploited", "ALERT_ON=critical,exploited", "ALERT_ON=high,exploited"}
	for _, l := range levels[:2] {
		n.check("first run "+l, []string{l}, 5, nil, []string{"shop"})
	}
	acmePremiumIn(t, shop)
	outs, codes := make([]string, len(levels)), make([]int, len(levels))
	var wg sync.WaitGroup
	for i, l := range levels {
		wg.Go(func() { outs[i], codes[i] = n.run([]string{l}, n.base) })
	}
	wg.Wait()
	if codes[1] != 5 || !strings.Contains(outs[1], "acme-premium") {
		t.Errorf("%s: exit %d\n%s", levels[1], codes[1], outs[1])
	}
	// The same level twice: one of them tells it, the other has nothing new.
	if codes[0]+codes[2] != 5 || !strings.Contains(outs[0]+outs[2], "acme-premium") {
		t.Errorf("%s twice: exit %d and %d\n%s\n%s", levels[0], codes[0], codes[2], outs[0], outs[2])
	}
	for _, l := range levels[:2] {
		n.check("afterwards "+l, []string{l}, 0, nil, nil)
	}
	noLock(t, n.base)
}

// A plugin that only composer.lock has is said on a site whose themes cannot be
// read, which is known already.
func TestNightlyMissingPluginOnPartialSite(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads everything")
	}
	n := newNightly(t)
	shop := filepath.Join(t.TempDir(), "shop")
	emptySite(t, shop)
	themes := filepath.Join(shop, "wp-content", "themes")
	if err := os.Chmod(themes, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(themes, 0o755) })
	n.list("shop " + shop)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	n.check("first run", nil, 4, []string{"Only partly checked"}, nil)
	n.next()
	writeFile(t, filepath.Join(shop, "composer.lock"), `{"packages": [{"name": "wpackagist-plugin/shop-extra", "version": "1.0"}], "packages-dev": []}`)
	n.check("a plugin only in composer.lock", nil, 4, []string{"not checked (wpackagist-plugin/shop-extra): shop."}, nil)
	n.next()
	n.check("the day after", nil, 0, nil, nil)
}

func noLock(t *testing.T, base string) {
	t.Helper()
	left, err := filepath.Glob(filepath.Join(base, ".nightly*"))
	if err != nil || len(left) > 0 {
		t.Errorf("left behind: %v, %v", left, err)
	}
}

// sleeper starts a script of this name that waits, and returns its process ID.
func sleeper(t *testing.T, name string, args ...string) int {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	writeFile(t, path, "echo ready\nread -r _\n")
	cmd := exec.Command("bash", append([]string{path}, args...)...)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close(); _ = cmd.Wait() })
	if _, err := out.Read(make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	return cmd.Process.Pid
}

// started is what nightly.sh writes into its lock for this process.
func started(t *testing.T, pid int) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot, "examples", "nightly.sh"))
	if err != nil {
		t.Fatal(err)
	}
	function := regexp.MustCompile(`(?ms)^started\(\) \{.*?^\}$`).Find(raw)
	if function == nil {
		t.Fatal("nightly.sh has no function started")
	}
	out, err := exec.Command("bash", "-c", string(function)+"\nstarted "+strconv.Itoa(pid)).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// The lock of a run that was killed stops nobody, and that of one that still
// runs does. Waiting ends with a message and exit code 2.
func TestNightlyLock(t *testing.T) {
	n := newNightly(t)
	n.list("shop " + site("bedrock"))
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	lock := filepath.Join(n.base, ".nightly.lock")
	held := func(pid int, start string) {
		t.Helper()
		_ = os.Remove(lock)
		if err := os.Symlink(strconv.Itoa(pid)+":"+start+":nightly.sh", lock); err != nil {
			t.Fatal(err)
		}
	}
	hold := func(pid int) { t.Helper(); held(pid, started(t, pid)) }
	dead := exec.Command("true")
	if err := dead.Run(); err != nil {
		t.Fatal(err)
	}
	now := []string{"WAIT_MINUTES=0"}
	hold(dead.Process.Pid)
	n.check("a killed run", now, 5, []string{"the first run"}, nil)
	noLock(t, n.base)
	for _, start := range []string{"", "earlier"} { // another program got the number
		held(os.Getpid(), start)
		n.check("another program, start "+start, now, 0, nil, nil)
		noLock(t, n.base)
	}
	// One that was killed while it took over the lock of another.
	hold(dead.Process.Pid)
	if err := os.Rename(lock, lock+".old"); err != nil {
		t.Fatal(err)
	}
	hold(dead.Process.Pid)
	n.check("killed while it cleared the lock", []string{"WAIT_MINUTES=1"}, 0, nil, nil)
	noLock(t, n.base)

	pid := sleeper(t, "nightly.sh")
	hold(pid)
	report, err := os.ReadFile(filepath.Join(n.base, "last-report.txt"))
	if err != nil {
		t.Fatal(err)
	}
	ends := func(want ...string) {
		t.Helper()
		out, code := n.run(now, n.base)
		for _, w := range append(want, "is still running", "checked nothing") {
			if code != 2 || !strings.Contains(out, w) || strings.Contains(out, "FINDINGS") {
				t.Errorf("exit %d, want 2 and %q:\n%s", code, w, out)
			}
		}
	}
	ends("another nightly.sh", strconv.Itoa(pid))
	if got, err := os.Readlink(lock); err != nil || got != strconv.Itoa(pid)+":"+started(t, pid)+":nightly.sh" {
		t.Errorf("the lock of the other run: %q, %v", got, err)
	}
	if again, err := os.ReadFile(filepath.Join(n.base, "last-report.txt")); err != nil || string(again) != string(report) {
		t.Errorf("last-report.txt of the other run changed: %v", err)
	}
	// The number of a killed run can belong to another one later: to this very
	// run, as in a container, where the numbers start again, or to a program
	// with the same name in its arguments.
	for _, start := range []string{"", "earlier"} {
		for _, name := range []string{lock, lock + ".old"} {
			held(dead.Process.Pid, "")
			own := exec.Command("bash", "-c", `ln -sfn "$$:`+start+`:nightly.sh" "`+name+`"; exec bash "`+filepath.Join(repoRoot, "examples", "nightly.sh")+`" "`+n.base+`"`)
			own.Env = append(cleanEnv(), "WAIT_MINUTES=0", "PATH="+filepath.Dir(scanBin)+string(os.PathListSeparator)+os.Getenv("PATH"))
			if out, err := own.CombinedOutput(); err != nil || len(out) > 0 {
				t.Errorf("its own number in %s, start %q: %v\n%s", filepath.Base(name), start, err, out)
			}
			noLock(t, n.base)
		}
	}
	held(pid, "earlier")
	n.check("the number is another nightly.sh now", now, 0, nil, nil)
	// A killed run whose parent has not asked for its end is still in the list.
	zombie := exec.Command("bash", "-c", "read -r _", "nightly.sh")
	in, err := zombie.StdinPipe()
	if err != nil || zombie.Start() != nil {
		t.Fatal("cannot start bash")
	}
	hold(zombie.Process.Pid)
	ends("another nightly.sh")
	in.Close()
	time.Sleep(300 * time.Millisecond)
	n.check("killed, and still in the list", now, 0, nil, nil)
	_ = zombie.Wait()

	hold(pid)
	// Without a ps that can say what a process is, only whether it is there.
	bin := t.TempDir()
	writeFile(t, filepath.Join(bin, "ps"), "#!/bin/sh\nexit 1\n")
	if err := os.Chmod(filepath.Join(bin, "ps"), 0o700); err != nil {
		t.Fatal(err)
	}
	held(pid, "")
	noPS := append(now, "PATH="+bin+string(os.PathListSeparator)+filepath.Dir(scanBin)+string(os.PathListSeparator)+os.Getenv("PATH"))
	if out, code := n.run(noPS, n.base); code != 2 || !strings.Contains(out, "is still running") {
		t.Errorf("without ps, still running: exit %d\n%s", code, out)
	}
	held(dead.Process.Pid, "")
	n.check("without ps, a killed run", noPS, 0, nil, nil)
	_ = os.Remove(lock)

	// The shell of a crontab line that runs both is not one of them.
	line := exec.Command("bash", "-c", "bash "+filepath.Join(repoRoot, "examples", "nightly.sh")+" "+n.base+"; exit $?; check-sites.sh "+n.base)
	line.Env = append(cleanEnv(), "WAIT_MINUTES=0", "PATH="+filepath.Dir(scanBin)+string(os.PathListSeparator)+os.Getenv("PATH"))
	if out, err := line.CombinedOutput(); err != nil || len(out) > 0 {
		t.Errorf("both in one line: %v\n%s", err, out)
	}
	if os.Getuid() != 0 {
		if err := os.Chmod(n.base, 0o500); err != nil {
			t.Fatal(err)
		}
		for name, locked := range map[string]bool{"no lock": false, "a dead lock": true} {
			if locked {
				_ = os.Chmod(n.base, 0o700)
				hold(dead.Process.Pid)
				_ = os.Chmod(n.base, 0o500)
			}
			if out, code := n.run(now, n.base); code != 2 || !strings.Contains(out, "cannot write to "+n.base) {
				t.Errorf("a folder that cannot be written, %s: exit %d\n%s", name, code, out)
			}
		}
		_ = os.Chmod(n.base, 0o700)
		_ = os.Remove(lock)
	}
	// What a killed nightly.sh started can still be at work.
	pid = sleeper(t, "check-sites.sh", n.base)
	ends("check-sites.sh", strconv.Itoa(pid))
	noLock(t, n.base)
	if out, code := n.run([]string{"WAIT_MINUTES=long"}, n.base); code != 2 || !strings.Contains(out, "WAIT_MINUTES must be") {
		t.Errorf("not a number: exit %d\n%s", code, out)
	}
}

// A run that is killed leaves its lock, and the next one tells everything.
func TestNightlyKilled(t *testing.T) {
	n := newNightly(t)
	n.list("shop " + site("bedrock"))
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	bin, reached := t.TempDir(), filepath.Join(t.TempDir(), "reached")
	// The scan takes long.
	writeFile(t, filepath.Join(bin, "fleetrune"), "#!/bin/sh\n: > '"+reached+"'\nexec sleep 60\n")
	if err := os.Chmod(filepath.Join(bin, "fleetrune"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, sig := range []syscall.Signal{syscall.SIGKILL, syscall.SIGTERM} {
		_ = os.Remove(reached)
		cmd := exec.Command("bash", filepath.Join(repoRoot, "examples", "nightly.sh"), n.base)
		cmd.Env = append(cleanEnv(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		for i := 0; ; i++ {
			if _, err := os.Stat(reached); err == nil {
				break
			}
			if i > 200 {
				t.Fatal("the scan did not start")
			}
			time.Sleep(50 * time.Millisecond)
		}
		if err := syscall.Kill(-cmd.Process.Pid, sig); err != nil {
			t.Fatal(err)
		}
		_ = cmd.Wait()
		want := 5
		if sig == syscall.SIGTERM {
			want = 0 // told by the run after the first one
		}
		n.check("after "+sig.String(), []string{"WAIT_MINUTES=0"}, want, nil, nil)
		n.next()
		noLock(t, n.base)
	}
}

// The two names of a lock are the only things that nightly.sh and these tests
// must agree on.
func TestNightlyLockName(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot, "examples", "nightly.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?m)^lock="\$base/\.nightly\.lock"$`).Match(raw) {
		t.Error("the lock has another name")
	}
}

// A run that cannot write what it is told to write never ends with 0, however
// quiet the night was. It does not read the results of an earlier run either.
func TestNightlyCannotWrite(t *testing.T) {
	n := newNightly(t)
	shop := filepath.Join(t.TempDir(), "shop")
	emptySite(t, shop)
	n.list("shop " + shop)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	n.check("first run", nil, 0, nil, nil)
	folder := func(t *testing.T, p string) { writeFile(t, filepath.Join(p, "x"), "") }
	locked := func(t *testing.T, p string) {
		if os.Getuid() == 0 {
			t.Skip("root writes everything")
		}
		if err := os.Chmod(p, 0o500); err != nil {
			writeFile(t, p, "")
			_ = os.Chmod(p, 0o400)
		}
		t.Cleanup(func() { _ = os.Chmod(p, 0o700) })
	}
	full := func(t *testing.T, p string) {
		if _, err := os.Stat("/dev/full"); err != nil {
			t.Skip("no /dev/full")
		}
		if err := os.Symlink("/dev/full", p); err != nil {
			t.Fatal(err)
		}
	}
	nowhere := func(t *testing.T, p string) {
		if err := os.Symlink("gone/file", p); err != nil {
			t.Fatal(err)
		}
	}
	today := time.Now().Format("2006-01-02")
	for _, tc := range []struct {
		name, file string
		make       func(t *testing.T, p string)
		want       string
	}{
		{"log is a folder", "last-run.log", folder, "cannot write to " + n.base + "/last-run.log"},
		{"log is locked", "last-run.log", locked, "cannot write to " + n.base + "/last-run.log"},
		{"log on a full disk", "last-run.log", full, "cannot write to " + n.base + "/last-run.log"},
		{"report is a folder", "last-report.txt", folder, "cannot write to " + n.base + "/last-report.txt"},
		{"report is locked", "last-report.txt", locked, "cannot write to " + n.base + "/last-report.txt"},
		{"list for the scan is a folder", "scan-list.txt", folder, "could not run"},
		{"new list is a folder", "scan-list.txt.new", folder, "could not run"},
		{"list for the scan on a full disk", "scan-list.txt", full, "could not run"},
		{"new list on a full disk", "scan-list.txt.new", func(t *testing.T, p string) {
			full(t, p) // and something to write into it
			hosting := filepath.Join(n.base, "hosting.txt")
			writeFile(t, hosting, "copied rsync "+shop+"\n")
			t.Cleanup(func() { _ = os.Remove(hosting) })
		}, "could not run"},
		{"list of sites leads nowhere", "hosting.txt", nowhere, "hosting.txt"},
		{"list of sites is a folder", "hosting.txt", folder, "hosting.txt"},
		{"copies cannot be kept", "snapshots", func(t *testing.T, p string) { writeFile(t, p, "") }, "could not run"},
		{"results are locked", "inventories/" + today, locked, "could not run"},
		{"state without its date", "reported/high,exploited/when", func(t *testing.T, p string) { writeFile(t, p, "") }, "cannot read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(n.base, filepath.FromSlash(tc.file))
			keep := p + ".keep"
			there := os.Rename(p, keep) == nil
			defer func() {
				_ = os.Chmod(p, 0o700)
				_ = os.RemoveAll(p)
				if there {
					_ = os.Rename(keep, p)
				}
			}()
			if tc.file == "inventories/"+today { // with the results of an earlier run in it
				if err := os.Rename(keep, p); err != nil {
					t.Fatal(err)
				}
				defer func() { _ = os.Chmod(p, 0o700); _ = os.Rename(p, keep) }()
			}
			tc.make(t, p)
			out, code := n.run(nil, n.base)
			if code != 2 || !strings.Contains(out, tc.want) {
				t.Errorf("exit %d, want 2 and %q:\n%s", code, tc.want, out)
			}
			noLock(t, n.base)
		})
	}
	// The report can no longer be kept when the scan is done. It is printed all
	// the same, and the exit code is its own.
	acmePremiumIn(t, shop)
	bin, report := t.TempDir(), filepath.Join(n.base, "last-report.txt")
	writeFile(t, filepath.Join(bin, "fleetrune"), "#!/bin/sh\nrm -f '"+report+"'\nmkdir -p '"+report+"'\nexec '"+scanBin+"' \"$@\"\n")
	if err := os.Chmod(filepath.Join(bin, "fleetrune"), 0o700); err != nil {
		t.Fatal(err)
	}
	out, code := n.run([]string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH")}, n.base)
	if code != 5 || !strings.Contains(out, "acme-premium") || !strings.Contains(out, "cannot write to "+report) {
		t.Errorf("exit %d\n%s", code, out)
	}
}
