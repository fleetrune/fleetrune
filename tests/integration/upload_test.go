package integration

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// madeUpToken has the right shape only.
var madeUpToken = "frc_" + "MADEUP00" + "_" + strings.Repeat("NotARealTokenAtAll00", 2)

// privateDir is a temporary directory that scan-all accepts under any umask.
func privateDir(t *testing.T) string {
	dir := t.TempDir()
	for _, d := range []string{dir, filepath.Dir(dir)} {
		if err := os.Chmod(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// uploadSetup makes a directory with two reports, a sites file and a token
// file, and returns the arguments for sending them.
func uploadSetup(t *testing.T, url string) (work string, args []string) {
	t.Helper()
	needScan(t)
	work = privateDir(t)
	if r := fleetrune(t, "scan-all", "--out="+filepath.Join(work, "reports"), site("standard"), site("bedrock")); r.code > 1 {
		t.Fatalf("scan-all: exit %d: %s", r.code, r.stderr)
	}
	writeFile(t, filepath.Join(work, "sites.txt"), "bedrock.json\t01jfz3k8r2x9q4m7v6c5b1n0ta\tbedrock\nstandard.json\t01jfz3k8r2x9q4m7v6c5b1n0tb\tstandard\n")
	if err := os.WriteFile(filepath.Join(work, "token"), []byte(madeUpToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return work, []string{"reports", "--url=" + url, "--sites=sites.txt", "--token-file=token", "--send"}
}

// A server can send more than its answer, and Go's HTTP code would log it.
func TestUploadPrintsNothingAServerAdds(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r, err := http.ReadRequest(bufio.NewReader(c))
				if err != nil {
					return
				}
				io.Copy(io.Discard, r.Body)
				const body = `{"id":"01jfz3k8r2x9q4m7v6c5b1n0tz"}`
				// In one piece, so that the rest is there when the answer is read.
				fmt.Fprintf(c, "HTTP/1.1 201 Created\r\nContent-Length: %d\r\n\r\n%sHTTP/1.1 200 %s hostile\r\n\r\n", len(body), body, r.Header.Get("Authorization"))
				time.Sleep(200 * time.Millisecond)
			}()
		}
	}()
	work, args := uploadSetup(t, "http://"+ln.Addr().String())
	r := runBin(t, uploadBin, runOpts{env: cleanEnv(), dir: work}, args...)
	if r.code != 0 || r.stderr != "" || strings.Contains(r.stdout, "hostile") || strings.Contains(r.stdout, madeUpToken) {
		t.Errorf("exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
}

// The proxy of the environment is used, and a proxy that wants a login has
// not passed anything on. The name in the address is never looked up here.
func TestUploadUsesTheProxy(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, r.Method+" "+r.Host+" "+r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusProxyAuthRequired)
	}))
	defer proxy.Close()
	work, args := uploadSetup(t, "https://cloud.example.com")
	r := runBin(t, uploadBin, runOpts{env: append(cleanEnv(), "HTTPS_PROXY="+proxy.URL), dir: work}, args...)
	if r.code != 4 || !strings.Contains(r.stderr, "proxy asks for a login") || !strings.Contains(r.stdout, "2 not sent.") {
		t.Errorf("exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(asked) != 1 || asked[0] != "CONNECT cloud.example.com:443 " {
		t.Errorf("the proxy was asked %q", asked)
	}
}

// systemd and CI stop a job with SIGTERM: the run still ends with a summary.
func TestUploadSIGTERM(t *testing.T) {
	started := make(chan bool, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		started <- true
		<-r.Context().Done()
	}))
	defer srv.Close()
	work, args := uploadSetup(t, srv.URL)
	cmd := exec.Command(uploadBin, args...)
	var so, se bytes.Buffer
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = work, cleanEnv(), &so, &se
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer time.AfterFunc(time.Minute, func() { cmd.Process.Kill() }).Stop()
	<-started
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	cmd.Wait()
	if code := cmd.ProcessState.ExitCode(); code != 4 || !strings.Contains(so.String(), "Stopped early: interrupted") ||
		!strings.Contains(so.String(), "0 stored, 0 already there, 1 not sent, 1 not confirmed.") {
		t.Errorf("exit %d\n%s%s", code, so.String(), se.String())
	}
}

// Labels that scan-all makes from paths lead to the right site in any order,
// and the preview says that the directory names in them are sent.
func TestUploadDefaultLabels(t *testing.T) {
	needScan(t)
	work := privateDir(t)
	var dirs []string
	for _, d := range []string{"bakery/public_html", "florist/public_html", "shops/shop", "shops/shop-2"} {
		dir := filepath.Join(work, "home", d)
		if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.CopyFS(dir, os.DirFS(site("standard"))); err != nil {
			t.Fatal(err)
		}
		dirs = append(dirs, dir)
	}
	up := func(args ...string) result {
		return runBin(t, uploadBin, runOpts{env: cleanEnv(), dir: work}, args...)
	}
	var first string
	for i, order := range [][]int{{0, 1, 2, 3}, {3, 2, 1, 0}} {
		out := "reports" + string(rune('a'+i))
		args := []string{"scan-all", "--out=" + filepath.Join(work, out)}
		for _, n := range order {
			args = append(args, dirs[n])
		}
		if r := fleetrune(t, args...); r.code > 1 {
			t.Fatalf("scan-all: exit %d: %s", r.code, r.stderr)
		}
		// The programs under test have a made-up version, which says nothing
		// about how scan-all made the labels.
		files, _ := filepath.Glob(filepath.Join(work, out, "*.json"))
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, f, strings.Replace(string(b), `"0.0.0-test"`, `"0.2.0"`, 1))
		}
		r := up(out, "--sites-template")
		if first == "" {
			first = r.stdout
		}
		if r.code != 0 || r.stdout != first || strings.Count(r.stdout, "\tSITE-ID\t") != 4 || !strings.Contains(r.stdout, "bakery-public_html.json\tSITE-ID\tbakery-public_html\n") {
			t.Errorf("template %d: exit %d\n%s%s", i, r.code, r.stdout, r.stderr)
		}
	}
	for _, id := range []string{"a", "b", "c", "d"} {
		first = strings.Replace(first, "\tSITE-ID\t", "\t01jfz3k8r2x9q4m7v6c5b1n0t"+id+"\t", 1)
	}
	writeFile(t, filepath.Join(work, "sites.txt"), first)
	r := up("reportsb", "--url=https://cloud.example.com", "--sites=sites.txt")
	if r.code != 0 || !strings.Contains(r.stdout, "label: bakery-public_html (sent with the report)") || !strings.Contains(r.stdout, "name of a client") {
		t.Errorf("preview: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
}

// What a scan with --accepted adds waits for a decision, and what is left
// without the reasons is a report that fleetrune accepts and reads the same way.
func TestUploadAcceptedReasons(t *testing.T) {
	needScan(t)
	work := privateDir(t)
	f := filepath.Join(work, "acme.json")
	r := fleetrune(t, "scan", site("standard"), "--label=acme", "--format=json", "--advisories="+sampleDS, "--max-advisory-age=3650d", "--accepted="+filepath.Join(repoRoot, "examples", "accepted.json"))
	if r.code > 1 {
		t.Fatalf("scan: exit %d: %s", r.code, r.stderr)
	}
	writeFile(t, f, r.stdout)
	const reason = "The settings page is blocked at the web server. Reviewed by the web team."
	up := func(args ...string) result {
		return runBin(t, uploadBin, runOpts{env: cleanEnv()}, append([]string{f, "--url=https://cloud.example.com", "--site=01jfz3k8r2x9q4m7v6c5b1n0ta"}, args...)...)
	}
	if r := up("--include-reasons"); r.code != 0 || !strings.Contains(r.stdout, "3 open findings, 2 accepted") || strings.Contains(r.stdout, reason) {
		t.Errorf("compact: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	if r := up("--details"); r.code != 1 || !strings.Contains(r.stdout, "--include-reasons or --remove-reasons") || !strings.Contains(r.stdout, reason) {
		t.Errorf("no decision: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	if r := up("--details", "--include-reasons"); r.code != 0 || !strings.Contains(r.stdout, "2 of them accepted") || !strings.Contains(r.stdout, reason+" (1 finding, accepted until 2027-06-30)") {
		t.Errorf("included: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	if r := up("--details", "--remove-reasons"); r.code != 0 || !strings.Contains(r.stdout, "2 of them accepted") || strings.Contains(r.stdout, reason) {
		t.Errorf("removed: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	body := up("--remove-reasons", "--print-body").stdout
	if strings.Contains(body, "blocked") || strings.Contains(body, "licensed copy") || strings.Count(body, `"expires": "2027-`) != 3 {
		t.Errorf("the body has a reason, or lacks an acceptance:\n%s", body)
	}
	left := filepath.Join(work, "left.json")
	writeFile(t, left, body)
	if r := fleetrune(t, "validate", left); r.code != 0 {
		t.Errorf("validate: exit %d: %s", r.code, r.stderr)
	}
	one, two := fleetrune(t, "fleet", "summary", f, "--format=csv"), fleetrune(t, "fleet", "summary", left, "--format=csv")
	if strings.ReplaceAll(two.stdout, "left.json", "acme.json") != one.stdout || one.code != 0 {
		t.Errorf("summary differs:\n%s\n%s", one.stdout, two.stdout)
	}
}

// The way of an agency, with the built programs and a fake service: scan-all,
// sites file, preview, send, send again. The program writes no files and the
// service gets the scanner's bytes.
func TestScanThenUpload(t *testing.T) {
	needScan(t)
	var mu sync.Mutex
	got := map[string][]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		status := http.StatusCreated
		if len(got[r.URL.Path]) > 0 {
			status = http.StatusOK
		}
		got[r.URL.Path] = append(got[r.URL.Path], string(b))
		w.WriteHeader(status)
		io.WriteString(w, `{"id":"01jfz3k8r2x9q4m7v6c5b1n0tz","received_at":"2026-12-15T09:00:05Z"}`)
	}))
	defer srv.Close()

	sites := func() int { // that got at least one report
		mu.Lock()
		defer mu.Unlock()
		return len(got)
	}

	work := privateDir(t)
	reports := filepath.Join(work, "reports")
	if r := fleetrune(t, "scan-all", "--out="+reports, "--advisories="+sampleDS, "--max-advisory-age=3650d", site("standard"), site("bedrock")); r.code > 1 {
		t.Fatalf("scan-all: exit %d: %s", r.code, r.stderr)
	}
	token := madeUpToken
	tokenFile := filepath.Join(work, "token")
	if err := os.WriteFile(tokenFile, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	up := func(args ...string) result {
		r := runBin(t, uploadBin, runOpts{env: cleanEnv(), dir: work}, args...)
		if strings.Contains(r.stdout+r.stderr, token) {
			t.Errorf("%q prints the token", args)
		}
		return r
	}
	r := up("reports", "--sites-template")
	list := r.stdout
	for _, id := range []string{"01jfz3k8r2x9q4m7v6c5b1n0ta", "01jfz3k8r2x9q4m7v6c5b1n0tb"} {
		list = strings.Replace(list, "\tSITE-ID\t", "\t"+id+"\t", 1)
	}
	writeFile(t, filepath.Join(work, "sites.txt"), list)
	before := snapshot(t, work)

	args := []string{"reports", "--url=" + srv.URL, "--sites=sites.txt", "--token-file=token"}
	if r := up(args...); r.code != 0 || !strings.Contains(r.stdout, "Nothing has been sent") || sites() != 0 {
		t.Fatalf("preview: exit %d, %d sites got a report\n%s%s", r.code, sites(), r.stdout, r.stderr)
	}
	if r := up(append(args, "--send")...); r.code != 0 || !strings.Contains(r.stdout, "2 stored") {
		t.Fatalf("send: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	if r := up(append(args, "--send")...); r.code != 0 || !strings.Contains(r.stdout, "2 already there") {
		t.Fatalf("send again: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	mu.Lock()
	defer mu.Unlock()
	want, _ := os.ReadFile(filepath.Join(reports, "standard.json"))
	found := 0
	for _, bodies := range got {
		if bodies[0] != bodies[1] {
			t.Error("the second run sent other bytes")
		}
		if bodies[0] == string(want) {
			found++
		}
	}
	if found != 1 {
		t.Errorf("standard.json was sent unchanged to %d sites, want 1", found)
	}
	if d := diffSnapshots(before, snapshot(t, work)); len(d) != 0 {
		t.Errorf("the program changed files: %v", d)
	}
}

// With --remove-composer, what is sent is what a scan without
// --include-composer and without the Composer dataset says, whatever was wrong
// with the packages, the plugins or the datasets. Only the number of plugins
// and themes that composer.lock names and the scan did not find stays.
func TestUploadWithoutComposerIsAScanWithout(t *testing.T) {
	needScan(t)
	sample := func(name string) string { return filepath.Join(repoRoot, "testdata", "advisories", name) }
	wp, packages := "--advisories="+sample("sample-advisories.json"), "--advisories="+sample("sample-composer-advisories.json")
	noVersion := func(t *testing.T, dir string) {
		matches, _ := filepath.Glob(filepath.Join(dir, "web", "app", "plugins", "*", "akismet.php"))
		if len(matches) != 1 {
			t.Fatalf("plugin files: %q", matches)
		}
		writeFile(t, matches[0], "<?php\n/* Plugin Name: Akismet */\n")
	}
	for name, c := range map[string]struct {
		change func(*testing.T, string)
		args   []string // for both scans
		only   bool     // only packages are checked
		gone   float64  // plugins that composer.lock names and nobody finds
		keeps  bool     // a problem with composer.lock itself is still reported
	}{
		"as it is":               {},
		"no version":             {change: noVersion},
		"old data":               {args: []string{"--max-advisory-age=1m"}},
		"old data, no version":   {change: noVersion, args: []string{"--max-advisory-age=1m"}},
		"only packages":          {only: true},
		"only packages, too old": {only: true, args: []string{"--max-advisory-age=1m"}},
		"a plugin is not there": {change: func(t *testing.T, dir string) {
			os.RemoveAll(filepath.Join(dir, "web", "app", "plugins", "akismet"))
		}, gone: 1},
		"no composer.lock":      {change: func(t *testing.T, dir string) { os.Remove(filepath.Join(dir, "composer.lock")) }, keeps: true},
		"damaged composer.lock": {change: func(t *testing.T, dir string) { writeFile(t, filepath.Join(dir, "composer.lock"), "{") }, keeps: true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := copySite(t, "bedrock")
			if c.change != nil {
				c.change(t, dir)
			}
			args := append([]string{dir, "--format=json", "--label=x"}, c.args...)
			if !c.only {
				args = append(args, wp, "--exploited="+sample("sample-exploited.json"))
			}
			without := decodeOne(t, scan(t, args...).stdout)
			full := scan(t, append(args, "--include-composer", packages)...)
			work := privateDir(t)
			writeFile(t, filepath.Join(work, "r.json"), full.stdout)
			r := runBin(t, uploadBin, runOpts{env: cleanEnv(), dir: work}, "r.json", "--remove-composer", "--print-body")
			if r.code != 0 {
				t.Fatalf("exit %d: %s", r.code, r.stderr)
			}
			got := decodeOne(t, r.stdout)
			same := []string{"collected_at"}
			if c.only { // the other scan has no dataset at all, so format 1.0
				same = append(same, "schema_version", "composer_advisories", "known_exploited", "accepted_file")
			}
			if !c.keeps {
				// The unchecked package needed 1.2. Removing the packages
				// keeps the format, including its skipped sixth check and
				// the update advice for the one remaining core finding.
				without["schema_version"] = "1.2"
				without["core_checksums"] = nil
				without["mismatched_checksum_version"] = nil
				without["composer_development_left_out"] = false
				without["checks"] = append(without["checks"].([]any), map[string]any{
					"id": "core_checksums", "status": "skipped", "reason": "not_enabled", "skipped": []any{},
				})
				if c.only {
					if got["schema_version"] != "1.2" {
						t.Errorf("format after removal: %v", got["schema_version"])
					}
				} else {
					without["findings"].([]any)[0].(map[string]any)["update_advice"] = map[string]any{
						"state": "clean", "version": "6.7.2", "instead_of": nil,
					}
				}
				// The one thing that stays of the packages: that a plugin was
				// not found, and so was not checked, but not which.
				if got["missing_software"] != c.gone {
					t.Errorf("missing_software: %v, want %v", got["missing_software"], c.gone)
				}
				same = append(same, "missing_software")
			}
			for _, k := range same {
				delete(got, k)
				delete(without, k)
			}
			if c.keeps {
				// Nothing was removed: the report names no package.
				if r.stdout != full.stdout {
					t.Error("changed a report that names no package")
				}
				return
			}
			if g, w := mustJSON(got), mustJSON(without); g != w {
				t.Errorf("sent:\n%s\na scan without packages:\n%s", g, w)
			}
		})
	}
}

func TestUploadComponentRefused(t *testing.T) {
	needScan(t)
	work := privateDir(t)
	r := scan(t, "--component", filepath.Join(repoRoot, "testdata", "components", "forms"), "--plugin-coverage",
		"--advisories="+filepath.Join(repoRoot, "testdata", "advisories", "sample-advisories.json"), "--format=json")
	if r.code != 0 || !strings.Contains(r.stdout, `"component": true`) || !strings.Contains(r.stdout, `"plugin_coverage"`) {
		t.Fatalf("component scan: %d %s\n%s", r.code, r.stderr, r.stdout)
	}
	writeFile(t, filepath.Join(work, "component.json"), r.stdout)
	for _, mode := range []string{"--print-body", "--details"} {
		u := runBin(t, uploadBin, runOpts{env: cleanEnv(), dir: work}, "component.json", mode)
		if u.code != 1 || !strings.Contains(u.stdout+u.stderr, "a component scan has no site in FleetRune Cloud") || mode == "--print-body" && u.stdout != "" {
			t.Errorf("%s: exit %d: %s\n%s", mode, u.code, u.stderr, u.stdout)
		}
	}
}
