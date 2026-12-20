package integration

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const notifyReport = `FINDINGS
  12 possible known vulnerabilities on 2 sites: 1 critical, 11 high.
  critical      sample-pro (plugin) · fixed in 3.0
                "private" @everyone <tag> https://example.org
  high          example.com (plugin) · fixed in 2.0
  high          WordPress core · fixed in 6.7.2
`

func notify(t *testing.T, service, input string, want int, env ...string) {
	t.Helper()
	needScan(t)
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not installed")
	}
	cmd := exec.Command("bash", filepath.Join(repoRoot, "examples", "notify.sh"), service, "5")
	cmd.Stdin = strings.NewReader(input)
	cmd.Env = append(cleanEnv(), env...)
	out, err := cmd.CombinedOutput()
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != want || strings.Contains(string(out), canary) || want == 0 && len(out) != 0 {
		t.Fatalf("%s: want exit %d, got %v, output %q", service, want, err, out)
	}
}

// Capture every request, including redirects and retries. The reply is private too.
func notifyServer(t *testing.T, codes ...int) (string, <-chan string) {
	t.Helper()
	posts := make(chan string, 10)
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil || r.Method != "POST" || r.URL.RequestURI() != "/"+canary+"?a=1&b=2" || len(b) > 2000 {
			t.Errorf("unexpected request: %s %d bytes, %v", r.Method, len(b), err)
		}
		if r.Header.Get("Content-Type") == "application/json" {
			if !json.Valid(b) {
				t.Errorf("bad JSON: %s", b)
			}
		} else if !strings.HasPrefix(r.Header.Get("Content-Type"), "text/plain") || json.Valid(b) {
			t.Errorf("bad content type: %s", r.Header.Get("Content-Type"))
		}
		posts <- string(b)
		w.Header().Set("Location", "/unexpected")
		i := int(requests.Add(1)) - 1
		w.WriteHeader(codes[min(i, len(codes)-1)])
		_, _ = io.WriteString(w, canary)
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/" + canary + "?a=1&b=2", posts
}

func TestNotifyServices(t *testing.T) {
	for _, service := range []string{"slack", "teams", "chat", "discord", "webhook", "ntfy"} {
		t.Run(service, func(t *testing.T) {
			url, posts := notifyServer(t, 200)
			input := notifyReport + strings.Repeat("  high          "+strings.Repeat("z", 200)+" (plugin)\n", 200)
			notify(t, service, input, 0, "FLEETRUNE_NOTIFY_URL="+url)
			if len(posts) != 1 {
				t.Fatalf("%d posts", len(posts))
			}
			body := <-posts
			for _, bad := range []string{canary, "example.com", "://", "@", "private", "fixed in"} {
				if strings.Contains(body, bad) {
					t.Errorf("sent %q", bad)
				}
			}
			msg := body
			if service != "ntfy" {
				var v struct {
					Text, Content, Type string
					Allowed             *struct{ Parse []string } `json:"allowed_mentions"`
					Attachments         []struct {
						Content struct {
							Type string
							Body []struct{ Text string }
						}
					}
				}
				if err := json.Unmarshal([]byte(body), &v); err != nil {
					t.Fatal(err)
				}
				msg = v.Text
				switch service {
				case "discord":
					if v.Allowed == nil || v.Allowed.Parse == nil || len(v.Allowed.Parse) != 0 {
						t.Fatal("mentions enabled")
					}
					msg = v.Content
				case "teams":
					if v.Type != "message" || len(v.Attachments) != 1 || v.Attachments[0].Content.Type != "AdaptiveCard" || len(v.Attachments[0].Content.Body) != 1 {
						t.Fatalf("bad card: %s", body)
					}
					msg = v.Attachments[0].Content.Body[0].Text
				}
			}
			for _, want := range []string{"FleetRune", "12 findings on 2 sites.", "critical", "sample-pro", "WordPress core"} {
				if !strings.Contains(msg, want) {
					t.Errorf("no %q in %s", want, msg)
				}
			}
		})
	}
}

func TestNotifyRetry(t *testing.T) {
	for _, tc := range []struct {
		codes []int
		want  int
	}{{[]int{400, 200}, 0}, {[]int{429, 503, 204}, 0}, {[]int{500, 500, 500}, 1}, {[]int{403}, 1}, {[]int{302}, 1}} {
		url, posts := notifyServer(t, tc.codes...)
		file := filepath.Join(t.TempDir(), "hook")
		if err := os.WriteFile(file, []byte(url+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		notify(t, "slack", notifyReport, tc.want, "FLEETRUNE_NOTIFY_URL_FILE="+file, "FLEETRUNE_NOTIFY_BASE_URL=https://example.com/report")
		if len(posts) != len(tc.codes) || len(posts) == 3 && time.Since(start) < 3*time.Second {
			t.Fatalf("%v: %d attempts in %s", tc.codes, len(posts), time.Since(start))
		}
		first := <-posts
		if !strings.Contains(first, "https://example.com/report") || !strings.Contains(first, "*FleetRune") {
			t.Error(first)
		}
		for len(posts) != 0 {
			next := <-posts
			if tc.codes[0] == 400 {
				if strings.Contains(next, "*") || !strings.Contains(next, "sample-pro") {
					t.Error(next)
				}
			} else if next != first {
				t.Errorf("changed on retry: %s", next)
			}
		}
	}
}

func TestNotifyRefusals(t *testing.T) {
	url, posts := notifyServer(t, 200)
	for _, bad := range []string{"", url + "\nurl = " + url, url + `"`, url + `\`, url + " ", "file:///" + canary, "http://127.0.0.1:1@127.0.0.1/" + canary} {
		notify(t, "chat", notifyReport, 2, "FLEETRUNE_NOTIFY_URL="+bad)
	}
	notify(t, "bad", notifyReport, 2, "FLEETRUNE_NOTIFY_URL="+url)
	notify(t, "chat", notifyReport, 2, "FLEETRUNE_NOTIFY_URL="+url, "FLEETRUNE_NOTIFY_BASE_URL="+url)
	notify(t, "chat", notifyReport, 2, "FLEETRUNE_NOTIFY_URL="+url, "FLEETRUNE_NOTIFY_URL_FILE="+canary)
	if len(posts) != 0 {
		t.Fatal("posted with bad settings")
	}
}

func TestNightlyNotifySettings(t *testing.T) {
	n := newNightly(t)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	writeFile(t, filepath.Join(n.base, "hosting.txt"), "shop rsync "+site("standard")+"\n")
	file := filepath.Join(n.base, "hook")
	writeFile(t, file, "https://example.com/"+canary+"\n")
	if err := os.Chmod(file, 0o644); err != nil {
		t.Fatal(err)
	}
	// No request, even if a bad setting slips through.
	dir := t.TempDir()
	curl := filepath.Join(dir, "curl")
	writeFile(t, curl, "#!/bin/bash\necho post >> \"$POST\"\necho 200\n")
	if err := os.Chmod(curl, 0o700); err != nil {
		t.Fatal(err)
	}
	env := []string{"PATH=" + dir + ":" + os.Getenv("PATH"), "FLEETRUNE=" + scanBin, "POST=" + filepath.Join(dir, "post")}
	for _, tc := range []struct {
		settings []string
		want     string
	}{
		{nil, "set FLEETRUNE_NOTIFY_URL_FILE or FLEETRUNE_NOTIFY_URL"},
		{[]string{"FLEETRUNE_NOTIFY_URL_FILE=" + file, "FLEETRUNE_NOTIFY_URL=https://example.com/" + canary}, "set only one"},
		{[]string{"FLEETRUNE_NOTIFY_URL=http://example.com/" + canary}, "HTTP only for 127.0.0.1"},
		{[]string{"FLEETRUNE_NOTIFY_URL_FILE=" + file}, "chmod 600"},
	} {
		out, code := n.run(append(env, tc.settings...), "--notify=webhook", n.base)
		if code != 2 || !strings.Contains(out, tc.want) || strings.Contains(out, canary) {
			t.Errorf("want exit 2 and %q, got %d: %s", tc.want, code, out)
		}
		if _, err := os.Stat(filepath.Join(n.base, "last-run.log")); !os.IsNotExist(err) {
			t.Error("ran check-sites.sh with bad settings")
		}
	}
	notify(t, "webhook", notifyReport, 2, append(env, "FLEETRUNE_NOTIFY_URL_FILE="+file)...)
	if _, err := os.Stat(filepath.Join(dir, "post")); !os.IsNotExist(err) {
		t.Error("posted with bad settings")
	}
	if err := os.Chmod(file, 0o600); err != nil {
		t.Fatal(err)
	}
	settings := append(env, "FLEETRUNE_NOTIFY_URL_FILE="+file)
	for _, want := range []int{5, 0} {
		if out, code := n.run(settings, "--notify=webhook", n.base); code != want || strings.Contains(out, canary) {
			t.Fatalf("private file: want %d, got %d: %s", want, code, out)
		}
	}
	if posts, err := os.ReadFile(filepath.Join(dir, "post")); err != nil || string(posts) != "post\n" {
		t.Errorf("want one post across both runs: %v, %q", err, posts)
	}
}

func TestNightlyNotify(t *testing.T) {
	n := newNightly(t)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	n.list("shop " + site("standard"))
	url, posts := notifyServer(t, 403, 200)
	for i, want := range []int{2, 5, 0} {
		out, code := n.run([]string{"FLEETRUNE_NOTIFY_URL=" + url}, "--notify=webhook", n.base)
		if code != want || strings.Contains(out, canary) || (want == 0) != (out == "") || len(posts) != min(i+1, 2) {
			t.Fatalf("run %d: exit %d, %d posts\n%s", i, code, len(posts), out)
		}
		for _, name := range []string{"last-report.txt", "last-run.log"} {
			b, err := os.ReadFile(filepath.Join(n.base, name))
			if err != nil || strings.Contains(string(b), canary) {
				t.Fatalf("%s: %v or secret in log", name, err)
			}
		}
	}
	for len(posts) > 0 {
		if got := <-posts; !strings.Contains(got, "acme-premium") || strings.Contains(got, "://") {
			t.Error(got)
		}
	}
}

// Inspect the process boundary too. A successful POST alone cannot show
// where curl got the URL, or whether the scanner inherited it.
func TestNotifyArguments(t *testing.T) {
	n := newNightly(t)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	n.list("shop " + site("standard"))
	dir := t.TempDir()
	script := func(name, text string) string {
		file := filepath.Join(dir, name)
		writeFile(t, file, "#!/bin/bash\nset -eu\n"+text)
		if err := os.Chmod(file, 0o700); err != nil {
			t.Fatal(err)
		}
		return file
	}
	scanner := script("scan", `test -z "${FLEETRUNE_NOTIFY_URL:-}" || exit 2
exec "$SCANNER" "$@"
`)
	script("curl", `test -z "${FLEETRUNE_NOTIFY_URL:-}"
test "$1" = -q
printf '%s\n' "$*" >> "$OUT/args"
IFS= read -r line
test "$line" = 'url = "https://example.com/HOOK"'
cat <&3 >> "$OUT/posts"
if [ ! -f "$OUT/failed" ]; then touch "$OUT/failed"; echo 403; else echo 200; fi
`)
	env := []string{"PATH=" + dir + ":" + os.Getenv("PATH"), "FLEETRUNE=" + scanner, "SCANNER=" + scanBin, "OUT=" + dir, "FLEETRUNE_NOTIFY_URL=https://example.com/HOOK"}
	for _, want := range []int{2, 5, 0} {
		out, got := n.run(env, "--notify=webhook", n.base)
		if got != want || strings.Contains(out, "HOOK") {
			t.Fatalf("exit %d, want %d: %s", got, want, out)
		}
	}
	args, err := os.ReadFile(filepath.Join(dir, "args"))
	if err != nil || strings.Contains(string(args), "HOOK") || !strings.Contains(string(args), "--max-time") || !strings.Contains(string(args), "--connect-timeout") {
		t.Fatalf("args: %s, %v", args, err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "posts"))
	if err != nil || strings.Count(string(b), "acme-premium") != 2 || strings.Contains(string(b), "://") {
		t.Fatalf("posts: %s, %v", b, err)
	}
}

func TestNotifyChanges(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "curl")
	writeFile(t, file, `#!/bin/bash
cat <&3 > "$OUT"
echo 200
`)
	if err := os.Chmod(file, 0o700); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "post")
	for _, tc := range []struct{ input, want string }{
		{"FLEET CHANGES: today\n  1 site compared. 1 new finding on 1 site (1 critical)\nNEW FINDINGS (1)\n  critical      shop-pro (plugin)", "FleetRune: 1 new finding on 1 site.\\n- critical shop-pro"},
		{"FLEET CHANGES: today\n  Core files checked on 4 sites, 3 sites compared for vulnerabilities. 2 new findings on 1 site", "FleetRune: 2 new findings on 1 site."},
		{"FLEET CHANGES: today\n  2 sites compared. 2 new findings on 2 sites\nREMATCHED COPIES\nFLEET CHANGES: today\n  1 site compared. 1 new finding on 1 site", "2 new findings on 2 sites and 1 new finding from an earlier copy."},
		{"NOT CHECKED: 2 1 0\nFINDINGS\n  1 possible known vulnerability on 1 site", "1 finding on 1 site and 2 sites not checked (1 copy failed)."},
		{"UPDATES\n  1 update on 1 site.\n  plugin sample  3.1", "1 confirmed update.\\n- plugin sample"},
		{"UPDATES\n  0 confirmed updates (release data stale).\n  shop: not counted: release data is stale (2026-12-10, 9 days)\n  plugin stale-only  3.1", "0 confirmed updates"},
		{"CORE FILES\n  shop: 3 different: wp-includes/version.php", "3 different core files"},
		{"FLEET CHANGES: today\n  2 sites compared. 0 new findings, 1 now known to be exploited\nNOW KNOWN TO BE EXPLOITED (1)\n  high      shop (plugin)", "1 now known to be exploited"},
	} {
		notify(t, "webhook", tc.input, 0, "PATH="+dir+":"+os.Getenv("PATH"), "FLEETRUNE_NOTIFY_URL=https://example.com/"+canary, "OUT="+out)
		got, err := os.ReadFile(out)
		if err != nil || !json.Valid(got) || !strings.Contains(string(got), tc.want) || strings.Contains(string(got), "stale-only") {
			t.Errorf("%s: %v, %s", tc.want, err, got)
		}
	}
}

func captureNotice(t *testing.T) ([]string, string) {
	t.Helper()
	dir := t.TempDir()
	curl := filepath.Join(dir, "curl")
	writeFile(t, curl, "#!/bin/bash\ncat <&3 > \"$OUT\"\necho 200\n")
	if err := os.Chmod(curl, 0o700); err != nil {
		t.Fatal(err)
	}
	post := filepath.Join(dir, "post")
	env := []string{"PATH=" + dir + ":" + os.Getenv("PATH"), "FLEETRUNE=" + scanBin, "OUT=" + post, "FLEETRUNE_NOTIFY_URL=https://example.com/" + canary}
	return env, post
}

func TestNightlyNotifySites(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		n := newNightly(t)
		sampleData(t, filepath.Join(n.base, "data"), 10*24*time.Hour)
		n.list("rose\tmissing\t--copy-failed --client=florist", "market\t"+site("standard")+"\t--client=north", "@everyone\t"+site("standard")+"\t--client=private",
			"one\tmissing\t--copy-failed", "two\tmissing\t--copy-failed", "three\tmissing\t--copy-failed", "four\tmissing\t--copy-failed")
		env, post := captureNotice(t)
		env = append(env, "BY_CLIENT=1")
		if enabled {
			env = append(env, "NOTIFY_SITES=1")
		}
		out, code := n.run(env, "--notify=webhook", n.base)
		b, err := os.ReadFile(post)
		if code != 5 || err != nil || !json.Valid(b) || !strings.Contains(out, "Client ID: florist") || !strings.Contains(out, "rose: not scanned") {
			t.Errorf("%d: %v %s\n%s", code, err, b, out)
		}
		for _, want := range []string{"copy failed: rose (florist)", "new findings: market (north)", "stale data: market (north)"} {
			if strings.Contains(string(b), want) != enabled {
				t.Errorf("enabled=%t, want %s: %s", enabled, want, b)
			}
		}
		for _, bad := range []string{"@everyone", "private", canary, "missing/"} {
			if strings.Contains(string(b), bad) {
				t.Error(string(b))
			}
		}
		n.next()
		n.list("rose\tmissing\t--copy-failed --client=florist")
		out, code = n.run(env, "--notify=webhook", n.base)
		b, err = os.ReadFile(post)
		if code != 4 || err != nil || !strings.Contains(out, "Client ID: florist") || strings.Contains(string(b), "rose") != enabled {
			t.Errorf("%d: %v %s\n%s", code, err, b, out)
		}
	}
}

func TestNightlyNotifyNewSites(t *testing.T) {
	n := newNightly(t)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	env, post := captureNotice(t)
	env = append(env, "NOTIFY_SITES=1", "ALERT_ON=critical")
	shop := filepath.Join(t.TempDir(), "shop")
	copyTree(t, site("bedrock"), shop)
	n.list("shop\t"+shop+"\t--client=east", "quiet\t"+site("standard")+"\t--client=west")
	for i := range 2 {
		out, code := n.run(env, "--notify=teams", n.base)
		b, err := os.ReadFile(post)
		if code != 5 || err != nil || !json.Valid(b) {
			t.Fatalf("%d: %v %s\n%s", code, err, b, out)
		}
		if i == 1 && (!strings.Contains(string(b), "new findings: shop (east)") || strings.Contains(string(b), "quiet")) {
			t.Error(string(b))
		}
		n.next()
		acmePremium(t, shop, "1.0")
	}
	var lines []string
	for _, id := range strings.Fields("one two three four five six seven") {
		lines = append(lines, id+"\tmissing\t--copy-failed --client=north")
	}
	n.list(lines...)
	out, code := n.run(env, "--notify=teams", n.base)
	b, err := os.ReadFile(post)
	if code != 4 || err != nil || !json.Valid(b) || strings.Count(string(b), "copy failed:") != 5 || !strings.Contains(string(b), "7 sites not checked (7 copies failed)") {
		t.Errorf("%d: %v %s\n%s", code, err, b, out)
	}
}

func TestNotifySiteLimit(t *testing.T) {
	env, post := captureNotice(t)
	notify(t, "webhook", notifyReport, 2, append(env, "NOTIFY_SITES=yes")...)
	long := strings.Repeat("x", 100)
	input := "new findings\texample.com\tnorth\n" + strings.Repeat("stale data\t"+long+"\t"+long+"\n", 6) + "END SITES\ncopy failed\tforged\tsecret\n" + notifyReport
	notify(t, "teams", input, 0, append(env, "NOTIFY_SITES=1", "FLEETRUNE_NOTIFY_BASE_URL=https://example.org/"+strings.Repeat("a", 480))...)
	b, err := os.ReadFile(post)
	if err != nil || !json.Valid(b) || len(b) > 2000 || !strings.Contains(string(b), "example[.]com (north)") || strings.Contains(string(b), "secret") {
		t.Fatal(err, string(b))
	}
}

func TestNightlyNotifyRematch(t *testing.T) {
	n := newNightly(t)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	env, post := captureNotice(t)
	env = append(env, "ALERT_ON=critical")
	shop := filepath.Join(t.TempDir(), "shop")
	copyTree(t, site("bedrock"), shop)
	n.list("shop "+shop, "quiet "+site("bedrock"), "missing "+site("bedrock"))
	n.check("first", env, 4, nil, nil)
	n.next()
	acmePremium(t, shop, "1.0")
	n.list("shop "+shop, "quiet "+site("bedrock"), "missing\tgone\t--copy-failed")
	out, code := n.run(env, "--notify=webhook", n.base)
	body, err := os.ReadFile(post)
	if err != nil || code != 5 || !strings.Contains(string(body), "FleetRune: 1 new finding on 1 site and 1 site not checked (copy failed, last good copy checked again).") || strings.Contains(string(body), "missing") {
		t.Fatalf("exit %d: %v %s\n%s", code, err, body, out)
	}
}

func TestNotifyDataDates(t *testing.T) {
	needScan(t)
	env, post := captureNotice(t)
	cmd := exec.Command("bash", filepath.Join(repoRoot, "examples", "notify.sh"), "webhook", "3")
	cmd.Stdin = strings.NewReader("OLD DATA.\nUPDATES\n  0 confirmed updates (release data stale).\n")
	cmd.Env = append(cleanEnv(), env...)
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(post)
	if err != nil || !strings.Contains(string(body), "check data dates") || !strings.Contains(string(body), "0 confirmed updates") {
		t.Fatal(err, string(body))
	}
}
