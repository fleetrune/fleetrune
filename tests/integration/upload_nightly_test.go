package integration

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// uploadNightly runs examples/upload-nightly.sh for a folder with two sites,
// with a service of its own that keeps what it gets.
type uploadNightly struct {
	*nightly
	url    string
	got    map[string]string // of the last run, by the last letter of the site id
	mu     sync.Mutex        // for what follows
	new    map[string]string
	status int
}

func newUploadNightly(t *testing.T) *uploadNightly {
	u := &uploadNightly{nightly: newNightly(t), new: map[string]string{}, status: http.StatusCreated}
	u.run = exampleScript(t, "upload-nightly.sh")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		defer u.mu.Unlock()
		w.WriteHeader(u.status)
		if u.status != http.StatusCreated {
			io.WriteString(w, `{"message":"Unauthenticated."}`)
			return
		}
		id := strings.TrimSuffix(r.URL.Path, "/inventories")
		u.new[id[len(id)-1:]] = string(b)
		io.WriteString(w, `{"id":"01jfz3k8r2x9q4m7v6c5b1n0tz"}`)
	}))
	t.Cleanup(srv.Close)
	u.url = srv.URL
	sampleData(t, filepath.Join(u.base, "data"), time.Hour)
	writeFile(t, filepath.Join(u.base, "upload-list.txt"), "bakery.json\t01jfz3k8r2x9q4m7v6c5b1n0ta\tbakery\nshop.json\t01jfz3k8r2x9q4m7v6c5b1n0tb\tshop\n")
	writeFile(t, filepath.Join(u.base, "token"), madeUpToken+"\n")
	if err := os.Chmod(filepath.Join(u.base, "token"), 0o600); err != nil {
		t.Fatal(err)
	}
	return u
}

func (u *uploadNightly) answer(status int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.status = status
}

// expect runs the script and checks its exit code, what it prints and which
// sites the service got a report of.
func (u *uploadNightly) expect(step string, env []string, options string, want int, sent string, has ...string) string {
	u.t.Helper()
	out, code := u.run(env, append([]string{u.base, "--url=" + u.url, "--token-file=" + filepath.Join(u.base, "token")}, strings.Fields(options)...)...)
	u.mu.Lock()
	u.got, u.new = u.new, map[string]string{}
	u.mu.Unlock()
	var sites []string
	for id := range u.got {
		sites = append(sites, id)
	}
	slices.Sort(sites)
	if got := strings.Join(sites, ""); code != want || got != sent {
		u.t.Fatalf("%s: exit %d, want %d; sent %q, want %q\n%s", step, code, want, got, sent, out)
	}
	if len(has) == 0 && out != "" {
		u.t.Errorf("%s: printed\n%s", step, out)
	}
	for _, w := range has {
		if !strings.Contains(out, w) {
			u.t.Errorf("%s: no %q in\n%s", step, w, out)
		}
	}
	if strings.Contains(out, madeUpToken) {
		u.t.Errorf("%s: prints the token", step)
	}
	return out
}

const sendAll = "--send --include-composer --include-reasons"

// The service gets the results of the night's check, byte for byte, whatever
// else the check had to say.
func TestUploadNightlySendsTheSameResults(t *testing.T) {
	u := newUploadNightly(t)
	shop := filepath.Join(t.TempDir(), "shop")
	copyTree(t, site("bedrock"), shop)
	u.list("bakery "+site("standard"), "shop "+shop)
	accepted, err := os.ReadFile(filepath.Join(repoRoot, "examples", "accepted.json"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(u.base, "accepted.json"), string(accepted))

	out := u.expect("first run", nil, sendAll, 5, "ab", "the first run")
	if strings.Contains(out, "stored") || strings.Contains(out, "sent") {
		t.Errorf("talks about an upload that went well:\n%s", out)
	}
	today := filepath.Join(u.base, "inventories", time.Now().Format("2006-01-02"))
	for id, name := range map[string]string{"a": "bakery", "b": "shop"} {
		want, err := os.ReadFile(filepath.Join(today, name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		if u.got[id] != string(want) {
			t.Errorf("%s: sent something else than the check found", name)
		}
	}
	all := u.got["a"] + u.got["b"]
	for _, w := range []string{`"accepted_file": true`, `"source": "cisa-kev"`, `"source": "osv-packagist"`, `"expires": "2027-`} {
		if !strings.Contains(all, w) {
			t.Errorf("sent no %s", w)
		}
	}
	if last, _ := os.ReadFile(filepath.Join(u.base, "last-upload.txt")); !strings.Contains(string(last), "2 stored, 0 already there, 0 not sent.") {
		t.Errorf("last-upload.txt: %s", last)
	}

	u.expect("nothing new", nil, sendAll, 0, "ab")
	u.expect("another level has a folder of its own", []string{"ALERT_ON=critical"}, sendAll, 4, "ab", "the first run for critical")
	if err := os.Remove(filepath.Join(u.base, "accepted.json")); err != nil {
		t.Fatal(err)
	}
	acmePremium(t, shop, "3.1.0")
	u.expect("a new finding", nil, sendAll, 5, "ab", "acme-premium")
	sampleData(t, filepath.Join(u.base, "data"), 9*24*time.Hour)
	u.expect("old data", nil, sendAll, 3, "ab", "THE VULNERABILITY DATA IS OLD")
	if !strings.Contains(u.got["a"], `"stale": true`) {
		t.Error("the service does not learn that the data is old")
	}
	sampleData(t, filepath.Join(u.base, "data"), time.Hour)
	if err := os.Remove(filepath.Join(u.base, "data", "osv-packagist.json")); err != nil {
		t.Fatal(err)
	}
	u.expect("less checked", nil, sendAll, 4, "ab", "Composer")
}

// What the check did not find out in this run is not sent, although results of
// an earlier run of the same day are there. The exit code and the text say so.
func TestUploadNightlySendsNothingOld(t *testing.T) {
	u := newUploadNightly(t)
	bakery, shop := "bakery "+site("standard"), "shop "+site("bedrock")
	u.list(bakery, shop)
	const choose = "--send --remove-composer"
	const notAll = "Not everything was sent to FleetRune Cloud (exit code 1 of fleetrune-upload)."
	const nothing = "Nothing was sent to FleetRune Cloud, because "
	const noSite = nothing + "no site could be checked."
	u.expect("first run", nil, choose, 5, "ab", "the first run")

	u.list(bakery, shop+"-moved")
	u.expect("a site that cannot be scanned", nil, choose, 1, "a", "NOT CHECKED", "shop.json: not sent: in the sites file, but not in the directory", notAll)
	u.list(bakery)
	u.expect("a site that is off one list only", nil, choose, 1, "a", "shop.json: not sent", notAll)
	u.list(bakery, shop, "new "+site("standard"))
	u.expect("a site that is on one list only", nil, choose, 1, "ab", "new.json: not sent: not in the sites file", notAll)
	u.list(bakery+"-moved", shop+"-moved")
	u.expect("no site", nil, choose, 1, "", "no site could be checked", noSite)
	u.list(bakery, shop)
	u.expect("both back", nil, choose, 4, "ab", "Not scanned now: new.")

	writeFile(t, filepath.Join(u.base, "accepted.json"), "{")
	u.expect("the check cannot run", nil, choose, 2, "", "the check could not run", nothing+"the check did not finish (exit code 2).")
	if err := os.Remove(filepath.Join(u.base, "accepted.json")); err != nil {
		t.Fatal(err)
	}

	// Another run works in the folder, and this one does not wait for it.
	other := exec.Command("bash", "-c", "sleep 60; :", "nightly.sh")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { other.Process.Kill(); other.Wait() }()
	lock := filepath.Join(u.base, ".nightly.lock")
	if err := os.Symlink(strconv.Itoa(other.Process.Pid)+"::nightly.sh", lock); err != nil {
		t.Fatal(err)
	}
	u.expect("another run", []string{"WAIT_MINUTES=0"}, choose, 2, "", "another nightly.sh is still running", nothing)
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}

	u.expect("the other run has ended", nil, choose, 0, "ab")

	// A nightly.sh that was stopped while it put its folder in place leaves the old
	// one under another name, and the next run uses it again.
	reported := filepath.Join(u.base, "reported", "high,exploited")
	if err := os.Rename(reported, reported+".old"); err != nil {
		t.Fatal(err)
	}
	u.list(bakery + "-moved")
	u.expect("no site after a stopped run", nil, choose, 1, "", noSite)
	u.list(bakery, shop)

	when := filepath.Join(reported, "when")
	writeFile(t, when, "")
	u.expect("nothing to compare with", nil, choose, 2, "", nothing)
	if err := os.RemoveAll(filepath.Join(u.base, "reported")); err != nil {
		t.Fatal(err)
	}
	u.list(bakery + "-moved")
	u.expect("no site, first run", nil, choose, 1, "", noSite)
}

// Packages and reasons go only to who chose them, --send is the only switch, and
// an upload that fails is not hidden behind a check that went well.
func TestUploadNightlyAsksFirst(t *testing.T) {
	u := newUploadNightly(t)
	u.list("bakery "+site("standard"), "shop "+site("bedrock"))
	u.expect("no --send", nil, "--include-composer", 5, "", "Preview. Nothing has been sent.", "2 reports ready to be sent.")
	u.expect("no --send, nothing new", nil, "--include-composer", 0, "", "Preview. Nothing has been sent.")
	u.expect("nobody chose", nil, "--send", 1, "a", "shop.json: not sent", "Add --include-composer or --remove-composer.")
	u.answer(http.StatusUnauthorized)
	u.expect("no valid token", nil, "--send --remove-composer", 1, "", "did not accept the token", "(exit code 3 of fleetrune-upload)")
	u.answer(http.StatusCreated)
	u.expect("again", nil, "--send --remove-composer", 0, "ab")
	if strings.Contains(u.got["b"], "osv-packagist") {
		t.Error("sent what was to be removed")
	}

	// Before anything is copied or scanned.
	log := filepath.Join(u.base, "last-run.log")
	if err := os.Remove(log); err != nil {
		t.Fatal(err)
	}
	u.expect("unknown option", nil, "--send --remove-plugins", 2, "", "cannot use --remove-plugins")
	u.expect("two folders", nil, "--send other", 2, "", "cannot use other")
	if out, code := u.run(nil, u.base, "--send"); code != 2 || !strings.Contains(out, "--url=URL") {
		t.Errorf("no address: exit %d\n%s", code, out)
	}
	if err := os.Remove(filepath.Join(u.base, "upload-list.txt")); err != nil {
		t.Fatal(err)
	}
	u.expect("no list", nil, sendAll, 2, "", "cannot read "+filepath.Join(u.base, "upload-list.txt"))
	if _, err := os.Stat(log); err == nil {
		t.Error("the check ran before the options were read")
	}
	if out, code := u.run(nil, "--help"); code != 0 || !strings.Contains(out, "Usage:") || strings.Contains(out, "set -uo") {
		t.Errorf("--help: exit %d\n%s", code, out)
	}
}

// The day can change between the check and the upload, and while the check waits
// for another run. The upload does not ask for the date.
func TestUploadNightlyAtMidnight(t *testing.T) {
	u := newUploadNightly(t)
	u.list("bakery "+site("standard"), "shop "+site("bedrock"))
	bin := t.TempDir()
	// The day ends when the check has written its results.
	writeFile(t, filepath.Join(bin, "date"), "#!/bin/sh\nif [ \"$*\" = +%F ]; then if [ -e '"+u.base+"/inventories/2026-03-01/shop.json' ]; then echo 2026-03-02; else echo 2026-03-01; fi; else PATH=${PATH#*:} exec date \"$@\"; fi\n")
	if err := os.Chmod(filepath.Join(bin, "date"), 0o700); err != nil {
		t.Fatal(err)
	}
	env := []string{"PATH=" + bin + string(os.PathListSeparator) + filepath.Dir(scanBin) + string(os.PathListSeparator) + os.Getenv("PATH")}
	u.expect("midnight", env, "--send --remove-composer", 5, "ab", "the first run")
	if _, err := os.Stat(filepath.Join(u.base, "inventories", "2026-03-01", "shop.json")); err != nil {
		t.Error(err)
	}
}

// The command of the guide that fills in the site ids takes only the one site
// of exactly that name. With two, or none, a person has to choose.
func TestUploadListFromExport(t *testing.T) {
	if _, err := exec.LookPath("awk"); err != nil {
		t.Skip("awk not installed")
	}
	guide, err := os.ReadFile(filepath.Join(repoRoot, "docs", "guides", "upload-to-cloud.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, command, _ := strings.Cut(string(guide), "\nawk ")
	command, _, ok := strings.Cut(command, "\n```")
	if !ok {
		t.Fatal("the guide has no awk command")
	}
	home := t.TempDir()
	id := func(last string) string { return "01jfz3k8r2x9q4m7v6c5b1n0t" + last }
	export := `"Site","Site ID","Client","Environment"` + "\r\n"
	for _, row := range [][2]string{{"bakery", id("a")}, {"shop", id("b")}, {"shop", id("c")}, {"Florist", id("d")}, {`say ""hi"", ""you""`, id("e")}, {"two, words", id("f")}} {
		export += `"` + row[0] + `","` + row[1] + `","Client, Inc.","Production"` + "\r\n"
	}
	writeFile(t, filepath.Join(home, "fleetrune-demo", "fleetrune-sites.csv"), export)
	template := "# a comment\n"
	want := template
	for _, row := range [][2]string{{"bakery", id("a")}, {"shop", "SITE-ID"}, {"florist", "SITE-ID"}, {"two, words", id("f")}, {"Site", "Site ID"}, {"", "SITE-ID"}} {
		template += row[0] + ".json\tSITE-ID\t" + row[0] + "\n"
		want += row[0] + ".json\t" + row[1] + "\t" + row[0] + "\n"
	}
	writeFile(t, filepath.Join(home, "fleetrune-demo", "template.txt"), template)
	cmd := exec.Command("bash", "-c", "awk "+command)
	cmd.Env = append(cleanEnv(), "HOME="+home)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got, _ := os.ReadFile(filepath.Join(home, "fleetrune-demo", "upload-list.txt")); string(got) != want {
		t.Errorf("the list is\n%s\nwant\n%s", got, want)
	}
}

func TestUploadNightlyRematch(t *testing.T) {
	n := newNightly(t)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	bakery := "bakery " + site("standard")
	n.list(bakery, "shop "+site("bedrock"))
	n.check("two sites", nil, 5, nil, nil)
	n.list(bakery, "shop\t"+site("bedrock")+"\t--copy-failed")
	writeFile(t, filepath.Join(n.base, "upload-list.txt"), "bakery.json\t01jfz3k8r2x9q4m7v6c5b1n0ta\tbakery\nshop.json\t01jfz3k8r2x9q4m7v6c5b1n0tb\tshop\n")
	run := exampleScript(t, "upload-nightly.sh")
	out, code := run(nil, n.base, "--url=https://example.com", "--remove-composer")
	if code != 1 || !strings.Contains(out, "shop: copy failed tonight") ||
		!strings.Contains(out, "WOULD NOT BE SENT: in the sites file, but not in the directory") ||
		!strings.Contains(out, "Preview. Nothing has been sent.") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	n.check("still missing", nil, 4, []string{"shop: copy failed tonight"}, []string{"NEW FINDINGS"})
}
