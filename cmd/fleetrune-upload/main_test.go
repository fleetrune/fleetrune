//go:build unix

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/releases"
	"github.com/fleetrune/fleetrune/internal/report"
)

const (
	idA      = "01jfz3k8r2x9q4m7v6c5b1n0ta"
	idB      = "01jfz3k8r2x9q4m7v6c5b1n0tb"
	idC      = "01jfz3k8r2x9q4m7v6c5b1n0tc"
	storedID = "01jfz3k8r2x9q4m7v6c5b1n0tz"
)

// testToken has the right shape and is not a credential of anything.
var testToken = "frc_" + "MADEUP00" + "_" + strings.Repeat("NotARealTokenAtAll00", 2)

// inventory writes a synthetic report; label "" leaves it out.
func inventory(t *testing.T, path, label string, composer int) {
	t.Helper()
	s := model.Str
	none := []model.SkippedCount{}
	inv := &model.Inventory{
		SchemaVersion: "1.0", ScannerVersion: "0.1.2", CollectedAt: "2026-12-15T09:00:00Z", Status: model.StatusComplete,
		WordPress: model.WordPress{Layout: model.LayoutStandard, Version: s("6.7.1")},
		Plugins: []model.Plugin{
			{Slug: "akismet", EntryID: "akismet/akismet.php", Kind: model.PluginStandard, Version: s("5.3"), OriginHint: model.OriginUnknown},
			{Slug: "example-booking", EntryID: "example-booking/booking.php", Kind: model.PluginStandard, Version: s("1.0"), OriginHint: model.OriginCustomUpdateSource},
		},
		Themes: []model.Theme{},
		Checks: []model.Check{{ID: "core", Status: "ok", Skipped: none}, {ID: "plugins", Status: "ok", Skipped: none}, {ID: "themes", Status: "ok", Skipped: none},
			{ID: "composer", Status: "skipped", Reason: s("not_enabled"), Skipped: none}, {ID: "advisories", Status: "skipped", Reason: s("no_dataset"), Skipped: none}},
	}
	if label != "" {
		inv.Label = &label
	}
	if composer > 0 {
		inv.Checks[3] = model.Check{ID: "composer", Status: "ok", Skipped: none}
		for i := range composer {
			inv.Composer = append(inv.Composer, model.ComposerPackage{Name: fmt.Sprintf("example/private-lib-%05d", i), Version: "1.2.3", Group: model.ComposerRuntime})
		}
	}
	var b bytes.Buffer
	if err := report.Render(&b, inv, report.FormatJSON, report.Options{}); err != nil {
		t.Fatal(err)
	}
	write(t, path, b.String())
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// service is a fake FleetRune Cloud: it stores by site and answers like the
// real one, unless answer takes over.
type service struct {
	*httptest.Server
	mu     sync.Mutex
	got    map[string][]string // site id -> bodies, every request
	stored map[string]string
	answer func(site string, n int, w http.ResponseWriter, r *http.Request) bool
}

func newService(t *testing.T) *service {
	s := &service{got: map[string][]string{}, stored: map[string]string{}}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		site := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/sites/"), "/inventories")
		s.mu.Lock()
		defer s.mu.Unlock()
		s.got[site] = append(s.got[site], string(b))
		if s.answer != nil && s.answer(site, len(s.got[site]), w, r) {
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			says(w, 401, "Unauthenticated.")
			return
		}
		status := 201
		if s.stored[site] == string(b) {
			status = 200
		}
		s.stored[site] = string(b)
		w.WriteHeader(status)
		fmt.Fprintf(w, `{"id":%q,"received_at":"2026-12-15T09:00:05Z"}`, storedID)
	}))
	t.Cleanup(s.Close)
	return s
}

// says answers in the service's own error format.
func says(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"message":%q}`, message)
}

func (s *service) requests() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, b := range s.got {
		n += len(b)
	}
	return n
}

type out struct {
	code           int
	stdout, stderr string
}

func (o out) String() string {
	return fmt.Sprintf("exit %d\n--- stdout\n%s--- stderr\n%s", o.code, o.stdout, o.stderr)
}

// exec runs the program with a token in the environment and without waiting
// between attempts. The token must never be in the output.
func exec(t *testing.T, args ...string) out {
	t.Helper()
	return execEnv(t, context.Background(), map[string]string{tokenEnv: testToken}, args...)
}

func execEnv(t *testing.T, ctx context.Context, vars map[string]string, args ...string) out {
	t.Helper()
	var so, se bytes.Buffer
	code := run(args, env{stdout: &so, stderr: &se, getenv: func(k string) string { return vars[k] }, ctx: ctx,
		sleep: func(ctx context.Context, _ time.Duration) error { return ctx.Err() }})
	o := out{code, so.String(), se.String()}
	if strings.Contains(o.stdout+o.stderr, "MADEUP00") || strings.Contains(o.stdout+o.stderr, testToken[14:]) {
		t.Errorf("the token is in the output: %s", o)
	}
	return o
}

func want(t *testing.T, o out, code int, parts ...string) {
	t.Helper()
	if o.code != code {
		t.Errorf("exit %d, want %d: %s", o.code, code, o)
	}
	for _, p := range parts {
		if !strings.Contains(o.stdout+o.stderr, p) {
			t.Errorf("output lacks %q: %s", p, o)
		}
	}
}

// fleet makes a directory with three reports and a sites file.
func fleet(t *testing.T) (dir, sites string) {
	t.Helper()
	dir = t.TempDir()
	inventory(t, filepath.Join(dir, "acme.json"), "Acme", 0)
	inventory(t, filepath.Join(dir, "blog.json"), "Blog", 0)
	inventory(t, filepath.Join(dir, "clinic.json"), "Clinic", 0)
	sites = filepath.Join(t.TempDir(), "sites.txt")
	write(t, sites, "acme.json\t"+idA+"\tAcme\nblog.json\t"+idB+"\tBlog\nclinic.json\t"+idC+"\tClinic\n")
	return dir, sites
}

// ------------------------------------------------------------- the preview

func details(t *testing.T, args ...string) out {
	t.Helper()
	return exec(t, append([]string{"--details"}, args...)...)
}

func TestPreviewIsTheDefaultAndSendsNothing(t *testing.T) {
	s := newService(t)
	dir, sites := fleet(t)
	inventory(t, filepath.Join(dir, "acme.json"), "Acme", 2)
	o := execEnv(t, context.Background(), nil, dir, "--url="+s.URL, "--sites="+sites, "--include-composer") // no token needed
	want(t, o, 0, "Nothing has been sent", s.URL, "acme.json", idA, "label: Acme", "WordPress 6.7.1", "2 Composer packages", "not checked for vulnerabilities", "--details")
	o = execEnv(t, context.Background(), nil, dir, "--url="+s.URL, "--sites="+sites, "--include-composer", "--details")
	want(t, o, 0, "Nothing has been sent", s.URL, "acme.json", idA, "label: Acme", "WordPress 6.7.1", "2 plugins", "example-booking", "2 Composer packages",
		"not checked for vulnerabilities", "2026-12-15 09:00 UTC", "--send")
	if s.requests() != 0 {
		t.Error("the preview sent something")
	}
	// The environment cannot turn sending on.
	vars := map[string]string{tokenEnv: testToken, "FLEETRUNE_UPLOAD_SEND": "1", "FLEETRUNE_SEND": "1", "CI": "true"}
	execEnv(t, context.Background(), vars, dir, "--url="+s.URL, "--sites="+sites, "--include-composer")
	if s.requests() != 0 {
		t.Error("an environment variable turned sending on")
	}
}

func TestPreviewWithoutAddressOrSites(t *testing.T) {
	dir, _ := fleet(t)
	want(t, exec(t, dir), 1, "no address given", "no site id", "--sites-template")
	want(t, exec(t, filepath.Join(dir, "acme.json")), 1, "no site id", "--site=")
}

func TestPrintBodyIsWhatIsSent(t *testing.T) {
	s := newService(t)
	f := filepath.Join(t.TempDir(), "acme.json")
	inventory(t, f, "Acme", 2)
	for _, flags := range [][]string{{"--include-composer"}, {"--remove-composer", "--remove-label"}} {
		body := exec(t, append([]string{f, "--print-body"}, flags...)...)
		want(t, body, 0)
		want(t, exec(t, append([]string{f, "--url=" + s.URL, "--site=" + idA, "--send"}, flags...)...), 0, "stored")
		if s.stored[idA] != body.stdout {
			t.Errorf("%v: sent something else than --print-body shows", flags)
		}
	}
	if strings.Contains(s.stored[idA], "Acme") || strings.Contains(s.stored[idA], "private-lib") {
		t.Error("removed details were sent")
	}
	original, _ := os.ReadFile(f)
	if s.got[idA][0] != string(original) {
		t.Error("without removals, the file was not sent as it is")
	}
}

// A hand-edited report can hold raw control characters; a terminal must not
// get them.
func TestPrintBodyToTerminal(t *testing.T) {
	f := filepath.Join(t.TempDir(), "acme.json")
	inventory(t, f, "Acme", 0)
	b, _ := os.ReadFile(f)
	inv, _ := report.Decode(bytes.NewReader(b))
	ds := &model.AdvisoryMeta{Source: "x", FetchedAt: "2026-12-15T06:00:00Z", Attribution: "a\u202eb", Undetermined: []model.ComponentRef{}}
	inv.Advisories, inv.Findings, inv.Checks[4] = ds, []model.Finding{}, model.Check{ID: "advisories", Status: "ok", Skipped: []model.SkippedCount{}}
	raw, _ := report.MarshalJSON(inv)
	if !bytes.Contains(raw, []byte(`\u202e`)) {
		t.Fatal("U+202E is not escaped")
	}
	toTerminal(t, f, strings.Replace(string(raw), `\u202e`, "\u202e", 1)) // as an editor could leave it
	// A carriage return between two values can overwrite what stands before it.
	toTerminal(t, f, strings.Replace(string(b), "{", "{\r", 1))
}

func toTerminal(t *testing.T, f, raw string) {
	t.Helper()
	write(t, f, raw)
	var so, se bytes.Buffer
	e := env{stdout: &so, stderr: &se, getenv: func(string) string { return "" }, ctx: context.Background(), stdoutTTY: true}
	if code := run([]string{f, "--print-body"}, e); code != exitUsage || so.Len() != 0 {
		t.Errorf("exit %d, %d bytes on the terminal", code, so.Len())
	}
	e.stdoutTTY = false
	if code := run([]string{f, "--print-body"}, e); code != 0 || so.String() != raw {
		t.Errorf("exit %d into a file", code)
	}
}

func TestSitesTemplate(t *testing.T) {
	dir, _ := fleet(t)
	o := exec(t, dir, "--sites-template")
	want(t, o, 0, "acme.json\tSITE-ID\tAcme\n")
	// Preview accepts the template. Sending still refuses the whole file.
	f := filepath.Join(t.TempDir(), "sites.txt")
	write(t, f, o.stdout)
	preview := exec(t, dir, "--sites="+f)
	want(t, preview, 0, "Nothing has been sent", "no address given", "WordPress")
	if strings.Count(preview.stdout, "replace SITE-ID") != 3 || strings.Contains(preview.stdout, "3 reports ready") {
		t.Error(preview)
	}
	want(t, execEnv(t, context.Background(), nil, dir, "--sites="+f, "--url=https://example.com", "--send"), 2, "line ")
	done := o.stdout
	for _, id := range []string{idA, idB, idC} {
		done = strings.Replace(done, "\tSITE-ID\t", "\t"+id+"\t", 1)
	}
	write(t, f, done)
	want(t, exec(t, dir, "--sites="+f), 0, "3 reports ready")
	want(t, exec(t, dir, "--sites="+f, "--url=https://cloud.example.com"), 0)
}

// ------------------------------------------------------------- the mapping

func TestMappingIsNeverGuessed(t *testing.T) {
	s := newService(t)
	dir, sites := fleet(t)
	inventory(t, filepath.Join(dir, "new.json"), "New site", 0) // not in the file
	os.Remove(filepath.Join(dir, "blog.json"))                  // in the file, not scanned
	inventory(t, filepath.Join(dir, "clinic.json"), "Acme 2", 0)
	o := exec(t, dir, "--url="+s.URL, "--sites="+sites, "--send")
	want(t, o, 1, "new.json", "not in the sites file", "blog.json", "not in the directory", "clinic.json", "another label", "1 stored", "3 not sent")
	if s.requests() != 1 || len(s.got[idA]) != 1 {
		t.Errorf("sent %v", s.got)
	}
	// "skip" is the way to say that a report stays here.
	write(t, sites, "acme.json "+idA+" Acme\nnew.json skip\nclinic.json skip\n")
	want(t, exec(t, dir, "--url="+s.URL, "--sites="+sites, "--send"), 0, "1 already there", "2 skipped")
}

// reportsWith writes one report per label, named label.json.
func reportsWith(t *testing.T, labels ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, l := range labels {
		inventory(t, filepath.Join(dir, l+".json"), l, 0)
	}
	return dir
}

// scan-all numbers the files of sites with the same label (shop.json,
// shop-2.json), so after a site is removed a name can mean another site.
func TestSameLabelTwice(t *testing.T) {
	s := newService(t)
	dir, sites := t.TempDir(), filepath.Join(t.TempDir(), "sites.txt")
	inventory(t, filepath.Join(dir, "shop.json"), "shop", 0)
	inventory(t, filepath.Join(dir, "shop-2.json"), "shop", 0)
	args := []string{dir, "--url=" + s.URL, "--sites=" + sites, "--send"}
	// skip keeps one here; it does not say which site the other one is.
	write(t, sites, "shop.json\tskip\nshop-2.json\t"+idB+"\tshop\n")
	want(t, exec(t, args...), 1, "same label", "1 not sent, 1 skipped")
	write(t, sites, "shop.json\tskip\tshop\nshop-2.json\t"+idB+"\tshop\n")
	want(t, exec(t, args...), 2, "line 2", "same label")
	// The list is refused also on a night when one of the two is missing.
	write(t, sites, "shop.json\t"+idA+"\tshop\nshop-2.json\t"+idB+"\tshop\n")
	want(t, exec(t, args...), 2, "line 2", "same label")
	os.Remove(filepath.Join(dir, "shop-2.json"))
	want(t, exec(t, args...), 2, "line 2", "same label")
	if s.requests() != 0 {
		t.Error("sent a report that may belong to another site")
	}
}

// Without labels, scan-all up to 0.1 calls the second folder with the same
// name wordpress-2, in the order of its arguments, also in the label.
func TestNumberedLabelsAreHeldBack(t *testing.T) {
	s := newService(t)
	sites := filepath.Join(t.TempDir(), "sites.txt")
	list := "Acme.json\t" + storedID + "\tAcme\nwordpress.json\t" + idA + "\twordpress\nwordpress-2.json\t" + idB + "\twordpress-2\nwordpress-3.json\t" + idC + "\twordpress-3\n"
	for name, c := range map[string]struct {
		labels []string
		list   string
		held   string
	}{
		"all there":               {[]string{"Acme", "wordpress", "wordpress-2", "wordpress-3"}, list, "3 not sent"},
		"the first was not read":  {[]string{"Acme", "wordpress-2"}, list, "3 not sent"},
		"only the first is there": {[]string{"Acme", "wordpress"}, list, "3 not sent"},
		"the second is not listed": {[]string{"Acme", "wordpress", "wordpress-2"},
			"Acme.json " + storedID + " Acme\nwordpress.json " + idA + " wordpress\n", "2 not sent"},
		"the first is skipped": {[]string{"Acme", "wordpress", "wordpress-2"},
			"Acme.json " + storedID + " Acme\nwordpress.json skip\nwordpress-2.json " + idB + " wordpress-2\n", "1 not sent, 1 skipped"},
		"other letter case": {[]string{"Acme", "WordPress", "wordpress-2"},
			"Acme.json " + storedID + " Acme\nWordPress.json " + idA + " WordPress\nwordpress-2.json " + idB + " wordpress-2\n", "2 not sent"},
	} {
		dir := reportsWith(t, c.labels...)
		write(t, sites, c.list)
		o := exec(t, dir, "--url="+s.URL, "--sites="+sites, "--send")
		want(t, o, 1, "wordpress", "numbered", "label of its own", c.held)
		if len(s.got[idA])+len(s.got[idB])+len(s.got[idC]) != 0 {
			t.Fatalf("%s: sent a report that may belong to another site: %s", name, o)
		}
		want(t, exec(t, dir, "--url="+s.URL, "--sites="+sites), 1, "numbered") // the preview says the same
		if name == "all there" {                                               // a single report is checked against the list
			want(t, exec(t, filepath.Join(dir, "wordpress.json"), "--url="+s.URL, "--sites="+sites, "--send"), 1, "numbered")
		}
	}
	if len(s.got[storedID]) == 0 {
		t.Error("a site with a label of its own was held back too")
	}
	// Numbers that people give are fine.
	dir := reportsWith(t, "branch-1", "branch-2", "Shop", "Shop 2", "site-2024")
	write(t, sites, "branch-1.json\t"+idA+"\tbranch-1\nbranch-2.json\t"+idB+"\tbranch-2\nShop.json\t"+idC+"\tShop\nShop 2.json\t"+storedID+"\tShop 2\nsite-2024.json\tskip\n")
	want(t, exec(t, dir, "--url="+s.URL, "--sites="+sites), 0, "4 reports ready")
}

func TestSitesTemplateChecksLabels(t *testing.T) {
	dir := reportsWith(t, "Acme", "wordpress", "wordpress-2")
	inventory(t, filepath.Join(dir, "shop.json"), "shop", 0)
	inventory(t, filepath.Join(dir, "other.json"), "shop", 0)
	o := exec(t, dir, "--sites-template")
	want(t, o, 1, "Acme.json\tSITE-ID\tAcme\n", "numbered", "same label")
	if n := strings.Count(o.stdout, "SITE-ID\t"); n != 1 {
		t.Errorf("%d lines in the template, want 1: %s", n, o)
	}
}

// From 0.2 on, scan-all makes labels from paths and never numbers them: shop
// and shop-2 are then two directories. But only if every report of the family
// says so; a list may still hold labels from older reports.
func TestNumberedLabelsOfNewScans(t *testing.T) {
	s := newService(t)
	sites := filepath.Join(t.TempDir(), "sites.txt")
	write(t, sites, "shop.json\t"+idA+"\tshop\nshop-2.json\t"+idB+"\tshop-2\n")
	scannedBy := func(dir, name, version string) {
		p := filepath.Join(dir, name)
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		write(t, p, strings.Replace(string(b), `"0.1.2"`, `"`+version+`"`, 1))
	}
	for _, c := range []struct {
		first, second string // scanner versions; "" = no report
		code          int
		out           string
	}{
		{"0.2.0", "0.2.0", 0, "2 reports ready"},
		{"0.2.0-dev", "1.0.0", 0, "2 reports ready"},
		{"0.10.3", "0.2.0-rc.1", 0, "2 reports ready"},
		{"0.2.0", "0.1.2", 1, "numbered"},
		{"0.1.9", "0.2.0", 1, "numbered"},
		{"0.2.0", "", 1, "numbered"},
		{"", "0.2.0", 1, "numbered"},
		{"0.2.0", "made-by-hand", 1, "numbered"},
	} {
		dir := t.TempDir()
		for name, v := range map[string]string{"shop": c.first, "shop-2": c.second} {
			if v != "" {
				inventory(t, filepath.Join(dir, name+".json"), name, 0)
				scannedBy(dir, name+".json", v)
			}
		}
		o := exec(t, dir, "--url="+s.URL, "--sites="+sites)
		want(t, o, c.code, c.out)
		if c.code != 0 && !strings.Contains(o.stdout, "0 reports ready") {
			t.Errorf("%q, %q: would send one of them: %s", c.first, c.second, o)
		}
	}
	// A report that stays here counts as well.
	dir := reportsWith(t, "shop", "shop-2")
	scannedBy(dir, "shop.json", "0.2.0")
	scannedBy(dir, "shop-2.json", "0.2.0")
	write(t, sites, "shop.json\t"+idA+"\tshop\nshop-2.json\tskip\tshop-2\n")
	want(t, exec(t, dir, "--url="+s.URL, "--sites="+sites), 0, "1 report ready")
	want(t, exec(t, dir, "--sites-template"), 0, "shop.json\tSITE-ID\tshop\n", "shop-2.json\tSITE-ID\tshop-2\n")
}

// A line without a label cannot notice a mixed-up file.
func TestLineWithoutLabel(t *testing.T) {
	s := newService(t)
	dir, sites := fleet(t)
	write(t, sites, "acme.json "+idA+"\nblog.json "+idB+" Blog\nclinic.json "+idC+" Clinic\n")
	want(t, exec(t, dir, "--url="+s.URL, "--sites="+sites, "--send"), 1, "acme.json", "names no label", "2 stored", "1 not sent")
	want(t, exec(t, filepath.Join(dir, "acme.json"), "--url="+s.URL, "--sites="+sites, "--send"), 1, "names no label")
	if len(s.got[idA]) != 0 {
		t.Error("sent a report whose label nobody checked")
	}
	// A report without a label can only be warned about, every time.
	inventory(t, filepath.Join(dir, "acme.json"), "", 0)
	want(t, exec(t, dir, "--url="+s.URL, "--sites="+sites), 0, "has no label")
	o := exec(t, dir, "--url="+s.URL, "--sites="+sites, "--send")
	want(t, o, 0, "1 stored")
	if !strings.Contains(o.stderr, "warning: acme.json: the report has no label") {
		t.Errorf("no warning: %s", o)
	}
}

func TestBadSitesFileSendsNothing(t *testing.T) {
	s := newService(t)
	dir, sites := fleet(t)
	write(t, sites, "acme.json "+idA+"\nblog.json "+idA+"\n")
	want(t, exec(t, dir, "--url="+s.URL, "--sites="+sites, "--send"), 2, "line 2", "same site id")
	if s.requests() != 0 {
		t.Error("sent something with a doubtful sites file")
	}
}

// The label is compared as it is: "acme" is not "Acme". Also for a single
// report that a sites file maps.
func TestLabelsAreComparedExactly(t *testing.T) {
	s := newService(t)
	dir, sites := fleet(t)
	for _, label := range []string{"acme", "Acme Ltd", "Acm", "Blog"} {
		write(t, sites, "acme.json\t"+idA+"\t"+label+"\n")
		for _, what := range []string{dir, filepath.Join(dir, "acme.json")} {
			want(t, exec(t, what, "--url="+s.URL, "--sites="+sites, "--send"), 1, "acme.json: not sent: has another label")
		}
	}
	if s.requests() != 0 {
		t.Error("sent a report with another label")
	}
	write(t, sites, "acme.json\t"+idA+"\tAcme\n")
	want(t, exec(t, filepath.Join(dir, "acme.json"), "--url="+s.URL, "--sites="+sites, "--send"), 0, "1 stored")
}

// A link can lead to another report than the one whose name it has.
func TestLinkedReportsAreNotRead(t *testing.T) {
	s := newService(t)
	dir, sites := fleet(t)
	elsewhere := filepath.Join(t.TempDir(), "acme.json")
	if err := os.Rename(filepath.Join(dir, "acme.json"), elsewhere); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(dir, "acme.json")); err != nil {
		t.Fatal(err)
	}
	want(t, exec(t, dir, "--url="+s.URL, "--sites="+sites, "--send"), 1, "acme.json: not sent: not a regular file", "2 stored", "1 not sent")
	want(t, exec(t, filepath.Join(dir, "acme.json"), "--url="+s.URL, "--site="+idA, "--send"), 1, "acme.json: not sent: ")
	if len(s.got[idA]) != 0 {
		t.Error("followed a link")
	}
}

// What is sent is what was checked, even if a scan writes into the directory
// at the same time.
func TestReportChangedDuringTheRun(t *testing.T) {
	s := newService(t)
	dir, sites := fleet(t)
	s.answer = func(site string, _ int, _ http.ResponseWriter, _ *http.Request) bool {
		if site == idA {
			inventory(t, filepath.Join(dir, "blog.json"), "Other client", 0)
		}
		return false
	}
	want(t, exec(t, dir, "--url="+s.URL, "--sites="+sites, "--send"), 1, "blog.json: not sent: the file changed", "2 stored", "1 not sent")
	if len(s.got[idB]) != 0 {
		t.Error("sent something else than was checked")
	}
}

// acceptedReport writes a report of a scan with --accepted: two findings with
// one reason, one whose acceptance has expired, one open.
func acceptedReport(t *testing.T, path string) {
	t.Helper()
	inventory(t, path, "Acme", 0)
	b, _ := os.ReadFile(path)
	inv, err := report.Decode(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	inv.ScannerVersion, inv.AcceptedFile = "0.2.0", true
	inv.Advisories = &model.AdvisoryMeta{Source: "wordfence", FetchedAt: "2026-12-15T06:00:00Z", Records: 9, Attribution: "x", Undetermined: []model.ComponentRef{}}
	inv.Checks[4] = model.Check{ID: "advisories", Status: "ok", Skipped: []model.SkippedCount{}}
	ok := &model.Acceptance{Reason: "Blocked at the <web> server", Expires: "2027-03-31"}
	old := &model.Acceptance{Reason: "Waiting for the vendor", Expires: "2026-11-30"}
	for i, a := range [][2]*model.Acceptance{{ok, nil}, {ok, nil}, {nil, old}, {nil, nil}} {
		inv.Findings = append(inv.Findings, model.Finding{ComponentType: "plugin", Slug: "akismet", EntryID: model.Str("akismet/akismet.php"), InstalledVersion: "5.3",
			AdvisoryID: fmt.Sprint("made-up-", i), Title: "Made-up problem", Severity: "high", Source: "wordfence", Confidence: "slug_and_version", Accepted: a[0], ExpiredAcceptance: a[1]})
	}
	inv.Extend()
	if b, err = report.MarshalJSON(inv); err != nil {
		t.Fatal(err)
	}
	write(t, path, string(b))
}

// The reasons of accepted findings are free text that leaves the computer.
func TestPreviewShowsAcceptedReasons(t *testing.T) {
	s := newService(t)
	f := filepath.Join(t.TempDir(), "acme.json")
	acceptedReport(t, f)
	args := []string{f, "--url=" + s.URL, "--site=" + idA, "--include-reasons"}
	want(t, details(t, args...), 0, "4 findings from the advisory source wordfence, 2 of them accepted\n", "these reasons from your accepted file are sent:\n",
		"    Blocked at the <web> server (2 findings, accepted until 2027-03-31)\n",
		"    Waiting for the vendor (1 finding, acceptance expired 2026-11-30)\n", "  report format 1.1, because it was scanned with --accepted\n")
	// What was shown is in the body, also after a removal.
	o := exec(t, append(args, "--remove-label", "--print-body")...)
	want(t, o, 0, `"label": null`, "Waiting for the vendor", `"schema_version": "1.1"`)
	want(t, exec(t, append(args, "--remove-label", "--send")...), 0, "1 stored")
	if s.got[idA][0] != o.stdout {
		t.Error("sent something else than --print-body shows")
	}
	inventory(t, f, "Acme", 0)
	if o := details(t, args...); strings.Contains(o.stdout, "format 1.1") || strings.Contains(o.stdout, "are sent:") {
		t.Errorf("speaks of reasons without any: %s", o)
	}
}

// A nightly upload that was approved without reasons stops when --accepted is
// added to the scan, and the other sites still go.
func TestReasonsNeedADecision(t *testing.T) {
	s := newService(t)
	dir, sites := fleet(t)
	nightly := []string{dir, "--url=" + s.URL, "--sites=" + sites, "--send"}
	want(t, exec(t, nightly...), 0, "3 stored")
	acme := filepath.Join(dir, "acme.json")
	acceptedReport(t, acme)
	inventory(t, filepath.Join(dir, "clinic.json"), "Clinic", 1)
	const problem = "acme.json: not sent: has reasons of accepted findings, and nobody has decided whether to send them"
	want(t, exec(t, append(nightly, "--include-composer")...), 1, problem, "Add --include-reasons or --remove-reasons.", "1 already there, 1 not sent")
	want(t, details(t, append(nightly[:3:3], "--include-composer")...), 1, "WOULD NOT BE SENT: has reasons", "reasons from your accepted file are in the report:\n", "    Waiting for the vendor (1 finding")
	if len(s.got[idA]) != 1 {
		t.Fatal("sent reasons that nobody agreed to")
	}
	// One whose acceptance has expired has its reason in the report too.
	edit := func(f func(*model.Inventory)) {
		acceptedReport(t, acme)
		b, _ := os.ReadFile(acme)
		inv, err := report.Decode(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		f(inv)
		if b, err = report.MarshalJSON(inv); err != nil {
			t.Fatal(err)
		}
		write(t, acme, string(b))
	}
	one := []string{acme, "--url=" + s.URL, "--site=" + idA}
	edit(func(inv *model.Inventory) { inv.Findings = inv.Findings[2:] })
	want(t, details(t, one...), 1, "2 findings from", "has reasons of accepted findings")
	edit(func(inv *model.Inventory) { inv.Findings = inv.Findings[:1] })
	want(t, exec(t, one...), 1, "has reasons of accepted findings")
	// One that was left out before is none. Somebody's own text is one, also the
	// sentence that an earlier build wrote in its place.
	leave := func(reason string) func(*model.Inventory) {
		return func(inv *model.Inventory) {
			for i, f := range inv.Findings {
				if f.Accepted != nil {
					inv.Findings[i].Accepted = &model.Acceptance{Reason: reason, Expires: f.Accepted.Expires}
				}
			}
			inv.Findings[2].ExpiredAcceptance.Reason = ""
		}
	}
	edit(leave(""))
	o := details(t, one...)
	if want(t, o, 0, "1 report ready", "2 of them accepted"); strings.Contains(o.stdout, "reasons") {
		t.Errorf("speaks of reasons without any: %s", o)
	}
	edit(leave("The reason was left out of this upload."))
	want(t, details(t, one...), 1, "has reasons of accepted findings", "    The reason was left out of this upload. (2 findings")
	// Without any acceptance there is nothing to decide.
	edit(func(inv *model.Inventory) { inv.Findings = inv.Findings[3:] })
	want(t, exec(t, one...), 0, "1 report ready")
	// Two open questions are asked at once.
	edit(func(inv *model.Inventory) {
		inv.Composer = []model.ComposerPackage{{Name: "example/private-lib", Version: "1.2.3", Group: model.ComposerRuntime}}
		inv.Checks[3] = model.Check{ID: "composer", Status: "ok", Skipped: []model.SkippedCount{}}
		inv.Extend()
	})
	want(t, exec(t, one...), 1, "Composer packages and reasons", "Add --include-composer or --remove-composer, and --include-reasons or --remove-reasons.")
	want(t, exec(t, append(one, "--remove-composer")...), 1, "has reasons of accepted findings", "Add --include-reasons or --remove-reasons.")
	want(t, exec(t, append(one, "--remove-reasons")...), 1, "has a list of Composer packages", "Add --include-composer or --remove-composer.")
	want(t, exec(t, append(one, "--include-reasons", "--remove-reasons")...), 2, "not both")
}

// The help says what is sent in place of a reason: nothing, not a note.
func TestHelpSaysReasonsAreNull(t *testing.T) {
	if help := strings.Join(strings.Fields(exec(t, "--help").stdout), " "); !strings.Contains(help, "with null in place of each reason") {
		t.Errorf("%s", help)
	}
}

// With --remove-reasons the service still learns which findings are accepted
// and until when, in a valid report, but not why.
func TestReasonsIncludedOrRemoved(t *testing.T) {
	dir, sites := fleet(t)
	acceptedReport(t, filepath.Join(dir, "acme.json"))
	for flag, texts := range map[string][]string{
		"--include-reasons": {"Blocked at the <web> server", "Waiting for the vendor"},
		"--remove-reasons":  {"", ""},
	} {
		s := newService(t)
		args := []string{dir, "--url=" + s.URL, "--sites=" + sites, flag}
		o := details(t, args...)
		want(t, o, 0, "3 reports ready", "2 of them accepted")
		if removed := flag == "--remove-reasons"; removed != strings.Contains(o.stdout, "reasons of accepted findings: removed; the service will not know of them\n") || removed == strings.Contains(o.stdout, "Waiting") {
			t.Errorf("%s: preview: %s", flag, o)
		}
		want(t, exec(t, append(args, "--send")...), 0, "3 stored")
		inv, err := report.Decode(strings.NewReader(s.got[idA][0]))
		if err != nil {
			t.Fatal(err)
		}
		if len(inv.Findings) != 4 || inv.SchemaVersion != "1.1" {
			t.Fatalf("%s: %d findings, format %s", flag, len(inv.Findings), inv.SchemaVersion)
		}
		for i, w := range [][2]*model.Acceptance{{{Reason: texts[0], Expires: "2027-03-31"}}, {{Reason: texts[0], Expires: "2027-03-31"}}, {nil, {Reason: texts[1], Expires: "2026-11-30"}}, {}} {
			if f := inv.Findings[i]; !reflect.DeepEqual(f.Accepted, w[0]) || !reflect.DeepEqual(f.ExpiredAcceptance, w[1]) {
				t.Errorf("%s: finding %d: %+v %+v", flag, i, f.Accepted, f.ExpiredAcceptance)
			}
		}
	}
}

// A service that knows only format 1.0 refuses each such report by itself.
func TestServiceRefusesFormat11(t *testing.T) {
	s := newService(t)
	dir, sites := fleet(t)
	acceptedReport(t, filepath.Join(dir, "acme.json"))
	s.answer = func(site string, _ int, w http.ResponseWriter, _ *http.Request) bool {
		if site != idA {
			return false
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(422)
		io.WriteString(w, `{"message":"Invalid.","errors":{"schema_version":["This report format is newer than accepted. Nothing was stored."]}}`)
		return true
	}
	o := exec(t, dir, "--url="+s.URL, "--sites="+sites, "--send", "--include-reasons")
	want(t, o, 1, "acme.json: not sent", "This report format is newer than accepted", "scanned with --accepted. A scan with none of", "2 stored")
}

// advisedReport writes the report of a scan with --accepted and
// testdata/advisories/sample-update-advice.json by a FleetRune that writes
// format 1.2: woocommerce 9.4.2 is to be updated to 9.4.4, not to its highest
// fix 9.4.3. With composer, a Composer package has such advice too.
func advisedReport(t *testing.T, path, scanner string, composer bool) {
	t.Helper()
	inventory(t, path, "Acme", 0)
	b, _ := os.ReadFile(path)
	inv, err := report.Decode(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	inv.ScannerVersion, inv.AcceptedFile = scanner, true
	inv.Plugins = append(inv.Plugins, model.Plugin{Slug: "woocommerce", EntryID: "woocommerce/woocommerce.php", Kind: model.PluginStandard,
		Version: model.Str("9.4.2"), OriginHint: model.OriginUnknown})
	var targets []advisory.UpdateTarget
	c, err := advisory.Match([]string{"../../testdata/advisories/sample-update-advice.json"}, inv,
		advisory.Options{Now: time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC), MaxAge: 3650 * 24 * time.Hour, Updates: &targets})
	if err != nil {
		t.Fatal(err)
	}
	inv.Checks[4] = c
	if composer {
		inv.Composer = []model.ComposerPackage{{Name: "example/private-lib", Version: "1.2.3", Group: model.ComposerRuntime}}
		inv.Checks[3] = model.Check{ID: "composer", Status: "ok", Skipped: []model.SkippedCount{}}
		inv.ComposerAdvisories = &model.AdvisoryMeta{Source: "osv-packagist", FetchedAt: "2026-12-15T06:00:00Z", Records: 9, Attribution: "x", Undetermined: []model.ComponentRef{}}
		inv.Findings = append(inv.Findings, model.Finding{ComponentType: "composer", Slug: "example/private-lib", InstalledVersion: "1.2.3", AdvisoryID: "GHSA-made-up-2",
			Title: "Made-up problem", Severity: "high", Source: "osv-packagist", Confidence: "slug_and_version", ComposerGroup: model.Str("runtime"), FixedVersion: model.Str("1.2.4")})
	}
	inv.Extend()
	advisory.SetUpdates(inv, targets)
	if composer {
		inv.Findings[1].UpdateAdvice = &model.UpdateAdvice{Version: "1.2.5", InsteadOf: model.Str("1.2.4"), State: model.AdviceClean}
	}
	if inv.SchemaVersion != model.SchemaVersionAdvice {
		t.Fatalf("format %s", inv.SchemaVersion)
	}
	if b, err = report.MarshalJSON(inv); err != nil {
		t.Fatal(err)
	}
	write(t, path, string(b))
}

// The preview says what update_advice holds, for the bytes that are sent, and
// why the report has format 1.2.
func TestPreviewOfUpdateAdvice(t *testing.T) {
	const (
		advice = "  versions to update to, as listed in the report, for %s: version numbers and whether each is known to be free of vulnerabilities, nothing else\n"
		why    = "  report format 1.2, because it was scanned with %s, and update_to cannot say which version to update %s to\n"
	)
	s := newService(t)
	f := filepath.Join(t.TempDir(), "acme.json")
	advisedReport(t, f, "0.4.0", false)
	args := []string{f, "--url=" + s.URL, "--site=" + idA}
	want(t, details(t, args...), 0, "1 report ready", "  1 finding from the advisory source wordfence\n",
		fmt.Sprintf(advice, "1 component"), fmt.Sprintf(why, "--accepted", "1 component"))
	body := exec(t, append(args, "--print-body")...).stdout
	want(t, exec(t, append(args, "--send")...), 0, "1 stored")
	if s.got[idA][0] != body || !strings.Contains(body, `"instead_of": "9.4.3"`) || !strings.Contains(body, `"schema_version": "1.2"`) {
		t.Errorf("sent %s", s.got[idA][0])
	}
	// The advice about a package goes with it. Why the file has format 1.2 stays
	// as it was.
	advisedReport(t, f, "0.4.0", true)
	both := fmt.Sprintf(why, "--accepted and a dataset for Composer packages", "2 components")
	want(t, details(t, append(args, "--include-composer")...), 0, fmt.Sprintf(advice, "2 components"), both)
	o := details(t, append(args, "--remove-composer")...)
	want(t, o, 0, fmt.Sprintf(advice, "1 component"), both, "  1 finding about Composer packages: removed; the service will not know of them\n")
	if body := exec(t, append(args, "--remove-composer", "--print-body")...).stdout; strings.Contains(body, "1.2.5") || !strings.Contains(body, `"9.4.4"`) {
		t.Errorf("sends %s", body)
	}
	// A build without a version gets no advice in the views. The bytes
	// that are sent hold it, so the preview counts it.
	advisedReport(t, f, "dev", false)
	want(t, details(t, args...), 0, fmt.Sprintf(advice, "1 component"), fmt.Sprintf(why, "--accepted", "1 component"))
	// Format 1.1 has none.
	acceptedReport(t, f)
	if o := details(t, append(args, "--include-reasons")...); strings.Contains(o.stdout, "versions to update") || strings.Contains(o.stdout, "update_to") {
		t.Errorf("speaks of advice without any: %s", o)
	}
}

// A service that does not take format 1.2 yet hears why the report has it.
func TestServiceRefusesFormat12(t *testing.T) {
	s := newService(t)
	f := filepath.Join(t.TempDir(), "acme.json")
	advisedReport(t, f, "0.4.0", false)
	s.answer = func(_ string, _ int, w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(422)
		io.WriteString(w, `{"message":"Invalid.","errors":{"schema_version":["This report format is newer than accepted. Nothing was stored."]}}`)
		return true
	}
	want(t, exec(t, f, "--url="+s.URL, "--site="+idA, "--send"), 1, "acme.json: not sent",
		"This report has format 1.2, because it was scanned with --accepted, and update_to cannot say which version to update 1 component to. A scan with none of")
}

// checkedReport writes the report of a scan with --core-checksums by a FleetRune
// that writes format 1.2. how is "clean", "changed" (one file differs, one is
// missing, one could not be read) or "mismatch" (the checksum file was for
// 6.6.2, so nothing was compared). With nodev, it was also scanned with
// --include-composer --no-composer-dev; with no how, only with those.
func checkedReport(t *testing.T, path, how string, nodev bool) {
	t.Helper()
	composer := 0
	if nodev {
		composer = 1
	}
	inventory(t, path, "Acme", composer)
	b, _ := os.ReadFile(path)
	inv, err := report.Decode(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	inv.ScannerVersion = "0.4.0"
	inv.Extend12()
	inv.ComposerDevelopmentLeftOut = nodev
	c, none := &inv.Checks[5], []string{}
	core := &model.CoreChecksums{Version: "6.7.1", Files: 3, Compared: 3, NotComparedPaths: none, DifferentPaths: none, MissingPaths: none,
		TooLargePaths: none, NotReadPaths: none, AllExamined: true, PathSet: strings.Repeat("ab", 32)}
	switch how {
	case "clean":
		c.Status, c.Reason, inv.CoreChecksums = "ok", nil, core
	case "excluded":
		core.Files, core.Compared, core.NotCompared = 2, 1, 1
		c.Status, c.Reason, inv.CoreChecksums = "ok", nil, core
	case "limits":
		core.Files, core.NotCompared, core.TooLarge, core.NotRead, core.AllExamined = 7, 2, 1, 1, false
		core.TooLargePaths, core.NotReadPaths = []string{"wp-mail.php"}, []string{"wp-login.php"}
		c.Status, c.Reason, inv.CoreChecksums, inv.Status = "partial", model.Str("limit_reached"), core, model.StatusPartial
	case "changed":
		core.Files, core.Compared, core.Different, core.Missing, core.NotRead, core.AllExamined = 4, 2, 1, 1, 1, false
		core.DifferentPaths, core.MissingPaths, core.NotReadPaths = []string{"wp-includes/plugin.php"}, []string{"wp-admin/about.php"}, []string{"wp-login.php"}
		c.Status, c.Reason, inv.CoreChecksums, inv.Status = "partial", model.Str("limit_reached"), core, model.StatusPartial
	case "mismatch":
		c.Status, c.Reason, inv.MismatchedChecksumVersion, inv.Status = "partial", model.Str("version_mismatch"), model.Str("6.6.2"), model.StatusPartial
	}
	if b, err = report.MarshalJSON(inv); err != nil {
		t.Fatal(err)
	}
	write(t, path, string(b))
}

// The preview sums up the core comparison in one line, and says why the
// report has format 1.2. The paths are sent as they are.
func TestPreviewOfCoreComparison(t *testing.T) {
	s := newService(t)
	f := filepath.Join(t.TempDir(), "acme.json")
	args := []string{f, "--url=" + s.URL, "--site=" + idA}
	const why = "  report format 1.2, because it was scanned with --core-checksums\n"
	for how, line := range map[string]string{
		"clean":    "  core files: compared 3, 0 different, 0 missing\n",
		"changed":  "  core files: compared 2, 1 different, 1 missing, 1 not read\n",
		"mismatch": "  core files: not compared: the checksum file is for WordPress 6.6.2\n",
	} {
		checkedReport(t, f, how, false)
		o := details(t, args...)
		want(t, o, 0, "1 report ready", "  WordPress 6.7.1 (standard layout), 2 plugins, 0 themes\n  plugins with an update source of their own: example-booking\n"+line, why)
		if strings.Count(o.stdout, "core files") != 1 || strings.Contains(o.stdout, "development packages") {
			t.Errorf("%s: %s", how, o)
		}
		body := exec(t, append(args, "--remove-label", "--print-body")...).stdout
		if b, _ := os.ReadFile(f); !strings.Contains(body, `"core_checksums": `) || strings.Count(string(b), "wp-admin/about.php") != strings.Count(body, "wp-admin/about.php") {
			t.Errorf("%s: sends %s", how, body)
		}
	}
	// Without a comparison there is no line.
	inventory(t, f, "Acme", 0)
	if o := details(t, args...); strings.Contains(o.stdout, "core files") {
		t.Errorf("speaks of core files without a comparison: %s", o)
	}
}

func TestPreviewOfFilesNotCompared(t *testing.T) {
	f := filepath.Join(t.TempDir(), "site.json")
	for how, line := range map[string]string{
		"excluded": "  core files: compared 1, 0 different, 0 missing, 1 not compared (outside the read rules)\n",
		"limits":   "  core files: compared 3, 0 different, 0 missing, 2 not compared (outside the read rules), 1 too large, 1 not read\n",
	} {
		checkedReport(t, f, how, false)
		want(t, details(t, f, "--url=https://example.com", "--site="+idA), 0, line)
	}
}

// The preview names --no-composer-dev while the report says it. Without the
// Composer packages the report reads like a scan without --include-composer,
// which has composer_development_left_out false; why it has format 1.2 stays.
func TestPreviewOfDevelopmentLeftOut(t *testing.T) {
	s := newService(t)
	f := filepath.Join(t.TempDir(), "acme.json")
	args := []string{f, "--url=" + s.URL, "--site=" + idA}
	const (
		dev = "  1 Composer package\n  development packages of composer.lock: left out by the scan (--no-composer-dev)\n"
		why = "  report format 1.2, because it was scanned with %s\n"
	)
	checkedReport(t, f, "", true)
	want(t, details(t, append(args, "--include-composer")...), 0, dev, fmt.Sprintf(why, "--no-composer-dev"))
	o := details(t, append(args, "--remove-composer")...)
	want(t, o, 0, "  Composer packages: removed", fmt.Sprintf(why, "--no-composer-dev"))
	if strings.Contains(o.stdout, "development packages") || strings.Contains(o.stdout, "core files") {
		t.Errorf("%s", o)
	}
	body := exec(t, append(args, "--remove-composer", "--print-body")...).stdout
	if !strings.Contains(body, `"composer_development_left_out": false`) || !strings.Contains(body, `"schema_version": "1.2"`) {
		t.Errorf("sends %s", body)
	}
	if body := exec(t, append(args, "--include-composer", "--print-body")...).stdout; !strings.Contains(body, `"composer_development_left_out": true`) {
		t.Errorf("sends %s", body)
	}
	// Both options.
	checkedReport(t, f, "clean", true)
	want(t, details(t, append(args, "--include-composer")...), 0, dev, "  core files: compared 3, 0 different, 0 missing\n",
		fmt.Sprintf(why, "--core-checksums and --no-composer-dev"))
}

// A service that does not take format 1.2 hears which options gave it.
func TestServiceRefusesChecksumFormat(t *testing.T) {
	s := newService(t)
	f := filepath.Join(t.TempDir(), "acme.json")
	checkedReport(t, f, "clean", false)
	s.answer = func(_ string, _ int, w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(422)
		io.WriteString(w, `{"message":"Invalid.","errors":{"schema_version":["This report format is newer than accepted. Nothing was stored."]}}`)
		return true
	}
	want(t, exec(t, f, "--url="+s.URL, "--site="+idA, "--send"), 1, "acme.json: not sent",
		"This report has format 1.2, because it was scanned with --core-checksums. A scan with none of --accepted, --exploited, --core-checksums, --no-composer-dev and a Composer dataset has format 1.0.")
}

// The service's reasons decide which advice follows them. One that is not about
// the format must not suggest leaving checks out.
func TestAdviceFitsTheServicesReason(t *testing.T) {
	const format, clock = "This report has format 1.1", "clock"
	for name, c := range map[string]struct {
		errors   string
		has, not []string
	}{
		"format": {`"schema_version":["This report format is newer than FleetRune Cloud accepts."]`, []string{format}, []string{clock}},
		"date":   {`"collected_at":["Must not be more than 10 minutes in the future."]`, []string{"scanned 2026-12-16 21:00 UTC", "clock of this computer"}, []string{format}},
		"both":   {`"schema_version":["x"],"collected_at":["x"]`, []string{format, clock}, nil},
		"other":  {`"plugins[0].version":["Invalid version."]`, nil, []string{format, clock}},
		// Only the name of the field counts, not what somebody can put in a text.
		"in a text": {`"label":["schema_version: x collected_at: x"],"not_schema_version":["x"],"advisories.collected_at":["x"]`, nil, []string{format, clock}},
		"no reason": {``, nil, []string{format, clock}},
	} {
		s := newService(t)
		f := filepath.Join(t.TempDir(), "acme.json")
		packageReport(t, f, func(inv *model.Inventory) { inv.CollectedAt = "2026-12-16T21:00:00Z" })
		s.answer = func(_ string, _ int, w http.ResponseWriter, _ *http.Request) bool {
			w.WriteHeader(422)
			io.WriteString(w, `{"message":"x","errors":{`+c.errors+`}}`)
			return true
		}
		o := exec(t, f, "--url="+s.URL, "--site="+idA, "--send", "--include-reasons", "--include-composer")
		want(t, o, 1, append(c.has, "refused the report as invalid")...)
		for _, not := range c.not {
			if strings.Contains(o.stdout+o.stderr, not) {
				t.Errorf("%s: says %q: %s", name, not, o)
			}
		}
	}
}

func TestFileNamesArePrintedSafely(t *testing.T) {
	s := newService(t)
	dir, sites := fleet(t)
	inventory(t, filepath.Join(dir, "x\x1b[2J\x07\u202ey\nz.json"), "X", 0)
	for _, args := range [][]string{{"--sites=" + sites}, {"--sites=" + sites, "--send"}, {"--sites-template"}} {
		o := exec(t, append([]string{dir, "--url=" + s.URL}, args...)...)
		want(t, o, 1, "x")
		if strings.ContainsAny(o.stdout+o.stderr, "\x1b\x07\u202e") || strings.Contains(o.stdout+o.stderr, "y\nz") {
			t.Errorf("%v: raw file name: %q", args, o.stdout+o.stderr)
		}
	}
}

// ------------------------------------------------- what is sent, unattended

// The preview says how many findings there are, and what is left out.
func TestPreviewOfFindingsAndRemovals(t *testing.T) {
	f := filepath.Join(t.TempDir(), "acme.json")
	inventory(t, f, "Acme", 4)
	b, _ := os.ReadFile(f)
	inv, err := report.Decode(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	inv.Advisories = &model.AdvisoryMeta{Source: "wordfence", FetchedAt: "2026-12-15T06:00:00Z", Records: 9, Attribution: "x", Undetermined: []model.ComponentRef{}}
	inv.Checks[4] = model.Check{ID: "advisories", Status: "ok", Skipped: []model.SkippedCount{}}
	for i := range 3 {
		inv.Findings = append(inv.Findings, model.Finding{ComponentType: "plugin", Slug: "akismet", EntryID: model.Str("akismet/akismet.php"), InstalledVersion: "5.3",
			AdvisoryID: fmt.Sprint("made-up-", i), Title: "Made-up problem", Severity: "high", Source: "wordfence", Confidence: "slug_and_version"})
	}
	b, err = report.MarshalJSON(inv)
	if err != nil {
		t.Fatal(err)
	}
	write(t, f, string(b))
	args := []string{f, "--url=https://cloud.example.com", "--site=" + idA}
	want(t, details(t, append(args, "--include-composer")...), 0, "label: Acme (sent with the report)\n", "--remove-label", "  4 Composer packages\n", "  3 findings from the advisory source wordfence\n")
	o := details(t, append(args, "--remove-composer", "--remove-label")...)
	want(t, o, 0, "label: removed, not sent\n", "Composer packages: removed", "  3 findings from the advisory source wordfence\n")
	if strings.Contains(o.stdout, "Acme") || strings.Contains(o.stdout, "directory names") || strings.Contains(o.stdout, "4 Composer") {
		t.Errorf("shows what is left out as sent: %s", o)
	}
}

// Composer packages that turn up in a report after the decision to send are
// not sent until somebody has decided about them.
func TestComposerNeedsADecision(t *testing.T) {
	s := newService(t)
	dir, sites := fleet(t)
	inventory(t, filepath.Join(dir, "blog.json"), "Blog", 3)
	want(t, exec(t, dir, "--url="+s.URL, "--sites="+sites), 1, "--include-composer", "--remove-composer")
	o := exec(t, dir, "--url="+s.URL, "--sites="+sites, "--send")
	want(t, o, 1, "blog.json", "2 stored", "1 not sent")
	if len(s.got[idB]) != 0 {
		t.Error("Composer packages were sent without a decision")
	}
	want(t, exec(t, dir, "--url="+s.URL, "--sites="+sites, "--send", "--remove-composer"), 0, "1 stored", "2 already there")
}

// packageReport writes a report that can hold everything format 1.1 has: two
// findings about packages, a plugin finding that names its package, marks of
// known exploited vulnerabilities and a suspended acceptance.
func packageReport(t *testing.T, path string, edit func(*model.Inventory)) {
	t.Helper()
	acceptedReport(t, path)
	b, _ := os.ReadFile(path)
	inv, err := report.Decode(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	s := model.Str
	inv.Composer = []model.ComposerPackage{{Name: "example/private-lib", Version: "1.2.3", Group: model.ComposerRuntime}, {Name: "example/akismet", Version: "5.3", Group: model.ComposerRuntime},
		{Name: "wpackagist-plugin/gone", Version: "1.0", Group: model.ComposerRuntime}}
	inv.Checks[3] = model.Check{ID: "composer", Status: "ok", Skipped: []model.SkippedCount{}}
	inv.ComposerAdvisories = &model.AdvisoryMeta{Source: "osv-packagist", FetchedAt: "2026-12-15T06:00:00Z", Records: 9, Attribution: "x", Undetermined: []model.ComponentRef{}}
	inv.KnownExploited = &model.ExploitedMeta{Source: "cisa-kev", ReleasedAt: "2026-12-14T12:00:00Z", FetchedAt: "2026-12-15T06:00:00Z", Entries: 5}
	inv.Findings[3].AlsoReported = []model.OtherReport{{ComponentType: "composer", Slug: "example/akismet", ComposerGroup: s("runtime"), InstalledVersion: "5.3",
		AdvisoryID: "GHSA-made-up", Severity: "critical", Source: "osv-packagist"}}
	inv.Findings[3].Severity, inv.Findings[3].SeveritySource = "critical", s("osv-packagist")
	pkg := model.Finding{ComponentType: "composer", Slug: "example/private-lib", InstalledVersion: "1.2.3", AdvisoryID: "GHSA-made-up-2", Title: "Made-up problem",
		Severity: "high", Source: "osv-packagist", Confidence: "slug_and_version", ComposerGroup: s("runtime")}
	marked := pkg
	marked.CVE, marked.KnownExploited = s("CVE-2026-10001"), &model.Exploited{CVE: "CVE-2026-10001", DateAdded: "2026-12-01"}
	marked.SuspendedAcceptance = &model.Acceptance{Reason: "Not reachable from outside", Expires: "2027-03-31"}
	inv.Findings = append([]model.Finding{marked, pkg}, inv.Findings...)
	inv.Findings[2].Accepted.AcceptExploited = true
	inv.Findings[2].CVE, inv.Findings[2].KnownExploited = s("CVE-2026-10002"), &model.Exploited{CVE: "CVE-2026-10002", DateAdded: "2026-12-02"}
	if edit != nil {
		edit(inv)
	}
	inv.Extend()
	if b, err = report.MarshalJSON(inv); err != nil {
		t.Fatal(err)
	}
	write(t, path, string(b))
}

// Nobody learns only from the service's page what a report holds about
// packages, or that findings about them were left out.
func TestPreviewOfPackageFindings(t *testing.T) {
	s := newService(t)
	f := filepath.Join(t.TempDir(), "acme.json")
	packageReport(t, f, nil)
	args := []string{f, "--url=" + s.URL, "--site=" + idA, "--include-reasons"}
	want(t, exec(t, args...), 1, "nobody has decided", "Add --include-composer or --remove-composer.")
	const why = "report format 1.1, because it was scanned with --accepted, --exploited and a dataset for Composer packages\n"
	want(t, details(t, append(args, "--include-composer")...), 0, "  3 Composer packages\n", "  composer.lock names 1 plugin or theme that the scan did not find: sent, with the names\n", "  5 findings from the advisory sources wordfence and osv-packagist, 2 of them accepted\n", "  6 finding records in the report, one per matching entry file and advisory\n",
		"  2 findings about Composer packages: included\n", "  names of Composer packages in 1 finding about plugins and themes: included\n",
		"  2 findings marked as known to be exploited, by the public list cisa-kev of 2026-12-14: CVE-2026-10001, CVE-2026-10002\n",
		"    Not reachable from outside (1 finding, acceptance until 2027-03-31 suspended: known to be exploited)\n", why)
	o := details(t, append(args, "--remove-composer")...)
	want(t, o, 0, "Composer packages: removed; the report does not claim to have checked them\n", "  2 findings about Composer packages: removed; the service will not know of them\n",
		"  names of Composer packages in 1 finding about plugins and themes: removed\n", "  4 findings from the advisory source wordfence, 2 of them accepted\n",
		"  composer.lock names 1 plugin or theme that the scan did not find: the number is sent, without the names\n",
		"  severity of 1 finding about plugins and themes: kept, with the name of its source: osv-packagist\n",
		"  1 finding marked as known to be exploited, by the public list cisa-kev of 2026-12-14: CVE-2026-10002\n", why)
	if strings.Contains(o.stdout, "included") || strings.Contains(o.stdout, "Not reachable") || strings.Count(o.stdout, "osv-packagist") != 1 {
		t.Errorf("shows what is left out as sent: %s", o)
	}
	want(t, exec(t, append(args, "--remove-composer", "--send")...), 0, "1 stored")
	inv, err := report.Decode(strings.NewReader(s.got[idA][0]))
	if err != nil {
		t.Fatal(err)
	}
	if c := inv.Checks[3]; c.Status != "skipped" || *c.Reason != "not_enabled" || inv.ComposerAdvisories != nil || len(inv.Findings) != 4 || strings.Contains(s.got[idA][0], "example/") ||
		strings.Contains(s.got[idA][0], "wpackagist") || !strings.Contains(s.got[idA][0], `"missing_software": 1`) {
		t.Errorf("sent %s", s.got[idA][0])
	}
	// A reason that only a suspended acceptance has is asked about too.
	packageReport(t, f, func(inv *model.Inventory) { inv.Findings = inv.Findings[:1] })
	want(t, exec(t, f, "--url="+s.URL, "--site="+idA, "--include-composer"), 1, "has reasons of accepted findings")
}

// Without its packages, a report whose plugins were never checked must not
// look clear.
func TestPreviewOnlyPackagesChecked(t *testing.T) {
	f := filepath.Join(t.TempDir(), "acme.json")
	packageReport(t, f, func(inv *model.Inventory) {
		inv.Advisories, inv.KnownExploited, inv.AcceptedFile = nil, nil, false
		inv.Findings = inv.Findings[1:2]
		inv.Checks[4].Status, inv.Checks[4].Reason, inv.Status = "partial", model.Str("no_dataset"), "partial"
	})
	args := []string{f, "--url=https://cloud.example.com", "--site=" + idA}
	want(t, details(t, append(args, "--include-composer")...), 0, "  1 finding from the advisory source osv-packagist\n", "  WordPress, plugins and themes were not checked for vulnerabilities\n",
		"because it was scanned with a dataset for Composer packages\n")
	o := details(t, append(args, "--remove-composer")...)
	want(t, o, 0, "  1 finding about Composer packages: removed", "  not checked for vulnerabilities\n")
	if strings.Contains(o.stdout, "0 findings") {
		t.Errorf("looks clear: %s", o)
	}
	want(t, exec(t, append(args[:1:1], "--remove-composer", "--print-body")...), 0, `"findings": null`, `"advisories": null`)
}

// Packages that could not be checked make a report partial. Without them it is
// sent as complete, so the preview says what goes, and what the service can see.
func TestPreviewOfUncheckedPackages(t *testing.T) {
	const (
		removed  = "that could not be checked: removed; the service will not know of them: "
		complete = "  your report is partial; without what is removed it is sent as complete\n"
		seen     = "  the report still shows that a list was left out, but not what was in it\n"
		problem  = "  the report still shows that the check of composer.lock had a problem, but not that there was a list\n"
		unseen   = "  the report does not say that there was a list: it reads like a scan without --include-composer\n"
	)
	unchecked := func(n int) func(*model.Inventory) {
		return func(inv *model.Inventory) {
			for i := range n {
				p := model.ComposerPackage{Name: fmt.Sprintf("example/lib-%02d", i), Version: "dev-main", Group: model.ComposerRuntime}
				inv.Composer = append(inv.Composer, p)
				inv.ComposerAdvisories.Undetermined = append(inv.ComposerAdvisories.Undetermined,
					model.ComponentRef{ComponentType: "composer", Slug: p.Name, InstalledVersion: &p.Version, ComposerGroup: &p.Group})
			}
			inv.Checks[4].Status, inv.Checks[4].Reason, inv.Status = "partial", model.Str("undetermined"), "partial"
		}
	}
	for name, c := range map[string]struct {
		edit     func(*model.Inventory)
		has, not []string
	}{
		"details": {func(inv *model.Inventory) {
			unchecked(1)(inv)
			inv.ScannerVersion = "0.3.1-dev"
			inv.Extend12()
			inv.ComposerAdvisories.Undetermined[0].Details = []model.UncheckedAdvisory{{AdvisoryID: "test-1", Severity: "high", Affected: []model.AffectedRange{}, AffectedVersions: []string{}, Incomplete: true, FixedVersions: []string{}}}
		}, nil, []string{"advisory to check by hand"}},
		"two":  {unchecked(2), []string{"  2 Composer packages " + removed + "example/lib-00 dev-main, example/lib-01 dev-main\n", complete, seen, ", complete\n"}, []string{unseen}},
		"one":  {unchecked(1), []string{"  1 Composer package " + removed + "example/lib-00 dev-main\n", complete}, nil},
		"many": {unchecked(12), []string{"  12 Composer packages " + removed, "example/lib-09 dev-main, and 2 more\n"}, []string{"example/lib-10"}},
		"a plugin too": {func(inv *model.Inventory) {
			unchecked(1)(inv)
			inv.Advisories.Undetermined = []model.ComponentRef{{ComponentType: "plugin", Slug: inv.Plugins[0].Slug, EntryID: &inv.Plugins[0].EntryID}}
		}, []string{"  1 Composer package " + removed, ", partial\n"}, []string{complete}},
		"none": {nil, []string{seen}, []string{"could not be checked", complete}},
		// 0 is a number too: somebody counted, so there was a list.
		"nothing missing": {func(inv *model.Inventory) { inv.Composer = inv.Composer[:2] }, []string{seen}, []string{unseen, "composer.lock names"}},
		// Without the plugins nobody could count what is missing.
		"no plugins": {func(inv *model.Inventory) {
			inv.Plugins, inv.Findings = nil, inv.Findings[:2]
			inv.Checks[1].Status, inv.Checks[1].Reason = "failed", model.Str("unreadable")
			inv.Checks[4].Status, inv.Checks[4].Reason, inv.Status = "partial", model.Str("undetermined"), "partial"
		}, []string{unseen}, []string{seen, complete}},
		// The check of composer.lock keeps its problem, and the service sees it.
		"no plugins, half a lock file": {func(inv *model.Inventory) {
			inv.Plugins, inv.Findings = nil, inv.Findings[:2]
			inv.Checks[1].Status, inv.Checks[1].Reason = "failed", model.Str("unreadable")
			inv.Checks[3].Status, inv.Checks[3].Reason = "partial", model.Str("malformed")
			inv.Checks[4].Status, inv.Checks[4].Reason, inv.Status = "partial", model.Str("undetermined"), "partial"
		}, []string{problem}, []string{seen, unseen, complete}},
	} {
		t.Run(name, func(t *testing.T) {
			f := filepath.Join(t.TempDir(), "acme.json")
			packageReport(t, f, c.edit)
			args := []string{f, "--url=https://cloud.example.com", "--site=" + idA, "--include-reasons"}
			o := details(t, append(args, "--remove-composer")...)
			want(t, o, 0, c.has...)
			for _, not := range c.not {
				if strings.Contains(o.stdout, not) {
					t.Errorf("says %q: %s", not, o)
				}
			}
			o = details(t, append(args, "--include-composer")...)
			want(t, o, 0)
			if name == "details" {
				want(t, o, 0, "1 advisory to check by hand")
			}
			if strings.Contains(o.stdout, "removed") || strings.Contains(o.stdout, "the report still shows") || strings.Contains(o.stdout, "the report does not say") || strings.Contains(o.stdout, complete) {
				t.Errorf("nothing is left out: %s", o)
			}
			if name == "two" {
				want(t, o, 0, "  2 Composer packages that could not be checked: included: example/lib-00 dev-main, example/lib-01 dev-main\n", ", partial\n")
			}
		})
	}
	// Format 1.0 has no number of missing plugins and themes.
	f := filepath.Join(t.TempDir(), "acme.json")
	inventory(t, f, "Acme", 3)
	want(t, details(t, f, "--url=https://cloud.example.com", "--site="+idA, "--remove-composer"), 0, unseen)
}

// No mark means that a finding is not on the list, and the preview says so.
func TestPreviewWithoutMarks(t *testing.T) {
	f := filepath.Join(t.TempDir(), "acme.json")
	packageReport(t, f, func(inv *model.Inventory) { inv.Findings = inv.Findings[3:] })
	want(t, details(t, f, "--url=https://cloud.example.com", "--site="+idA, "--remove-composer", "--remove-reasons"), 0,
		"  no finding is on the public list cisa-kev of 2026-12-14 of known exploited vulnerabilities\n")
}

// What is not there is not mentioned: a reason that somebody left out before,
// and missing plugins and themes when none is missing.
func TestPreviewOfNothing(t *testing.T) {
	f := filepath.Join(t.TempDir(), "acme.json")
	packageReport(t, f, func(inv *model.Inventory) {
		inv.Findings[0].SuspendedAcceptance.Reason = ""
		inv.Composer = inv.Composer[:2]
	})
	o := details(t, f, "--url=https://cloud.example.com", "--site="+idA, "--include-composer", "--include-reasons")
	want(t, o, 0, "    Blocked at the <web> server (")
	if strings.Contains(o.stdout, "2027-03-31 suspended") || strings.Contains(o.stdout, "composer.lock names") {
		t.Errorf("mentions what is not there: %s", o)
	}
}

func TestInvalidReportsStayHere(t *testing.T) {
	s := newService(t)
	dir, sites := fleet(t)
	write(t, filepath.Join(dir, "acme.json"), `{"password": "\u001b[2J"}`)
	b, _ := os.ReadFile(filepath.Join(dir, "blog.json"))
	write(t, filepath.Join(dir, "blog.json"), strings.Replace(string(b), `"1.0"`, `"1.5"`, 1))
	o := exec(t, dir, "--url="+s.URL, "--sites="+sites, "--send")
	want(t, o, 1, "acme.json", "blog.json: not sent: the report has a newer format than this version of fleetrune-upload can describe", "1 stored", "2 not sent")
	if s.requests() != 1 || strings.Contains(o.stderr, "\x1b") {
		t.Errorf("%d requests, stderr %q", s.requests(), o.stderr)
	}
}

// The scanner writes at most 8 MiB, and the service takes as much.
func TestSizeLimit(t *testing.T) {
	s := newService(t)
	f := filepath.Join(t.TempDir(), "big.json")
	inventory(t, f, "Big", 4900)
	b, _ := os.ReadFile(f)
	pad := strings.Repeat(" ", policy.MaxOutputBytes-len(b))
	write(t, f, "{"+pad+string(b[1:]))
	want(t, exec(t, f, "--url="+s.URL, "--site="+idA, "--send", "--include-composer"), 0, "1 stored")
	write(t, f, "{ "+pad+string(b[1:]))
	want(t, exec(t, f, "--url="+s.URL, "--site="+idA, "--send", "--include-composer"), 1, "8 MiB")
	if s.requests() != 1 {
		t.Error("sent a report over the limit")
	}
}

// ------------------------------------------------------------ the service

// Every report goes to whoever answers, so the first answer that shows that
// it is not the service ends the run.
func TestWrongAddressStopsTheRun(t *testing.T) {
	html := "<!DOCTYPE html><title>Not Found</title>"
	for name, c := range map[string]struct {
		status int
		body   string
	}{
		"404 from a web server":  {404, html},
		"404 without a body":     {404, ""},
		"404 from another API":   {404, `{"message":"Not Found","documentation_url":"x"}`},
		"404 from the framework": {404, `{"message":"The route api/v1/sites could not be found."}`},
		"403":                    {403, `{"message":"Forbidden"}`},
		"405":                    {405, `{"message":"Method not allowed."}`},
		"415":                    {415, `{"message":"x"}`},
		"418":                    {418, ""},
		"401 web page":           {401, html},
		"409 web page":           {409, html},
		"413 web page":           {413, html},
		"422 web page":           {422, html},
		"200 web page":           {200, html},
		"201 without an id":      {201, `{"message":"ok"}`},
		"202":                    {202, ""},
		"204":                    {204, ""},
	} {
		s := newService(t)
		dir, sites := fleet(t)
		s.answer = func(_ string, _ int, w http.ResponseWriter, _ *http.Request) bool {
			w.WriteHeader(c.status)
			if c.status != 204 {
				io.WriteString(w, c.body)
			}
			return true
		}
		o := exec(t, dir, "--url="+s.URL, "--sites="+sites, "--send")
		want(t, o, 4, "Stopped early", "Check --url", "revoke")
		if s.requests() != 1 {
			t.Errorf("%s: %d reports went to the wrong address: %s", name, s.requests(), o)
		}
	}
}

func TestOneFailureDoesNotHideTheOthers(t *testing.T) {
	s := newService(t)
	dir, sites := fleet(t)
	s.answer = func(site string, n int, w http.ResponseWriter, r *http.Request) bool {
		switch site {
		case idA:
			says(w, 404, "Not found.")
		case idB:
			w.WriteHeader(422)
			io.WriteString(w, `{"message":"x","errors":{"plugins[0].version":["Invalid version. \u001b]0;owned\u0007 `+testToken+`"]}}`)
		default:
			return false
		}
		return true
	}
	o := exec(t, dir, "--url="+s.URL, "--sites="+sites, "--send")
	want(t, o, 1, "acme.json", "no such site", "blog.json", "plugins[0].version: Invalid version.", "clinic.json", "1 stored", "2 not sent")
	if strings.Contains(o.stdout+o.stderr, "\x1b") || strings.Contains(o.stdout+o.stderr, "\x07") {
		t.Errorf("raw control characters: %q", o.stderr)
	}
}

func TestRejectedTokenStopsTheRun(t *testing.T) {
	s := newService(t)
	dir, sites := fleet(t)
	s.answer = func(_ string, _ int, w http.ResponseWriter, _ *http.Request) bool {
		says(w, 401, "Unauthenticated.")
		return true
	}
	want(t, exec(t, dir, "--url="+s.URL, "--sites="+sites, "--send"), 3, "did not accept the token", "3 not sent")
	if s.requests() != 1 {
		t.Errorf("%d requests with a rejected token", s.requests())
	}
}

func TestRateLimit(t *testing.T) {
	s := newService(t)
	dir, sites := fleet(t)
	s.answer = func(site string, n int, w http.ResponseWriter, _ *http.Request) bool {
		if site == idB && n == 1 {
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(429)
			return true
		}
		return false
	}
	want(t, exec(t, dir, "--url="+s.URL, "--sites="+sites, "--send"), 0, "3 stored")
	// A wait that is too long ends the run instead of asking again for every site.
	s2 := newService(t)
	s2.answer = func(site string, n int, w http.ResponseWriter, _ *http.Request) bool {
		if site == idA {
			return false
		}
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(429)
		return true
	}
	want(t, exec(t, dir, "--url="+s2.URL, "--sites="+sites, "--send"), 4, "1 stored", "2 not sent", "1 hour")
	if s2.requests() != 2 {
		t.Errorf("%d requests", s2.requests())
	}
	// Absurd waits are long waits, not no wait or a negative one.
	for _, v := range []string{"Fri, 31 Dec 9999 23:59:59 GMT", "2147483647", "99999999999999999999999999"} {
		s3 := newService(t)
		s3.answer = func(_ string, _ int, w http.ResponseWriter, _ *http.Request) bool {
			w.Header().Set("Retry-After", v)
			w.WriteHeader(429)
			return true
		}
		want(t, exec(t, dir, "--url="+s3.URL, "--sites="+sites, "--send"), 4, "asked to wait a day or longer")
		if s3.requests() != 1 {
			t.Errorf("Retry-After %s: %d requests", v, s3.requests())
		}
	}
}

func TestRedirectStopsTheRun(t *testing.T) {
	other := newService(t)
	s := newService(t)
	dir, sites := fleet(t)
	s.answer = func(_ string, _ int, w http.ResponseWriter, r *http.Request) bool {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
		return true
	}
	want(t, exec(t, dir, "--url="+s.URL, "--sites="+sites, "--send"), 4, "redirected", "3 not sent")
	if s.requests() != 1 || other.requests() != 0 {
		t.Errorf("%d requests, %d at the other address", s.requests(), other.requests())
	}
}

func TestServerErrors(t *testing.T) {
	// One site the service cannot cope with: the others are sent.
	s := newService(t)
	dir, sites := fleet(t)
	s.answer = func(site string, _ int, w http.ResponseWriter, _ *http.Request) bool {
		if site == idA {
			w.WriteHeader(500)
		}
		return site == idA
	}
	want(t, exec(t, dir, "--url="+s.URL, "--sites="+sites, "--send"), 4, "2 stored", "1 not confirmed", "safe")
	// No service at all: give up after a few reports.
	inventory(t, filepath.Join(dir, "d.json"), "D", 0)
	write(t, sites, "acme.json "+idA+" Acme\nblog.json "+idB+" Blog\nclinic.json "+idC+" Clinic\nd.json "+storedID+" D\n")
	s.Close()
	want(t, exec(t, dir, "--url="+s.URL, "--sites="+sites, "--send"), 4, "could not be reached", "4 not sent")
}

// Three reports in a row end the run, not three in all.
func TestServiceFailuresAreCountedInARow(t *testing.T) {
	s := newService(t)
	dir := reportsWith(t, "A", "B", "C", "D", "E", "F", "G", "H", "I", "J")
	sites := filepath.Join(t.TempDir(), "sites.txt")
	var list strings.Builder
	ids := map[string]string{}
	for i, l := range strings.Split("A B C D E F G H I J", " ") {
		ids[l] = fmt.Sprintf("01jfz3k8r2x9q4m7v6c5b1n0%02d", i)
		fmt.Fprintf(&list, "%s.json\t%s\t%s\n", l, ids[l], l)
	}
	write(t, sites, list.String())
	s.answer = func(site string, _ int, w http.ResponseWriter, _ *http.Request) bool {
		switch site {
		case ids["C"]:
			return false // stored
		case ids["F"]:
			says(w, 404, "Not found.") // an answer too
			return true
		}
		w.WriteHeader(500)
		return true
	}
	// A B . D E . G H I: only the last three are three in a row. J stays here.
	want(t, exec(t, dir, "--url="+s.URL, "--sites="+sites, "--send"), 4, "1 stored", "7 not confirmed", "2 not sent", "Stopped early")
	if len(s.got[ids["J"]]) != 0 {
		t.Error("did not give up after three in a row")
	}
	if len(s.got[ids["I"]]) == 0 {
		t.Error("gave up although the service had answered in between")
	}
}

func TestTokenErrorIsTheExitCode(t *testing.T) {
	s := newService(t)
	dir, sites := fleet(t)
	s.answer = func(site string, _ int, w http.ResponseWriter, _ *http.Request) bool {
		switch site {
		case idA:
			w.WriteHeader(500)
		case idB:
			says(w, 401, "Unauthenticated.")
		}
		return site == idA || site == idB
	}
	// It needs a person; the server error passes on its own.
	want(t, exec(t, dir, "--url="+s.URL, "--sites="+sites, "--send"), 3, "1 not confirmed", "2 not sent")
}

func TestBadCertificateStopsTheRun(t *testing.T) {
	var connections, requests atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			connections.Add(1)
		}
	}
	srv.StartTLS()
	defer srv.Close()
	dir, sites := fleet(t)
	want(t, exec(t, dir, "--url="+srv.URL, "--sites="+sites, "--send"), 4, "certificate", "Stopped early", "0 stored, 0 already there, 3 not sent.")
	if connections.Load() != 1 || requests.Load() != 0 {
		t.Errorf("%d connections, %d requests", connections.Load(), requests.Load())
	}
}

// A run that is cut short can simply be repeated: what arrived is
// recognised, the rest is sent.
func TestInterruptedRunCanBeRepeated(t *testing.T) {
	s := newService(t)
	dir, sites := fleet(t)
	ctx, cancel := context.WithCancel(context.Background())
	s.answer = func(site string, n int, w http.ResponseWriter, r *http.Request) bool {
		if site == idB && n == 1 {
			s.stored[site] = s.got[site][0] // stored, but nobody hears about it
			cancel()
			<-r.Context().Done()
			return true
		}
		return false
	}
	args := []string{dir, "--url=" + s.URL, "--sites=" + sites, "--send"}
	o := execEnv(t, ctx, map[string]string{tokenEnv: testToken}, args...)
	want(t, o, 4, "interrupted", "1 stored", "1 not confirmed", "1 not sent", "safe")
	want(t, exec(t, args...), 0, "1 stored", "2 already there")
}

type brokenPipe struct{ n int }

func (b *brokenPipe) Write(p []byte) (int, error) {
	if b.n--; b.n < 0 {
		return 0, errors.New("broken pipe")
	}
	return len(p), nil
}

// Without a place for the result, nothing more is sent, and the exit code
// says so wherever the writing fails.
func TestStdoutFailureStopsSending(t *testing.T) {
	dir, sites := fleet(t)
	one := filepath.Join(dir, "acme.json")
	for name, c := range map[string]struct {
		args     []string
		writes   int // that succeed
		requests int
	}{
		"before sending":    {[]string{dir, "--sites=" + sites, "--send"}, 0, 0},
		"the first result":  {[]string{dir, "--sites=" + sites, "--send"}, 1, 1},
		"the second result": {[]string{dir, "--sites=" + sites, "--send"}, 2, 2},
		"the summary":       {[]string{dir, "--sites=" + sites, "--send"}, 4, 3},
		"preview":           {[]string{dir, "--sites=" + sites}, 0, 0},
		"template":          {[]string{dir, "--sites-template"}, 0, 0},
		"body":              {[]string{one, "--print-body"}, 0, 0},
		"help":              {[]string{"--help"}, 0, 0},
	} {
		s := newService(t)
		var se bytes.Buffer
		code := run(append(c.args, "--url="+s.URL), env{stdout: &brokenPipe{c.writes}, stderr: &se,
			getenv: func(string) string { return testToken }, ctx: context.Background()})
		if code != exitService || s.requests() != c.requests || !strings.Contains(se.String(), "could not write") {
			t.Errorf("%s: exit %d, %d requests, %q", name, code, s.requests(), se.String())
		}
	}
}

// ------------------------------------------------------ token and arguments

func TestToken(t *testing.T) {
	s := newService(t)
	f := filepath.Join(t.TempDir(), "acme.json")
	inventory(t, f, "Acme", 0)
	send := []string{f, "--url=" + s.URL, "--site=" + idA, "--send"}
	none, ctx := map[string]string{}, context.Background()
	want(t, execEnv(t, ctx, none, send...), 3, tokenEnv, "--token-file")
	want(t, execEnv(t, ctx, map[string]string{tokenEnv: "wrong-key"}, send...), 3, "does not hold")
	tf := filepath.Join(t.TempDir(), "token")
	write(t, tf, testToken+"\n")
	want(t, exec(t, append(send, "--token-file="+tf)...), 2, "both")
	if s.requests() != 0 {
		t.Error("sent without a usable token")
	}
	want(t, execEnv(t, ctx, none, append(send, "--token-file="+tf)...), 0, "1 stored")
	os.Chmod(tf, 0o644)
	want(t, execEnv(t, ctx, none, append(send, "--token-file="+tf)...), 3, "chmod 600")
}

func TestUsageErrors(t *testing.T) {
	dir, sites := fleet(t)
	f := filepath.Join(dir, "acme.json")
	u := "--url=https://cloud.example.com"
	for name, args := range map[string][]string{
		"token as a flag":       {f, "--token=" + testToken},
		"token as an argument":  {testToken},
		"token in the address":  {f, "--url=https://" + testToken + "@cloud.example.com"},
		"unknown flag":          {f, "--sned"},
		"nothing":               {"--send"},
		"two reports":           {f, f},
		"plain http":            {f, "--url=http://cloud.example.com", "--site=" + idA},
		"send without address":  {f, "--site=" + idA, "--send"},
		"send without site":     {f, u, "--send"},
		"directory without map": {dir, u, "--send"},
		"directory and --site":  {dir, u, "--site=" + idA},
		"--site and --sites":    {f, u, "--site=" + idA, "--sites=" + sites},
		"bad site id":           {f, u, "--site=../../x"},
		"reasons both ways":     {f, "--include-reasons", "--remove-reasons"},
		"composer both ways":    {f, "--include-composer", "--remove-composer"},
		"print and send":        {f, u, "--site=" + idA, "--send", "--print-body"},
		"print a directory":     {dir, "--print-body"},
		"template of a file":    {f, "--sites-template"},
		"missing path":          {filepath.Join(dir, "none")},
		"missing sites file":    {dir, "--sites=" + filepath.Join(dir, "none")},
		"empty value":           {f, "--url="},
		"swallowed flag":        {f, "--url", "--send"},
	} {
		o := exec(t, args...)
		if o.code != exitUsage || o.stderr == "" || o.stdout != "" {
			t.Errorf("%s: %s", name, o)
		}
		if strings.Contains(o.stderr, dir) {
			t.Errorf("%s: names the full path: %s", name, o.stderr)
		}
	}
}

// Go's HTTP code writes some of what a server sends to the standard logger.
func TestStandardLoggerIsSilent(t *testing.T) {
	var b bytes.Buffer
	log.SetOutput(&b)
	defer log.SetOutput(os.Stderr)
	exec(t, "--version")
	log.Print("Unsolicited response")
	if b.Len() != 0 {
		t.Errorf("printed %q", b.String())
	}
}

func TestHelpAndVersion(t *testing.T) {
	want(t, exec(t, "--help"), 0, "Usage:", tokenEnv, "not publicly available")
	want(t, exec(t, "--version"), 0, "fleetrune-upload ")
	want(t, exec(t), 2, "Usage:")
}

// Removing plugins is not offered; asking for it explains why.
func TestPluginsCannotBeRemoved(t *testing.T) {
	want(t, exec(t, "x.json", "--remove-plugins"), 2, "cannot be left out")
}

func TestPreviewOfRematch(t *testing.T) {
	inv := &model.Inventory{SchemaVersion: "1.2", ScannerVersion: "0.3.1-dev", CollectedAt: "2026-12-01T10:00:00Z",
		MatchedAt: "2026-12-15T10:00:00Z", MatchedBy: "0.3.2-dev", Rematched: true, CollectionStale: true, Status: model.StatusPartial}
	var b strings.Builder
	describe(&b, &item{inv: inv, because: whyExtended(inv, 0)})
	for _, want := range []string{"collected 2026-12-01", "rematched 2026-12-15", "by fleetrune 0.3.2-dev", "stale collection"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("lacks %s: %s", want, b.String())
		}
	}
}

func TestRefuseRematch(t *testing.T) {
	dir, sites := fleet(t)
	path := filepath.Join(dir, "acme.json")
	advisedReport(t, path, "0.3.1", false)
	want(t, details(t, path, "--url=https://cloud.example.com", "--site="+idA), 0, "as listed in the report")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	write(t, path, `{"rematched":true,"matched_at":"2026-12-16T10:00:00Z","matched_by":"0.3.1-dev",`+string(b[1:]))
	const msg = "this report was rematched locally on 2026-12-16 from a collection made on 2026-12-15; upload the original scan instead (Cloud does not yet store rematched reports)"
	want(t, exec(t, path, "--url=https://cloud.example.com", "--site="+idA), exitNotSent, msg)
	want(t, exec(t, path, "--print-body", "--remove-label"), exitNotSent, msg)
	want(t, exec(t, dir, "--url=https://cloud.example.com", "--sites="+sites), exitNotSent, msg, "2 reports ready")
	items, err := prepare(request{path: path, site: idA})
	if err != nil || len(items) != 1 || items[0].problem != msg {
		t.Errorf("send check: %+v %v", items, err)
	}
}

func TestRefuseInconsistentScan(t *testing.T) {
	f := filepath.Join(t.TempDir(), "shop.json")
	advisedReport(t, f, "0.2.0", false)
	want(t, exec(t, f, "--print-body"), exitNotSent, "scanner_version", "inconsistent with format 1.2")
	advisedReport(t, f, "0.3.1-dev", false)
	b, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	write(t, f, strings.Replace(string(b), "2026-12-15T00:00:00Z", "2026-12-17T00:00:00Z", 1))
	want(t, exec(t, f, "--print-body"), exitNotSent, "advisories.fetched_at", "24 hours")
}

func TestReleasePreview(t *testing.T) {
	inv := &model.Inventory{SchemaVersion: model.SchemaVersionAdvice, ReleaseData: &model.ReleaseMeta{File: "updates.json"}}
	var b strings.Builder
	describe(&b, &item{inv: inv, because: whyExtended(inv, 0)})
	if !strings.Contains(b.String(), "core branch") || !strings.Contains(b.String(), "source reasons") || !strings.Contains(b.String(), "directory counts") || !strings.Contains(b.String(), "updates.json") || !strings.Contains(b.String(), "--releases") {
		t.Fatal(b.String())
	}
}

// An original scan with release data goes through. Its rematch keeps the
// release data and is still refused.
func TestReleasesAndRematch(t *testing.T) {
	dir, sites := fleet(t)
	path := filepath.Join(dir, "acme.json")
	advisedReport(t, path, "0.3.1", false)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := report.Decode(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	f, err := releases.Load("../../testdata/advisories/sample-releases.json", nil, time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	f.Apply(inv, model.ReleaseHints{}, 0)
	if b, err = report.MarshalJSON(inv); err != nil {
		t.Fatal(err)
	}
	write(t, path, string(b))
	want(t, details(t, path, "--url=https://cloud.example.com", "--site="+idA), 0, "as listed in the report", "release comparisons", "sample-releases.json")
	want(t, exec(t, path, "--print-body"), 0, `"release_data"`, `"update_available"`)
	write(t, path, `{"rematched":true,"matched_at":"2026-12-16T10:00:00Z","matched_by":"0.3.1-dev",`+string(b[1:]))
	const msg = "this report was rematched locally on 2026-12-16 from a collection made on 2026-12-15; upload the original scan instead (Cloud does not yet store rematched reports)"
	want(t, exec(t, path, "--print-body"), exitNotSent, msg)
	want(t, exec(t, dir, "--url=https://cloud.example.com", "--sites="+sites), exitNotSent, msg)
}

// Three entries share a folder without a unique main file. The themes
// cover a missing version and a malformed one.
func releaseReport(t *testing.T, path string, maxAge time.Duration) *model.Inventory {
	t.Helper()
	inventory(t, path, "Shop", 0)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := report.Decode(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	inv.ScannerVersion = "0.3.1"
	for i, v := range []string{"2", "2.1", "3"} {
		inv.Plugins = append(inv.Plugins, model.Plugin{Slug: "agency-tools", EntryID: fmt.Sprintf("agency-tools/tool%d.php", i),
			Kind: model.PluginStandard, Version: model.Str(v), OriginHint: model.OriginUnknown})
	}
	inv.Themes = []model.Theme{{Slug: "agency-base", Version: model.Str("4")}, {Slug: "broken"}, {Slug: "unknown"}}
	now, _ := report.ParseTime(inv.CollectedAt)
	f, err := releases.Load("../../testdata/advisories/sample-releases.json", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	f.Core.Branches["6.7"] = "6.7.13"
	f.Themes["broken"], f.Themes["unknown"] = f.Themes["agency-base"], f.Themes["agency-base"]
	f.Apply(inv, model.ReleaseHints{InvalidThemes: map[string]bool{"broken": true}}, maxAge)
	return inv
}

func TestUploadReleases(t *testing.T) {
	for _, tc := range []struct {
		limit time.Duration
		mark  string
	}{{24 * time.Hour, ""}, {time.Hour, " (stale)"}} {
		t.Run(tc.limit.String(), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "shop.json")
			inv := releaseReport(t, path, tc.limit)
			b, err := report.MarshalJSON(inv)
			if err != nil {
				t.Fatal(err)
			}
			write(t, path, string(b))
			for _, field := range []string{"update_available", "not_listed", "up_to_date", "newer_than_listed", "not_checked_source",
				"version_unknown", "not_comparable", model.ReleaseMainUnknown, model.ReleaseCustom, "6.7.13", "6.8", "8.1"} {
				if !strings.Contains(string(b), field) {
					t.Fatalf("fixture lacks %s", field)
				}
			}
			args := []string{path, "--url=https://cloud.example.com", "--site=" + idA}
			want(t, details(t, args...), 0, "  updates: 3 available (core 1, plugins 1, themes 1); release data from 2026-12-15 (9 hours old)"+tc.mark+"\n")
			printed := exec(t, append(args, "--print-body")...)
			want(t, printed, 0)
			if printed.stdout != string(b) {
				t.Error("upload changed the release report")
			}
			body := exec(t, path, "--print-body", "--remove-label", "--remove-reasons")
			want(t, body, 0)
			if body.stdout != strings.Replace(string(b), `"Shop"`, "null", 1) {
				t.Error("removing the label changed other fields")
			}
		})
	}
}

func TestUploadOptionalLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shop.json")
	checkedReport(t, path, "", false)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, reason := range []string{"not_enabled", "optional_not_found"} {
		raw := strings.Replace(string(b), "not_enabled", reason, 1)
		write(t, path, raw)
		for _, flags := range [][]string{nil, {"--remove-composer"}} {
			args := append([]string{path, "--url=https://cloud.example.com", "--site=" + idA}, flags...)
			o := details(t, args...)
			want(t, o, 0)
			if reason == "optional_not_found" {
				want(t, o, 0, "  composer: no composer.lock (optional)\n", "because it was scanned with --include-composer=if-present\n")
			} else if strings.Contains(o.stdout, "composer:") || strings.Contains(o.stdout, "updates:") {
				t.Error(o)
			}
			printed := exec(t, append(args, "--print-body")...)
			want(t, printed, 0)
			if printed.stdout != raw {
				t.Errorf("%s %v: changed the report", reason, flags)
			}
		}
	}
}

// Exercise the shared decoder used by validate and the upload path with
// controls from scripts/schema-check.sh and cross-field checks.
func TestUploadValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shop.json")
	for name, change := range map[string]func(*model.Inventory){
		"original":         nil,
		"old writer":       func(i *model.Inventory) { i.ScannerVersion = "0.3.0" },
		"missing metadata": func(i *model.Inventory) { i.ReleaseData = nil },
		"release path":     func(i *model.Inventory) { i.ReleaseData.File = "../secret" },
		"wrong age":        func(i *model.Inventory) { i.ReleaseData.Age++ },
		"empty directory":  func(i *model.Inventory) { i.ReleaseData.Plugins.Records = 0 },
		"wrong branch":     func(i *model.Inventory) { i.WordPress.Release.BranchLatest = model.Str("6.8") },
		"wrong state":      func(i *model.Inventory) { i.WordPress.Release.State = model.ReleaseCurrent },
		"missing release":  func(i *model.Inventory) { i.Plugins[0].Release = nil },
		"missing reason":   func(i *model.Inventory) { i.Plugins[1].Release.Reason = nil },
		"unknown note":     func(i *model.Inventory) { i.Plugins[2].Release.Note = model.Str("unknown") },
		"optional lock on core": func(i *model.Inventory) {
			i.Checks[0].Status, i.Checks[0].Reason = "skipped", model.Str("optional_not_found")
		},
		"matcher without rematch": func(i *model.Inventory) { i.MatchedBy = "0.3.1" },
	} {
		t.Run(name, func(t *testing.T) {
			inv := releaseReport(t, path, 0)
			if change != nil {
				change(inv)
			}
			b, err := report.MarshalJSON(inv)
			if err != nil {
				t.Fatal(err)
			}
			_, err = report.Decode(bytes.NewReader(b))
			if (err != nil) != (change != nil) {
				t.Fatalf("unexpected validation result: %v", err)
			}
			write(t, path, string(b))
			code := exitOK
			if err != nil {
				code = exitNotSent
			}
			want(t, exec(t, path, "--print-body"), code)
		})
	}
}

func TestCompactPreview(t *testing.T) {
	dir, sites := fleet(t)
	for _, path := range []string{dir, filepath.Join(dir, "acme.json")} {
		args := []string{path, "--sites=" + sites, "--url=https://cloud.example.com"}
		o := exec(t, args...)
		want(t, o, 0, "--details", idA, "label: Acme", "not checked for vulnerabilities")
		rows, _, _ := strings.Cut(o.stdout, "Every report")
		_, rows, _ = strings.Cut(rows, "Address:")
		n := 1
		if path == dir {
			n = 3
		}
		if lines := strings.Count(strings.TrimSpace(rows), "\n"); lines > 2*n+1 {
			t.Errorf("long preview: %s", rows)
		}
		want(t, exec(t, append(args, "--details")...), 0, "example-booking", "WordPress 6.7.1", "2026-12-15 09:00 UTC", "bytes", "replace --details with --send")
	}
	for _, flag := range []string{"--send", "--sites-template", "--print-body"} {
		want(t, exec(t, dir, "--details", flag), 2, "--details")
	}
}

func TestCompactPreviewDecisions(t *testing.T) {
	f := filepath.Join(t.TempDir(), "shop.json")
	packageReport(t, f, nil)
	args := []string{f, "--site=" + idA}
	want(t, exec(t, args...), 1, "WOULD NOT BE SENT", "--include-composer", "--include-reasons")
	want(t, exec(t, append(args, "--include-composer", "--include-reasons")...), 0, "3 Composer packages", "reasons included", "--details")
	removed := exec(t, append(args, "--remove-label", "--remove-composer", "--remove-reasons")...)
	want(t, removed, 0, "label: removed", "Composer removed", "reasons removed")
	if strings.Contains(removed.stdout, "Blocked at") {
		t.Error(removed)
	}
}

// Format 1.3 is sent as the scan wrote it, with the client ID and the
// activation states. The client ID is offered for removal like the label.
func TestUploadActivation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shop.json")
	inv := releaseReport(t, path, time.Hour)
	inv.SchemaVersion, inv.Client = "1.3", "private-team"
	inv.Plugins[0].Active, inv.Themes[0].Active = new(false), new(true)
	data, err := report.MarshalJSON(inv)
	if err != nil {
		t.Fatal(err)
	}
	write(t, path, string(data))
	want(t, details(t, path, "--site="+idA), 0, "  client ID: private-team (sent with the report)\n", "activation: 1 active, 1 inactive, 6 unknown (plugin and theme entries, sent)\n",
		"report format 1.3, because it was scanned with --client and --wp-cli\n", "Client IDs are sent.", "--remove-client leaves them out.")
	want(t, exec(t, path, "--site="+idA), 0, "label: Shop (sent with the report) · client ID: private-team (sent with the report)\n", "Client IDs are sent.")
	body := exec(t, path, "--print-body", "--remove-label")
	want(t, body, 0, `"schema_version": "1.3"`, `"client": "private-team"`, `"active": false`, `"active": true`)
	if body.stdout != strings.Replace(string(data), `"label": "Shop"`, `"label": null`, 1) {
		t.Errorf("more than the label changed: %s", body)
	}
	removed := exec(t, path, "--print-body", "--remove-client")
	want(t, removed, 0, `"schema_version": "1.3"`, `"label": "Shop"`, `"active": false`, `"active": true`)
	if strings.Contains(removed.stdout, "private-team") || strings.Contains(removed.stdout, `"client"`) {
		t.Fatal(removed)
	}
	o := details(t, path, "--site="+idA, "--remove-client")
	want(t, o, 0, "  client ID: removed, not sent\n", "report format 1.3, because it was scanned with --client and --wp-cli\n")
	want(t, exec(t, path, "--site="+idA, "--remove-client"), 0, " · client ID: removed, not sent\n")
	if strings.Contains(o.stdout, "Client IDs are sent") {
		t.Error(o)
	}
	// Without a client ID there is nothing to say about one.
	inventory(t, path, "Shop", 0)
	if o := details(t, path, "--site="+idA, "--remove-client"); strings.Contains(o.stdout, "client ID") || o.code != 0 {
		t.Error(o)
	}
}

func TestUploadInventory14(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shop.json")
	inv := releaseReport(t, path, time.Hour)
	inv.Extend14()
	inv.Client = "private-team"
	inv.Plugins[0].Active, inv.Themes[0].Active = new(false), new(true)
	inv.WPCLI = &model.WPCLIMeta{File: "private-list.json", ExportedAt: inv.CollectedAt, Unmatched: 2, Warning: model.Str(model.WPCLIDropPHP), Stale: true}
	inv.Advisories = &model.AdvisoryMeta{Source: "wordfence", FetchedAt: inv.CollectedAt, Records: 9, Attribution: "x", Undetermined: []model.ComponentRef{}}
	inv.Checks[4] = model.Check{ID: "advisories", Status: "ok", Skipped: []model.SkippedCount{}}
	inv.Findings = []model.Finding{}
	inv.PluginCoverage = &model.PluginCoverage{Plugins: []string{"agency-tools"}, Themes: []string{}}
	inv.PluginCoverage.NotListed = inv.MissingFromDirectory()
	data, err := report.MarshalJSON(inv)
	if err != nil {
		t.Fatal(err)
	}
	write(t, path, string(data))
	want(t, details(t, path, "--site="+idA), 0, "  client ID: private-team (sent with the report)\n",
		"  WP-CLI list: file name private-list.json, exported 2026-12-15 09:00 UTC, 2 names with no match, warning drop_php (stale)\n",
		"  plugin coverage: 1 plugin and 0 themes without an advisory record, by slug, 0 of them not in the public directories\n",
		"report format 1.4, because it was scanned with --client, --wp-cli and --plugin-coverage\n")
	body := exec(t, path, "--print-body", "--remove-label", "--remove-client")
	want(t, body, 0, `"schema_version": "1.4"`, `"active": false`, `"release_data"`, `"wp_cli"`, `"private-list.json"`, `"plugin_coverage"`, `"agency-tools"`)
	if strings.Contains(body.stdout, "private-team") {
		t.Error(body)
	}
}

// branchReport is packageReport in format 1.4, with a second WordPress
// dataset whose report is part of a finding, and a Composer branch checked by
// hand until a day.
func branchReport(t *testing.T, path string) {
	t.Helper()
	packageReport(t, path, func(inv *model.Inventory) {
		s := model.Str
		inv.ScannerVersion = "0.6.0"
		inv.Extend14()
		inv.AdditionalAdvisories = []model.AdvisoryMeta{{Source: "local", FetchedAt: "2026-12-14T00:00:00Z", Records: 1, Attribution: "Local notices.", Undetermined: []model.ComponentRef{}}}
		inv.Findings[2].AlsoReported = []model.OtherReport{{ComponentType: "plugin", Slug: "akismet", InstalledVersion: "5.3", AdvisoryID: "LOCAL-1", Severity: "medium", Source: "local"}}
		inv.Composer = append(inv.Composer, model.ComposerPackage{Name: "example/branch-lib", Version: "dev-main", Group: model.ComposerDevelopment})
		inv.ComposerAdvisories.Undetermined = []model.ComponentRef{{ComponentType: "composer", Slug: "example/branch-lib", InstalledVersion: s("dev-main"), ComposerGroup: s("development"),
			CheckedByHand: true, Until: "2027-01-01",
			Details: []model.UncheckedAdvisory{{AdvisoryID: "GHSA-branch", Severity: "high", Affected: []model.AffectedRange{}, AffectedVersions: []string{"1.0"}, FixedVersions: []string{}}}}}
	})
}

// The preview names each further WordPress dataset and the branches checked
// by hand. Both are sent; the branches go with --remove-composer.
func TestPreviewOfFormat14Datasets(t *testing.T) {
	f := filepath.Join(t.TempDir(), "acme.json")
	branchReport(t, f)
	args := []string{f, "--site=" + idA, "--include-reasons"}
	const why = "  report format 1.4, because it was scanned with several WordPress datasets and a Composer branch checked by hand\n"
	const local = "  further WordPress dataset: local (fetched 2026-12-14, 1 record), sent with its dates, record count, notice and components to check by hand\n"
	const reports = "  reports of the same vulnerability from another WordPress dataset in 1 finding record: included\n"
	want(t, details(t, append(args, "--include-composer")...), 0, "from the advisory sources wordfence, local and osv-packagist", local, reports,
		"  1 Composer branch checked by hand: included: example/branch-lib dev-main (until 2027-01-01)\n", why)
	o := details(t, append(args, "--remove-composer")...)
	want(t, o, 0, "from the advisory sources wordfence and local", local, reports,
		"  1 Composer branch checked by hand: removed: example/branch-lib dev-main (until 2027-01-01)\n", why)
	body := exec(t, append(args, "--include-composer", "--print-body")...)
	want(t, body, 0, `"schema_version": "1.4"`, `"additional_advisories"`, `"LOCAL-1"`, `"checked_by_hand": true`, `"until": "2027-01-01"`)
	body = exec(t, append(args, "--remove-composer", "--print-body")...)
	want(t, body, 0, `"schema_version": "1.4"`, `"additional_advisories"`, `"LOCAL-1"`)
	for _, gone := range []string{"checked_by_hand", "branch-lib", "GHSA-branch"} {
		if strings.Contains(body.stdout, gone) {
			t.Errorf("sent %s", gone)
		}
	}
}

// An older Cloud refuses a format that it does not read. The report is not
// sent again in an older format, and the message says so plainly.
func TestServiceRefusesFormat14(t *testing.T) {
	for _, c := range []struct {
		version, errors string
		says            bool
	}{
		{"1.4", `"schema_version":["This report format is newer than FleetRune Cloud accepts. Nothing was stored."]`, true},
		{"1.3", `"schema_version":["This report format is newer than FleetRune Cloud accepts. Nothing was stored."]`, true},
		{"1.4", `"plugins[0].version":["Invalid version."]`, false},
	} {
		s := newService(t)
		f := filepath.Join(t.TempDir(), "acme.json")
		args := []string{f, "--url=" + s.URL, "--site=" + idA, "--send", "--include-reasons", "--include-composer"}
		if c.version == "1.4" {
			branchReport(t, f)
		} else {
			packageReport(t, f, func(inv *model.Inventory) {
				inv.ScannerVersion = "0.5.0"
				inv.Extend13()
				inv.Client = "north"
			})
		}
		s.answer = func(_ string, _ int, w http.ResponseWriter, _ *http.Request) bool {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(422)
			io.WriteString(w, `{"message":"Invalid.","errors":{`+c.errors+`}}`)
			return true
		}
		o := exec(t, args...)
		const plain = "This FleetRune Cloud does not read report format %s yet, so it stored nothing. Contact FleetRune support to have it updated, and send the report again then."
		want(t, o, 1, "acme.json: not sent: the service refused the report as invalid (HTTP 422)")
		if got := strings.Contains(o.stderr, fmt.Sprintf(plain, c.version)); got != c.says {
			t.Errorf("%s %s: %s", c.version, c.errors, o)
		}
		if c.says && !strings.Contains(o.stderr, "This report has format "+c.version+", because it was scanned with ") {
			t.Error(o)
		}
		if strings.Contains(o.stderr, "A scan with none of") {
			t.Errorf("suggests another format: %s", o)
		}
		if len(s.got[idA]) != 1 || !strings.Contains(s.got[idA][0], `"schema_version": "`+c.version+`"`) {
			t.Errorf("sent %d times, or in another format", len(s.got[idA]))
		}
	}
}
