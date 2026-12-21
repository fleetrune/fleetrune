//go:build unix

package security_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/clock/clocktest"
	"github.com/fleetrune/fleetrune/internal/policy"
)

const accHeader = `{"format":"fleetrune-accepted","version":"1.0","accepted":[`

// accExpires is always ahead of the binary's clock and within the limit.
func accExpires() string { return clocktest.Now().AddDate(0, 1, 0).Format(time.DateOnly) }

func accEntry(t testing.TB, id, typ, slug, reason, expires string) string {
	t.Helper()
	b, err := json.Marshal(map[string]string{"advisory_id": id, "component_type": typ, "slug": slug, "reason": reason, "expires": expires})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestAcceptedPath: the accepted file follows the rules of the dataset: a
// regular file outside the site, also after symbolic links and by another
// spelling. A site must never accept its own findings.
func TestAcceptedPath(t *testing.T) {
	tmp := t.TempDir()
	site := filepath.Join(tmp, "site")
	copyTree(t, filepath.Join(sitesDir, "standard"), site)
	doc := accHeader + accEntry(t, "00000000-0000-4000-8000-000000000010", "plugin", "agency-tools", "ok", accExpires()) + "]}"
	good := filepath.Join(tmp, "accepted.json")
	writeFile(t, good, doc)
	inside := filepath.Join(site, "wp-content", "accepted.json")
	writeFile(t, inside, doc)
	mustMkfifo(t, filepath.Join(tmp, "fifo.json"))
	symlink := func(name, target string) string {
		p := filepath.Join(tmp, name)
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// A link inside the site to the file outside is judged by the file.
	if err := os.Symlink(good, filepath.Join(site, "link-out.json")); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		path string
		ok   bool
	}{
		{good, true},
		{symlink("current.json", "accepted.json"), true},
		{filepath.Join(site, "link-out.json"), true},
		{inside, false},
		{"site/wp-content/accepted.json", false},
		{filepath.Join(site, "wp-includes", "..", "wp-content", "accepted.json"), false},
		{symlink("into-root.json", inside), false},
		{symlink("into-root-chain.json", "into-root.json"), false},
		{filepath.Join(symlink("sitelink", site), "wp-content", "accepted.json"), false},
		{filepath.Join(site, "wp-content", "missing.json"), false},
		{symlink("dangling.json", "nope.json"), false},
		{symlink("loop-a.json", "loop-b.json"), false},
		{symlink("loop-b.json", "loop-a.json"), false},
		{filepath.Join(tmp, "fifo.json"), false},
		{symlink("fifo-link.json", "fifo.json"), false},
		{"/dev/zero", false}, {"/dev/stdin", false}, {"/dev/null", false},
		{tmp, false}, {filepath.Join(tmp, "missing.json"), false},
	}
	if caseInsensitive(site) {
		cases = append(cases, struct {
			path string
			ok   bool
		}{filepath.Join(tmp, "SITE", "wp-content", "accepted.json"), false})
	}
	for _, c := range cases {
		for _, command := range []string{"scan", "scan-all"} {
			// stdin is a pipe that never closes: a read would hang.
			pr, pw, _ := os.Pipe()
			out := filepath.Join(t.TempDir(), "out")
			args := []string{command, site, "--advisories=" + sampleDS, "--max-advisory-age=3650d", "--accepted=" + c.path}
			if command == "scan-all" {
				args = append(args, "--out="+out)
			}
			r := run(t, runOpts{dir: tmp, stdin: pr}, scanBin, args...)
			pw.Close()
			pr.Close()
			what := command + " --accepted=" + strings.TrimPrefix(c.path, tmp)
			if r.timedOut || (r.code == 2) == c.ok {
				t.Errorf("%s: %s, want it accepted: %v", what, r, c.ok)
			}
			if bytes.Contains(r.stderr, []byte(tmp)) {
				t.Errorf("%s: stderr reveals an absolute path: %s", what, r.stderr)
			}
			if c.ok {
				continue
			}
			if len(r.stdout) != 0 {
				t.Errorf("%s: output in spite of an unusable file", what)
			}
			if _, err := os.Stat(out); err == nil {
				t.Errorf("%s: created the output directory", what)
			}
		}
	}
}

// TestHostileAcceptedFiles: anything but a valid file is exit 2 with nothing
// on stdout, in bounded memory, and its content never reaches a message.
func TestHostileAcceptedFiles(t *testing.T) {
	site := copySite(t, "standard")
	deep := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	rec := accEntry(t, "A", "plugin", "akismet", canary, accExpires())
	swap := func(old, new string) string {
		if !strings.Contains(rec, old) {
			t.Fatalf("no %q in %s", old, rec)
		}
		return accHeader + strings.Replace(rec, old, new, 1) + "]}"
	}
	reason := `"reason":"` + canary + `"`
	cases := map[string]string{
		"empty":                "",
		"garbage":              "\x00\x01\xff\xfe",
		"utf8 bom":             "\xef\xbb\xbf" + accHeader + "]}",
		"truncated":            accHeader + rec,
		"deep nesting":         `{"x":` + deep(100000) + `}`,
		"deep in entries":      accHeader + deep(100000) + "]}",
		"a list":               "[" + rec + "]",
		"two documents":        accHeader + "]}" + accHeader + "]}",
		"dup header key":       `{"format":"fleetrune-accepted","format":"fleetrune-accepted","version":"1.0","accepted":[]}`,
		"dup entry key":        swap(reason, reason+`,"reason":"x"`),
		"dup key, other case":  swap(reason, reason+`,"Reason":"x"`),
		"dup key, escaped":     swap(reason, reason+`,"reason":"x"`),
		"unknown field":        swap(reason, reason+`,"severity":"medium"`),
		"null list":            `{"format":"fleetrune-accepted","version":"1.0","accepted":null}`,
		"another version":      strings.Replace(accHeader, "1.0", "2.0", 1) + "]}",
		"a dataset":            dsHeader + "]}",
		"no reason":            swap(reason+`,`, ""),
		"null reason":          swap(reason, `"reason":null`),
		"empty reason":         swap(reason, `"reason":""`),
		"blank reason":         swap(reason, `"reason":"   "`),
		"long reason":          swap(reason, `"reason":"`+strings.Repeat("a", policy.MaxReasonLen+1)+`"`),
		"esc in reason":        swap(canary, `\u001b[31m`+canary),
		"newline in reason":    swap(canary, `a\n`+canary),
		"bidi in reason":       swap(canary, "\u202e"+canary),
		"zero width in reason": swap(canary, "\u200b"+canary),
		"tag char in reason":   swap(canary, "\U000e0041"+canary),
		"raw C1 in reason":     swap(canary, "\xc2\x9b31m"+canary),
		"invalid utf8":         swap(canary, "\xff"+canary),
		"no expiry":            swap(`"expires":"`+accExpires()+`",`, ""),
		"not a date":           swap(accExpires(), "2026-02-30"),
		"a time":               swap(accExpires(), "2026-12-31T00:00:00Z"),
		"never":                swap(accExpires(), "never"),
		"9999":                 swap(accExpires(), "9999-12-31"),
		"wildcard slug":        swap("akismet", "*"),
		"wildcard id":          swap(`"A"`, `"*"`),
		"path slug":            swap("akismet", "../x"),
		"composer":             swap(`"plugin"`, `"composer"`),
		"twice":                accHeader + rec + "," + rec + "]}",
		"too many entries":     accHeader + strings.TrimSuffix(strings.Repeat("{},", policy.MaxAcceptedEntries+1), ",") + "]}",
		"too large":            accHeader + strings.Repeat(" ", policy.MaxAcceptedBytes) + "]}",
	}
	dir := t.TempDir()
	check := func(name, p string) {
		r := scan(t, site, "--advisories="+sampleDS, "--accepted="+p, "--format=json")
		if r.timedOut || r.code != 2 || len(r.stdout) != 0 {
			t.Errorf("%s: %s stdout=%q", name, r, trim(r.stdout, 100))
		}
		noCanary(t, name, r)
		assertTerminalSafe(t, name, r.stderr, false)
		if r.maxRSS > 200<<20 {
			t.Errorf("%s: peak memory %d MiB", name, r.maxRSS>>20)
		}
	}
	for name, body := range cases {
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".json")
		writeFile(t, p, body)
		check(name, p)
	}
	big := filepath.Join(dir, "sparse.json")
	sparse(t, big, accHeader, 4<<40)
	check("4 TiB", big)
	if !isRoot() {
		p := filepath.Join(dir, "unreadable.json")
		writeFile(t, p, accHeader+"]}")
		if err := os.Chmod(p, 0); err != nil {
			t.Fatal(err)
		}
		check("unreadable", p)
	}
}

// TestHostileReasonOutput: a reason may hold any printable text, so the
// Markdown, HTML, link and formula tricks in it must come out harmless in
// every format of scan and of every fleet view.
func TestHostileReasonOutput(t *testing.T) {
	site := copySite(t, "standard")
	var recs, entries, reasons []string
	for i, s := range hostileText {
		if len(terminalHazards([]byte(s), false, false)) > 0 || strings.ContainsAny(s, "\n\t") || len(s) > policy.MaxReasonLen {
			continue // refused; see TestHostileAcceptedFiles
		}
		id := fmt.Sprintf("R%d", i)
		recs = append(recs, dsRecord(id, "akismet", dsRange("", "9")))
		expires := accExpires()
		if i%2 == 0 {
			expires = "2020-01-01" // expired: printed on another path
		}
		entries = append(entries, accEntry(t, id, "plugin", "akismet", s, expires))
		reasons = append(reasons, s)
	}
	if len(reasons) < 8 {
		t.Fatalf("only %d hostile reasons left; the test would prove little", len(reasons))
	}
	dir := t.TempDir()
	ds, acc := filepath.Join(dir, "ds.json"), filepath.Join(dir, "accepted.json")
	writeFile(t, ds, dsHeader+strings.Join(recs, ",")+"]}")
	writeFile(t, acc, accHeader+strings.Join(entries, ",")+"]}")
	inv := filepath.Join(dir, "inv")

	check := func(format string, args ...string) result {
		t.Helper()
		r := run(t, runOpts{}, scanBin, append(args, "--format="+format)...)
		what := args[0] + " " + args[1] + " " + format
		if r.timedOut || r.code != 0 {
			t.Fatalf("%s: %s", what, r)
		}
		assertTerminalSafe(t, what+" stderr", r.stderr, false)
		switch format {
		case "csv":
			if bad, err := csvFormulaCells(r.stdout); err != nil || len(bad) > 0 {
				t.Errorf("%s: %v, formula cells %q", what, err, bad)
			}
			assertTerminalSafe(t, what, bytes.ReplaceAll(r.stdout, []byte("\r\n"), []byte("\n")), false)
		case "markdown":
			c := track(t, "")
			assertMarkdownSafe(t, c, what, r.stdout)
		default:
			assertTerminalSafe(t, what, r.stdout, false)
		}
		return r
	}
	plain := filepath.Join(inv, "a-plain.json")
	writeFile(t, plain, string(check("json", "scan", site, "--advisories="+ds, "--max-advisory-age=3650d").stdout))
	args := []string{"scan", site, "--advisories=" + ds, "--max-advisory-age=3650d", "--accepted=" + acc}
	for _, f := range []string{"text", "markdown", "json"} {
		r := check(f, args...)
		if f != "json" {
			continue
		}
		marked := filepath.Join(inv, "b-marked.json")
		writeFile(t, marked, string(r.stdout))
		// JSON carries the reasons as they were written.
		var doc struct {
			Findings []struct {
				Accepted, Expired_acceptance *struct{ Reason string }
			}
		}
		if err := json.Unmarshal(r.stdout, &doc); err != nil {
			t.Fatal(err)
		}
		got := map[string]bool{}
		for _, fd := range doc.Findings {
			if fd.Accepted != nil {
				got[fd.Accepted.Reason] = true
			}
			if fd.Expired_acceptance != nil {
				got[fd.Expired_acceptance.Reason] = true
			}
		}
		for _, s := range reasons {
			if !got[s] {
				t.Errorf("json lacks the reason %q", s)
			}
		}
		for _, view := range [][]string{{"fleet", "summary", inv}, {"fleet", "find", "akismet", inv}, {"fleet", "components", inv},
			{"fleet", "findings", inv}, {"fleet", "diff", plain, marked}, {"fleet", "diff", marked, plain}} {
			for _, f := range []string{"text", "markdown", "json", "csv"} {
				check(f, view...)
			}
		}
	}
}
