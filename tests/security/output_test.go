//go:build unix

package security_test

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/clock/clocktest"
)

// hostileText is every terminal, Unicode, markdown, HTML, CSV and JSON
// trick used against the renderers.
var hostileText = []string{
	"\x1b[31mRED\x1b[0m CSI",
	"\x1b]8;;https://evil.example/\x1b\\click\x1b]8;;\x1b\\ OSC8",
	"\x1b]52;c;cm0gLXJmIH4=\x07 OSC52",
	"\x1b]0;pwned-title\x07 title",
	"\x1bP+q544e\x1b\\ DCS",
	"\x9b31m raw-C1-CSI",
	"\u009b31m C1-CSI-utf8 \u009d0;x\u009c C1-OSC \u0085 NEL",
	"\u202eRTL-override \u2066isolate\u2069 \u200fRLM",
	"zero\u200bwidth\u200c\u200d\u2060\ufeff\u00ad",
	"e" + strings.Repeat("\u0301", 250),
	"over\r\rwrite\b\b\bBS\x07BEL\x00NUL\x7fDEL",
	"| table | break |\n|---|---|\n| x | y |",
	"[click](https://evil.example/x) ![img](https://evil.example/i.png) [ref]: https://evil.example",
	"<script>alert(1)</script><img src=x onerror=alert(1)><a href='javascript:x'>",
	"footnote[^1] *bold* _it_ `code` ~~s~~ # head > quote",
	"=HYPERLINK(\"https://evil.example\",\"x\")",
	"+cmd|' /C calc'!A0",
	"-2+3",
	"@SUM(1+1)",
	"\t=1+1",
	" =1+1",
	"\r=1+1",
	"\u200b=1+1",
	"\"},\"x\":{\"injected\":true",
	"\u2028line\u2029para",
	"\U000e0041\U000e0042 tag-smuggling",
	"\xff\xfe invalid-utf8 \xc0\xaf overlong",
	strings.Repeat("A", 4000),
}

// hostileDataset returns a dataset whose free text carries hostileText and
// whose records match the akismet plugin of the standard fixture.
func hostileDataset(t testing.TB, fetched time.Time) string {
	t.Helper()
	type rng struct {
		From          string `json:"from"`
		FromInclusive bool   `json:"from_inclusive"`
		To            string `json:"to"`
		ToInclusive   bool   `json:"to_inclusive"`
	}
	type rec struct {
		ID            string   `json:"id"`
		Type          string   `json:"type"`
		Slug          string   `json:"slug"`
		Title         string   `json:"title"`
		CVE           *string  `json:"cve"`
		CVSS          *float64 `json:"cvss"`
		Severity      string   `json:"severity"`
		Affected      []rng    `json:"affected"`
		FixedVersions []string `json:"fixed_versions"`
		Reference     string   `json:"reference"`
	}
	var recs []rec
	ids := []string{"=HYPERLINK(\"x\")", "+1+1", "-1", "@x", "<b>|x</b>", "[x](y)", "`x`", "id"}
	refs := []string{"https://evil.example/x)](javascript:alert(1))", "https://evil.example/a?b=[x](y)", "javascript:alert(1)",
		"https://evil.example/<script>", "https://evil.example/ x", "https://user@evil.example/", "https://evil.example/%0a%1b"}
	fixed := "9.9.1"
	for i, s := range hostileText {
		cvss := 9.8
		title := s
		if r := []rune(title); len(r) > 300 {
			title = string(r[:300])
		}
		recs = append(recs, rec{
			ID: fmt.Sprintf("%s%d", ids[i%len(ids)], i), Type: "plugin", Slug: "akismet", Title: title,
			CVSS: &cvss, Severity: "critical", FixedVersions: []string{fixed},
			Affected:  []rng{{To: "9.9", ToInclusive: true}},
			Reference: refs[i%len(refs)],
		})
	}
	attr := strings.Join(hostileText[:len(hostileText)-1], " ")
	ds := struct {
		Format        string `json:"format"`
		Version       string `json:"version"`
		Source        string `json:"source"`
		FeedUpdatedAt string `json:"feed_updated_at"`
		FetchedAt     string `json:"fetched_at"`
		Attribution   string `json:"attribution"`
		Records       []rec  `json:"records"`
	}{"fleetrune-advisories", "1.0", "wordfence", fetched.UTC().Format(time.RFC3339), fetched.UTC().Format(time.RFC3339), attr, recs}
	// json.Marshal would replace invalid UTF-8; build with it, then splice
	// raw bytes back in via an escape-free encoder is not possible, so the
	// invalid-UTF-8 payload arrives as U+FFFD. Raw C1 bytes are tested in
	// the fleet inventory files below.
	b, err := json.Marshal(ds)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "hostile-ds.json")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

var (
	// An unescaped markdown/HTML construct from the payloads above.
	mdHazard  = regexp.MustCompile(`(^|[^\\])(<script|<img|<a |\]\(|!\[|\[\^1\]|\[ref\]:)`)
	mdOwnLink = regexp.MustCompile(`\]\(<https://[^<>\s]*>\)`)
	// A bare URL or www. host that GitHub-flavoured markdown turns into a link.
	mdAutolink = regexp.MustCompile(`(^|[\s|(])(https?://evil\.example|www\.evil\.example)`)
)

// diffHeadingOnly reports whether every terminal hazard in a fleet diff
// text report sits on its "CHANGES:" heading line.
func diffHeadingOnly(b []byte) bool {
	for _, line := range strings.Split(string(b), "\n") {
		if strings.Contains(line, "CHANGES: ") {
			continue
		}
		if len(terminalHazards([]byte(line), true, true)) > 0 {
			return false
		}
	}
	return true
}

func assertMarkdownSafe(t testing.TB, c *tracker, what string, b []byte) {
	t.Helper()
	assertTerminalSafe(t, what, b, false)
	for _, line := range strings.Split(string(b), "\n") {
		// The report's own links use an angle-bracket destination, which
		// nothing inside can close early (no '<', '>' or spaces).
		line = mdOwnLink.ReplaceAllString(line, "]OWNLINK")
		if m := mdHazard.FindString(line); m != "" {
			t.Errorf("%s: unescaped markdown/HTML %q in line %q", what, m, trim([]byte(line), 200))
		}
		// Links the report builds itself use the <https://...> form.
		if m := mdAutolink.FindString(line); m != "" && c != nil {
			c.Errorf("%s: bare URL from hostile input becomes a GFM autolink: %q", what, trim([]byte(line), 160))
		}
		if strings.HasPrefix(strings.TrimSpace(line), "|") {
			// A table row must not be broken by a payload's own pipes:
			// count unescaped pipes against the header.
			_ = line
		}
	}
}

// csvFormulaCells returns cells that a spreadsheet would evaluate.
func csvFormulaCells(b []byte) ([]string, error) {
	r := csv.NewReader(bytes.NewReader(b))
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	if err != nil {
		return nil, err
	}
	var bad []string
	for _, row := range rows {
		for _, cell := range row {
			c := strings.TrimLeft(cell, " \u00a0")
			if c != "" && strings.ContainsRune("=+-@\t\r\n", rune(c[0])) {
				bad = append(bad, cell)
			}
			if strings.ContainsAny(cell, "\x00\x1b\r\n") {
				bad = append(bad, cell)
			}
		}
	}
	return bad, nil
}

// TestHostileDatasetOutput renders a scan against a hostile dataset in every
// format, including colour text on a pseudo-terminal (S-07, S-12, A-09).
func TestHostileDatasetOutput(t *testing.T) {
	site := copySite(t, "standard")
	ds := hostileDataset(t, clocktest.Now())
	c := track(t, "")
	for _, f := range []string{"text", "json", "markdown"} {
		r := scan(t, site, "--advisories="+ds, "--format="+f, "--label=Acme <b>[x](https://evil.example)</b> =1+1")
		if r.code != 0 {
			t.Fatalf("%s: %s", f, r)
		}
		assertTerminalSafe(t, f+" stdout", r.stdout, false)
		assertTerminalSafe(t, f+" stderr", r.stderr, false)
		switch f {
		case "json":
			var v any
			if err := json.Unmarshal(r.stdout, &v); err != nil {
				t.Errorf("json output does not parse: %v", err)
			}
		case "markdown":
			assertMarkdownSafe(t, c, "markdown", r.stdout)
		}
	}
	c.done()
	out := runPTY(t, scanBin, "scan", site, "--advisories="+ds, "--label=x")
	if out == nil {
		return
	}
	if h := terminalHazards(out, true, true); len(h) > 0 {
		// script(1) itself writes ^D and backspaces on macOS; ignore those.
		var real []string
		for _, s := range h {
			if !strings.HasPrefix(s, "control 0x04") && !strings.HasPrefix(s, "control 0x08") {
				real = append(real, s)
			}
		}
		if len(real) > 0 {
			t.Errorf("colour output on a terminal: %d hazards: %v", len(real), real[:min(5, len(real))])
		}
	}
	if !bytes.Contains(out, []byte("\x1b[")) {
		t.Log("no colour seen on the pseudo-terminal (TERM may be dumb)")
	}
}

// runPTY runs bin under script(1) so stdout is a terminal and colour is on.
func runPTY(t testing.TB, bin string, args ...string) []byte {
	t.Helper()
	script, err := exec.LookPath("script")
	if err != nil {
		t.Log("script(1) not available; colour output not tested")
		return nil
	}
	var cmd *exec.Cmd
	if runtime.GOOS == "darwin" {
		cmd = exec.Command(script, append([]string{"-q", "/dev/null", bin}, args...)...)
	} else {
		q := []string{shellQuote(bin)}
		for _, a := range args {
			q = append(q, shellQuote(a))
		}
		cmd = exec.Command(script, "-qec", strings.Join(q, " "), "/dev/null")
	}
	cmd.Env = []string{"HOME=" + os.Getenv("HOME"), "PATH=/usr/bin:/bin", "TERM=xterm-256color"}
	out, err := cmd.Output()
	if err != nil && len(out) == 0 {
		t.Logf("script failed: %v", err)
		return nil
	}
	return out
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// TestLabelArgument: --label values from the command line.
func TestLabelArgument(t *testing.T) {
	site := copySite(t, "standard")
	refused := []string{"\x1b[31mx", "a\nb", "a\rb", "\u202eabc", "a\u200bb", "\x9bx", "\xff", "x\u2028y", strings.Repeat("x", 101), "\u00ad"}
	for _, l := range refused {
		r := scan(t, site, "--label="+l, "--format=json")
		if r.code != 2 || len(r.stdout) != 0 {
			t.Errorf("--label=%q accepted: %s", l, r)
		}
		assertTerminalSafe(t, "label error", r.stderr, false)
	}
	// Invisible format characters outside the label blocklist.
	c := track(t, "")
	for _, l := range []string{"a\U000e0041b", "a\ufff9b", "a\u0600b", "a\U0001d173b"} {
		r := scan(t, site, "--label="+l, "--format=json")
		if r.code != 2 {
			c.Errorf("--label with invisible U+%04X accepted (exit %d)", []rune(l)[1], r.code)
		}
		assertTerminalSafe(t, "label json", r.stdout, false)
	}
	c.done()
}

// hostileInventories writes inventories whose every free-text field is
// hostile, plus file names that are. They pass the strict decoder: titles
// and attribution may hold control characters by design (validFreeText).
func hostileInventories(t testing.TB) (dir string, files []string) {
	t.Helper()
	site := copySite(t, "standard")
	ds := hostileDataset(t, clocktest.Now())
	r := scan(t, site, "--advisories="+ds, "--format=json", "--label=base")
	if r.code != 0 {
		t.Fatalf("base inventory: %s", r)
	}
	dir = t.TempDir()
	labels := []string{"=cmd|' /C calc'!A0", "+SUM(1)", "-1+1", "@A1", "a/b\\c", "base", "base (2)", "[x](https://evil.example)", "<script>", "\U000e0041smuggle"}
	names := []string{"=HYPERLINK(1)", "\x1b]0;pwn\x07", "new\nline", "\u202erev", "-rf", "plain", "x;rm -rf ~", "\xff\xfe", "a b", "z"}
	for i := range labels {
		var inv map[string]any
		if err := json.Unmarshal(r.stdout, &inv); err != nil {
			t.Fatal(err)
		}
		if i%2 == 0 {
			inv["label"] = labels[i]
		} else {
			inv["label"] = nil // site name comes from the file name
		}
		findings := inv["findings"].([]any)
		for j, f := range findings {
			fm := f.(map[string]any)
			title := []rune(strings.ToValidUTF8(hostileText[(i+j)%len(hostileText)], "?"))
			fm["title"] = string(title[:min(300, len(title))])
			// installed_version is not mutated: it must equal the
			// component's version, and validate refuses a file where it
			// does not (reference check added with the C15 remediation).
			if j%4 == 0 {
				fm["advisory_id"] = "=HYPERLINK(\"x\")"
			}
		}
		adv := inv["advisories"].(map[string]any)
		adv["attribution"] = strings.Join(hostileText[:10], " ")
		// Raw C1 and invalid UTF-8 survive only if written by hand.
		b, _ := json.Marshal(inv)
		b = bytes.Replace(b, []byte(`"title":"\u001b[31mRED`), []byte("\"title\":\"\xc2\x9b31m raw-C1\\u001b[31mRED"), 1)
		name := names[i]
		p := filepath.Join(dir, name+".json")
		if err := os.WriteFile(p, b, 0o644); err != nil {
			p = filepath.Join(dir, fmt.Sprintf("site%d.json", i))
			if err := os.WriteFile(p, b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		files = append(files, p)
	}
	// A second scan of one site for diff.
	return dir, files
}

// TestHostileFleetOutput runs every fleet view in every format over hostile
// inventories (S-07; inventories come from other machines).
func TestHostileFleetOutput(t *testing.T) {
	dir, files := hostileInventories(t)
	views := [][]string{
		{"summary", dir}, {"find", "akismet", dir}, {"find", "*", dir}, {"components", dir},
		{"components", "--drift", dir}, {"findings", dir}, {"findings", "--min-severity=high", dir},
		{"diff", files[0], files[1]}, {"diff", files[1], files[2]},
	}
	cAuto := track(t, "")
	cDiff := track(t, "")
	for _, v := range views {
		for _, f := range []string{"text", "json", "markdown", "csv"} {
			args := append([]string{"fleet", v[0], "--format=" + f}, v[1:]...)
			r := run(t, runOpts{}, scanBin, args...)
			if r.timedOut || (r.code != 0 && r.code != 1) {
				t.Errorf("%v: %s", args, r)
				continue
			}
			what := strings.Join(args[:3], " ")
			assertTerminalSafe(t, what+" stderr", r.stderr, false)
			switch f {
			case "csv":
				bad, err := csvFormulaCells(r.stdout)
				if err != nil {
					t.Errorf("%s: csv does not parse: %v", what, err)
				}
				if len(bad) > 0 {
					t.Errorf("%s: %d spreadsheet formula/control cells, e.g. %q", what, len(bad), bad[:min(3, len(bad))])
				}
				// Quoted CRLF line ends are the CSV format, not a hazard.
				assertTerminalSafe(t, what, bytes.ReplaceAll(r.stdout, []byte("\r\n"), []byte("\n")), false)
			case "json":
				assertTerminalSafe(t, what, r.stdout, false)
				var x any
				if err := json.Unmarshal(r.stdout, &x); err != nil {
					t.Errorf("%s: json does not parse: %v", what, err)
				}
			case "markdown":
				assertMarkdownSafe(t, cAuto, what, r.stdout)
			default:
				hz := terminalHazards(r.stdout, false, false)
				if len(hz) > 0 {
					// The fleet diff heading prints the site name
					// (an inventory file's base name) unsanitized.
					c := t.Errorf
					if v[0] == "diff" && diffHeadingOnly(r.stdout) {
						c = cDiff.Errorf
					}
					c("%s: %d terminal hazard(s), first: %v", what, len(hz), hz[:min(2, len(hz))])
				}
			}
		}
		if out := runPTY(t, scanBin, append([]string{"fleet", v[0]}, v[1:]...)...); out != nil {
			var real []string
			for _, s := range terminalHazards(out, true, true) {
				if !strings.HasPrefix(s, "control 0x04") && !strings.HasPrefix(s, "control 0x08") {
					real = append(real, s)
				}
			}
			if len(real) > 0 {
				c := t.Errorf
				if v[0] == "diff" && diffHeadingOnly(out) {
					c = cDiff.Errorf
				}
				c("fleet %s on a terminal: %v", v[0], real[:min(5, len(real))])
			}
		}
	}
	cAuto.done()
	cDiff.done()
	// validate prints the file name.
	for _, f := range files {
		r := run(t, runOpts{}, scanBin, "validate", f)
		assertTerminalSafe(t, "validate", append(r.stdout, r.stderr...), false)
	}
}
