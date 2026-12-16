package textfmt

import (
	"regexp"
	"strings"
	"testing"
)

// gfmAutolink approximates what GitHub-flavoured markdown links in plain
// text: a scheme URL, a www. host, an email address or an @mention, with
// the characters exactly as they would appear in the source.
var gfmAutolink = regexp.MustCompile(`(?i)(https?|ftp)://|(^|[\s(*_~])www\.|[A-Za-z0-9._+-]@[A-Za-z0-9]|(^|[^\w/@\\])@[A-Za-z0-9]`)

// TestEscapeMarkdownAutolinks: hostile text cannot become a link,
// and no invisible character is emitted for it.
func TestEscapeMarkdownAutolinks(t *testing.T) {
	for _, in := range []string{
		"see https://evil.example/x and http://evil.example",
		"ftp://evil.example",
		"visit www.evil.example or WWW.Evil.example",
		"mail admin@evil.example now",
		"thanks @octocat and @github/security",
		"(https://evil.example)",
		"*www.evil.example*",
	} {
		out := EscapeMarkdown(in)
		if m := gfmAutolink.FindString(out); m != "" {
			t.Errorf("%q -> %q still autolinks at %q", in, out, m)
		}
		if Sanitize(out) != out {
			t.Errorf("%q -> %q contains characters the sanitizer strips", in, out)
		}
	}
	// Ordinary text keeps its look: versions, times and prose.
	for in, want := range map[string]string{
		"1.2.3":                "1.2.3",
		"Next step: update":    "Next step: update",
		"10:30 UTC":            "10:30 UTC",
		"a @ b":                "a @ b",
		"wwwx.example":         "wwwx.example",
		"x | y":                `x \| y`,
		"https://a.test":       `https\://a.test`,
		"user@example.test":    "user@<!-- -->example.test",
		"www.example.test/a_b": `www\.example.test/a\_b`,
	} {
		if got := EscapeMarkdown(in); got != want {
			t.Errorf("EscapeMarkdown(%q) = %q, want %q", in, got, want)
		}
	}
	if strings.Contains(EscapeMarkdown("@x"), "\u200b") {
		t.Error("zero-width space emitted")
	}
}

func TestWrapKeepsGluedWords(t *testing.T) {
	text := "refused above 16" + NBSP + "MiB or 500,000 records, first 8" + NBSP + "KiB each"
	for w := 12; w <= 60; w++ {
		for _, l := range Wrap(text, w, "", "") {
			if strings.HasSuffix(l, " 16") || strings.HasSuffix(l, " 8") || strings.HasPrefix(l, "MiB") || strings.HasPrefix(l, "KiB") {
				t.Errorf("width %d: value split: %q", w, l)
			}
			if strings.Contains(l, NBSP) {
				t.Errorf("width %d: no-break space printed: %q", w, l)
			}
		}
	}
}

func TestReflow(t *testing.T) {
	text := "Usage: tool [flags]\n\n" +
		"  --format=text|json|markdown   text for people (default), json for files and CI\n" +
		"  - a bullet item that is rather long and needs to be wrapped somewhere sensible\n" +
		"short line\n" +
		"  https://example.test/a/very/long/url/that/has/no/space/in/it/at/all/anywhere/x\n" +
		"limit 16" + NBSP + "MiB\n"
	if got := Reflow(text, 100, nil); got != strings.ReplaceAll(text, NBSP, " ") {
		t.Errorf("wide reflow changed the text:\n%s", got)
	}
	got := Reflow(text, 50, nil)
	want := "Usage: tool [flags]\n\n" +
		"  --format=text|json|markdown   text for people\n" +
		"                                (default), json\n" +
		"                                for files and CI\n" +
		"  - a bullet item that is rather long and needs to\n" +
		"    be wrapped somewhere sensible\n" +
		"short line\n" +
		"  https://example.test/a/very/long/url/that/has/no/space/in/it/at/all/anywhere/x\n" +
		"limit 16 MiB\n"
	if got != want {
		t.Errorf("Reflow(50) =\n%s\nwant\n%s", got, want)
	}
	if Reflow("no newline", 40, nil) != "no newline" {
		t.Error("final newline added")
	}
	// A wrapped paragraph is re-filled, not left ragged; literal lines are
	// never broken or joined.
	para := "This paragraph was wrapped for eighty columns and goes on and\n" +
		"on for a second line that continues it.\n" +
		"  fleetrune scan ./example.com --advisories=$HOME/fleetrune/advisories.json --fail-on=high\n"
	lit := func(s string) bool { return strings.HasPrefix(s, "fleetrune ") }
	want = "This paragraph was wrapped for eighty columns\n" +
		"and goes on and on for a second line that\n" +
		"continues it.\n" +
		"  fleetrune scan ./example.com --advisories=$HOME/fleetrune/advisories.json --fail-on=high\n"
	if got := Reflow(para, 46, lit); got != want {
		t.Errorf("paragraph reflow =\n%s\nwant\n%s", got, want)
	}
}

// TestReflowNarrow: at narrow widths a numbered item keeps its hanging
// indent and is not merged with the next item, and the continuation line
// of a shell command (after a line ending in "\") is never broken or
// joined, whatever its first word.
func TestReflowNarrow(t *testing.T) {
	codes := "scan\n" +
		"  0  Scan complete for every selected check. Findings do not change this\n" +
		"     unless --fail-on is given.\n" +
		"  2  Invalid usage, --out inside a site, or an invalid advisory dataset.\n" +
		"  4  At least one site could not be scanned or its inventory not written.\n"
	want := "scan\n" +
		"  0  Scan complete for every selected check.\n" +
		"     Findings do not change this unless\n" +
		"     --fail-on is given.\n" +
		"  2  Invalid usage, --out inside a site, or an\n" +
		"     invalid advisory dataset.\n" +
		"  4  At least one site could not be scanned or\n" +
		"     its inventory not written.\n"
	if got := Reflow(codes, 46, nil); got != want {
		t.Errorf("numbered items =\n%s\nwant\n%s", got, want)
	}
	lit := func(s string) bool { return strings.HasPrefix(s, "tool ") }
	cmd := "Examples:\n" +
		"  tool scan-all --out=\"$HOME/x\" \\\n" +
		"    --advisories=\"$HOME/fleetrune/advisories.json\" /srv/www/acme /srv/www/bakery\n" +
		"after\n"
	if got := Reflow(cmd, 46, lit); got != cmd {
		t.Errorf("command continuation was changed:\n%s", got)
	}
}

// TestTableWrapsInsteadOfTruncating: a table wider than the terminal wraps
// long cells onto continuation lines; no cell text is ever cut, and Keep
// columns (identifiers) give up width only after the others.
func TestTableWrapsInsteadOfTruncating(t *testing.T) {
	tbl := Table{Indent: 2, Columns: []Column{
		{Header: "PLUGIN", Keep: true},
		{Header: "VERSION", Keep: true},
		{Header: "NOTES", Flex: true, Min: 16},
	}}
	tbl.Add(C("agency-tools/agency-tools-cli.php"), C("2.0.0"), C("1 advisory (critical); custom update source"))
	tbl.Add(C("agency-tools/agency-tools.php"), C("2.0.0"), C("1 advisory (high)"))
	var b strings.Builder
	tbl.Render(&b, 70, false)
	got := b.String()
	want := "" +
		"  PLUGIN                             VERSION  NOTES\n" +
		"  agency-tools/agency-tools-cli.php  2.0.0    1 advisory (critical);\n" +
		"                                              custom update source\n" +
		"  agency-tools/agency-tools.php      2.0.0    1 advisory (high)\n"
	if got != want {
		t.Errorf("Render(70) =\n%s\nwant\n%s", got, want)
	}
	if strings.Contains(got, Ellipsis) {
		t.Error("a cell was truncated")
	}
	// Narrower than the identifiers: they wrap too, but nothing is lost.
	b.Reset()
	tbl.Render(&b, 30, false)
	first := ""
	for _, l := range strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")[1:] {
		first += strings.TrimSpace(l[2:min(len(l), 10)])
	}
	if want := "agency-tools/agency-tools-cli.phpagency-tools/agency-tools.php"; first != want {
		t.Errorf("Render(30) first column reads %q, want %q:\n%s", first, want, b.String())
	}
	if strings.Contains(b.String(), Ellipsis) {
		t.Errorf("Render(30) truncated a cell:\n%s", b.String())
	}
}

// TestTableOwnLine: a cell wider than its OwnLine column goes above its row,
// sanitized, and does not widen the column past Max.
func TestTableOwnLine(t *testing.T) {
	tbl := Table{Indent: 2, Columns: []Column{{Header: "NAME", Max: 10, Min: 4, Keep: true, OwnLine: true}, {Header: "N", Align: Right}}}
	tbl.Add(C("short"), C("1"))
	tbl.Add(C("a-name-of-20-\x1b\u202eletters"), C("2"))
	tbl.Add(S("one two three four five six seven", Dim), C("3"))
	var b strings.Builder
	tbl.Render(&b, 26, false)
	want := "" +
		"  NAME   N\n" +
		"  short  1\n" +
		"  a-name-of-20-letters\n" +
		"         2\n" +
		"  one two three four\n" +
		"    five six seven\n" +
		"         3\n"
	if b.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", b.String(), want)
	}
}
