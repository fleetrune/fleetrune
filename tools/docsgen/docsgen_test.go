package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

const overview = `Most used:
  fleetrune scan DIR

Commands: scan, version, help
Topics:   fleetrune help ci | exit-codes
`

// fakeGenerator answers like the programs, without building them.
func fakeGenerator() *generator {
	outputs := map[string]string{
		"fleetfields":                       "\n### Fields of summary\n\n",
		"fleetrune help":                    overview,
		"fleetrune help scan":               "Usage: fleetrune scan DIR\n\n  --label=TEXT  a name\n",
		"fleetrune help version":            "Usage: fleetrune version\n",
		"fleetrune help ci":                 "```yaml\nrun: x\n```\n",
		"fleetrune help exit-codes":         "0  fine\n",
		"fleetrune help empty":              "\n",
		"fleetrune help leaks":              "fleetrune " + docsVersion + "\n",
		"fleetrune help marker":             "<!-- END GENERATED -->\n",
		"fleetrune scan --explain":          "reads\n",
		"fleetrune scan --list-checks":      "checks\n",
		"fleetrune scan --list-data-fields": "fields\n",
		"fleetrune-advisories --help":       "downloads\n",
		"fleetrune-upload --help":           "sends\n",
	}
	return &generator{
		skill: fstest.MapFS{
			"SKILL.md":        {Data: []byte("abc")},
			"references/z.md": {},
			"references/a.md": {},
		},
		run: func(bin string, args ...string) (string, error) {
			cmd := strings.Join(append([]string{bin}, args...), " ")
			out, ok := outputs[cmd]
			if !ok {
				return "", errors.New(cmd + ": exit status 2: no help for it")
			}
			return out, nil
		},
		schema: func(string) ([]byte, error) {
			return []byte(`{"type":"object","properties":{"a":{"type":"string"}}}`), nil
		},
	}
}

func begin(name string) string { return "<!-- BEGIN GENERATED: " + name + " -->\n" }

const end = endMarker + "\n"

func TestFindBlocks(t *testing.T) {
	tests := []struct {
		name, text string
		blocks     []string // "name=content"
		errs       []string // "line: part of the message"
	}{
		{"no blocks", "# Title\n\ntext\n", nil, nil},
		{"empty block", begin("help scan") + end, []string{"help scan="}, nil},
		{"two blocks", begin("a") + "x\n" + end + "\n" + begin("b") + "y\n" + end, []string{"a=x\n", "b=y\n"}, nil},
		{"end without final newline", begin("a") + endMarker, []string{"a="}, nil},
		{"example in a fence", "```text\n" + begin("a") + "```\n", nil, nil},
		{"fence with a shorter fence inside", "````\n```\n" + begin("a") + "````\n" + begin("b") + end, []string{"b="}, nil},
		{"tilde fence", "~~~\n" + begin("a") + "```\n~~~\n", nil, nil},
		{"example in inline code", "Write `<!-- BEGIN GENERATED: a -->` there.\n", nil, nil},
		{"broken fence inside a block", begin("a") + "```text\n" + end, []string{"a=```text\n"}, nil},
		{"not closed", "x\n" + begin("a") + "y\n", nil, []string{"2: not closed"}},
		{"nested", begin("a") + begin("b") + end, []string{"a=" + begin("b")}, []string{"2: nested"}},
		{"end only", "\n" + end, nil, []string{"2: without a BEGIN"}},
		{"two ends", begin("a") + end + end, []string{"a="}, []string{"3: without a BEGIN"}},
		{"no name", "<!-- BEGIN GENERATED: -->\n" + end, nil, []string{"1: malformed", "2: without a BEGIN"}},
		{"text after the marker", begin("a") + endMarker + " x\n", nil, []string{"2: malformed", "1: not closed"}},
		{"indented marker", "  " + begin("a"), nil, []string{"1: malformed"}},
		{"lower case", "<!-- begin generated: a -->\n", nil, []string{"1: malformed"}},
		{"missing spaces", "<!--END GENERATED-->\n", nil, []string{"1: malformed"}},
		{"Windows line end", "<!-- BEGIN GENERATED: a -->\r\n", nil, []string{"1: malformed"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			blocks, errs := findBlocks(tt.text)
			var got []string
			for _, b := range blocks {
				got = append(got, b.name+"="+b.content)
			}
			if strings.Join(got, "|") != strings.Join(tt.blocks, "|") {
				t.Errorf("blocks = %q, want %q", got, tt.blocks)
			}
			if len(errs) != len(tt.errs) {
				t.Fatalf("errors = %v, want %v", errs, tt.errs)
			}
			for i, want := range tt.errs {
				line, part, _ := strings.Cut(want, ": ")
				if line != strconv.Itoa(errs[i].line) || !strings.Contains(errs[i].msg, part) {
					t.Errorf("error %d = %v, want %q", i, errs[i], want)
				}
			}
		})
	}
}

func TestGenerate(t *testing.T) {
	tests := []struct {
		name, want, err string
	}{
		{name: "help scan", want: "\n```text {class=flow}\nUsage: fleetrune scan DIR\n\n  --label=TEXT  a name\n```\n\n"},
		{name: "help", want: "\n```text {class=flow}\n" + overview + "```\n\n"},
		{name: "help ci", want: "\n````text {class=flow}\n```yaml\nrun: x\n```\n````\n\n"},
		{name: "advisories-help", want: "\n```text {class=flow}\ndownloads\n```\n\n"},
		{name: "scan --explain", want: "\n```text {class=flow}\nreads\n```\n\n"},
		{name: "scan --list-checks", want: "\n```text {class=flow}\nchecks\n```\n\n"},
		{name: "scan --list-data-fields", want: "\n```text {class=flow}\nfields\n```\n\n"},
		{name: "schema-fields inventory", want: "| `a` | string | no |  |  |"},
		{name: "skill-checksums", want: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  SKILL.md\n"},
		{name: "fleet-fields", want: "### Fields of summary"},
		{name: "help nope", err: "no help for it"},
		{name: "help empty", err: "printed nothing"},
		{name: "help leaks", err: "prints the program version"},
		{name: "help marker", err: "prints a docsgen marker"},
		{name: "scan DIR", err: "unknown block name"},
		{name: "schema-fields nope", err: "unknown block name"},
		{name: "fleetrune help scan", err: "unknown block name"},
	}
	g := fakeGenerator()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := g.generate(tt.name)
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("error = %v, want %q", err, tt.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(got, tt.want) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSkillChecksums(t *testing.T) {
	g := fakeGenerator()
	first, err := g.generate("skill-checksums")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(first, "  references/a.md\n") || !strings.HasSuffix(first, "  references/z.md\n```\n\n") {
		t.Fatalf("references out of order or missing: %q", first)
	}
	files := g.skill.(fstest.MapFS)
	files["references/a.md"].Data = []byte("changed")
	if next, err := g.generate("skill-checksums"); err != nil || next == first {
		t.Fatalf("changed reference: %q, %v", next, err)
	}
	delete(files, "SKILL.md")
	if _, err := g.generate("skill-checksums"); err == nil {
		t.Fatal("missing skill accepted")
	}
}

func TestRequired(t *testing.T) {
	tests := []struct{ name, overview, want, err string }{
		{"topics on two lines", strings.Replace(overview, " | exit-codes", " |\n          exit-codes", 1), "help scan|help version|help|help ci|help exit-codes|advisories-help|upload-help|schema-fields inventory|schema-fields advisories|schema-fields exploited|schema-fields accepted|schema-fields brief|schema-fields answer|fleet-fields|skill-checksums", ""},
		{"list", overview, "help scan|help version|help|help ci|help exit-codes|advisories-help|upload-help|schema-fields inventory|schema-fields advisories|schema-fields exploited|schema-fields accepted|schema-fields brief|schema-fields answer|fleet-fields|skill-checksums", ""},
		{"no commands line", "Topics:   fleetrune help ci\n", "", "no longer lists"},
		{"no topics line", "Commands: scan\n", "", "no longer lists"},
		{"unreadable list", "Commands: scan, and more\nTopics:   fleetrune help ci\n", "", `cannot read "and more"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := &generator{run: func(string, ...string) (string, error) { return tt.overview, nil }}
			got, err := g.required()
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("error = %v, want %q", err, tt.err)
				}
				return
			}
			if err != nil || strings.Join(got, "|") != tt.want {
				t.Errorf("got %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

// allBlocks is a document that satisfies the coverage check.
func allBlocks(skip string) string {
	var b strings.Builder
	for _, n := range []string{"help", "help scan", "help version", "help ci", "help exit-codes", "advisories-help", "upload-help", "schema-fields inventory", "schema-fields advisories", "schema-fields exploited", "schema-fields accepted", "schema-fields brief", "schema-fields answer", "fleet-fields", "skill-checksums"} {
		if n != skip {
			b.WriteString(begin(n) + end + "\n")
		}
	}
	return b.String()
}

func TestProcess(t *testing.T) {
	write := func(t *testing.T, text string) (dir, file string) {
		t.Helper()
		dir = t.TempDir()
		file = filepath.Join(dir, "reference", "cli.md")
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0o640); err != nil {
			t.Fatal(err)
		}
		return dir, file
	}
	read := func(t *testing.T, file string) string {
		t.Helper()
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	call := func(dir string, check bool) (int, string) {
		var out, errOut bytes.Buffer
		status := process(fakeGenerator(), dir, check, &out, &errOut)
		return status, out.String() + errOut.String()
	}

	t.Run("check, write, check, change, check", func(t *testing.T) {
		dir, file := write(t, "intro\n\n"+allBlocks("")+"outro\n")
		before := read(t, file)
		if status, out := call(dir, true); status != 1 || !strings.Contains(out, `block "help scan" is stale`) ||
			!strings.Contains(out, "+ Usage: fleetrune scan DIR") {
			t.Fatalf("stale check: status %d\n%s", status, out)
		}
		if read(t, file) != before {
			t.Fatal("-check changed the file")
		}
		if status, out := call(dir, false); status != 0 || !strings.Contains(out, "updated") {
			t.Fatalf("write: status %d\n%s", status, out)
		}
		text := read(t, file)
		if !strings.HasPrefix(text, "intro\n\n<!-- BEGIN") || !strings.HasSuffix(text, end+"\noutro\n") {
			t.Errorf("text around the blocks changed:\n%s", text)
		}
		first, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		if first.Mode().Perm() != 0o640 {
			t.Errorf("mode = %v, want 0640", first.Mode().Perm())
		}
		if status, out := call(dir, false); status != 0 || strings.Contains(out, "updated") {
			t.Fatalf("second write: status %d\n%s", status, out)
		}
		second, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		if !os.SameFile(first, second) {
			t.Error("an up to date file was replaced")
		}
		if status, out := call(dir, true); status != 0 {
			t.Fatalf("clean check: status %d\n%s", status, out)
		}
		if err := os.WriteFile(file, []byte(strings.Replace(text, "a name", "any name", 1)), 0o640); err != nil {
			t.Fatal(err)
		}
		status, out := call(dir, true)
		if status != 1 || !strings.Contains(out, "any name") || !strings.Contains(out, "+   --label=TEXT  a name") || strings.Contains(out, "Usage:") {
			t.Errorf("check after a hand edit: status %d\n%s", status, out)
		}
		entries, err := os.ReadDir(filepath.Dir(file))
		if err != nil || len(entries) != 1 {
			t.Errorf("left over files: %v, %v", entries, err)
		}
	})

	for _, missing := range []string{"help", "help scan", "help exit-codes", "advisories-help", "upload-help", "schema-fields advisories", "schema-fields exploited", "schema-fields accepted", "schema-fields brief", "schema-fields answer", "fleet-fields", "skill-checksums"} {
		t.Run("missing "+missing, func(t *testing.T) {
			dir, _ := write(t, allBlocks(missing))
			for _, check := range []bool{false, true} {
				if status, out := call(dir, check); status != 1 || !strings.Contains(out, `no block "`+missing+`"`) {
					t.Errorf("check=%v: status %d\n%s", check, status, out)
				}
			}
		})
	}

	for name, bad := range map[string]string{
		"unknown name": begin("helpp scan") + end,
		"unknown help": begin("help nope") + end,
		"not closed":   begin("help scan"),
		"nested":       begin("help") + begin("help scan") + end,
	} {
		t.Run(name+" writes nothing", func(t *testing.T) {
			dir, file := write(t, allBlocks(""))
			before := read(t, file)
			if err := os.WriteFile(filepath.Join(dir, "z.md"), []byte(bad), 0o644); err != nil {
				t.Fatal(err)
			}
			for _, check := range []bool{false, true} {
				if status, out := call(dir, check); status != 2 || !strings.Contains(out, "z.md:") {
					t.Errorf("check=%v: status %d\n%s", check, status, out)
				}
			}
			if read(t, file) != before {
				t.Error("another file was written")
			}
		})
	}

	t.Run("no docs directory", func(t *testing.T) {
		if status, _ := call(filepath.Join(t.TempDir(), "none"), true); status != 2 {
			t.Errorf("status %d, want 2", status)
		}
	})
}

func TestWriteAtomicKeepsConcurrentEdit(t *testing.T) {
	file := filepath.Join(t.TempDir(), "a.md")
	if err := os.WriteFile(file, []byte("edited meanwhile"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomic(change{file, 0o644, []byte("as read"), []byte("new")}); err == nil {
		t.Error("no error")
	}
	if data, _ := os.ReadFile(file); string(data) != "edited meanwhile" {
		t.Errorf("content = %q", data)
	}
}

func TestSchemaFields(t *testing.T) {
	doc := func(props, defs string) string {
		return `{"type":"object","additionalProperties":false,"required":["f"],"properties":{` + props + `},"$defs":{` + defs + `}}`
	}
	tests := []struct {
		name, schema string
		want         []string
		err          string
	}{
		{"file order, required", doc(`"z":{"type":"string"},"f":{"type":"boolean"},"a":{"type":"integer"}`, ""),
			[]string{"No other fields are allowed.", "| `z` | string | no |  |  |\n| `f` | boolean | yes |  |  |\n| `a` | integer | no |  |  |\n"}, ""},
		{"nullable with limits", doc(`"f":{"type":["string","null"],"minLength":1,"maxLength":9,"pattern":"^(a|b)$"}`, ""),
			[]string{"| `f` | string | yes, nullable | 1 to 9 characters; pattern `^(a\\|b)$` |  |"}, ""},
		{"enum with null", doc(`"f":{"enum":["x",null]}`, ""), []string{"| `f` | string | yes, nullable | one of `x` |"}, ""},
		{"always null", doc(`"f":{"type":"null"}`, ""), []string{"| `f` | null | yes, nullable |"}, ""},
		{"numbers", doc(`"f":{"type":"number","minimum":0,"maximum":10},"g":{"type":"integer","minimum":1}`, ""),
			[]string{"| 0 to 10 |", "| at least 1 |"}, ""},
		{"own description wins over the one of $ref", doc(`"f":{"description":"mine","$ref":"#/$defs/d"}`, `"d":{"type":"string","description":"theirs","maxLength":1}`),
			[]string{"| at most 1 character | mine |"}, ""},
		{"description of $ref", doc(`"f":{"$ref":"#/$defs/d"}`, `"d":{"type":"string","description":"theirs"}`), []string{"| theirs |"}, ""},
		{"nullable object", doc(`"f":{"anyOf":[{"$ref":"#/$defs/d"},{"type":"null"}]}`, `"d":{"type":"object","description":"An inner.","properties":{"x":{"type":"string"}}}`),
			[]string{"| `f` | object | yes, nullable |", "Fields of `f`. An inner.\n", "| `f.x` | string | no |"}, ""},
		{"unique items", doc(`"f":{"type":"array","uniqueItems":true,"items":{"type":"string","not":{"pattern":"secret"}}}`, ""), []string{"unique items", "excluded pattern"}, ""},
		{"array of objects", doc(`"f":{"type":"array","maxItems":2,"items":{"$ref":"#/$defs/d"}}`, `"d":{"type":"object","properties":{"x":{"type":"string"}}}`),
			[]string{"| `f` | array of object | yes | at most 2 items |", "Fields of `f[]`.", "| `f[].x` |"}, ""},
		{"array of strings", doc(`"f":{"type":"array","items":{"type":"string","maxLength":3}}`, ""), []string{"| array of string | yes | each item: at most 3 characters |"}, ""},
		{"fixed list", doc(`"f":{"type":"array","minItems":2,"maxItems":2,"items":false,"prefixItems":[{"$ref":"#/$defs/d","properties":{"id":{"const":"a"}}},{"$ref":"#/$defs/d","properties":{"id":{"const":"b"}}}]}`,
			`"d":{"type":"object","properties":{"id":{"enum":["a","b"]}}}`),
			[]string{"| exactly 2 items; `id` in this order: `a`, `b` |", "| `f[].id` | string |"}, ""},
		{"either", doc(`"f":{"anyOf":[{"const":""},{"type":"string","maxLength":3}]}`, ""), []string{"| `f` | string | yes | `\"\"`, or at most 3 characters |"}, ""},
		{"if then", `{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"string"}},"if":{"properties":{"a":{"const":"x"}}},"then":{"properties":{"b":{"const":"y"}}}}`,
			[]string{"When `a` is `x`, `b` is `y`."}, ""},
		{"if then null", `{"type":"object","properties":{"a":{"type":"string"},"b":{"type":["string","null"]}},"if":{"properties":{"a":{"const":"x"}}},"then":{"properties":{"b":{"const":null}}}}`,
			[]string{"When `a` is `x`, `b` is `null`."}, ""},
		{"if then else", `{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"string"}},"if":{"properties":{"a":{"const":"x"}}},"then":{"description":"b is short","properties":{"b":{"maxLength":1}}},"else":{"properties":{"b":{"const":"y"}}}}`,
			[]string{"When `a` is `x`, b is short; otherwise `b` is `y`."}, ""},
		{"then with required fields", `{"type":"object","properties":{"a":{"type":"string"}},"if":{"properties":{"a":{"const":"x"}}},"then":{"description":"b is there","required":["b"],"properties":{"b":true}}}`,
			[]string{"When `a` is `x`, b is there."}, ""},
		{"then with another keyword", `{"type":"object","properties":{"a":{"type":"string"}},"if":{"properties":{"a":{"const":"x"}}},"then":{"description":"b","minProperties":1,"properties":{"b":true}}}`, nil, `unsupported "then"`},
		{"allOf", `{"type":"object","properties":{"a":{"type":"string"}},"allOf":[{"description":"b is there when a is x.","if":{"properties":{"a":{"const":"x"}}},"then":{"required":["b"]}},{"if":{"properties":{"a":{"const":"x"}}},"then":{"properties":{"c":{"const":"y"}}}}]}`,
			[]string{"b is there when a is x.", "When `a` is `x`, `c` is `y`."}, ""},
		{"allOf that is not shown", `{"type":"object","properties":{"a":{"type":"string"}},"allOf":[{"properties":{"a":{"maxLength":1}}}]}`, nil, `unsupported "allOf"`},
		{"then that is not shown", `{"type":"object","properties":{"a":{"type":"string"}},"if":{"properties":{"a":{"const":"x"}}},"then":{"properties":{"a":{"maxLength":1}}}}`, nil, `unsupported "then"`},
		{"escaping", doc(`"f":{"type":"string","description":"<b>|*x* [y] --label\nand `+"`z`"+`"}`, ""),
			[]string{"| \\<b\\>\\|\\*x\\* \\[y\\] `--label` and \\`z\\` |"}, ""},
		{"invisible characters", doc(`"f":{"type":"string","pattern":"^[\u200b]$"}`, ""), []string{"pattern `^[\\u{200B}]$`"}, ""},
		{"long pattern", doc(`"f":{"type":"string","pattern":"`+strings.Repeat("a", maxPattern+1)+`"}`, ""), []string{"a long pattern, see the schema file"}, ""},

		{"unknown keyword", doc(`"f":{"type":"integer","multipleOf":2}`, ""), nil, `f: unsupported schema keyword "multipleOf"`},
		{"unknown keyword at the top", `{"type":"object","properties":{"a":{"type":"string"}},"minProperties":1}`, nil, "minProperties"},
		{"missing definition", doc(`"f":{"$ref":"#/$defs/none"}`, ""), nil, "has no definition"},
		{"remote $ref", doc(`"f":{"$ref":"https://example.com/x"}`, ""), nil, "unsupported $ref"},
		{"constraint next to $ref", doc(`"f":{"$ref":"#/$defs/d","maxLength":1}`, `"d":{"type":"string"}`), nil, `"maxLength" next to $ref`},
		{"recursion", doc(`"f":{"$ref":"#/$defs/d"}`, `"d":{"type":"object","properties":{"x":{"$ref":"#/$defs/d"}}}`), nil, "recursive"},
		{"required but not defined", doc(`"g":{"type":"string"}`, ""), nil, "required field f"},
		{"no type", doc(`"f":{"description":"x"}`, ""), nil, "no type"},
		{"not JSON", `{"a":`, nil, "EOF"},
		{"two documents", `{} {}`, nil, "data after"},
		{"duplicate member", `{"a":1,"a":2}`, nil, "duplicate"},
		{"not an object", `[]`, nil, "not an object"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := schemaFields([]byte(tt.schema))
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("error = %v, want %q", err, tt.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range tt.want {
				if !strings.Contains(got, w) {
					t.Errorf("missing %q in:\n%s", w, got)
				}
			}
		})
	}
}

// The real schemas must render, down to their innermost objects.
func TestRealSchemas(t *testing.T) {
	for name, fields := range map[string][]string{
		"inventory":  {"schema_version", "plugins[].entry_id", "findings[].accepted.reason", "advisories.undetermined[].slug", "checks[].skipped[].count"},
		"exploited":  {"format", "released_at", "entries[].cve"},
		"accepted":   {"format", "accepted[].advisory_id", "accepted[].labels"},
		"brief":      {"brief_id", "coverage.warnings[].count", "findings[].installed[].sites", "findings[].installed[].spellings[].version"},
		"answer":     {"brief_id", "totals.open", "batches[].site_count", "coverage[].id"},
		"advisories": {"format", "records[].affected[].to_inclusive", "records[].fixed_versions"},
	} {
		data, err := os.ReadFile(filepath.Join("..", "..", "schemas", schemaFile(name)))
		if err != nil {
			t.Fatal(err)
		}
		out, err := schemaFields(data)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, f := range fields {
			if !strings.Contains(out, "| `"+f+"` |") {
				t.Errorf("%s: no row for %s", name, f)
			}
		}
	}
}

// TestOutsideTheBinaries keeps docsgen a development tool: neither program
// imports it, and it imports nothing outside the standard library.
func TestOutsideTheBinaries(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go list")
	}
	list := func(args ...string) []string {
		t.Helper()
		cmd := exec.Command("go", append([]string{"list", "-deps"}, args...)...)
		cmd.Dir = filepath.Join("..", "..")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list %v: %v", args, err)
		}
		return strings.Fields(string(out))
	}
	deps := list("./cmd/fleetrune", "./cmd/fleetrune-advisories", "./cmd/fleetrune-upload")
	if len(deps) < 20 {
		t.Fatalf("go list returned too little: %q", deps)
	}
	for _, p := range deps {
		if strings.HasPrefix(p, modulePath+"/tools/") {
			t.Errorf("a released program imports %s", p)
		}
	}
	for _, p := range list("-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", "./tools/docsgen") {
		if p != modulePath+"/tools/docsgen" {
			t.Errorf("docsgen imports %s, which is not in the standard library", p)
		}
	}
}

func TestVersions(t *testing.T) {
	root := t.TempDir()
	write := func(rel, text string) {
		t.Helper()
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// One line for every rule, with the number in place of %.
	const sample = `FleetRune %M is new. early software (%M)
VERSION=%R
go install github.com/fleetrune/fleetrune/cmd/fleetrune@v%R
curl https://github.com/fleetrune/fleetrune/releases/download/v%R/digests.txt
curl https://raw.githubusercontent.com/fleetrune/fleetrune/v%R/examples/x.sh
  FLEETRUNE_REF: v%R   # a release
scripts/verify-release.sh v%R rc
git clone --branch v%R https://github.com/fleetrune/fleetrune.git fleetrune-%R
cd fleetrune-%R
go build -ldflags "-X buildinfo.Version=%R"
scanned today · FleetRune %R
Scanned today with FleetRune %R. The scan reads files only.
"scanner_version": "%R"
fleetrune %D (go)
Needs FleetRune 0.1 or newer. Since 0.1.1. Plugin 0.1.1.
`
	page := func(minor, release, dev string) string {
		return strings.NewReplacer("%M", minor, "%R", release, "%D", dev).Replace(sample)
	}
	write("site/hugo.toml", "[params]\nrelease = \"2.10.3\"\n")
	write("internal/buildinfo/buildinfo.go", "package buildinfo\n\nconst development = \"2.11.0-dev\"\n")
	write("README.md", page("2.10", "2.10.3", "2.11.0-dev"))
	write("examples/ci.yml", "FLEETRUNE_REF: v0.1.1\n")
	write("docs/start/install.md", page("0.1", "0.1.1", "0.2.0-dev"))
	write("docs/contributing/releasing.md", "VERSION=0.1.1\n")

	var out, errOut bytes.Buffer
	if code := versions(root, true, &out, &errOut); code != 1 {
		t.Fatalf("check with old numbers: exit %d\n%s", code, errOut.String())
	}
	for _, want := range []string{
		"docs/start/install.md:1: names version 0.1, not 2.10\n",
		"docs/start/install.md:14: names version 0.2.0-dev, not 2.11.0-dev\n",
		"examples/ci.yml:1: names version 0.1.1, not 2.10.3\n",
	} {
		if !strings.Contains(errOut.String(), want) {
			t.Errorf("no %q in:\n%s", want, errOut.String())
		}
	}
	if strings.Contains(errOut.String(), "README.md") || strings.Contains(errOut.String(), "releasing.md") {
		t.Errorf("named a file that is fine:\n%s", errOut.String())
	}
	if code := versions(root, false, &out, &errOut); code != 0 {
		t.Fatalf("write: exit %d\n%s", code, errOut.String())
	}
	got, err := os.ReadFile(filepath.Join(root, "docs", "start", "install.md"))
	if err != nil {
		t.Fatal(err)
	}
	if want := page("2.10", "2.10.3", "2.11.0-dev"); string(got) != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	if code := versions(root, true, &out, &errOut); code != 0 {
		t.Errorf("check after writing: exit %d\n%s", code, errOut.String())
	}

	// A page that was reworded so that a rule no longer finds it.
	write("README.md", "nothing\n")
	write("docs/start/install.md", strings.Replace(page("2.10", "2.10.3", "2.11.0-dev"), "VERSION=2", "RELEASE=2", 1))
	errOut.Reset()
	if code := versions(root, true, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "no page matches") {
		t.Errorf("a rule without a place: exit %d\n%s", code, errOut.String())
	}
	write("site/hugo.toml", "[params]\n")
	if code := versions(root, true, &out, &errOut); code != 2 {
		t.Errorf("no release line: exit %d", code)
	}
}
