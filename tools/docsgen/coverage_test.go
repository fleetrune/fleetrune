package main

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func readPage(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", path))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestScriptVariables(t *testing.T) {
	_, table, _ := strings.Cut(readPage(t, "docs/reference/cli/_index.md"), "## Script variables")
	table, _, _ = strings.Cut(table, "\n## ")
	row := regexp.MustCompile("^\\| `([A-Z_0-9]+)` \\| [^|]+ \\| [^|]+ \\| [^|]+ \\|$")
	listed := map[string]bool{}
	for _, line := range strings.Split(table, "\n") {
		if m := row.FindStringSubmatch(line); m != nil {
			listed[m[1]] = true
		}
	}
	// Shell state, not settings supplied by the job.
	special := []string{"BASH_REMATCH", "EUID", "PIPESTATUS", "PPID", "SECONDS"}
	variable := regexp.MustCompile(`\$\{?([A-Z][A-Z_0-9]*)`)
	files, err := os.ReadDir("../../examples")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if filepath.Ext(f.Name()) == ".yml" {
			settings := regexp.MustCompile(`(?m)^  ([A-Z][A-Z_0-9]*):`)
			for _, m := range settings.FindAllStringSubmatch(readPage(t, "examples/"+f.Name()), -1) {
				if !listed[m[1]] {
					t.Errorf("%s defines %s, missing from Script variables", f.Name(), m[1])
				}
			}
			continue
		}
		if ext := filepath.Ext(f.Name()); ext != ".sh" && ext != ".inc" {
			continue
		}
		for _, line := range strings.Split(readPage(t, "examples/"+f.Name()), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			for _, m := range variable.FindAllStringSubmatch(line, -1) {
				if !listed[m[1]] && !slices.Contains(special, m[1]) {
					t.Errorf("%s reads %s, missing from Script variables", f.Name(), m[1])
				}
			}
		}
	}
}

func TestBriefGuide(t *testing.T) {
	guide := readPage(t, "docs/guides/ai-assistant.md")
	for _, tc := range []struct{ file, def, field string }{
		{"brief-v1.1", "warning", "id"}, {"answer-v1", "batch", "action"},
	} {
		var schema struct {
			Defs map[string]struct {
				Properties map[string]struct{ Enum []string }
			} `json:"$defs"`
		}
		if err := json.Unmarshal([]byte(readPage(t, "schemas/"+tc.file+".json")), &schema); err != nil {
			t.Fatal(err)
		}
		values := schema.Defs[tc.def].Properties[tc.field].Enum
		if len(values) == 0 {
			t.Fatalf("no %s values in %s", tc.field, tc.file)
		}
		for _, v := range values {
			if !strings.Contains(guide, "| `"+v+"` | ") {
				t.Errorf("missing %s %s in the AI guide", tc.field, v)
			}
		}
	}
}

// A family is identified by its longest fixed phrase, without a program
// prefix, file name, count or other value supplied at run time.
var substitution = regexp.MustCompile(`%[-+# 0]*[0-9*]*(?:\.[0-9*]+)?[a-zA-Z]|\n`)

// A location, option name or plural ending attached to another error
// contributes no separate reason. The wrapped diagnostic is checked at source.
var wrapper = regexp.MustCompile(`^(--[a-z-]+[=: ]*|(?:line|row|column) %d: |%ss |%s: %s \(max )%[ws]\)?$`)
var prefix = regexp.MustCompile(`^fleetrune(-advisories|-upload)?: ((error|warning|note): )?`)

func family(s string) string {
	if _, stale, ok := strings.Cut(s, "STALE: "); ok {
		s = "STALE: " + stale
	}
	s = prefix.ReplaceAllString(strings.ReplaceAll(s, "%%", "%"), "")
	if wrapper.MatchString(s) || s == "--%s %s" {
		return ""
	}
	for _, sep := range []string{". ", "; ", " (", ": "} {
		if before, _, ok := strings.Cut(s, sep); ok && len(before) >= 20 {
			s = before
		}
	}
	var best string
	for _, part := range substitution.Split(s, -1) {
		part = strings.Trim(part, " ,:;.()")
		if len(part) > len(best) {
			best = part
		}
	}
	return best
}

func ident(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return x.Sel.Name
	}
	return ""
}

// Keep the constant parts of concatenations even across a computed value.
func messageText(e ast.Expr) string {
	if s, ok := textOf(e); ok {
		return s
	}
	switch x := e.(type) {
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			return messageText(x.X) + messageText(x.Y)
		}
	case *ast.CallExpr:
		if ident(x.Fun) == "Sprintf" && len(x.Args) > 0 {
			return messageText(x.Args[0])
		}
	case *ast.Ident:
		if x.Obj != nil {
			switch decl := x.Obj.Decl.(type) {
			case *ast.ValueSpec:
				if len(decl.Values) == 1 {
					return messageText(decl.Values[0])
				}
			case *ast.AssignStmt:
				if len(decl.Rhs) == 1 {
					if initial := messageText(decl.Rhs[0]); initial != "" {
						return initial
					}
				}
			}
		}
	}
	return "%s"
}

// A few functions return the diagnostic for a caller to print. In a
// multiple return the reason is last.
func returnsMessage(fn, pkg, path string) bool {
	switch fn {
	case "Error", "flagError", "flagMessage", "collectionPaths", "nameSitesWithHint", "insideSite",
		"loadReason", "loadError", "CollectionWarning", "CountAgain", "MovedContentHint",
		"collectionNote", "datasetNote", "filterText", "ProblemText", "why", "coverageVerdict",
		"CheckText", "CheckExplanation":
		return true
	case "check":
		return strings.Contains(path, "/cmd/")
	case "reason":
		return pkg == "wpcli"
	case "note", "leftOutText", "composerUncheckedText":
		return pkg == "fleet"
	case "text":
		return strings.HasSuffix(path, "/fleet/seen.go")
	case "String":
		return strings.HasSuffix(path, "/report/coverage.go")
	}
	return false
}

// Follow the local names used to assemble messages across branches.
func messageVariable(name, fn, pkg, path string) bool {
	if fn == "Warnings" {
		return true
	}
	switch name {
	case "msg", "problem", "note", "verdict":
		return strings.Contains(path, "/cmd/")
	case "reason":
		return pkg == "scanner"
	case "stopped":
		return fn == "sendAll"
	case "s":
		return fn == "text" && strings.HasSuffix(path, "/failon.go")
	case "what":
		return fn == "scanNotes" || strings.HasSuffix(path, "/fleetrune/fleet.go") && fn != "validateAccepted"
	case "line":
		return fn == "ActivationList"
	case "why":
		return fn == "nameSitesWithHint" || fn == "listMissing"
	case "w":
		return strings.HasSuffix(path, "/fleet/views.go")
	}
	return false
}

// Collect the message argument, not paths, subjects or suggestions that
// follow it. Helpers that translate errors are checked where they build
// the reason. Walk all platform files, including those outside this build.
func diagnostics(file *ast.File, path string, add func(ast.Expr)) {
	cmd := strings.Contains(path, "/cmd/")
	pkg := filepath.Base(filepath.Dir(path))
	var fn string
	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncDecl:
			fn = x.Name.Name
		case *ast.CallExpr:
			arg := func(i int) {
				if i < len(x.Args) {
					add(x.Args[i])
				}
			}
			switch ident(x.Fun) {
			case "New", "Errorf":
				if sel, ok := x.Fun.(*ast.SelectorExpr); ok && (ident(sel.X) == "errors" || ident(sel.X) == "fmt") {
					arg(0)
				}
			case "usageErr", "usage", "bad":
				if ident(x.Fun) == "bad" && pkg != "report" {
					break
				}
				if pkg == "fleetrune" && ident(x.Fun) == "usage" {
					arg(0)
				} else {
					arg(1)
				}
			case "fail", "warn":
				if cmd {
					arg(2)
				} else if pkg == "accepted" {
					arg(1)
				}
			case "f":
				if fn == "scanFailureFor" {
					arg(1)
				}
			case "refuse", "problem":
				arg(0)
			case "add":
				if strings.HasSuffix(path, "/brief/answer.go") {
					arg(0)
				}
			case "Fprintf", "Fprintln", "Fprint", "WriteString":
				if len(x.Args) > 1 && pkg == "fleetrune-advisories" && strings.Contains(messageText(x.Args[1]), "STALE:") {
					arg(1)
				}
				if len(x.Args) > 1 && strings.EqualFold(ident(x.Args[0]), "stderr") && ident(x.Args[1]) != "usage" {
					arg(1)
					if ident(x.Fun) == "Fprint" || ident(x.Fun) == "Fprintln" {
						for _, e := range x.Args[2:] {
							add(e)
						}
					}
				}
			case "u":
				if fn == "scanFailureFor" {
					arg(0)
				}
			case "pick":
				if fn == "coverageOf" {
					arg(1)
					arg(2)
				}
			case "note":
				if fn == "listJSON" {
					arg(2)
				}
			case "plural":
				if fn == "CheckText" || fn == "failOnExit" || fn == "cmdFleetDiff" {
					arg(1)
					arg(2)
				}
			case "append":
				if len(x.Args) < 2 {
					break
				}
				if slices.Contains([]string{"Notes", "Warnings", "warnings", "problems", "bad"}, ident(x.Args[0])) ||
					slices.Contains([]string{"Warnings", "Doubts", "notices", "coverageOf", "filterText", "listGapText", "notCheckedText", "knownNotices", "oldProgramNotices", "unreadNotices", "notCheckedLines"}, fn) {
					arg(1)
				}
			}
		case *ast.CompositeLit:
			if len(x.Elts) == 0 {
				break
			}
			if len(x.Elts) >= 2 && (fn == "warnNotChecked" || x.Type == nil && strings.HasPrefix(ident(x.Elts[0]), "Problem")) {
				add(x.Elts[1])
			}
			switch ident(x.Type) {
			case "hintError", "RefusedError", "argError":
				add(x.Elts[0])
			}
		case *ast.KeyValueExpr:
			if ident(x.Key) == "Reason" && (pkg == "scanner" || pkg == "report") || ident(x.Key) == "problem" || strings.HasPrefix(ident(x.Key), "Reason") && strings.HasSuffix(path, "/report/explain.go") {
				add(x.Value)
			}
		case *ast.ValueSpec:
			if len(x.Values) == 1 && (pkg == "upload" && ident(x.Type) == "Kind" ||
				strings.HasSuffix(path, "/failon.go") && x.Names[0].Name != "needsDataset" || slices.Contains([]string{"SlugGuess", "keepNames", "errNotABrief", "textComposerOnly", "unseenMeansNote"}, x.Names[0].Name)) {
				add(x.Values[0])
			}
		case *ast.AssignStmt:
			if len(x.Rhs) == 1 && pkg == "fleetrune-advisories" && strings.HasPrefix(messageText(x.Rhs[0]), "STALE:") {
				add(x.Rhs[0])
			}
			if len(x.Rhs) == 2 && (fn == "seenNotes" || fn == "sendAll" && len(x.Lhs) == 2 && ident(x.Lhs[1]) == "stopped") {
				add(x.Rhs[1])
			}
			if len(x.Lhs) == 1 && len(x.Rhs) == 1 && messageVariable(ident(x.Lhs[0]), fn, pkg, path) {
				add(x.Rhs[0])
			}
		case *ast.ReturnStmt:
			if fn == "Check" && pkg == "brief" && len(x.Results) == 1 {
				if list, ok := x.Results[0].(*ast.CompositeLit); ok {
					for _, elt := range list.Elts {
						add(elt)
					}
				}
			}
			if len(x.Results) != 0 && returnsMessage(fn, pkg, path) {
				add(x.Results[len(x.Results)-1])
			}
		}
		return true
	})
}

// These internal errors never reach a user in this form. Match each
// string in full, before removing any filled-in values or explanations.
var internalOnly = map[string][]string{
	"The scanner reports file errors as scan errors or check reasons": {
		"fsread: does not exist", "fsread: symbolic link refused",
		"fsread: not a regular file or directory", "fsread: directory in place of a file, or the reverse",
		"fsread: unsafe path", "fsread: permission denied", "fsread: file exceeds size limit",
		"fsread: directory entry budget exhausted", "fsread: read error", "fsread: deadline exceeded",
		"fsread: name too long", "fsread: root is closed: %w",
		"fsread: confined filesystem access is not supported on this platform: %w %w",
	},
	"The dataset reader reports a limit or invalid JSON": {
		"jsonguard: stream exceeds size limit", "jsonguard: nesting exceeds depth limit",
		"jsonguard: literal exceeds length limit", "jsonguard: nested value exceeds size limit",
	},
	"The scanner names the layout or the directory and slug options": {
		"wordpress: no supported WordPress layout found",
		"wordpress: more than one WordPress layout found; select one explicitly",
		"wordpress: invalid core or content directory", "no usable component slug",
	},
	"The scanner reports a failed check or names the dataset option": {
		"advisory: matching stopped", "advisory: two datasets cover the same components",
		"advisory: wrong coverage for this option", "advisory: no inventory or no dataset",
	},
	"The writer returns ErrDatasetTooLarge":  {"dataset exceeds size limit"},
	"The fetcher supplies the download time": {"feed: FetchedAt is required"},
	"The uploader reports ProxyLogin":        {"proxy login"},
	"The flag parser names the option and its allowed values": {
		"bad days", "bad duration", "invalid download time", "invalid or repeated value",
		"invalid or repeated client ID", "invalid or repeated sites file", "invalid or repeated display name file",
		"unknown format", "unknown format (use text, json or markdown)",
		"unknown format (use text, markdown, csv or json)",
		"invalid severity (use informational, low, medium, high, critical or exploited)",
	},
	"The CLI says which report or view it could not render": {
		"unsupported view", "could not write CSV", "could not serialize output",
	},
}

// Restrict matches to quotations. A mention in a fix or a different
// guide must not stand in for the words the user will search for.
func lookup(page string) string {
	var messages []string
	for _, q := range quotedMessages(page) {
		messages = append(messages, strings.Join(strings.Fields(q.text), " "))
	}
	return strings.ToLower(strings.Join(messages, "\n"))
}

func TestTroubleshootingCoverage(t *testing.T) {
	page := lookup(readPage(t, "docs/troubleshooting.md"))
	_, upload, _ := strings.Cut(readPage(t, "docs/guides/upload-to-cloud.md"), "## If something goes wrong")
	upload, _, _ = strings.Cut(upload, "\n## ")
	upload = lookup(upload)
	exceptions := map[string]string{}
	for reason, messages := range internalOnly {
		for _, message := range messages {
			exceptions[message] = reason
		}
	}
	allowed := map[string]bool{}
	seen := map[string]bool{}
	missing := map[string]bool{}
	walkPrograms(t, "../..", func(path string, set *token.FileSet, file *ast.File) {
		diagnostics(file, path, func(e ast.Expr) {
			msg := messageText(e)
			if reason := exceptions[msg]; reason != "" {
				allowed[msg] = true
				return
			}
			key := family(msg)
			if key == "" || missing[key] {
				return
			}
			seen[key] = true
			k := strings.ToLower(key)
			if !strings.Contains(page, k) && !(strings.Contains(path, "upload/") && strings.Contains(upload, k)) {
				missing[key] = true
				t.Errorf("%s:%d: no troubleshooting entry for %q", path, set.Position(e.Pos()).Line, key)
			}
		})
	})
	for msg := range exceptions {
		if !allowed[msg] {
			t.Errorf("unused exception %q", msg)
		}
	}
	t.Logf("%d families, %d documented, %d allowlisted, %d missing", len(seen)+len(allowed), len(seen)-len(missing), len(allowed), len(missing))
}

func TestDiagnosticFamilies(t *testing.T) {
	const src = `package main
	func run() {
		const detail = "never sent"
		errors.New("invalid input")
        reason := "missing destination"
        fail(e, exitUsage, reason)
		fmt.Errorf("line %d: unexpected key", n)
		usageErr(e, "--limit needs a number", "scan")
		warn(e, "", name+": "+detail)
		fmt.Fprintln(os.Stderr, "fleetrune: note: the scan stopped")
		fmt.Fprintf(e.stderr, "fleetrune: warning: %s: update required\n", name)
		it.refuse("no destination", "")
		fmt.Fprintln(e.stdout, "ordinary output")
	}`
	file, err := parser.ParseFile(token.NewFileSet(), "main.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	diagnostics(file, "../../cmd/fleetrune/main.go", func(e ast.Expr) {
		if s := family(messageText(e)); s != "" {
			got = append(got, s)
		}
	})
	want := []string{"invalid input", "missing destination", "unexpected key", "--limit needs a number", "never sent", "the scan stopped", "update required", "no destination"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	page := "| Message | Fix |\n| --- | --- |\n| `invalid input` | `unexpected key` |"
	if strings.Contains(lookup(page), "unexpected key") {
		t.Error("a fix counted as a message")
	}
}
