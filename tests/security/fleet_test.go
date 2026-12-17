//go:build unix

package security_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// baseInventory returns a valid inventory of the standard fixture as a
// generic map.
func baseInventory(t *testing.T) map[string]any {
	t.Helper()
	r := scan(t, copySite(t, "standard"), "--format=json", "--label=base")
	var m map[string]any
	if err := json.Unmarshal(r.stdout, &m); err != nil {
		t.Fatalf("%v: %s", err, r)
	}
	return m
}

func writeJSON(t *testing.T, p string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, p, string(b))
}

func clone(m map[string]any) map[string]any {
	b, _ := json.Marshal(m)
	var c map[string]any
	json.Unmarshal(b, &c)
	return c
}

// TestHostileInventoryFiles: malformed or oversized inventories are skipped
// with a fixed message; nothing hangs, nothing crashes, and no content from
// the file appears on stderr.
func TestHostileInventoryFiles(t *testing.T) {
	base := baseInventory(t)
	dir := t.TempDir()
	set := func(k string, v any) map[string]any {
		c := clone(base)
		c[k] = v
		return c
	}
	cases := map[string]any{
		"label number":        set("label", 7),
		"plugins object":      set("plugins", map[string]any{"a": 1}),
		"plugins string":      set("plugins", "SECRET-VALUE"),
		"version array":       set("schema_version", []any{"1.0"}),
		"unknown schema":      set("schema_version", "9.9"),
		"label path":          set("label", "../../etc/passwd"),
		"label control":       set("label", "a\u001b]0;x\u0007"),
		"collected_at future": set("collected_at", "9999-12-31T23:59:59Z"),
		"collected_at bad":    set("collected_at", "SECRET-VALUE"),
		"findings huge":       set("findings", make([]any, 20001)),
	}
	for name, v := range cases {
		writeJSON(t, filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".json"), v)
	}
	raw := map[string]string{
		"deep":          strings.Repeat("[", 100000) + strings.Repeat("]", 100000),
		"deep object":   strings.Repeat(`{"a":`, 100000) + "1" + strings.Repeat("}", 100000),
		"truncated":     `{"schema_version":"1.0","label":"SECRET-VALUE`,
		"empty":         "",
		"nul":           "\x00\x00\x00",
		"bom":           "\xef\xbb\xbf{}",
		"utf16":         "\xff\xfe{\x00}\x00",
		"two docs":      "{}{}",
		"dup keys":      `{"label":"a","label":"SECRET-VALUE"}`,
		"huge number":   `{"schema_version":1e999999}`,
		"huge string":   `{"label":"` + strings.Repeat("SECRET-VALUE", 600000) + `"}`,
		"oversized":     `{"label":"x"}` + strings.Repeat(" ", 8<<20),
		"whitespace 8M": strings.Repeat(" ", 8<<20-16) + `{"label":"x"}`,
	}
	for name, body := range raw {
		writeFile(t, filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".json"), body)
	}
	for _, cmd := range [][]string{{"fleet", "summary"}, {"fleet", "findings"}, {"fleet", "components"}, {"fleet", "find", "*"}} {
		r := run(t, runOpts{}, scanBin, append(cmd, "--format=json", dir)...)
		// Two files are valid on purpose: a label that looks like a path
		// (labels are display text only) and a collected_at far in the
		// future (Info: accepted as is). Exit 1: some files were skipped.
		if r.timedOut || r.code != 1 {
			t.Errorf("%v: %s, want exit 1 (some files skipped)", cmd, r)
		}
		// The label of a valid inventory is the site's name: a warning about
		// that site has it. Messages about skipped files have no content.
		skipped := regexp.MustCompile(`(?m)^.*\bskipped .*$`).FindAll(r.stderr, -1)
		if bytes.Contains(r.stderr, []byte("SECRET-VALUE")) || bytes.Contains(bytes.Join(skipped, nil), []byte("passwd")) {
			t.Errorf("%v: stderr echoes file content: %s", cmd, trim(r.stderr, 300))
		}
		assertTerminalSafe(t, "stderr", r.stderr, false)
		if r.maxRSS > 128<<20 {
			t.Errorf("%v: peak RSS %d MiB", cmd, r.maxRSS>>20)
		}
		if n := bytes.Count(r.stderr, []byte("skipped")); n != len(cases)+len(raw)-2 {
			t.Errorf("%v: %d skip messages, want %d; stderr %s", cmd, n, len(cases)+len(raw)-2, r.stderr)
		}
	}
	// validate gives one fixed reason per file.
	for name := range raw {
		r := run(t, runOpts{}, scanBin, "validate", filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".json"))
		if r.code == 0 || bytes.Contains(r.stderr, []byte("SECRET-VALUE")) {
			t.Errorf("validate %s: %s", name, r)
		}
	}
}

// TestFleetDirectoryContents: only regular *.json children are loaded;
// symlinks, FIFOs, sockets, subdirectories and hidden files are skipped
// without blocking. An explicit FIFO argument is refused without blocking.
func TestFleetDirectoryContents(t *testing.T) {
	base := baseInventory(t)
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "good.json"), base)
	out := filepath.Join(t.TempDir(), "outside.json")
	c := clone(base)
	c["label"] = canary
	writeJSON(t, out, c)
	os.Symlink(out, filepath.Join(dir, "link.json"))
	mustMkfifo(t, filepath.Join(dir, "a.json"))
	os.Mkdir(filepath.Join(dir, "sub.json"), 0o755)
	writeJSON(t, filepath.Join(dir, "sub.json", "inner.json"), c)
	writeJSON(t, filepath.Join(dir, ".hidden.json"), c)
	r := run(t, runOpts{}, scanBin, "fleet", "summary", "--format=json", dir)
	if r.timedOut || r.code != 0 {
		t.Fatalf("%s", r)
	}
	if bytes.Contains(r.stdout, []byte(canary)) {
		t.Errorf("a symlinked, nested or hidden inventory was loaded")
	}
	// Explicit FIFO argument.
	fifo := filepath.Join(t.TempDir(), "f.json")
	mustMkfifo(t, fifo)
	r = run(t, runOpts{}, scanBin, "fleet", "summary", fifo)
	if r.timedOut || r.code != 4 {
		t.Errorf("FIFO argument: %s", r)
	}
	r = run(t, runOpts{}, scanBin, "validate", fifo)
	if r.timedOut || r.code == 0 {
		t.Errorf("validate FIFO: %s", r)
	}
	for _, dev := range []string{"/dev/zero", "/dev/stdin", "/dev/fd/0", "/dev/null", "/dev/random"} {
		pr, pw, _ := os.Pipe()
		r = run(t, runOpts{stdin: pr}, scanBin, "fleet", "summary", dev)
		pw.Close()
		pr.Close()
		if r.timedOut || r.code != 4 {
			t.Errorf("%s: %s", dev, r)
		}
	}
}

// TestFleetFileLimit: 5001 files load at most 5000 and say so.
func TestFleetFileLimit(t *testing.T) {
	base := baseInventory(t)
	b, _ := json.Marshal(base)
	dir := t.TempDir()
	for i := 0; i < 5001; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("s%05d.json", i)), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	r := run(t, runOpts{}, scanBin, "fleet", "summary", "--format=json", dir)
	t.Logf("5001 inventories: %s", r)
	if r.timedOut || r.code == 0 {
		t.Errorf("5001 files: %s, want a non-zero exit for the files not loaded", r)
	}
	if !bytes.Contains(r.stderr, []byte("5000")) {
		t.Errorf("no limit message: %s", trim(r.stderr, 300))
	}
	if r.maxRSS > 512<<20 {
		t.Errorf("peak RSS %d MiB", r.maxRSS>>20)
	}
}

// TestFleetLabels: colliding labels are disambiguated; labels that look like
// paths, formulas or markup never change structure in any format.
func TestFleetLabels(t *testing.T) {
	base := baseInventory(t)
	dir := t.TempDir()
	for i, l := range []string{"a", "a", "a (2)", "a/b", `a\b`, "=1+1", "-2", "@x", "<b>x</b>", "|x|", "a,b", `"q"`, " lead", "trail "} {
		c := clone(base)
		c["label"] = l
		writeJSON(t, filepath.Join(dir, fmt.Sprintf("i%02d.json", i)), c)
	}
	for _, f := range []string{"text", "json", "markdown", "csv"} {
		r := run(t, runOpts{}, scanBin, "fleet", "summary", "--format="+f, dir)
		if r.code > 1 {
			t.Errorf("%s: %s", f, r)
			continue
		}
		if f == "csv" {
			cells, err := csvFormulaCells(r.stdout)
			if err != nil {
				t.Errorf("csv: %v", err)
			}
			for _, cell := range cells {
				t.Errorf("csv: formula cell %q", cell)
			}
		}
		if f == "markdown" {
			assertMarkdownSafe(t, nil, "fleet summary", r.stdout)
		}
		if f == "json" && !json.Valid(r.stdout) {
			t.Errorf("json invalid")
		}
		if f == "text" {
			assertTerminalSafe(t, "text", r.stdout, false)
		}
		if f == "json" && !bytes.Contains(r.stdout, []byte(`"a (2) (2)"`)) && !bytes.Contains(r.stdout, []byte(`"a (3)"`)) {
			t.Logf("label collisions rendered as: %s", trim(r.stdout, 200))
		}
	}
}
