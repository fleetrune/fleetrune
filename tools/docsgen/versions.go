package main

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// The documentation names the current release in many commands. One line says
// which release that is: `release = "X.Y.Z"` in site/hugo.toml. docsgen writes
// it into every place the rules below know, and with -check fails for each
// place that names another one.

const releaseFile = "site/hugo.toml"

var (
	releaseLine = regexp.MustCompile(`(?m)^release = "([0-9]+\.[0-9]+)(\.[0-9]+)"$`)
	devLine     = regexp.MustCompile(`(?m)^const development = "([0-9.]+-dev)"$`)
)

// A versionRule finds version numbers to keep current. The first group of
// pattern is the number.
type versionRule struct {
	pattern *regexp.Regexp
	kind    string // "release" X.Y.Z, "minor" X.Y, "dev" X.Y.Z-dev
}

var versionRules = []versionRule{
	// Commands that fetch, check or build one release.
	{regexp.MustCompile(`(?m)^VERSION=([0-9.]+)$`), "release"},
	{regexp.MustCompile(`fleetrune/fleetrune/cmd/[a-z-]+@v([0-9.]+[0-9])`), "release"},
	{regexp.MustCompile(`fleetrune/fleetrune/releases/download/v([0-9.]+[0-9])`), "release"},
	{regexp.MustCompile(`githubusercontent\.com/fleetrune/fleetrune/v([0-9.]+[0-9])/`), "release"},
	{regexp.MustCompile(`FLEETRUNE_REF: v([0-9.]+[0-9])`), "release"},
	{regexp.MustCompile(`verify-release\.sh v([0-9.]+[0-9])`), "release"},
	{regexp.MustCompile(`--branch v([0-9.]+[0-9])`), "release"},
	{regexp.MustCompile(`(?m)(?:fleetrune\.git|^cd) fleetrune-([0-9.]+[0-9])$`), "release"},
	{regexp.MustCompile(`buildinfo\.Version=([0-9.]+[0-9])`), "release"},
	// Sample output.
	{regexp.MustCompile(` · FleetRune ([0-9.]+[0-9])`), "release"},
	{regexp.MustCompile(` with FleetRune ([0-9.]+[0-9])\. The scan reads files only`), "release"},
	{regexp.MustCompile(`"scanner_version": "([0-9.]+[0-9])"`), "release"},
	// What the project says about itself.
	{regexp.MustCompile(`early software \(([0-9.]+)\)`), "minor"},
	{regexp.MustCompile(`FleetRune ([0-9.]+) is new`), "minor"},
	// What a build from source calls itself.
	{regexp.MustCompile(`\b([0-9]+\.[0-9]+\.[0-9]+-dev)\b`), "dev"},
}

// versionFiles are the files the rules apply to, relative to the root. The
// changelog, the pages for maintainers and the measurements name old versions
// on purpose.
func versionFiles(root string) ([]string, error) {
	files := []string{"README.md"}
	for _, dir := range []string{"docs", "examples"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			switch {
			case rel == "docs/contributing":
				return fs.SkipDir
			case rel == "docs/reference/performance.md", !d.Type().IsRegular():
				return nil
			}
			files = append(files, rel)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return files, nil
}

// versions updates or checks the version numbers. It returns the exit status.
func versions(root string, check bool, stdout, stderr io.Writer) int {
	fail := func(err error) int {
		fmt.Fprintln(stderr, "docsgen:", err)
		return 2
	}
	conf, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(releaseFile)))
	if err != nil {
		return fail(err)
	}
	m := releaseLine.FindSubmatch(conf)
	if m == nil {
		return fail(fmt.Errorf(`%s has no line release = "X.Y.Z"`, releaseFile))
	}
	want := map[string]string{"minor": string(m[1]), "release": string(m[1]) + string(m[2])}
	src, err := os.ReadFile(filepath.Join(root, "internal", "buildinfo", "buildinfo.go"))
	if err != nil {
		return fail(err)
	}
	if m = devLine.FindSubmatch(src); m == nil {
		return fail(fmt.Errorf("internal/buildinfo/buildinfo.go has no constant development = \"X.Y.Z-dev\""))
	}
	want["dev"] = string(m[1])

	files, err := versionFiles(root)
	if err != nil {
		return fail(err)
	}
	var (
		changes []change
		places  int
		old     int
		used    = make([]bool, len(versionRules))
	)
	for _, rel := range files {
		path := filepath.Join(root, filepath.FromSlash(rel))
		data, err := os.ReadFile(path)
		if err != nil {
			return fail(err)
		}
		text := string(data)
		for i, r := range versionRules {
			var b strings.Builder
			end := 0
			for _, at := range r.pattern.FindAllStringSubmatchIndex(text, -1) {
				places++
				used[i] = true
				if got := text[at[2]:at[3]]; got != want[r.kind] {
					old++
					if check {
						fmt.Fprintf(stderr, "docsgen: %s:%d: names version %s, not %s\n", rel, 1+strings.Count(text[:at[2]], "\n"), got, want[r.kind])
					}
				}
				b.WriteString(text[end:at[2]] + want[r.kind])
				end = at[3]
			}
			text = b.String() + text[end:]
		}
		if !bytes.Equal(data, []byte(text)) {
			info, err := os.Stat(path)
			if err != nil {
				return fail(err)
			}
			changes = append(changes, change{path, info.Mode().Perm(), data, []byte(text)})
		}
	}
	// A rule without a place means that a page was reworded and is no longer
	// kept current.
	status := 0
	for i, r := range versionRules {
		if !used[i] {
			fmt.Fprintf(stderr, "docsgen: no page matches the version rule %s; change the rule in tools/docsgen/versions.go\n", r.pattern)
			status = 1
		}
	}
	if check {
		if old > 0 {
			fmt.Fprintf(stderr, "docsgen: the release is set in %s; run `make docs-gen` and commit the result\n", releaseFile)
			return 1
		}
	} else {
		for _, c := range changes {
			if err := writeAtomic(c); err != nil {
				return fail(err)
			}
			fmt.Fprintln(stdout, "docsgen: updated the version in", c.path)
		}
	}
	if status == 0 {
		fmt.Fprintf(stdout, "docsgen: release %s in %d places\n", want["release"], places)
	}
	return status
}
