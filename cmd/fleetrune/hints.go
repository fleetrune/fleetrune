package main

import (
	"errors"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/report"
)

// maxListed bounds how many entries of a directory a hint looks at.
const maxListed = 2000

var datedName = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}[0-9A-Za-z._-]{0,40}$`)

// folderHints says what to give instead of a directory without inventories:
// the newest dated folder in it or one level below, as scan-all and
// check-sites.sh make them.
func folderHints(dir string) []string {
	if newest := newestDated(dir); newest != "" {
		return []string{"The inventories are in dated folders below it. Give one of them, such as the newest: " + newest}
	}
	return []string{"A directory contributes its *.json files, not those in folders below it."}
}

func newestDated(dir string) string {
	best, where := "", ""
	look := func(sub string) {
		for _, name := range subfolders(filepath.Join(dir, sub)) {
			if !datedName.MatchString(name) || name <= best {
				continue
			}
			if files, ok := jsonNames(filepath.Join(dir, sub, name), 0); ok && len(files) > 0 {
				best, where = name, filepath.Join(sub, name)
			}
		}
	}
	look("")
	if best == "" {
		for _, name := range subfolders(dir) {
			look(name)
		}
	}
	if best == "" {
		return ""
	}
	return report.Sanitize(filepath.Join(displayPath(dir), where))
}

// looksLikeInventory reports whether the first argument of fleet find is a path
// to inventories, where the plugin name belongs. A Composer package also has a
// '/', so only what exists counts.
func looksLikeInventory(arg string) bool {
	return isDir(arg) || strings.HasSuffix(arg, ".json") && exists(arg)
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// subfolders lists the directories in dir, without hidden ones and links.
func subfolders(dir string) []string {
	f, err := os.Open(dir)
	if err != nil {
		return nil
	}
	defer f.Close()
	entries, _ := f.ReadDir(maxListed)
	var out []string
	for _, de := range entries {
		if de.IsDir() && !strings.HasPrefix(de.Name(), ".") {
			out = append(out, de.Name())
		}
	}
	slices.Sort(out)
	return out
}

// ------------------------------------------------- mistyped commands and flags

// argError is a message about the arguments that is ready to print.
type argError struct{ msg string }

func (e *argError) Error() string { return e.msg }

var commands = []string{"scan", "scan-all", "rematch", "accept", "report", "fleet", "validate", "schema", "version", "help"}

// commandHint suggests what was meant by an unknown command. It looks only at
// the text, never at the file system.
func commandHint(arg string) string {
	switch strings.ToLower(arg) {
	case "summary", "find", "components", "coverage", "findings", "diff", "brief", "check-answer":
		return "Did you mean: fleetrune fleet " + strings.ToLower(arg)
	case "fetch", "convert", "inspect":
		return "That is a command of the separate program: fleetrune-advisories " + strings.ToLower(arg)
	case "show", "view":
		return "Did you mean: fleetrune report FILE"
	}
	if strings.HasSuffix(arg, ".json") {
		return "To show a saved inventory: fleetrune report FILE"
	}
	if arg == "." || arg == ".." || strings.ContainsRune(arg, '/') {
		return "To scan a site directory: fleetrune scan DIR"
	}
	if s := closest(arg, commands); s != "" {
		return "Did you mean: fleetrune " + s
	}
	return ""
}

// flagAliases are names people know from other programs, with the flag to use
// instead and how to write it. The first that the command has is suggested.
var flagAliases = map[string][][2]string{
	"json":       {{"format", "--format=json"}},
	"csv":        {{"format", "--format=csv"}},
	"markdown":   {{"format", "--format=markdown"}},
	"md":         {{"format", "--format=markdown"}},
	"severity":   {{"min-severity", "--min-severity=LEVEL"}, {"fail-on", "--fail-on=LEVEL"}},
	"level":      {{"min-severity", "--min-severity=LEVEL"}, {"fail-on", "--fail-on=LEVEL"}},
	"output":     {{"out", "--out=DIR"}, {"format", "a redirect, as in: ... --format=json > FILE"}},
	"o":          {{"out", "--out=DIR"}, {"format", "a redirect, as in: ... --format=json > FILE"}},
	"out":        {{"format", "a redirect, as in: ... --format=json > FILE"}},
	"name":       {{"label", "--label=TEXT"}},
	"kev":        {{"exploited", "--exploited=FILE"}},
	"composer":   {{"include-composer", "--include-composer"}},
	"db":         {{"advisories", "--advisories=FILE"}},
	"dataset":    {{"advisories", "--advisories=FILE"}},
	"only-new":   {{"new-only", "--new-only"}},
	"new":        {{"new-only", "--new-only"}},
	"all":        {{"all-findings", "--all-findings"}},
	"nocolor":    {{"no-color", "--no-color"}},
	"no-colour":  {{"no-color", "--no-color"}},
	"monochrome": {{"no-color", "--no-color"}},
}

// suggestFlag adds to the error about an unknown flag which one may have been
// meant. Only names are shown, never values.
func suggestFlag(fs *flag.FlagSet, err error) error {
	if errors.Is(err, flag.ErrHelp) || !strings.HasPrefix(err.Error(), "flag provided but not defined") {
		return err
	}
	msg := flagError(err)
	name := strings.TrimPrefix(msg, "unknown flag --")
	for _, a := range flagAliases[name] {
		if f := fs.Lookup(a[0]); f != nil && (a[1] != "--format=csv" || strings.HasPrefix(fs.Name(), "fleet")) {
			return &argError{msg + "; use " + a[1]}
		}
	}
	var names []string
	fs.VisitAll(func(f *flag.Flag) { names = append(names, f.Name) })
	if s := closest(name, names); s != "" {
		return &argError{msg + "; did you mean --" + s + "?"}
	}
	return err
}

// closest returns the one name that differs from s by at most two letters,
// and by fewer than half of them; "" when there is none or it is not clear.
func closest(s string, names []string) string {
	s = strings.ToLower(s)
	best, dist, tie := "", 3, false
	if len(s) > 40 {
		return ""
	}
	for _, n := range names {
		d := distance(s, n)
		if 2*d >= len(n) || d > dist {
			continue
		}
		best, dist, tie = n, d, d == dist && best != ""
	}
	if tie || dist > 2 {
		return ""
	}
	return best
}

// distance is the number of letters to add, drop, change or swap with their
// neighbour to make a into b.
func distance(a, b string) int {
	d := make([][]int, len(a)+1)
	for i := range d {
		d[i] = make([]int, len(b)+1)
		d[i][0] = i
	}
	for j := range d[0] {
		d[0][j] = j
	}
	for i := 1; i <= len(a); i++ {
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			d[i][j] = min(d[i-1][j]+1, d[i][j-1]+1, d[i-1][j-1]+cost)
			if i > 1 && j > 1 && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				d[i][j] = min(d[i][j], d[i-2][j-2]+1)
			}
		}
	}
	return d[len(a)][len(b)]
}

// ---------------------------------------------------------------- ~

// tilde reports whether path starts with a "~" that the shell left as it was.
func tilde(path string) bool {
	if path != "~" && !strings.HasPrefix(path, "~/") {
		return false
	}
	_, err := os.Lstat("~") // someone may have a directory of that name
	return err != nil
}

const tildeText = `starts with ~, which the shell replaces only at the start of a word without quotes; write "$HOME/..." instead`

// pathFlags are the flags whose value is a path.
var pathFlags = []string{"advisories", "exploited", "accepted", "core-checksums", "wp-cli", "sites-file", "out", "out-dir", "composer-advisories"}

// checkTilde refuses a path in which "~" was not replaced. Without this it
// would only be reported as missing.
func checkTilde(fs *flag.FlagSet, pos []string) error {
	for _, name := range pathFlags {
		f := fs.Lookup(name)
		if f == nil {
			continue
		}
		values := []string{f.Value.String()}
		if l, ok := f.Value.(*listFlag); ok {
			values = *l
		}
		if slices.ContainsFunc(values, tilde) {
			return &argError{"--" + name + " " + tildeText}
		}
	}
	if slices.ContainsFunc(pos, tilde) {
		return &argError{"a path " + tildeText}
	}
	return nil
}
