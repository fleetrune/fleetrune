package main

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/fleetrune/fleetrune/internal/fleet"
	"github.com/fleetrune/fleetrune/internal/report"
)

// listMissing is scan-all --missing: which sites of the list have no usable result in
// the folder. It opens no site. The file names are those that a run would write, and
// each site is on a line of its own that is never wrapped. It always prints something:
// no output must not be taken for a good answer.
func listMissing(req scanAllRequest, e env) int {
	names, warnings, problem := nameSites(req.sites)
	if problem != "" {
		return fail(e, exitUsage, problem, "Give each site a label of its own in --sites-file; a line is the label, a tab and the directory.")
	}
	l, ok := listJSON(req.out, maxCounted, maxCounted)
	if !ok {
		return fail(e, exitFatal, "the folder given as --out could not be read", "Give the folder with the results, such as the newest one in your inventories.")
	}
	for _, w := range warnings {
		warn(e, "", w)
	}
	// Not every disk tells Shop.json from shop.json, and then a run keeps the old name.
	there, earlier := map[string]string{}, map[string]bool{}
	for _, n := range l.names {
		there[strings.ToLower(n)] = n
	}
	for _, n := range l.earlier {
		earlier[strings.ToLower(n)] = true
	}
	var b strings.Builder
	count := 0
	for _, n := range names {
		why := ""
		file, ok := there[strings.ToLower(n.file)]
		switch {
		case ok:
			loaded, errs := fleet.Load([]string{filepath.Join(req.out, file)})
			if len(loaded) != 1 || len(errs) > 0 {
				why = "the file cannot be read as a result; see fleetrune validate"
			} else if label := loaded[0].Inv.Label; label != nil && *label != n.label {
				why = "the file is the result of another site, with another label"
			}
		case earlier[strings.ToLower(n.file)]:
			why = "the last scan failed, and only an earlier result is there"
		default:
			why = "no file"
		}
		if why != "" {
			count++
			fmt.Fprintf(&b, "  %s (%s): %s\n", strings.Join(strings.Fields(report.Sanitize(n.label)), " "), n.file, why)
		}
	}
	if count == 0 {
		return e.write([]byte("Every site on the list has a result in this folder: " + plural(len(names), "site", "sites") + ".\n"))
	}
	if code := e.write([]byte("No result in this folder for " + report.FormatInt(count) + " of " + plural(len(names), "site", "sites") + " on the list:\n" + b.String())); code != exitOK {
		return code
	}
	return exitPartial
}
