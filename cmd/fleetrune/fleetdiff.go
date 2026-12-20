package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/fleetrune/fleetrune/internal/fleet"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
)

// cmdFleetDiff compares two inventories of one site, or two directories of
// inventories site by site. Two files without a filter keep the view and the
// JSON and CSV they have always had; everything else uses fleet.FleetDiff.
func cmdFleetDiff(args []string, e env) int {
	fs := newFlags("fleet diff")
	var client clientFlags
	client.register(fs)
	format := fs.String("format", "text", "")
	noColor := fs.Bool("no-color", false, "")
	minSev := fs.String("min-severity", "", "")
	newOnly := fs.Bool("new-only", false, "")
	failOn := fs.String("fail-on", "", "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return e.text(helpFleet)
		}
		return usageErr(e, flagError(err), "fleet")
	}
	if msg := client.check(fs, format); msg != "" {
		return usageErr(e, msg, "fleet")
	}
	if client.enabled() && (*newOnly || flagSet(fs, "min-severity") || flagSet(fs, "fail-on")) {
		return usageErr(e, "leave out --new-only, --min-severity and --fail-on for a client report", "fleet")
	}
	f, err := fleet.ParseFormat(*format)
	if err != nil || *format == "" {
		return usageErr(e, "--format must be text, markdown, csv or json", "fleet")
	}
	for _, name := range []string{"min-severity", "fail-on"} {
		if flagSet(fs, name) && fs.Lookup(name).Value.String() == "" {
			return usageErr(e, "--"+name+" needs a value (--"+name+"=VALUE)", "fleet")
		}
	}
	min, given, askedExploited := "", "", strings.Contains(*minSev, "exploited")
	if *minSev != "" {
		var ok bool
		if min, given, ok = parseMinSeverity(*minSev); !ok {
			return usageErr(e, minSeverityValues, "fleet")
		}
	}
	var limit threshold
	if *failOn != "" {
		var ok bool
		if limit, ok = parseThreshold(*failOn); !ok || limit.incomplete {
			return usageErr(e, diffFailOnValues, "fleet")
		}
	}
	if len(pos) != 2 {
		return usageErr(e, "fleet diff takes exactly two inventory files or two directories: OLD NEW", "fleet")
	}
	exploited := askedExploited || limit.exploited

	var d fleet.FleetDiff
	var view any
	var missing map[string][]string
	failed := 0
	switch oldDir, newDir := isDir(pos[0]), isDir(pos[1]); {
	case oldDir != newDir:
		return usageErr(e, "fleet diff compares two inventory files, or two directories, not one of each", "fleet")
	case oldDir:
		if sameFile(pos[0], pos[1]) {
			return usageErr(e, "fleet diff was given the same directory twice; give the older one first and then the newer one", "fleet")
		}
		if client.enabled() {
			old, code := clientInputs(e, pos[:1], false)
			if code != exitOK {
				return code
			}
			now, code := clientInputs(e, pos[1:], client.expected != nil)
			if code != exitOK {
				return code
			}
			return client.write(e, old, now, func(h fleet.ClientHeader, before, after []fleet.Site) ([]byte, error) {
				return h.Monthly(fleet.DiffFleets(before, after, false, nil))
			})
		}
		var sites [2][]fleet.Site
		var notLoaded []string
		for i, dir := range pos {
			allowEmpty := i == 1 && client.expected != nil
			files, n := expandInventoryPaths(e, []string{dir}, allowEmpty)
			loaded, loadErrs := fleet.Load(files)
			failed += n + len(loadErrs)
			for _, le := range loadErrs {
				warn(e, "", "skipped "+displayPath(le.Path)+": "+loadReason(le.Err))
				notLoaded = append(notLoaded, filepath.Base(displayPath(dir))+"/"+report.Sanitize(filepath.Base(le.Path)))
			}
			if len(loaded) == 0 && (!allowEmpty || n+len(loadErrs) > 0) {
				return fail(e, exitFatal, displayPath(dir)+": no inventory could be loaded, so there is nothing to compare", folderHints(dir)...)
			}
			sites[i] = loaded
		}
		missing = client.missing(sites[1])
		d = fleet.DiffFleets(sites[0], sites[1], exploited, notLoaded)
		shown := d.Filter(min, *newOnly)
		shown.Given = given
		view = shown
	default:
		sites, loadErrs := fleet.Load(pos)
		for _, le := range loadErrs {
			warn(e, "", "skipped "+displayPath(le.Path)+": "+loadReason(le.Err))
		}
		if len(sites) == 0 {
			return fail(e, exitFatal, "no inventory could be loaded; nothing to show")
		}
		if len(sites) != 2 {
			return fail(e, exitFatal, "fleet diff needs both inventories to load")
		}
		if client.enabled() {
			if sites[0].Inv.Client != sites[1].Inv.Client {
				return fail(e, exitFatal, "the two inventories have different client IDs")
			}
			return client.write(e, sites[:1], sites[1:], func(h fleet.ClientHeader, before, after []fleet.Site) ([]byte, error) {
				if len(after) == 0 {
					return h.Monthly(fleet.DiffFleets(before, after, false, nil))
				}
				return h.Monthly(fleet.DiffSites(before[0], after[0], false))
			})
		}
		missing = client.missing(sites[1:])
		one := fleet.Diff(sites[0], sites[1])
		for _, w := range one.Warnings {
			warn(e, "", w)
		}
		d = fleet.DiffSites(sites[0], sites[1], exploited)
		view = one
		if min != "" || *newOnly {
			shown := d.Filter(min, *newOnly)
			shown.Given = given
			view = shown
		}
	}

	if len(missing) > 0 {
		failed++
		if code := client.showMissing(e, missing, f, false); code != exitOK {
			return code
		}
	}
	if code := writeView(e, view, f, *noColor, limit.findings(), " (also in the CSV, column \"attribution\")"); code != exitOK {
		return code
	}
	code := exitOK
	if failed > 0 {
		code = exitPartial
	}
	if limit == (threshold{}) {
		return code
	}
	// Everything counts, also what the filters leave out of the view.
	n, accepted := d.Count(func(f model.Finding) bool { return limit.met(f) }, limit.exploited)
	if s := limit.text(n, accepted, "new finding", "new findings"); s != "" {
		fmt.Fprintf(e.stderr, "fleetrune: %s\n", s)
	}
	if limit.checksums {
		added, incomplete := d.CoreCounts()
		if added > 0 {
			fmt.Fprintf(e.stderr, "fleetrune: --fail-on=%s: %s\n", limit, plural(added, "new core file difference", "new core file differences"))
			n += added
		}
		if incomplete {
			code = exitPartial
		}
	}
	if !limit.findings() {
		if n > 0 {
			return exitThreshold
		}
		return code
	}
	for _, u := range d.Unanswered() {
		if !limit.exploited && strings.HasPrefix(u.Text, fleet.ProblemText(fleet.ProblemNoExploitedList)) {
			// Not what --fail-on asks: text shows it in the view.
			if f == fleet.FormatCSV || f == fleet.FormatJSON {
				warn(e, "", u.Text+": "+firstFew(u.Sites))
			}
			continue
		}
		text := "--fail-on=" + limit.String() + ": " + lowerFirst(u.Text) + ": " + firstFew(u.Sites)
		if u.Known { // not new, so not what a diff fails on
			fmt.Fprintf(e.stderr, "fleetrune: note: %s\n", text)
			continue
		}
		warn(e, "", text)
		code = exitPartial
	}
	if n > 0 {
		return exitThreshold
	}
	return code
}

// writeView renders a fleet view to stdout. CSV has the attribution in its
// last column when inCSV says so; either way it is shown on stderr, where a
// person sees it. With CSV and JSON, stderr also says what text says about the
// filter and about what was not checked; failOn is true when --fail-on names
// the sites without an answer.
func writeView(e env, view any, f fleet.Format, noColor, failOn bool, inCSV string) int {
	opts := report.Options{Width: termWidth(e.getenv), Now: e.now()}
	if f == fleet.FormatText {
		opts.Color = useColor(e.stdoutTTY, noColor, e.getenv)
	}
	var out bytes.Buffer
	if err := fleet.Render(&out, view, f, opts); err != nil {
		return fail(e, exitFatal, "could not render the view")
	}
	if code := e.write(out.Bytes()); code != exitOK {
		return code
	}
	if f == fleet.FormatCSV {
		for _, a := range fleet.AttributionOf(view) {
			fmt.Fprintf(e.stderr, "fleetrune: note: attribution required by the advisory data source%s: %s\n", inCSV, report.Sanitize(a))
		}
	}
	if f == fleet.FormatCSV || f == fleet.FormatJSON {
		for _, m := range fleet.Messages(view, failOn) {
			if m.Warning {
				warn(e, "", report.Sanitize(m.Text))
			} else {
				fmt.Fprintf(e.stderr, "fleetrune: note: %s\n", report.Sanitize(m.Text))
			}
		}
	}
	return exitOK
}

func isDir(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.IsDir()
}

func sameFile(a, b string) bool {
	x, err1 := os.Stat(a)
	y, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(x, y)
}
