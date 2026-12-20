package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/fleetrune/fleetrune/internal/accepted"
	"github.com/fleetrune/fleetrune/internal/fleet"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
	"github.com/fleetrune/fleetrune/schemas"
)

var fleetCommands = []string{"summary", "find", "components", "coverage", "updates", "findings", "diff", "brief", "check-answer"}

func cmdFleet(args []string, e env) int {
	if len(args) == 0 {
		// A missing subcommand is a usage error: help goes to stderr so a
		// script that captures stdout gets nothing it could mistake for a view.
		io.WriteString(e.stderr, reflow(helpFleet, termWidth(e.getenv)))
		fmt.Fprintln(e.stderr, "fleetrune: error: fleet needs a subcommand: summary, find, components, coverage, updates, findings, diff, brief or check-answer")
		return exitUsage
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "summary", "find", "components", "coverage", "updates", "findings":
	case "diff":
		return cmdFleetDiff(rest, e)
	case "brief":
		return cmdFleetBrief(rest, e)
	case "check-answer":
		return cmdCheckAnswer(rest, e)
	case "help", "-h", "--help", "-help":
		return e.text(helpFleet)
	default:
		if strings.HasPrefix(sub, "-") {
			return usageErr(e, "fleet needs a subcommand before flags: summary, find, components, coverage, updates, findings, diff, brief or check-answer", "fleet")
		}
		msg := "unknown fleet subcommand " + quoteArg(sub) + " (use summary, find, components, coverage, updates, findings, diff, brief or check-answer)"
		if s := closest(sub, fleetCommands); s != "" {
			msg = "unknown fleet subcommand " + quoteArg(sub) + "; did you mean: fleetrune fleet " + s + "?"
		}
		return usageErr(e, msg, "fleet")
	}

	fs := newFlags("fleet " + sub)
	format := fs.String("format", "text", "")
	noColor := fs.Bool("no-color", false, "")
	var typ, minSev, failOn *string
	var constraint, givenSev, by, advisoryID string
	var workList bool
	var active, inactive bool
	if sub != "summary" && sub != "coverage" {
		fs.BoolVar(&active, "active", false, "")
		fs.BoolVar(&inactive, "inactive", false, "")
	}
	versions := 0 // how often --version was given
	var all bool
	var client clientFlags
	if sub != "updates" {
		client.registerSites(fs)
	}
	var since string
	var drift *bool
	switch sub {
	case "find":
		typ = fs.String("type", "", "")
		fs.Func("version", "", func(s string) error {
			constraint = s
			versions++
			return nil
		})
	case "updates":
		client.register(fs)
		fs.StringVar(&by, "by", "", "")
		fs.BoolVar(&all, "all", false, "")
		fs.StringVar(&since, "since", "", "")
	case "components":
		clientFlag(fs, &client.name)
		drift = fs.Bool("drift", false, "")
	case "summary", "coverage", "findings":
		clientFlag(fs, &client.name)
		fs.StringVar(&by, "by", "", "")
		if sub != "findings" {
			break
		}
		fs.BoolVar(&workList, "work-list", false, "")
		fs.StringVar(&advisoryID, "advisory", "", "")
		minSev = fs.String("min-severity", "", "")
		failOn = fs.String("fail-on", "", "")
	}
	pos, err := parseArgs(fs, rest)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return e.text(helpFleet)
		}
		return usageErr(e, flagError(err), "fleet")
	}
	if msg := client.check(fs, format); msg != "" {
		return usageErr(e, msg, "fleet")
	}
	f, err := fleet.ParseFormat(*format)
	if err != nil || *format == "" {
		return usageErr(e, "--format must be text, markdown, csv or json", "fleet")
	}

	if flagSet(fs, "by") && by != "client" && !(sub == "findings" && by == "site") {
		if sub == "findings" {
			return usageErr(e, "--by must be site or client", "fleet")
		}
		return usageErr(e, "--by must be client", "fleet")
	}
	var filter fleet.Activation
	if active && inactive {
		return usageErr(e, "use only one of --active and --inactive", "fleet")
	}
	if active || inactive {
		if client.enabled() {
			return usageErr(e, "leave out --active and --inactive for a client report", "fleet")
		}
		filter.Active = &active
	}
	var query fleet.Query
	var limit threshold // --fail-on
	if sub == "updates" && flagSet(fs, "since") {
		if client.enabled() {
			return usageErr(e, "leave out --since for a client report", "fleet")
		}
		if since == "" {
			return usageErr(e, "--since needs a directory of earlier inventories", "fleet")
		}
		if f != fleet.FormatText && f != fleet.FormatMarkdown {
			return usageErr(e, "--since needs text or Markdown output", "fleet")
		}
	}
	switch sub {
	case "find":
		if len(pos) == 0 {
			return usageErr(e, "fleet find needs a slug or glob and at least one inventory file or directory", "fleet")
		}
		if looksLikeInventory(pos[0]) && (len(pos) == 1 || !slices.ContainsFunc(pos[1:], exists)) {
			return usageErr(e, "fleet find: the plugin name comes first, then the inventories: fleetrune fleet find SLUG "+shellArg(pos[0]), "fleet")
		}
		if fs.Lookup("type") != nil && *typ == "" && flagSet(fs, "type") {
			return usageErr(e, "--type needs a value (--type=VALUE)", "fleet")
		}
		if versions > 1 {
			// Keeping only the last one would silently answer another question.
			return usageErr(e, "--version can be given only once; for a range, join the comparisons with a comma: --version='>=4.0,<5.3.2'", "fleet")
		}
		if constraint == "" && versions == 1 {
			return usageErr(e, "--version needs a value (--version=VALUE)", "fleet")
		}
		if query, err = fleet.ParseQuery(*typ, pos[0], constraint); err != nil {
			return usageErr(e, "fleet find: "+err.Error(), "fleet")
		}
		pos = pos[1:]
	case "findings":
		if workList && f != fleet.FormatText && f != fleet.FormatMarkdown {
			return usageErr(e, "--work-list needs text or markdown", "fleet")
		}
		if flagSet(fs, "advisory") && !report.ValidAdvisoryID(advisoryID) {
			return usageErr(e, "--advisory needs an advisory ID or CVE number", "fleet")
		}
		if *minSev != "" {
			var ok bool
			if *minSev, givenSev, ok = parseMinSeverity(*minSev); !ok {
				return usageErr(e, minSeverityValues, "fleet")
			}
		}
		if *failOn != "" {
			var ok bool
			if limit, ok = parseThreshold(*failOn); !ok {
				return usageErr(e, failOnValues, "fleet")
			}
		}
	}
	if len(pos) == 0 {
		return usageErr(e, "fleet "+sub+" needs at least one inventory file or directory", "fleet")
	}

	if client.enabled() {
		sites, code := clientInputs(e, pos, client.expected != nil)
		if code != exitOK {
			return code
		}
		return client.write(e, nil, fleet.AsOf(sites, e.now()), func(h fleet.ClientHeader, _, group []fleet.Site) ([]byte, error) {
			return h.Updates(group, all), nil
		})
	}
	files, failed := expandInventoryPaths(e, pos, client.expected != nil)
	sites, loadErrs := fleet.Load(files)
	for _, le := range loadErrs {
		warn(e, "", "skipped "+displayPath(le.Path)+": "+loadReason(le.Err))
	}
	failed += len(loadErrs)
	missing := client.missing(sites)
	if len(sites) == 0 && failed == 0 && client.name != "" && len(missing) == 0 {
		return unknownClient(e, fleet.Clients(sites))
	}
	if len(sites) == 0 && (len(missing) == 0 || failed > 0) {
		for _, p := range pos {
			if isDir(p) {
				if newest := newestDated(p); newest != "" {
					return fail(e, exitFatal, displayPath(p)+": no inventory could be loaded", folderHints(p)...)
				}
			}
		}
		if len(files) == 0 {
			return fail(e, exitFatal, "no inventory files found (a directory contributes its *.json files)",
				"Create inventories with: fleetrune scan DIR --label=NAME --format=json > NAME.json")
		}
		return fail(e, exitFatal, "no inventory could be loaded; nothing to show")
	}
	// An acceptance that has run out since a site was scanned no longer counts.
	// A diff compares the scans as they were.
	sites = fleet.AsOf(sites, e.now())
	if client.name != "" {
		groups := fleet.Clients(sites)
		sites = groups[client.name]
		if len(sites) == 0 && len(missing) == 0 {
			return unknownClient(e, groups)
		}
	}
	var previous []fleet.Site
	if sub == "updates" && since != "" {
		if failed > 0 || slices.ContainsFunc(sites, func(s fleet.Site) bool { return s.Inv.ReleaseData == nil }) {
			return fail(e, exitUsage, "--since needs a readable inventory with release data for each site")
		}
		list, ok := listJSON(since, fleet.MaxFiles, maxOdd)
		if !ok || len(list.odd) > 0 || len(list.names) > fleet.MaxFiles {
			return fail(e, exitFatal, "--since: could not read the inventory directory")
		}
		for i, name := range list.names {
			list.names[i] = filepath.Join(since, name)
		}
		before, errs := fleet.Load(list.names)
		if len(errs) != 0 {
			return fail(e, exitFatal, "--since: "+displayPath(errs[0].Path)+": "+loadReason(errs[0].Err))
		}
		// An empty directory is the baseline on the first night.
		previous = append([]fleet.Site{}, before...)
	}
	if len(missing) > 0 {
		failed++
		if code := client.showMissing(e, missing, f, by == "client"); code != exitOK {
			return code
		}
		if len(sites) == 0 && by != "client" && (f == fleet.FormatText || f == fleet.FormatMarkdown) {
			return exitPartial
		}
	}
	var earlier map[string][]fleet.Site
	if since != "" && (by == "client" || client.name != "") {
		earlier = fleet.Clients(previous)
	}
	var hasNew, hasStale bool
	build := func(name string, sites []fleet.Site) any {
		switch sub {
		case "updates":
			old := previous
			if earlier != nil {
				old = earlier[name]
				if old == nil {
					old = []fleet.Site{}
				}
			}
			l := filter.SelectUpdates(sites, old, all)
			hasNew = hasNew || l.HasNew()
			hasStale = hasStale || l.HasStale()
			return l
		case "coverage":
			return fleet.Coverage(sites)
		case "summary":
			return fleet.Summary(sites, e.now())
		case "find":
			query.Activation = filter
			return fleet.Search(sites, query)
		case "components":
			return filter.Components(sites, *drift)
		default:
			l := filter.SelectFindings(sites, *minSev, advisoryID, by == "site")
			l.Given = givenSev
			l.WorkOnly = workList
			if limit.checksums {
				l.CoreFiles = fleet.CoreFiles(sites)
			}
			return l
		}
	}
	var view any
	if by == "client" {
		view = fleet.ByClient(sites, missing, build)
	} else {
		view = build(client.name, sites)
	}
	// findings carries the attribution in its last column; the other views
	// hold only counts.
	where := ""
	if sub == "findings" {
		where = " (also in the CSV, column \"attribution\")"
	}
	if code := writeView(e, view, f, *noColor, limit.findings(), where); code != exitOK {
		return code
	}

	code := exitOK
	if failed > 0 {
		code = exitPartial
	}
	if hasNew {
		return exitThreshold
	}
	if hasStale {
		return exitStale
	}
	if r, ok := view.(fleet.FindResult); ok && f == fleet.FormatCSV && len(r.Hits) == 0 {
		// The header alone does not say whether anything was searched.
		what := "no match in " + plural(r.Searched, "inventory", "inventories")
		if r.Searched == 0 {
			what = "no inventory has the list that was asked for, so this says nothing"
		} else if r.OtherVersions > 0 {
			what += "; " + plural(r.OtherVersions, "site has", "sites have") + " it in another version"
		}
		fmt.Fprintf(e.stderr, "fleetrune: note: %s\n", what)
	}
	if sub == "findings" && limit != (threshold{}) {
		// The display filters never narrow the threshold.
		n, acceptedCount := 0, 0
		for _, site := range sites {
			open, accepted := report.CountedFindings(site.Inv)
			n += limit.count(open)
			acceptedCount += limit.count(accepted)
		}
		if s := limit.text(n, acceptedCount, "finding", "findings"); s != "" {
			fmt.Fprintf(e.stderr, "fleetrune: %s\n", s)
		}
		if limit.checksums {
			for _, s := range sites {
				if s.Inv.CoreChecksums.Changes() > 0 {
					n++
					warn(e, "", "--fail-on="+limit.String()+": core files differ or are missing on "+s.Name)
				}
				for _, c := range report.IncompleteChecks(s.Inv) {
					if c.ID == model.CheckCoreChecksums {
						code = exitPartial
					}
				}
			}
		}
		if limit.findings() && warnNotChecked(e, sites, limit) {
			code = exitPartial
		}
		if limit.incomplete {
			for _, s := range sites {
				if limit.warnIncomplete(e, s.Inv, s.Name) {
					code = exitIncomplete
				}
			}
		}
		if n > 0 {
			code = exitThreshold
		}
	}
	return code
}

// warnNotChecked names the sites that --fail-on cannot answer for: those
// without an advisory result, those where only one of the two datasets was
// used although there was something for the other, those whose scan was
// partial, for which scan exits 1 too, and for exploited those scanned without
// that list. It reports whether there is one.
func warnNotChecked(e env, sites []fleet.Site, limit threshold) bool {
	var not, packagesOnly, packagesNot, partly, causes, noList []string
	for _, s := range sites {
		failed := slices.ContainsFunc(s.Inv.Checks, func(c model.Check) bool {
			return c.ID == model.CheckAdvisories && c.Status == model.CheckFailed
		})
		name := siteSubject(s.Name, "")
		if s.Inv.Findings == nil || failed {
			not = append(not, name)
			continue
		}
		switch {
		case s.Inv.Advisories == nil:
			packagesOnly = append(packagesOnly, name)
		case fleet.CheckedPartly(s.Inv) != "":
			partly, causes = append(partly, name), append(causes, fleet.CheckedPartly(s.Inv))
		}
		if fleet.ComposerUnchecked(s.Inv) {
			packagesNot = append(packagesNot, name)
		}
		if limit.exploited && s.Inv.KnownExploited == nil {
			noList = append(noList, name)
		}
	}
	type line struct {
		names      []string
		what, hint string
	}
	lines := []line{
		{not, "not checked for vulnerabilities", ". Scan with --advisories=FILE"},
		{packagesOnly, "only Composer packages checked, not core, plugins and themes", ". Scan with the WordPress dataset as well: --advisories can be given twice"},
		{packagesNot, "Composer packages listed but not checked", ". Scan with the Composer dataset as well: --advisories can be given twice"},
	}
	for _, p := range fleet.ByCause("only partly checked", partly, causes) {
		lines = append(lines, line{p.Sites, p.Text, ""})
	}
	lines = append(lines, line{noList, "scanned without --exploited, so nothing is known about exploited findings there", ""})
	found := false
	for _, x := range lines {
		if len(x.names) > 0 {
			warn(e, "", "--fail-on="+limit.String()+": "+x.what+": "+firstFew(x.names)+x.hint)
			found = true
		}
	}
	return found
}

// attributionOf returns a view's attribution texts.
func attributionOf(v any) []string {
	switch x := v.(type) {
	case fleet.ClientViews:
		var texts []string
		for _, c := range x.ByClient {
			texts = append(texts, attributionOf(c.View)...)
		}
		slices.Sort(texts)
		return slices.Compact(texts)
	case fleet.FleetSummary:
		return x.Attribution
	case fleet.FindResult:
		return x.Attribution
	case fleet.FindingList:
		return x.Attribution
	case fleet.DiffResult:
		return x.Attribution
	case fleet.FleetDiff:
		return x.Attribution
	}
	return nil
}

func flagSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) { set = set || f.Name == name })
	return set
}

// expandPaths replaces each directory argument by its direct *.json
// children: sorted, regular files only (a symlink is not followed), hidden
// files skipped, no recursion. Files are passed through as given. The
// directory is read in chunks and reading stops once more than
// fleet.MaxFiles names were collected, so a huge directory costs bounded
// memory; fleet.Load then reports the excess.
//
// Every directory that contributes nothing is named on stderr and counted in
// failed, because the sites the caller expects from it are missing from the
// answer. Files that look like an inventory and are not read are named too.
func expandPaths(e env, args []string) ([]string, int) {
	return expandInventoryPaths(e, args, false)
}

func expandInventoryPaths(e env, args []string, allowEmpty bool) (out []string, failed int) {
	for _, a := range args {
		st, err := os.Stat(a)
		if err != nil || !st.IsDir() {
			out = append(out, a) // fleet.Load reports missing or odd files
			continue
		}
		l, ok := listJSON(a, fleet.MaxFiles+1-len(out), maxOdd)
		switch {
		case !ok:
			warn(e, "", "skipped "+displayPath(a)+": directory could not be read")
			failed++
		case len(l.names) == 0:
			if allowEmpty && len(l.odd) == 0 {
				continue
			}
			failed++
			msg := "skipped " + displayPath(a) + ": no inventory files in it"
			if odd := append(l.odd, l.quiet...); len(odd) > 0 {
				msg += ". Not read: " + firstFew(odd)
			} else {
				msg += ". " + folderHints(a)[0]
			}
			warn(e, "", msg)
		case len(l.odd) > 0:
			warn(e, "", displayPath(a)+": not read: "+firstFew(l.odd))
		}
		for _, n := range l.names {
			out = append(out, filepath.Join(a, n))
		}
	}
	return out, failed
}

// folderList is what a directory has of inventories.
type folderList struct {
	names []string // to be loaded, sorted
	// What else looks like an inventory, with the reason why it is not read.
	// quiet is worth naming only when names is empty.
	odd, quiet []string
	// earlier are the names without ".old" of the files that scan-all kept from
	// an earlier run because it could not scan the site again.
	earlier []string
}

// maxOdd bounds the files that are remembered only to be named.
const maxOdd = 1000

// listJSON lists up to limit+1 candidate inventory names in dir. Entries are
// read 256 at a time; scanning stops early when the limit is exceeded (the
// caller only needs to know that it was). most bounds each of the other lists.
func listJSON(dir string, limit, most int) (folderList, bool) {
	var l folderList
	f, err := os.Open(dir)
	if err != nil {
		return l, false
	}
	defer f.Close()
	note := func(to *[]string, name, why string) {
		if len(*to) < most {
			*to = append(*to, report.Sanitize(name)+" ("+why+")")
		}
	}
	for len(l.names) <= max(limit, 0) {
		entries, err := f.ReadDir(256)
		for _, de := range entries {
			n := de.Name()
			lower := strings.ToLower(n)
			switch {
			case de.IsDir():
			case strings.HasSuffix(lower, ".json.old"):
				note(&l.quiet, n, "from an earlier scan")
				if len(l.earlier) < most {
					l.earlier = append(l.earlier, n[:len(n)-len(".old")])
				}
			case !strings.HasSuffix(lower, ".json"):
			case strings.HasPrefix(n, "."):
				note(&l.quiet, n, "hidden")
			case de.Type()&os.ModeSymlink != 0:
				note(&l.odd, n, "a symbolic link")
			case !de.Type().IsRegular():
				note(&l.odd, n, "not a regular file")
			case !strings.HasSuffix(n, ".json"):
				note(&l.odd, n, `the name must end in ".json"`)
			default:
				l.names = append(l.names, n)
			}
		}
		if err == io.EOF || (err == nil && len(entries) == 0) {
			break
		}
		if err != nil {
			return folderList{}, false
		}
	}
	for _, x := range [][]string{l.names, l.odd, l.quiet} {
		sort.Strings(x)
	}
	return l, true
}

// jsonNames is the part of listJSON that is loaded.
func jsonNames(dir string, limit int) ([]string, bool) {
	l, ok := listJSON(dir, limit, maxOdd)
	return l.names, ok
}

// loadReason gives the fixed text of a load error; fleet and report errors
// carry no file content, but anything unexpected is replaced.
func loadReason(err error) string {
	var ve *report.ValidationError
	switch {
	case errors.As(err, &ve):
		return "not a valid FleetRune inventory (" + report.Sanitize(ve.Error()) + ")"
	case errors.Is(err, report.ErrInvalidJSON):
		return "not valid JSON"
	case errors.Is(err, report.ErrTooLarge), errors.Is(err, fleet.ErrNotFound), errors.Is(err, fleet.ErrNotRegular),
		errors.Is(err, fleet.ErrUnreadable), errors.Is(err, fleet.ErrChanged), errors.Is(err, fleet.ErrTooManyFiles),
		errors.Is(err, report.ErrRead):
		return err.Error()
	}
	return "could not be loaded"
}

// cmdValidate checks inventory files: one line per file, valid files on
// stdout, the others as errors on stderr; exit 0 only when all are valid.
func cmdValidate(args []string, e env) int {
	fs := newFlags("validate")
	fs.Bool("no-color", false, "") // accepted for symmetry with scan; the output is never coloured
	pos, err := parseArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return e.text(helpValidate)
		}
		return usageErr(e, flagError(err), "validate")
	}
	if len(pos) == 0 {
		return usageErr(e, "validate needs at least one inventory file or directory", "validate")
	}
	code := exitOK
	n := 0
	for _, a := range pos {
		files, failed := expandPaths(e, []string{a})
		if failed > 0 {
			code = exitFatal // expandPaths said why
			continue
		}
		for _, f := range files {
			if n++; n > fleet.MaxFiles {
				return fail(e, exitFatal, fmt.Sprintf("more than %s files; validate them in smaller groups", report.FormatInt(fleet.MaxFiles)))
			}
			valid, wrote := validateOne(e, f)
			if !wrote {
				return exitFatal // stdout failed, not the file: stop
			}
			if !valid {
				code = exitFatal
			}
		}
	}
	return code
}

// validateOne checks one file and prints its line. wrote is false when the
// line could not be written to stdout.
func validateOne(e env, path string) (valid, wrote bool) {
	sites, errs := fleet.Load([]string{path})
	if len(errs) > 0 && accepted.Recognise(path) {
		return validateAccepted(e, path)
	}
	if len(errs) > 0 || len(sites) != 1 {
		reason, verdict := "could not be loaded", "cannot read"
		if len(errs) > 0 {
			reason = loadReason(errs[0].Err)
			var ve *report.ValidationError
			if errors.As(errs[0].Err, &ve) || errors.Is(errs[0].Err, report.ErrInvalidJSON) {
				verdict = "invalid"
			}
		}
		fail(e, exitFatal, displayPath(path)+": "+verdict+": "+reason)
		return false, true
	}
	inv := sites[0].Inv
	when := "scanned " + report.FormatTime(inv.CollectedAt)
	if inv.Rematched {
		when = "collected " + report.FormatTime(inv.CollectedAt) + ", rematched " + report.FormatTime(inv.MatchedAt)
	}
	return true, e.write([]byte(fmt.Sprintf("%s: valid FleetRune inventory (schema %s, %s, %s)\n",
		displayPath(path), inv.SchemaVersion, inv.Status, when))) == exitOK
}

// validateAccepted is validateOne for an accepted file. It
// checks what a scan checks, except that the file is outside the site.
func validateAccepted(e env, path string) (valid, wrote bool) {
	f, err := accepted.Load(path, nil, e.now())
	if err != nil {
		reason, hints := "could not be read", []string(nil)
		var ae *accepted.Error
		if errors.As(err, &ae) {
			reason, hints = strings.TrimPrefix(ae.Reason, "the accepted file is invalid: "), ae.Hints
		}
		fail(e, exitFatal, displayPath(path)+": invalid: "+reason, hints...)
		return false, true
	}
	what := "no entries"
	if f.Len() > 0 {
		current, soon, expired := f.Count(e.now())
		what = plural(f.Len(), "entry", "entries") + ": " + report.FormatInt(current) + " current"
		if soon > 0 {
			what += fmt.Sprintf(", %s of them expiring within %d days", report.FormatInt(soon), accepted.SoonDays)
		}
		if expired > 0 {
			what += "; " + report.FormatInt(expired) + " expired"
		}
	}
	return true, e.write([]byte(displayPath(path)+": valid accepted file ("+what+")\n")) == exitOK
}

func cmdSchema(args []string, e env) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		return e.text(helpSchema)
	}
	if len(args) != 1 {
		return usageErr(e, "schema takes one name: inventory, advisories, accepted, exploited, brief or answer", "schema")
	}
	switch args[0] {
	case "inventory":
		return e.write(schemas.Inventory)
	case "advisories":
		return e.write(schemas.Advisories)
	case "accepted":
		return e.write(schemas.Accepted)
	case "exploited":
		return e.write(schemas.Exploited)
	case "brief":
		return e.write(schemas.Brief)
	case "answer":
		return e.write(schemas.Answer)
	}
	return usageErr(e, "unknown schema "+quoteArg(args[0])+" (use inventory, advisories, accepted, exploited, brief or answer)", "schema")
}
