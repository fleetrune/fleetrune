package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"maps"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fleetrune/fleetrune/internal/accepted"
	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/buildinfo"
	"github.com/fleetrune/fleetrune/internal/checksums"
	"github.com/fleetrune/fleetrune/internal/clock"
	"github.com/fleetrune/fleetrune/internal/exploited"
	"github.com/fleetrune/fleetrune/internal/fsread"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/optionfile"
	"github.com/fleetrune/fleetrune/internal/pathid"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/releases"
	"github.com/fleetrune/fleetrune/internal/report"
	"github.com/fleetrune/fleetrune/internal/scanner"
	"github.com/fleetrune/fleetrune/internal/wpcli"
)

type scanFlags struct {
	component                                                                          bool
	slugs, unversioned, ages                                                           listFlag
	client                                                                             string
	releasePath, releaseAge, wpCLIAge                                                  string
	format, accepted, checksums, exploited, failOn, maxAge, coreDir, contentDir, label string
	advisories, wpCLI                                                                  listFlag
	includeComposer, composerIfPresent, noComposerDev, offline, dryRun, noColor        bool
	explain, listChecks, listFields, allFindings, pluginCoverage                       bool
	set                                                                                map[string]bool
}

// Keep the boolean forms of --include-composer. With if-present the
// check is enabled only on sites with a lockfile.
func composerFlag(fs *flag.FlagSet, enabled, optional *bool) {
	fs.BoolFunc("include-composer", "", func(value string) error {
		*optional = value == "if-present"
		if *optional {
			*enabled = true
			return nil
		}
		var err error
		*enabled, err = strconv.ParseBool(value)
		return err
	})
}

func scanFlagSet(f *scanFlags) *flag.FlagSet {
	fs := newFlags("scan")
	fs.BoolVar(&f.component, "component", false, "")
	fs.Var(&f.slugs, "slug", "")
	fs.Var(&f.unversioned, "composer-unversioned", "")
	fs.StringVar(&f.format, "format", "text", "")
	fs.Var(&f.advisories, "advisories", "")
	fs.Var(&f.ages, "advisory-age", "")
	fs.StringVar(&f.accepted, "accepted", "", "")
	fs.StringVar(&f.wpCLIAge, "max-wp-cli-age", "7d", "")
	fs.Var(&f.wpCLI, "wp-cli", "")
	fs.StringVar(&f.checksums, "core-checksums", "", "")
	fs.StringVar(&f.releasePath, "releases", "", "")
	fs.StringVar(&f.releaseAge, "max-release-age", "7d", "")
	fs.StringVar(&f.exploited, "exploited", "", "")
	fs.StringVar(&f.failOn, "fail-on", "", "")
	fs.StringVar(&f.maxAge, "max-advisory-age", "7d", "")
	fs.StringVar(&f.coreDir, "core-dir", "", "")
	fs.StringVar(&f.contentDir, "content-dir", "", "")
	clientFlag(fs, &f.client)
	fs.StringVar(&f.label, "label", "", "")
	composerFlag(fs, &f.includeComposer, &f.composerIfPresent)
	fs.BoolVar(&f.noComposerDev, "no-composer-dev", false, "")
	fs.BoolVar(&f.offline, "offline", false, "")
	fs.BoolVar(&f.dryRun, "dry-run", false, "")
	fs.BoolVar(&f.noColor, "no-color", false, "")
	fs.BoolVar(&f.pluginCoverage, "plugin-coverage", false, "")
	fs.BoolVar(&f.allFindings, "all-findings", false, "")
	fs.BoolVar(&f.explain, "explain", false, "")
	fs.BoolVar(&f.listChecks, "list-checks", false, "")
	fs.BoolVar(&f.listFields, "list-data-fields", false, "")
	return fs
}

// scanRequest is a fully validated scan command line.
type scanRequest struct {
	info     string // "explain", "list-checks", "list-data-fields" or ""
	dir      string
	format   report.Format
	failOn   threshold
	maxAge   time.Duration
	opts     scanner.Options
	dryRun   bool
	noColor  bool
	composer bool
	where    string // scan-all: "argument 2" or "--sites-file line 7"

	allFindings bool // --all-findings: detail every finding in text
}

// parseScan validates the scan command line. On error it returns a
// controlled one-line message.
func parseScan(args []string) (scanRequest, error) {
	var f scanFlags
	fs := scanFlagSet(&f)
	pos, err := parseArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return scanRequest{info: "help"}, nil
		}
		return scanRequest{}, errors.New(flagError(err))
	}
	f.set = map[string]bool{}
	fs.Visit(func(fl *flag.Flag) { f.set[fl.Name] = true })

	var req scanRequest
	infos := 0
	for name, on := range map[string]bool{"explain": f.explain, "list-checks": f.listChecks, "list-data-fields": f.listFields} {
		if on {
			req.info = name
			infos++
		}
	}
	if infos > 1 {
		return req, errors.New("use one of --explain, --list-checks and --list-data-fields at a time")
	}
	if req.info != "" {
		for name := range f.set {
			if name != req.info && name != "no-color" && name != "offline" {
				return req, fmt.Errorf("--%s cannot be combined with --%s", req.info, name)
			}
		}
		if len(pos) > 0 {
			return req, fmt.Errorf("--%s describes the tool and takes no directory; to see what a scan of a directory would read, use: fleetrune scan DIR --dry-run", req.info)
		}
		req.noColor = f.noColor
		return req, nil
	}

	switch len(pos) {
	case 0:
		return req, errors.New("scan needs the WordPress directory to scan: fleetrune scan DIR")
	case 1:
	default:
		return req, fmt.Errorf("scan takes exactly one directory, got %d arguments (put flag values after '=', e.g. --label=\"Acme Ltd\")", len(pos))
	}
	req.dir = pos[0]
	if req.dir == "" {
		return req, errors.New("the scan directory must not be empty")
	}
	if req.format, err = report.ParseFormat(f.format); err != nil || f.format == "" {
		return req, errors.New("--format must be text, json or markdown")
	}
	for _, name := range []string{"releases", "max-release-age", "accepted", "core-checksums", "exploited", "core-dir", "content-dir", "label", "fail-on", "max-advisory-age", "max-wp-cli-age"} {
		if f.set[name] && strings.TrimSpace(map[string]string{
			"releases": f.releasePath, "max-release-age": f.releaseAge, "core-checksums": f.checksums, "accepted": f.accepted, "exploited": f.exploited, "core-dir": f.coreDir, "content-dir": f.contentDir,
			"label": f.label, "fail-on": f.failOn, "max-advisory-age": f.maxAge, "max-wp-cli-age": f.wpCLIAge,
		}[name]) == "" {
			return req, fmt.Errorf("--%s needs a value (--%s=VALUE)", name, name)
		}
	}
	releaseAge, err := releaseOptions(f.releasePath, f.releaseAge)
	if err != nil {
		return req, err
	}
	if len(f.wpCLI) > 1 {
		return req, errors.New("give --wp-cli once, with both lists in one file")
	}
	if len(f.wpCLI) == 1 && (f.wpCLI.blank() || strings.HasPrefix(f.wpCLI[0], "-")) {
		return req, errors.New("--wp-cli needs a file (--wp-cli=FILE)")
	}
	if strings.HasPrefix(f.checksums, "-") {
		return req, errors.New("--core-checksums needs a file or directory (--core-checksums=FILE or DIR)")
	}
	if f.advisories.blank() {
		return req, errors.New("--advisories needs a value (--advisories=FILE)")
	}
	for name, v := range map[string]string{"core-dir": f.coreDir, "content-dir": f.contentDir} {
		if strings.HasPrefix(v, "-") {
			// "--content-dir --format=json" makes the next flag the value.
			return req, fmt.Errorf("--%s=%s looks like a flag; give the directory as --%s=PATH", name, quoteArg(v), name)
		}
	}
	if f.failOn != "" {
		var ok bool
		switch req.failOn, ok = parseThreshold(f.failOn); {
		case !ok:
			return req, errors.New(failOnValues)
		case req.failOn.checksums && f.checksums == "":
			return req, errors.New(failOnNeedsChecksums)
		case req.failOn.findings() && len(f.advisories) == 0:
			return req, errors.New(failOnNeedsDataset)
		case req.failOn.exploited && f.exploited == "":
			return req, errors.New(failOnNeedsList)
		}
	}
	if f.accepted != "" && len(f.advisories) == 0 {
		return req, errors.New(acceptedNeedsDataset)
	}
	if f.exploited != "" && len(f.advisories) == 0 {
		return req, errors.New(exploitedNeedsDataset)
	}
	if len(f.slugs) > 1 || f.slugs.blank() {
		return req, errors.New("give --slug once with a plugin or theme slug")
	}
	if f.component && !f.set["include-composer"] {
		f.includeComposer, f.composerIfPresent = true, true
	}
	if f.component && !f.includeComposer {
		return req, errors.New("--component reads composer.lock when present")
	}
	if f.noComposerDev && !f.includeComposer {
		return req, errors.New(noDevNeedsComposer)
	}
	if req.maxAge, err = parseAge(f.maxAge); err != nil {
		return req, errors.New("--max-advisory-age must be a positive duration such as 7d, 36h or 90m")
	}
	req.dryRun, req.noColor, req.composer = f.dryRun, f.noColor, f.includeComposer
	if f.pluginCoverage && len(f.advisories) == 0 {
		return req, errors.New("--plugin-coverage needs --advisories")
	}
	wpAge, err := parseAge(f.wpCLIAge)
	if err != nil {
		return req, errors.New(wpCLIAgeError)
	}
	req.allFindings = f.allFindings
	req.opts = scanner.Options{
		Component: f.component, ComposerUnversioned: f.unversioned,
		PluginCoverage: f.pluginCoverage, MaxWPCLIAge: wpAge, ReleasesPath: f.releasePath, MaxReleaseAge: releaseAge,
		Root: req.dir, CoreDir: f.coreDir, ContentDir: f.contentDir, IncludeComposer: f.includeComposer, ComposerIfPresent: f.composerIfPresent, NoComposerDev: f.noComposerDev,
		AdvisoryPaths: f.advisories, MaxAdvisoryAge: req.maxAge, Label: f.label, Client: f.client, Version: buildinfo.Version,
		CoreChecksumsPath: f.checksums, AcceptedPath: f.accepted, ExploitedPath: f.exploited,
	}
	if req.opts.AdvisoryAges, err = advisoryAges(f.ages); err != nil {
		return req, err
	}
	if len(f.slugs) == 1 {
		req.opts.Slug = f.slugs[0]
	}
	if len(f.wpCLI) == 1 {
		req.opts.WPCLIPath = f.wpCLI[0]
	}
	return req, nil
}

// Source names stay the same when a file moves or is used by just one site.
func advisoryAges(values []string) (map[string]time.Duration, error) {
	ages := make(map[string]time.Duration, len(values))
	for _, v := range values {
		source, age, _ := strings.Cut(v, ":")
		d, err := parseAge(age)
		if !advisory.ValidSource(source) || err != nil || ages[source] != 0 {
			return nil, errors.New("--advisory-age needs SOURCE:AGE once per source, such as local:30d")
		}
		ages[source] = d
	}
	return ages, nil
}

func cmdScan(args []string, e env) int {
	req, err := parseScan(args)
	if err != nil {
		return usageErr(e, err.Error(), "scan")
	}
	switch req.info {
	case "help":
		return e.text(helpScan)
	case "explain":
		return e.text(explainText())
	case "list-checks":
		return e.write([]byte(listChecksText(termWidth(e.getenv))))
	case "list-data-fields":
		return e.write([]byte(listFieldsText(termWidth(e.getenv))))
	}
	req.opts.Now = e.now()
	if err := scanner.ValidateOptions(req.opts); err != nil {
		return scanFailure(e, req, err)
	}
	if req.dryRun {
		return e.write([]byte(planText(termWidth(e.getenv), scanner.Plan(req.opts))))
	}

	if e.stderrTTY {
		fmt.Fprintf(e.stderr, "fleetrune: scanning %s (read-only, offline)...\n", displayPath(req.dir))
	}
	if path := req.opts.WPCLIPath; path != "" {
		var budget wpcli.Budget
		if req.opts.WPCLI, err = budget.Load(path, []string{req.dir}); err != nil {
			return wpCLIFailure(e, err, "")
		}
	}
	if path := req.opts.ReleasesPath; path != "" {
		if req.opts.Releases, err = releases.Load(path, []string{req.dir}, req.opts.Now); err != nil {
			return releaseFailure(e, err, path)
		}
	}
	if req.opts.AcceptedPath != "" {
		if req.opts.Accepted, err = accepted.Load(req.opts.AcceptedPath, []string{req.dir}, req.opts.Now); err != nil {
			return acceptedFailure(e, err, req.opts.AcceptedPath, "the accepted file must be outside the scan directory")
		}
	}
	if req.opts.ExploitedPath != "" {
		if req.opts.Exploited, err = exploited.Load(req.opts.ExploitedPath, []string{req.dir}); err != nil {
			return exploitedFailure(e, err, req.opts.ExploitedPath, "the list of known exploited vulnerabilities must be outside the scan directory")
		}
	}
	if path := req.opts.CoreChecksumsPath; path != "" {
		var budget checksums.Budget
		if req.opts.CoreChecksums, err = budget.Load(path, []string{req.dir}); err != nil {
			return checksumFailure(e, err, "", path)
		}
	}
	start := clock.Start()
	var updates []advisory.UpdateTarget
	req.opts.Updates = &updates
	inv, err := scanner.Run(req.opts)
	if err != nil {
		return scanFailure(e, req, err)
	}
	elapsed := clock.Since(start)

	dirs := refreshDirs(req.opts)
	ropts := report.Options{RefreshDirs: dirs, AllFindings: req.allFindings, Updates: updates}
	if req.format == report.FormatText {
		ropts.Color = useColor(e.stdoutTTY, req.noColor, e.getenv)
	}
	out, code := renderScan(e, inv, req.format, ropts)
	if code != exitOK {
		return code
	}
	if code := e.write(out); code != exitOK {
		return code
	}
	code = scanExit(inv)
	if req.format != report.FormatText {
		scanNotes(e, inv, elapsed, "", dirs)
	} else {
		staleWarnings(e, inv, siteSubject(deref(inv.Label), ""), dirs)
	}
	switch inv.WordPress.SlugSource {
	case model.SlugFolder:
		if !req.failOn.incomplete { // otherwise warnIncomplete names this gap
			warn(e, siteSubject(deref(inv.Label), ""), report.SlugGuess+".")
		}
	case model.SlugHeader:
		var slug string
		if len(inv.Plugins) == 1 {
			slug = inv.Plugins[0].Slug
		} else {
			slug = inv.Themes[0].Slug
		}
		if folder := req.opts.ComponentFolder(); folder != slug {
			fmt.Fprintf(e.stderr, "fleetrune: note: using Text Domain %q as the slug. The folder name is %q.\n", slug, report.Sanitize(folder))
		}
	}
	warnWPCLI(e, siteSubject(deref(inv.Label), ""), req.opts.WPCLI, inv)
	warnReviews(e, siteSubject(deref(inv.Label), ""), req.opts.ComposerUnversioned, inv)
	if req.opts.Accepted != nil {
		warnSeveral(e, siteSubject(deref(inv.Label), ""), req.opts.Accepted)
		for _, w := range req.opts.Accepted.Warnings(true) {
			warn(e, siteSubject(deref(inv.Label), ""), w)
		}
	}
	return failOnExit(e, inv, req.failOn, code, "")
}

const (
	wpCLIAgeError         = "--max-wp-cli-age must be a positive duration such as 7d, 36h or 90m"
	acceptedNeedsDataset  = "--accepted" + needsDataset + "accept (see 'fleetrune help accepted')"
	exploitedNeedsDataset = "--exploited" + needsDataset + "mark (see 'fleetrune help exploited')"
)

func warnReviews(e env, subject string, values []string, inv *model.Inventory) {
	if len(values) == 0 {
		return
	}
	reviews, _ := advisory.BranchReviews(values)
	day := report.FormatDate(inv.CollectedAt)
	for _, name := range slices.Sorted(maps.Keys(reviews)) {
		switch until := reviews[name]; {
		case until == "":
			warn(e, subject, "--composer-unversioned: "+name+": this review never expires. Add @YYYY-MM-DD.")
		case until < day:
			warn(e, subject, "--composer-unversioned: "+name+": the review expired on "+until+". Check the branch again.")
		}
	}
}

func warnWPCLI(e env, subject string, list *wpcli.File, inv *model.Inventory) {
	if list == nil || inv.WPCLI == nil || !inv.WPCLI.Stale && inv.WPCLI.Unmatched == 0 {
		return
	}
	msg := "--wp-cli: " + report.ActivationList(inv)
	if names, _ := list.Unmatched(inv); len(names) > 0 {
		msg += " Check that the list is for this site. Unmatched names: " + strings.Join(names[:min(len(names), 5)], ", ") + "."
	}
	warn(e, subject, msg)
}

func wpCLIFailure(e env, err error, where string) int {
	if where != "" {
		where += ": "
	}
	return fail(e, exitUsage, where+"--wp-cli: "+err.Error(),
		"Use a regular file outside every site, up to 2 MiB and 5,000 entries. Save the list with wp plugin list --format=json or wp theme list --format=json.")
}

func checksumFailure(e env, err error, where, path string) int {
	if where != "" {
		where += ": "
	}
	return fail(e, exitUsage, where+"--core-checksums: "+err.Error(), "--core-checksums="+displayPath(path),
		"Give a file or directory outside every site. Each file can have up to "+mibText(policy.MaxChecksumBytes)+" and "+report.FormatInt(policy.MaxChecksumEntries)+" entries. See 'fleetrune help scan'.")
}

// warnSeveral names entries of the accepted file that cover more than one
// installed component of the site just scanned.
func warnSeveral(e env, subject string, f *accepted.File) {
	if w := f.Several(); w != "" {
		warn(e, subject, w)
	}
}

// acceptedFailure reports why the accepted file was refused; inside is the
// message for a file in a site directory. There is no scan without the file:
// its findings would count, or worse, seem new.
func acceptedFailure(e env, err error, path, inside string) int {
	var ie *accepted.InsideError
	if errors.As(err, &ie) {
		return fail(e, exitUsage, inside,
			"Keep it outside every site tree, e.g. ~/fleetrune/accepted.json, so a site can never accept its own findings.")
	}
	reason, hints := "the accepted file could not be used", []string(nil)
	var ae *accepted.Error
	if errors.As(err, &ae) {
		reason, hints = ae.Reason, ae.Hints
	}
	return fail(e, exitUsage, reason, append(hints[:len(hints):len(hints)],
		"FleetRune does not fall back to a scan without it. Its format: fleetrune help accepted", "--accepted="+displayPath(path))...)
}

// exploitedFailure is acceptedFailure for the list of known exploited
// vulnerabilities. A scan without it would look as if nothing were exploited.
func exploitedFailure(e env, err error, path, inside string) int {
	var ie *optionfile.InsideError
	if errors.As(err, &ie) {
		return fail(e, exitUsage, inside,
			"Keep it outside every site tree, e.g. ~/fleetrune/data/cisa-kev.json, so a site can never decide what counts as exploited.")
	}
	reason, hints := "the list of known exploited vulnerabilities could not be used", []string(nil)
	var xe *exploited.Error
	if errors.As(err, &xe) {
		reason, hints = xe.Reason, xe.Hints
	}
	return fail(e, exitUsage, reason, append(hints[:len(hints):len(hints)],
		"FleetRune does not fall back to a scan without it. See 'fleetrune help exploited'.", "--exploited="+displayPath(path))...)
}

// renderScan renders an inventory for stdout or a file.
func renderScan(e env, inv *model.Inventory, format report.Format, ropts report.Options) ([]byte, int) {
	var out bytes.Buffer
	ropts.Width = termWidth(e.getenv)
	if err := report.Render(&out, inv, format, ropts); err != nil {
		if errors.Is(err, report.ErrOutputTooLarge) {
			return nil, fail(e, exitFatal, fmt.Sprintf("the inventory is larger than the %d MiB output limit; nothing was written", policy.MaxOutputBytes>>20))
		}
		return nil, fail(e, exitFatal, "could not render the report; nothing was written")
	}
	return out.Bytes(), exitOK
}

func scanExit(inv *model.Inventory) int {
	if inv.Status == model.StatusPartial {
		return exitPartial
	}
	return exitOK
}

// failOnExit applies --fail-on.
func failOnExit(e env, inv *model.Inventory, failOn threshold, code int, subject string) int {
	if failOn == (threshold{}) {
		return code
	}
	if failOn.warnIncomplete(e, inv, subject) {
		code = exitIncomplete
	}
	open, accepted := report.CountedFindings(inv)
	n := failOn.count(open)
	if msg := failOn.text(n, failOn.count(accepted), "possible known vulnerability", "possible known vulnerabilities"); msg != "" {
		if subject != "" {
			msg = subject + ": " + msg
		}
		fmt.Fprintf(e.stderr, "fleetrune: %s\n", msg)
	}
	if failOn.checksums && inv.CoreChecksums.Changes() > 0 {
		warn(e, subject, "--fail-on="+failOn.String()+": "+plural(inv.CoreChecksums.Changes(), "core file differs or is missing", "core files differ or are missing"))
		return exitThreshold
	}
	if n > 0 {
		return exitThreshold
	}
	return code
}

// siteSubject names a site in stderr messages: its sanitized label, else
// the base name of its directory.
func siteSubject(label, dir string) string {
	if s := strings.Join(strings.Fields(report.Sanitize(label)), " "); s != "" {
		if r := []rune(s); len(r) > 60 {
			s = string(r[:60]) + "…"
		}
		return s
	}
	if dir == "" {
		return ""
	}
	if pathid.IsHome(dir) {
		return "~"
	}
	return displayPath(filepath.Base(filepath.Clean(dir)))
}

// scanNotes writes to stderr what a JSON or Markdown reader on a terminal
// would otherwise miss: a one-line summary (terminals only) and warnings
// about partial results and stale data (always: they matter in CI logs too).
// Every warning names the site (subject, else the inventory's label).
func scanNotes(e env, inv *model.Inventory, elapsed time.Duration, subject string, dirs report.RefreshDirs) {
	if subject == "" {
		subject = siteSubject(deref(inv.Label), "")
	}
	open, acc := report.CountedFindings(inv)
	if e.stderrTTY {
		wp := "unknown"
		if inv.WordPress.Version != nil {
			wp = *inv.WordPress.Version
		}
		s := fmt.Sprintf("fleetrune: WordPress %s, %s, %s", wp, countText(len(inv.Plugins), inv.Plugins == nil, "plugin", "plugins"),
			countText(len(inv.Themes), inv.Themes == nil, "theme", "themes"))
		if inv.WordPress.Component {
			s = "fleetrune: " + report.Subject(inv) + " repository"
		}
		if inv.Findings != nil {
			rated, _ := report.SplitInformational(open)
			s += ", " + plural(len(rated), "possible known vulnerability", "possible known vulnerabilities")
			s += exploitedCount(inv, open)
			if len(acc) > 0 {
				s += ", " + report.FormatInt(len(acc)) + " accepted"
			}
		} else if inv.Rematched {
			s += ", advisory comparison failed"
		} else {
			s += ", no vulnerability check (no --advisories)"
		}
		if len(inv.AdditionalAdvisories) > 0 {
			s += report.StaleStatus(inv)
		}
		fmt.Fprintf(e.stderr, "%s; done in %s\n", s, elapsed.Round(time.Millisecond))
	}
	for _, c := range inv.Checks {
		switch c.Status {
		case model.CheckPartial, model.CheckFailed:
			if !inv.Rematched && deref(c.Reason) == model.ReasonSlugGuess {
				continue // the slug warning or --fail-on=incomplete names the gap
			}
			if deref(c.Reason) == model.ReasonStaleCollection {
				continue // rematch already warns with the collection date
			}
			verb := "is partial"
			if c.Status == model.CheckFailed {
				verb = "failed"
			}
			msg := fmt.Sprintf("%s check %s (%s): %s", c.ID, verb, deref(c.Reason), lowerFirst(report.CheckExplanation(inv, c)))
			if s := report.CheckCause(inv, c); s != "" {
				msg = strings.TrimSuffix(msg, ".") + ": " + s + "."
			}
			if st := report.SkippedText(c); st != "" {
				msg += " " + st
			}
			warn(e, subject, msg)
		}
	}
	if s := report.MovedContentHint(inv); s != "" {
		warn(e, subject, s)
	}
	if sus := report.WithSuspended(open); len(sus) > 0 {
		names := findingNames(sus, func(f model.Finding) string { return f.KnownExploited.CVE })
		what := "an accepted finding is known to be exploited, so it counts"
		if n := len(sus); n > 1 {
			what = report.FormatInt(n) + " accepted findings are known to be exploited, so they count"
		}
		warn(e, subject, what+": "+strings.Join(names, "; "))
	}
	if ex := report.WithExpired(open); len(ex) > 0 {
		names := findingNames(ex, func(f model.Finding) string { return f.ExpiredAcceptance.Expires })
		warn(e, subject, report.CountAgain(len(ex))+": "+strings.Join(names, "; "))
	}
	staleWarnings(e, inv, subject, dirs)
}

// The advisory files can come in either order. If their directories
// differ, the inventory alone cannot tell which file supplied which data.
func refreshDirs(opts scanner.Options) report.RefreshDirs {
	dirs := report.RefreshDirs{}
	set := func(source, path string) {
		if dir := filepath.Dir(path); path != "" && shellArg(dir) == dir {
			dirs[source] = dir
		}
	}
	set("releases", opts.ReleasesPath)
	set("cisa-kev", opts.ExploitedPath)
	if paths := opts.AdvisoryPaths; len(paths) > 0 {
		for _, path := range paths[1:] {
			if filepath.Dir(path) != filepath.Dir(paths[0]) {
				return dirs
			}
		}
		set("wordfence", paths[0])
		set("osv-packagist", paths[0])
	}
	return dirs
}

func staleWarnings(e env, inv *model.Inventory, subject string, dirs report.RefreshDirs) {
	// Staleness is reported even when the advisories check is partial
	// (advisories.stale), not only when its status is "stale".
	when := "this scan's time"
	if inv.Rematched {
		when = "this comparison"
	}
	for _, d := range report.StaleDatasets(inv) {
		name := "the " + strings.TrimSuffix(d.SourceName(inv), "data") + "dataset"
		if report.DatasetAhead(inv, d) {
			warn(e, subject, name+" is dated more than 24 hours after "+when+" (fetched "+
				report.FormatTime(d.FetchedAt)+"), so it counts as stale; check the clock. To refresh: "+dirs.Fetch(d.Source))
			continue
		}
		// Either date can be the old one, so name both.
		msg := name + " is older than the allowed age (fetched " + report.FormatTime(d.FetchedAt)
		if f := d.FeedUpdatedAt; f != nil {
			msg += ", feed updated " + report.FormatTime(*f)
		}
		warn(e, subject, msg+"). To refresh: "+dirs.Fetch(d.Source))
	}
	if m := inv.ReleaseData; m != nil && m.Stale {
		warn(e, subject, "the release data is older than the allowed age (generated "+report.FormatTime(m.GeneratedAt)+"). To refresh: "+dirs.Fetch("releases"))
	}
	if l := inv.KnownExploited; l != nil && l.Stale {
		const name = "the list of known exploited vulnerabilities"
		if report.ExploitedAhead(inv) {
			warn(e, subject, name+" is dated more than 24 hours after "+when+" (fetched "+
				report.FormatTime(l.FetchedAt)+"), so it counts as stale; check the clock. To refresh: "+dirs.Fetch("cisa-kev"))
		} else {
			warn(e, subject, name+" is older than the allowed age (fetched "+report.FormatTime(l.FetchedAt)+", released "+
				report.FormatTime(l.ReleasedAt)+"). To refresh: "+dirs.Fetch("cisa-kev"))
		}
	}
}

// maxWarned bounds the findings one warning lists.
const maxWarned = 10

// findingNames lists findings for a warning, with more in parentheses. A
// plugin with several entry files has the same finding for each; it is named
// once.
func findingNames(fs []model.Finding, more func(model.Finding) string) []string {
	var names []string
	seen := map[string]bool{}
	for _, f := range report.SortFindingsDisplay(fs) {
		name := fmt.Sprintf("%s, %s (%s)", report.ComponentLabel(f.ComponentType, f.Slug), report.Sanitize(f.AdvisoryID), more(f))
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	if rest := len(names) - maxWarned; rest > 0 {
		names = append(names[:maxWarned], report.FormatInt(rest)+" more")
	}
	return names
}

// exploitedCount is ", 1 known to be exploited" for a status line; "" without
// a list, about which nothing can be said.
func exploitedCount(inv *model.Inventory, open []model.Finding) string {
	if inv.KnownExploited == nil {
		return ""
	}
	return ", " + report.FormatInt(len(report.WithExploited(open))) + " known to be exploited"
}

func countText(n int, unknown bool, one, many string) string {
	if unknown {
		return many + " unknown"
	}
	return plural(n, one, many)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return report.FormatInt(n) + " " + many
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// scanFailure maps a scanner error to its exit code and an actionable
// message. Messages never contain absolute paths, OS errors or file content.
func scanFailure(e env, req scanRequest, err error) int { return scanFailureFor(e, req, err, "") }

// scanFailureFor is scanFailure with the site named in the message
// (scan-all); subject "" names none.
func scanFailureFor(e env, req scanRequest, err error, subject string) int {
	f := func(code int, msg string, hints ...string) int {
		if subject != "" {
			msg = subject + ": " + msg
		}
		return fail(e, code, msg, hints...)
	}
	u := func(msg string) int {
		if subject != "" {
			msg = subject + ": " + msg
		}
		return usageErr(e, msg, "scan")
	}
	var se *scanner.Error
	if !errors.As(err, &se) {
		return f(exitFatal, "the scan failed")
	}
	dir := shellArg(req.dir)
	rootReason := se.Reason
	if (se.Kind == scanner.KindRootNotFound || se.Kind == scanner.KindRootUnreadable) && !optionAfterSpace(req.dir) {
		rootReason += ": " + displayPath(req.dir)
	}
	switch se.Kind {
	case scanner.KindUsage:
		switch se.Field {
		case scanner.FieldAdvisories:
			return f(exitUsage, se.Reason,
				"Keep the dataset outside every site tree, e.g. ~/fleetrune/data/wordfence.json, so a site can never supply its own advisory data.")
		case scanner.FieldAccepted:
			return acceptedFailure(e, se.Cause, req.opts.AcceptedPath, se.Reason)
		case scanner.FieldExploited:
			return exploitedFailure(e, se.Cause, req.opts.ExploitedPath, se.Reason)
		case scanner.FieldRoot:
			return u(se.Reason)
		}
		return u("--" + se.Field + " " + se.Reason)
	case scanner.KindRootNotFound:
		if req.where != "" && optionAfterSpace(req.dir) {
			return f(exitUsage, se.Reason, "Options after the directory must follow a tab, not a space: LABEL<TAB>DIR<TAB>--core-dir=PATH ("+req.where+").")
		}
		if req.where != "" {
			return f(exitUsage, rootReason, "Check the directory given for this site ("+req.where+").")
		}
		return f(exitUsage, rootReason, "Pass the directory that holds the WordPress site, e.g. fleetrune scan ./example.com")
	case scanner.KindDatasets:
		return f(exitUsage, se.Reason, se.Hints...)
	case scanner.KindDataset:
		reason, fetch := se.Reason, "Fetch a fresh dataset: fleetrune-advisories fetch --source=wordfence --out-dir=DIR (it writes DIR/wordfence.json)"
		if n := se.Dataset; n > 0 && n <= len(req.opts.AdvisoryPaths) {
			reason = "--advisories=" + displayPath(req.opts.AdvisoryPaths[n-1]) + ": " + reason
			fetch = "Fetch fresh datasets: fleetrune-advisories fetch --source=all --out-dir=DIR"
		} else if len(req.opts.AdvisoryPaths) == 1 {
			reason += ": " + displayPath(req.opts.AdvisoryPaths[0])
		}
		hints := append([]string{}, se.Hints...)
		hints = append(hints,
			"FleetRune does not fall back to a scan without the vulnerability check.",
			fetch,
			"Inspect a dataset with: fleetrune-advisories inspect FILE; see 'fleetrune help advisories'.")
		return f(exitUsage, reason, hints...)
	case scanner.KindUnsupported:
		if req.opts.Component {
			return f(exitLayout, se.Reason, "Give a directory without WordPress core and with one Theme Name in style.css or one Plugin Name in a top-level PHP file.")
		}
		if req.opts.CoreDir != "" {
			return f(exitLayout, fmt.Sprintf("no WordPress core found: --core-dir=%s has no wp-includes/version.php", report.Sanitize(req.opts.CoreDir)),
				"--core-dir is the directory that contains wp-includes/ and wp-admin/, relative to the scan directory.",
				"Preview the paths a scan would read: fleetrune scan "+dir+" --core-dir="+report.Sanitize(req.opts.CoreDir)+" --dry-run")
		}
		if len(se.Hints) > 0 {
			hints := []string{"Found core and possible content directories. Check the paths and try:"}
			for _, flags := range se.Hints {
				hints = append(hints, "  fleetrune scan "+dir+" "+flags)
				if subject != "" {
					hints = append(hints, "In --sites-file: LABEL<TAB>DIR<TAB>"+flags)
				}
			}
			return f(exitLayout, "no supported WordPress layout found", hints...)
		}
		if filepath.Base(filepath.Clean(req.dir)) == "wp-content" {
			return f(exitLayout, "no supported WordPress layout found",
				"This is the wp-content directory. Give the directory above it, which also holds wp-includes.")
		}
		hints := []string{
			"Looked for wp-includes/version.php in . (standard layout) and in web/wp (Bedrock).",
			"For a single theme or plugin repository, use fleetrune scan --component DIR.",
			"It must be a regular file: a symbolic link there is not followed and does not count.",
			"A Bedrock or other Composer site has no WordPress until composer install has run: run it (it installs what composer.lock lists), or scan the deployed copy.",
			"If WordPress lives in a subdirectory, say where core and wp-content are, for example:",
			"  fleetrune scan " + dir + " --core-dir=wp --content-dir=wp-content",
			"  fleetrune scan " + dir + " --core-dir=public/wp --content-dir=public/content",
		}
		if subject != "" {
			hints = append(hints, "In --sites-file, give them after the directory and a tab: LABEL<TAB>DIR<TAB>--core-dir=wp --content-dir=wp-content")
		}
		if runtime.GOOS == "windows" {
			hints = append(hints, "Give one site at a time. Check for junctions and other reparse points in the path.")
		} else {
			hints = append(hints, "If it is a directory of several sites: fleetrune scan-all --out=DIR "+strings.TrimSuffix(dir, "/")+"/*/")
		}
		hints = append(hints, "FleetRune checks only fixed paths. See 'fleetrune scan "+dir+" --dry-run'.")
		return f(exitLayout, "no supported WordPress layout found", hints...)
	case scanner.KindAmbiguous:
		return f(exitLayout, "found two WordPress installations in this directory; pick one",
			"  .       standard layout: wp-includes/version.php, content in wp-content",
			"  web/wp  Bedrock layout: web/wp/wp-includes/version.php, content in web/app",
			"Often one of them is a leftover copy; scan the one the web server uses:",
			"  fleetrune scan "+dir+" --core-dir=.",
			"  fleetrune scan "+dir+" --core-dir=web/wp --content-dir=web/app")
	case scanner.KindUnsafeRoot:
		if runtime.GOOS == "windows" {
			return f(exitFatal, "the scan directory is not a safe local NTFS path",
				"Give the site itself using long names. Avoid drive roots, user profiles, .. and reparse points.")
		}
		return f(exitFatal, se.Reason,
			"FleetRune scans exactly one WordPress directory and never searches for installations,",
			"so it refuses directories that hold far more than a site. Pass the site directory itself,",
			"e.g. fleetrune scan ~/sites/example.com, or a snapshot of it (see 'fleetrune help snapshots').")
	case scanner.KindRootUnreadable:
		if runtime.GOOS == "windows" {
			return f(exitFatal, rootReason, "Check read access and use a local NTFS directory without links or junctions.")
		}
		if errors.Is(err, fsread.ErrNameTooLong) {
			return f(exitFatal, rootReason,
				"A single directory name can be at most 255 bytes; check the path for a mistake (a pasted value, a missing quote).")
		}
		return f(exitFatal, rootReason,
			"Run as a user that can read the site (e.g. sudo -u www-data fleetrune scan ...), or scan a snapshot (see 'fleetrune help snapshots').")
	case scanner.KindPlatform:
		return f(exitFatal, "scanning is not supported on this operating system",
			"This build cannot confine reads on this system. Use a Linux container or WSL. See 'fleetrune help snapshots'.")
	}
	return f(exitFatal, se.Reason)
}

func lowerFirst(s string) string {
	if s == "" || strings.HasPrefix(s, "WordPress ") {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

func releaseOptions(path, age string) (time.Duration, error) {
	if strings.HasPrefix(path, "-") {
		return 0, errors.New("--releases needs a file (--releases=FILE)")
	}
	d, err := parseAge(age)
	if err != nil {
		return 0, errors.New("--max-release-age must be a positive duration such as 7d, 36h or 90m")
	}
	return d, nil
}

func releaseFailure(e env, err error, path string) int {
	return fail(e, exitUsage, "--releases: "+err.Error()+": "+displayPath(path), "Keep the file outside every site. Check it with fleetrune-advisories inspect FILE.")
}
