package main

import (
	"bytes"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
	"github.com/fleetrune/fleetrune/internal/upload"
)

// plural returns "1 report", "2 reports".
func plural(n int, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return report.FormatInt(n) + " " + one + "s"
}

// preview shows what --send would send, and where. It has no network code
// path: no client is made here.
func preview(e env, req request, items []*item) int {
	var b strings.Builder
	b.WriteString("Preview. Nothing has been sent.\n\n")
	if !req.details {
		b.WriteString("Use --details to review each report before sending.\n")
	}
	if req.dest != nil {
		fmt.Fprintf(&b, "Address: %s\n", req.dest)
	} else {
		b.WriteString("Address: no address given (--url=URL)\n")
	}

	ready, skipped, placeholders, named, clients := 0, 0, 0, false, false
	for _, it := range items {
		to := "no site id"
		if it.siteID != "" {
			to = "site " + it.siteID
		}
		if req.details {
			b.WriteString("\n")
		}
		if it.skip {
			skipped++
			fmt.Fprintf(&b, "%s: skip, stays here\n", it.name)
			continue
		}
		fmt.Fprintf(&b, "%s -> %s", it.name, to)
		if it.inv != nil {
			named = named || it.inv.Label != nil
			clients = clients || it.inv.Client != ""
			if !req.details {
				fmt.Fprintf(&b, " · %s", previewLabel(it))
				if c := previewClient(it); c != "" {
					fmt.Fprintf(&b, " · %s", c)
				}
			}
		}
		if it.placeholder {
			if req.details {
				b.WriteString("\n  ")
			} else {
				b.WriteString(" · ")
			}
			b.WriteString("Warning: replace SITE-ID with the site id or skip before sending.")
		}
		b.WriteString("\n")
		if it.problem != "" {
			fmt.Fprintf(&b, "  WOULD NOT BE SENT: %s", it.problem)
			if it.hint != "" {
				if req.details {
					b.WriteString("\n    ")
				} else {
					b.WriteString(". ")
				}
				b.WriteString(it.hint)
			}
			b.WriteString("\n")
		} else if it.placeholder {
			placeholders++
		} else {
			ready++
		}
		if it.inv != nil {
			if req.details {
				describe(&b, it)
			} else if it.problem == "" {
				fmt.Fprintf(&b, "  %s\n", shortPreview(it))
			}
		}
	}
	b.WriteString(`
Every report holds the names and versions of the plugins and themes, their
version requirements, how each check went and, after a vulnerability check, the
findings with the titles and links of the advisory source. The scanner puts no
file contents, server paths or passwords into it. --print-body shows one report
exactly as it would be sent.
The service also sees this computer's IP address and which token was used.
`)
	if named {
		b.WriteString(`
Labels are sent. If you gave a site none, scan-all made it from directory names
(bakery-public_html), so it can be the name of a client or an account.
--remove-label leaves it out.
`)
	}
	if clients {
		b.WriteString(`
Client IDs are sent. They are the names that --client gave the sites in the
scan, so they can be the names of clients. --remove-client leaves them out.
`)
	}
	fmt.Fprintf(&b, "\n%s ready to be sent", plural(ready, "report"))
	if skipped > 0 {
		fmt.Fprintf(&b, ", %d skipped", skipped)
	}
	if placeholders > 0 {
		fmt.Fprintf(&b, ", %d awaiting site ids", placeholders)
	}
	n := len(items) - ready - skipped - placeholders
	if n > 0 {
		fmt.Fprintf(&b, ", %d not ready", n)
	}
	b.WriteString(".\n")
	switch {
	case req.isDir && !req.hasSites:
		b.WriteString("Next: make a sites file with --sites-template and give it with --sites=FILE.\n")
	case !req.isDir && !req.hasSites && req.site == "":
		b.WriteString("Next: give the site this report belongs to with --site=ID.\n")
	case placeholders > 0:
		b.WriteString("Next: fill in the sites file and preview again.\n")
	case req.dest == nil:
		b.WriteString("Next: give the address of the service with --url=URL.\n")
	case ready > 0 && req.details:
		b.WriteString("To send, replace --details with --send.\n")
	case ready > 0:
		b.WriteString("To send, run the same command with --send.\n")
	}
	if rc := e.write(b.String()); rc != exitOK {
		return rc
	}
	if n > 0 {
		return exitNotSent
	}
	return exitOK
}

func previewLabel(it *item) string {
	switch {
	case it.inv.Label != nil:
		return "label: " + report.Sanitize(*it.inv.Label) + " (sent with the report)"
	case it.label != "":
		return "label: removed, not sent"
	}
	return "label: none"
}

// previewClient is like previewLabel for the client ID of format 1.3. A
// report that never had one says nothing about it.
func previewClient(it *item) string {
	switch {
	case it.inv.Client != "":
		return "client ID: " + report.Sanitize(it.inv.Client) + " (sent with the report)"
	case it.client != "":
		return "client ID: removed, not sent"
	}
	return ""
}

// shortPreview uses the redacted inventory. Keep decisions and any change
// of scan status visible even without the full description.
func shortPreview(it *item) string {
	inv := it.inv
	status := inv.Status
	if it.wasPartial && inv.Status == model.StatusComplete {
		status = "partial, sent as complete"
	}
	wp := "version unknown"
	if inv.WordPress.Version != nil {
		wp = report.Sanitize(*inv.WordPress.Version)
	}
	parts := []string{report.FormatDate(inv.CollectedAt), status, "WordPress " + wp}
	if inv.Findings == nil {
		parts = append(parts, "not checked for vulnerabilities")
	} else {
		open, accepted := report.CountedFindings(inv)
		rated, info := report.SplitInformational(open)
		parts = append(parts, plural(len(rated), "open finding"))
		if len(info) > 0 {
			parts = append(parts, plural(len(info), "notice"))
		}
		if len(accepted) > 0 {
			parts = append(parts, report.FormatInt(len(accepted))+" accepted")
		}
		if inv.Advisories == nil {
			parts = append(parts, "only Composer checked")
		}
	}
	switch {
	case inv.Composer != nil:
		parts = append(parts, plural(len(inv.Composer), "Composer package"))
	case it.hadList:
		parts = append(parts, "Composer removed ("+plural(it.aboutPackages, "finding")+")")
	case optionalLockMissing(inv):
		parts = append(parts, "no composer.lock (optional)")
	}
	switch it.reasons {
	case reasonsSent:
		parts = append(parts, "reasons included")
	case reasonsRemoved:
		parts = append(parts, "reasons removed")
	}
	if it.note != "" {
		parts = append(parts, it.note)
	}
	return strings.Join(parts, ", ")
}

// describe says in plain words what is in a report.
func describe(b *strings.Builder, it *item) {
	inv := it.inv
	line := func(format string, args ...any) { fmt.Fprintf(b, "  "+format+"\n", args...) }
	line("%s", previewLabel(it))
	if c := previewClient(it); c != "" {
		line("%s", c)
	}
	if inv.Rematched {
		line("collected %s, rematched %s by fleetrune %s, %s", report.FormatTime(inv.CollectedAt), report.FormatTime(inv.MatchedAt), report.Sanitize(inv.MatchedBy), inv.Status)
		if inv.CollectionStale {
			line("%s", report.CollectionWarning(inv))
		}
	} else {
		line("scanned %s by fleetrune %s, %s", report.FormatTime(inv.CollectedAt), report.Sanitize(inv.ScannerVersion), inv.Status)
	}
	wp := "version unknown"
	if inv.WordPress.Version != nil {
		wp = *inv.WordPress.Version
	}
	count := func(n int, missing bool, one string) string {
		if missing {
			return one + "s not available"
		}
		return plural(n, one)
	}
	line("WordPress %s (%s layout), %s, %s", report.Sanitize(wp), inv.WordPress.Layout,
		count(len(inv.Plugins), inv.Plugins == nil, "plugin"), count(len(inv.Themes), inv.Themes == nil, "theme"))
	active, inactive := it.active, it.inactive
	if active+inactive > 0 {
		line("activation: %d active, %d inactive, %d unknown (plugin and theme entries, sent)", active, inactive, len(inv.Plugins)+len(inv.Themes)-active-inactive)
	}
	if m := inv.WPCLI; m != nil {
		line("%s", wpCLIList(m))
	}
	if c := inv.PluginCoverage; c != nil {
		line("%s", coverage(c))
	}
	// The names most likely to say something about a client.
	var own []string
	for _, p := range inv.Plugins {
		if p.OriginHint == model.OriginCustomUpdateSource {
			own = append(own, p.Slug)
		}
	}
	if n := len(own); n > 0 {
		const show = 10
		if n > show {
			own = append(own[:show], fmt.Sprintf("and %d more", n-show))
		}
		line("plugins with an update source of their own: %s", strings.Join(own, ", "))
	}
	if m := inv.ReleaseData; m != nil {
		line("%s", releaseUpdates(inv))
		line("release comparisons, core branch, source reasons, requirements, directory counts, release file name %s and generation time", m.File)
	}
	if s := coreFiles(inv); s != "" {
		line("core files: %s", s)
	}
	switch {
	case inv.Composer != nil:
		line("%s", plural(len(inv.Composer), "Composer package"))
		describeMissing(line, inv, "sent, with the names")
	case it.hadList:
		line("Composer packages: removed; the report does not claim to have checked them")
		describePackages(line, it, "removed; the service will not know of them", "removed")
		describeBranches(line, it, "removed")
		describeMissing(line, inv, "the number is sent, without the names")
		describeRatings(line, inv)
		describeRemoval(line, it)
	case optionalLockMissing(inv):
		line("composer: no composer.lock (optional)")
	default:
		line("Composer packages: none")
	}
	if inv.ComposerDevelopmentLeftOut {
		line("development packages of composer.lock: left out by the scan (--no-composer-dev)")
	}
	if inv.Findings == nil {
		line("not checked for vulnerabilities")
	} else {
		groups := report.NamesOf(inv.Plugins).Groups(inv.Findings)
		accepted, reasons := acceptances(inv, groups)
		more := ""
		if accepted > 0 {
			more = fmt.Sprintf(", %s of them accepted", report.FormatInt(accepted))
		}
		var sources []string
		for _, d := range report.Datasets(inv) {
			sources = append(sources, report.Sanitize(d.Source))
		}
		from := "source " + sources[0]
		if n := len(sources); n > 1 {
			from = "sources " + strings.Join(sources[:n-1], ", ") + " and " + sources[n-1]
		}
		line("%s from the advisory %s%s", plural(len(groups), "finding"), from, more)
		if len(groups) != len(inv.Findings) {
			line("%s in the report, one per matching entry file and advisory", plural(len(inv.Findings), "finding record"))
		}
		if n := uncheckedRecords(inv); n > 0 {
			what := "advisories"
			if n == 1 {
				what = "advisory"
			}
			line("%s %s to check by hand: IDs, severity, affected versions and listed fixes", report.FormatInt(n), what)
		}
		if inv.Advisories == nil {
			line("WordPress, plugins and themes were not checked for vulnerabilities")
		}
		describeDatasets(line, inv)
		if inv.Composer != nil {
			describePackages(line, it, "included", "included")
			describeBranches(line, it, "included")
		}
		describeExploited(line, inv, groups)
		if it.advised > 0 {
			line("versions to update to, as listed in the report, for %s: version numbers and whether each is known to be free of vulnerabilities, nothing else", plural(it.advised, "component"))
		}
		switch it.reasons {
		case reasonsRemoved:
			line("reasons of accepted findings: removed; the service will not know of them")
			line("which findings are accepted, until when, and whether that covers known exploited vulnerabilities, is sent")
		case reasonsSent:
			line("these reasons from your accepted file are sent:")
		case reasonsUndecided:
			line("these reasons from your accepted file are in the report:")
		}
		if it.reasons == reasonsSent || it.reasons == reasonsUndecided {
			for _, r := range reasons {
				line("  %s", r)
			}
		}
	}
	if it.because != "" {
		line("report format %s, because %s", inv.SchemaVersion, it.because)
	}
	line("%s bytes", report.FormatInt(it.size))
	if it.note != "" {
		line("note: %s", it.note)
	}
}

// wpCLIList sums up the saved activation list of format 1.4: what the
// report says about the file, not its contents.
func wpCLIList(m *model.WPCLIMeta) string {
	s := fmt.Sprintf("WP-CLI list: file name %s, exported %s, %s with no match", report.Sanitize(m.File), report.FormatTime(m.ExportedAt), plural(m.Unmatched, "name"))
	if m.Warning != nil {
		s += ", warning " + report.Sanitize(*m.Warning)
	}
	if m.Stale {
		s += " (stale)"
	}
	return s
}

// coverage counts the slugs that the WordPress datasets had no record for
// (format 1.4). The report lists them by name.
func coverage(c *model.PluginCoverage) string {
	count := func(names []string, one string) string {
		if names == nil {
			return one + "s not available"
		}
		return plural(len(names), one)
	}
	s := fmt.Sprintf("plugin coverage: %s and %s without an advisory record, by slug", count(c.Plugins, "plugin"), count(c.Themes, "theme"))
	if n := c.NotListed; n != nil {
		s += fmt.Sprintf(", %s of them not in the public directories", report.FormatInt(len(n.Plugins)+len(n.Themes)))
	}
	return s
}

// describeDatasets names the further WordPress datasets (format 1.4) and
// counts the findings that hold their reports.
func describeDatasets(line func(string, ...any), inv *model.Inventory) {
	if len(inv.AdditionalAdvisories) == 0 {
		return
	}
	var each []string
	for _, d := range inv.AdditionalAdvisories {
		s := fmt.Sprintf("%s (fetched %s, %s", report.Sanitize(d.Source), report.FormatDate(d.FetchedAt), plural(d.Records, "record"))
		if d.Stale {
			s += ", stale"
		}
		each = append(each, s+")")
	}
	what, its := "further WordPress datasets", "their"
	if len(each) == 1 {
		what, its = "further WordPress dataset", "its"
	}
	line("%s: %s, sent with %s dates, record count, notice and components to check by hand", what, strings.Join(each, ", "), its)
	n := 0
	for _, f := range inv.Findings {
		if slices.ContainsFunc(f.AlsoReported, func(r model.OtherReport) bool { return r.ComponentType != model.ComponentComposer }) {
			n++
		}
	}
	if n > 0 {
		line("reports of the same vulnerability from another WordPress dataset in %s: included", plural(n, "finding record"))
	}
}

// describeBranches lists the Composer branches checked by hand (format 1.4)
// and the last day of each review.
func describeBranches(line func(string, ...any), it *item, what string) {
	if n := len(it.branches); n > 0 {
		const show = 10
		list := it.branches
		if n > show {
			list = append(slices.Clone(list[:show]), fmt.Sprintf("and %d more", n-show))
		}
		branches := report.FormatInt(n) + " Composer branches"
		if n == 1 {
			branches = "1 Composer branch"
		}
		line("%s checked by hand: %s: %s", branches, what, strings.Join(list, ", "))
	}
}

// Count entries as the scan did. The age and stale mark are also at scan time.
func releaseUpdates(inv *model.Inventory) string {
	var core, plugins, themes int
	for item := range inv.Installations() {
		if item.Release == nil || item.Release.State != model.ReleaseAvailable {
			continue
		}
		switch item.Type {
		case model.ComponentCore:
			core++
		case model.ComponentPlugin:
			plugins++
		case model.ComponentTheme:
			themes++
		}
	}
	m := inv.ReleaseData
	from, _ := report.ParseTime(m.GeneratedAt)
	to, _ := report.ParseTime(inv.CollectedAt)
	age := report.Age(from, to) + " old"
	if from.After(to) {
		age = report.Age(to, from) + " after this scan"
	}
	stale := ""
	if m.Stale {
		stale = " (stale)"
	}
	return fmt.Sprintf("updates: %s available (core %d, plugins %s, themes %s); release data from %s (%s)%s",
		report.FormatInt(core+plugins+themes), core, report.FormatInt(plugins), report.FormatInt(themes), report.FormatDate(m.GeneratedAt), age, stale)
}

// coreFiles sums up the comparison of core files with a checksum file (format
// 1.2), or says why there was none. "" = not asked for.
func coreFiles(inv *model.Inventory) string {
	if !inv.ChecksumsRequested() {
		return ""
	}
	if x := inv.CoreChecksums; x != nil {
		s := fmt.Sprintf("compared %s, %s different, %s missing", report.FormatInt(x.Compared), report.FormatInt(x.Different), report.FormatInt(x.Missing))
		if n := x.NotCompared; n > 0 {
			s += fmt.Sprintf(", %s not compared (outside the read rules)", report.FormatInt(n))
		}
		if n := x.TooLarge; n > 0 {
			s += fmt.Sprintf(", %s too large", report.FormatInt(n))
		}
		if n := x.NotRead; n > 0 {
			s += fmt.Sprintf(", %s not read", report.FormatInt(n))
		}
		if x.Reason != nil && *x.Reason == model.ReasonReleaseMismatch {
			s += "; wp-includes/version.php differs, so the release or locale may not match"
		}
		return s
	}
	reason := ""
	for _, c := range inv.Checks {
		if c.ID == model.CheckCoreChecksums && c.Reason != nil {
			reason = *c.Reason
		}
	}
	switch reason {
	case model.ReasonVersionMismatch:
		if v := inv.MismatchedChecksumVersion; v != nil {
			return "not compared: the checksum file is for WordPress " + report.Sanitize(*v)
		}
	case model.ReasonUnknownVersion:
		return "not compared: the WordPress version is unknown"
	case model.ReasonNoChecksums:
		return "not compared: no checksum file for this WordPress version"
	case model.ReasonLocaleMismatch:
		return "not compared: no checksum file for the locale of this WordPress"
	}
	return "not compared: " + report.Sanitize(reason)
}

// describePackages says what happens to the findings that name Composer
// packages, and to the packages that could not be checked.
func describePackages(line func(string, ...any), it *item, about, names string) {
	if it.aboutPackages > 0 {
		line("%s about Composer packages: %s", plural(it.aboutPackages, "finding"), about)
	}
	if it.namePackages > 0 {
		line("names of Composer packages in %s about plugins and themes: %s", plural(it.namePackages, "finding"), names)
	}
	if n := len(it.unchecked); n > 0 {
		const show = 10
		list := it.unchecked
		if n > show {
			list = append(slices.Clone(list[:show]), fmt.Sprintf("and %d more", n-show))
		}
		line("%s that could not be checked: %s: %s", plural(n, "Composer package"), about, strings.Join(list, ", "))
	}
}

// describeRemoval says what the report that is sent tells about the packages
// that were left out of it.
func describeRemoval(line func(string, ...any), it *item) {
	if it.wasPartial && it.inv.Status == model.StatusComplete {
		line("your report is partial; without what is removed it is sent as complete")
	}
	lock := slices.ContainsFunc(it.inv.Checks, func(c model.Check) bool { return c.ID == model.CheckComposer && c.Status != model.CheckSkipped })
	switch {
	case it.inv.MissingSoftware != nil: // a number without a list, also when it is 0
		line("the report still shows that a list was left out, but not what was in it")
	case lock:
		line("the report still shows that the check of composer.lock had a problem, but not that there was a list")
	default:
		line("the report does not say that there was a list: it reads like a scan without --include-composer")
	}
}

// describeMissing says how many plugins and themes composer.lock names that the
// scan did not find, and what the service learns about them.
func describeMissing(line func(string, ...any), inv *model.Inventory, sent string) {
	if n := inv.MissingSoftware; n != nil && *n > 0 {
		what := "plugins or themes"
		if *n == 1 {
			what = "plugin or theme"
		}
		line("composer.lock names %s %s that the scan did not find: %s", report.FormatInt(*n), what, sent)
	}
}

// describeRatings names the sources that findings have their severity from after
// the reports of those sources were left out.
func describeRatings(line func(string, ...any), inv *model.Inventory) {
	n := 0
	var from []string
	for _, f := range inv.Findings {
		if s := f.SeveritySource; s != nil {
			n++
			if !slices.Contains(from, *s) {
				from = append(from, *s)
			}
		}
	}
	if n > 0 {
		line("severity of %s about plugins and themes: kept, with the name of its source: %s", plural(n, "finding"), report.Sanitize(strings.Join(from, ", ")))
	}
}

// describeExploited says which findings are marked as known to be exploited.
func describeExploited(line func(string, ...any), inv *model.Inventory, groups []report.FindingGroup) {
	m := inv.KnownExploited
	if m == nil {
		return
	}
	list := fmt.Sprintf("the public list %s of %s", report.Sanitize(m.Source), report.FormatDate(m.ReleasedAt))
	n := 0
	var cves []string
	for _, group := range groups {
		if group.Counted(inv.Findings).KnownExploited != nil {
			n++
		}
		for _, i := range group.Entries {
			if mark := inv.Findings[i].KnownExploited; mark != nil && !slices.Contains(cves, mark.CVE) {
				cves = append(cves, mark.CVE)
			}
		}
	}
	if n == 0 {
		line("no finding is on %s of known exploited vulnerabilities", list)
		return
	}
	const show = 10
	if more := len(cves) - show; more > 0 {
		cves = append(cves[:show], fmt.Sprintf("and %d more", more))
	}
	line("%s marked as known to be exploited, by %s: %s", plural(n, "finding"), list, strings.Join(cves, ", "))
}

// acceptances counts the accepted findings and lists every reason in the
// report once, in the order of the findings.
func acceptances(inv *model.Inventory, groups []report.FindingGroup) (accepted int, reasons []string) {
	const until, expired, suspended = "accepted until %s", "acceptance expired %s", "acceptance until %s suspended: known to be exploited"
	type key struct {
		model.Acceptance
		state string
	}
	count := map[key]int{}
	var order []key
	for _, group := range groups {
		if inv.Findings[group.Entries[0]].Accepted != nil {
			accepted++
		}
		// Different entries can have different reasons. Show each one.
		seen := map[key]bool{}
		for _, i := range group.Entries {
			f := inv.Findings[i]
			var k key
			switch {
			case f.Accepted != nil:
				k = key{*f.Accepted, until}
			case f.ExpiredAcceptance != nil:
				k = key{*f.ExpiredAcceptance, expired}
			case f.SuspendedAcceptance != nil:
				k = key{*f.SuspendedAcceptance, suspended}
			default:
				continue
			}
			if seen[k] {
				continue
			}
			seen[k] = true
			if count[k]++; count[k] == 1 {
				order = append(order, k)
			}
		}
	}
	for _, k := range order {
		if k.Reason == "" {
			continue // left out before
		}
		reasons = append(reasons, fmt.Sprintf("%s (%s, %s)", report.Sanitize(k.Reason), plural(count[k], "finding"), fmt.Sprintf(k.state, k.Expires)))
	}
	return accepted, reasons
}

// printBody writes the bytes that would be sent, and nothing else.
func printBody(e env, req request) int {
	l, err := load(req.path, req.remove)
	if err != nil {
		return fail(e, exitNotSent, displayName(req.path)+": "+loadError(err))
	}
	if e.stdoutTTY && hasInvisible(l.body) {
		return fail(e, exitUsage, "the report holds control or invisible characters that could change this terminal",
			"Write it to a file instead: add > body.json")
	}
	return e.write(string(l.body))
}

// hasInvisible finds control and format characters that JSON allows
// unescaped, among them a carriage return between two values. Reports written by
// fleetrune have them escaped.
func hasInvisible(b []byte) bool {
	return bytes.ContainsFunc(b, func(r rune) bool {
		return r < 0x20 && r != '\n' && r != '\t' || r == utf8.RuneError || r >= 0x7f && r <= 0x9f || unicode.Is(unicode.Cf, r) || r == 0x2028 || r == 0x2029
	})
}

// sitesTemplate prints a sites file for the reports of a directory, without
// the site ids: the tool does not know them and does not guess.
func sitesTemplate(e env, req request) int {
	names, err := listReports(req.path)
	if err != nil {
		return fail(e, exitUsage, err.Error())
	}
	var b strings.Builder
	b.WriteString("# Which report belongs to which site in FleetRune Cloud.\n" +
		"# Replace SITE-ID with the id of the site, or with skip for a report that must\n" +
		"# stay here. Keep the label. Columns are separated by tabs.\n")
	var items []*item
	for _, name := range names {
		it := &item{name: displayName(name)}
		l, err := load(filepath.Join(req.path, name), upload.Removal{})
		if err != nil {
			it.refuse(loadError(err), "")
		} else if !upload.UsableName(name) {
			it.refuse("a file with this name cannot be in a sites file; rename it", "")
		}
		if it.label = l.label; l.inv != nil {
			it.scanner = l.inv.ScannerVersion
		}
		items = append(items, it)
	}
	// What a sites file could not tell apart is not offered.
	refuseSameLabel(items)
	refuseNumberedLabels(items, nil)
	code := exitOK
	n := 0
	for i, it := range items {
		if it.problem != "" {
			code = fail(e, exitNotSent, it.name+": "+it.problem, it.hint)
			continue
		}
		n++
		b.WriteString(names[i] + "\tSITE-ID")
		if it.label != "" {
			b.WriteString("\t" + it.label)
		}
		b.WriteString("\n")
	}
	if n == 0 {
		return fail(e, exitUsage, "there are no usable reports (*.json) in the directory")
	}
	if rc := e.write(b.String()); rc != exitOK {
		return rc
	}
	return code
}
