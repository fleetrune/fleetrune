package fleet

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
	tf "github.com/fleetrune/fleetrune/internal/report/textfmt"
)

// Format is a fleet output format.
type Format string

// Formats.
const (
	FormatText     Format = "text"
	FormatMarkdown Format = "markdown"
	FormatCSV      Format = "csv"
	FormatJSON     Format = "json"
)

// ParseFormat parses a --format value for fleet commands.
func ParseFormat(s string) (Format, error) {
	switch s {
	case "", "text":
		return FormatText, nil
	case "markdown", "md":
		return FormatMarkdown, nil
	case "csv":
		return FormatCSV, nil
	case "json":
		return FormatJSON, nil
	}
	return "", fmt.Errorf("unknown format (use text, markdown, csv or json)")
}

// Render writes a view: FleetSummary, FindResult, []Hit, ComponentMatrix,
// FindingList, DiffResult or FleetDiff. Nothing is written when rendering fails.
func Render(w io.Writer, v any, f Format, opts report.Options) error {
	if hits, ok := v.([]Hit); ok {
		v = FindResult{Hits: hits, NotChecked: []NotChecked{}}
	}
	var out []byte
	var err error
	switch f {
	case FormatJSON:
		switch v.(type) {
		case ClientViews, CoverageList, ReleaseList, FleetSummary, FindResult, ComponentMatrix, FindingList, DiffResult, FleetDiff:
		default:
			return fmt.Errorf("unsupported view")
		}
		out, err = report.MarshalJSON(v)
	case FormatCSV:
		out, err = renderCSV(v, opts)
	case FormatText, FormatMarkdown:
		if groups, ok := v.(ClientViews); ok {
			out, err = groups.render(f, opts)
		} else {
			out, err = renderSection(v, f, opts, nil)
		}
	default:
		return fmt.Errorf("unknown format")
	}
	if err != nil {
		return err
	}
	_, err = w.Write(out)
	return err
}

// A grouped report collects the notices after displayOrder has included
// the sources of advisories to check by hand. A single view prints its own.
func renderSection(v any, f Format, opts report.Options, groupCredits *[]string) ([]byte, error) {
	v = displayOrder(v)
	credits := AttributionOf(v)
	if groupCredits != nil {
		*groupCredits = addTexts(*groupCredits, credits)
		credits = nil
	}
	if f == FormatText {
		return renderText(v, opts, credits)
	}
	return renderMarkdown(v, opts, credits)
}

// ---------------------------------------------------------------- helpers

func verText(v *string) string {
	if v == nil {
		return "unknown"
	}
	return *v
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return report.FormatInt(n) + " " + many
}

func countCell(n *int) tf.Cell {
	if n == nil {
		return tf.S("-", tf.Dim)
	}
	return tf.C(report.FormatInt(*n))
}

func sevCell(c *report.SeverityCounts, sev string) tf.Cell {
	if c == nil {
		return tf.S("-", tf.Dim)
	}
	n := c.Get(sev)
	if n == 0 {
		return tf.S("0", tf.Dim)
	}
	return tf.S(report.FormatInt(n), report.SeverityStyle(sev))
}

func (v VersionCount) text() string {
	if len(v.Spellings) == 0 {
		return verText(v.Version)
	}
	var vs []string
	for _, s := range v.Spellings {
		vs = append(vs, s.Version)
	}
	return Written(deref(v.Version), vs)
}

func (c Change) direction() string {
	if c.NotComparable {
		return "not comparable"
	}
	return c.Direction
}

func versionList(vs []VersionCount) string {
	parts := make([]string, len(vs))
	for i, v := range vs {
		parts[i] = fmt.Sprintf("%s (%s)", v.text(), report.FormatInt(v.Count))
	}
	return strings.Join(parts, ", ")
}

func hitFindings(h Hit) string {
	switch {
	case h.CheckedByHand:
		return report.ReviewText(h.reviewUntil)
	case h.Undetermined:
		return "not checked"
	case h.Findings == nil:
		return "-"
	}
	s := "0"
	if *h.Findings > 0 {
		s = fmt.Sprintf("%s (%s)", report.FormatInt(*h.Findings), report.SeverityLabel(h.Worst))
	}
	if h.KnownExploited != nil && *h.KnownExploited > 0 {
		s += ", " + report.FormatInt(*h.KnownExploited) + " known to be exploited"
	}
	if h.AcceptedFindings != nil && *h.AcceptedFindings > 0 {
		s += ", " + report.FormatInt(*h.AcceptedFindings) + " accepted"
	}
	return s
}

func scanAge(collected string, now time.Time) string {
	t, ok := report.ParseTime(collected)
	if !ok {
		return ""
	}
	return report.ShortAge(t, now)
}

func datasetLines(s FleetSummary) []string {
	var lines []string
	for _, site := range s.Sites {
		var dates []string
		for _, d := range site.AdvisoryDates {
			date := d.Source + " " + report.FormatDate(d.FetchedAt)
			if d.Stale {
				date += " (stale)"
			}
			dates = append(dates, date)
		}
		if len(dates) > 0 {
			lines = append(lines, site.Name+": "+strings.Join(dates, ", "))
		}
	}
	return lines
}

// datasetAge is the age of the site's advisory data at comparison: of
// the older dataset when there are two.
func datasetAge(s SiteSummary) string {
	oldest := s.DatasetFetchedAt
	if c := s.ComposerDatasetFetchedAt; c != nil && (oldest == nil || *c < *oldest) {
		oldest = c
	}
	if oldest == nil {
		return "none"
	}
	ft, ok1 := report.ParseTime(*oldest)
	when := s.CollectedAt
	if s.MatchedAt != nil {
		when = *s.MatchedAt
	}
	ct, ok2 := report.ParseTime(when)
	if !ok1 || !ok2 {
		return ""
	}
	a := report.ShortAge(ft, ct)
	if s.DatasetStale {
		a += " stale"
	}
	return a
}

// composerText says how many sites had their Composer packages checked, and
// which had them listed only; "" when no site had either.
func composerText(s FleetSummary) string {
	var unchecked, noList []string
	noLock := 0
	for _, r := range s.Sites {
		if r.ComposerDatasetFetchedAt != nil && !r.composerListed && !r.optionalLockMissing {
			noList = append(noList, r.Name)
		}
		if r.noComposerLock {
			noLock++
		}
		if r.ComposerUnchecked && r.Findings != nil {
			unchecked = append(unchecked, r.Name)
		}
	}
	slices.SortFunc(unchecked, tf.NaturalCompare)
	slices.SortFunc(noList, tf.NaturalCompare)
	rest := ""
	if len(unchecked) > 0 {
		rest = " " + composerUncheckedText(someNames(unchecked))
	}
	switch {
	case len(noList) == 0:
	case noLock == len(s.Sites):
		// Ordinary sites, and naming each of them tells nothing.
		rest += " No Composer packages were checked: no site has a composer.lock."
	default:
		rest += " No list of Composer packages on: " + someNames(noList) + "."
	}
	rest += missingSummary(s)
	t := s.Totals
	if t.ComposerChecked == 0 {
		return rest
	}
	out := fmt.Sprintf(" Composer packages were checked on %s of %s", report.FormatInt(t.ComposerChecked), plural(t.Sites, "site", "sites"))
	if t.ComposerOnly > 0 {
		out += fmt.Sprintf("; on %s of them nothing else was, so plugins, themes and core are unknown there", report.FormatInt(t.ComposerOnly))
	}
	return out + "." + rest
}

func composerUncheckedText(sites string) string {
	return "Composer packages listed but not checked for vulnerabilities: " + sites + "."
}

const composerDataNote = " With a Composer dataset as well, DATA is the age of the older one."

// maxNames bounds the site names in a sentence of the summary. The table and
// the other formats have them all.
const maxNames = 10

// someNames joins names for a sentence: "a, b, c and 12 more".
func someNames(names []string) string {
	if more := len(names) - maxNames; more > 0 {
		return strings.Join(names[:maxNames], ", ") + " and " + report.FormatInt(more) + " more"
	}
	return strings.Join(names, ", ")
}

// headline is the first sentence of the summary: how bad it is.
func headline(t Totals) string {
	s := plural(t.Sites, "site", "sites") + ": "
	var urgent []string
	for _, sev := range []string{model.SeverityCritical, model.SeverityHigh} {
		if n := t.Findings.Get(sev); n > 0 {
			urgent = append(urgent, report.FormatInt(n)+" "+sev)
		}
	}
	switch {
	case t.NoDataset == t.Sites:
		return s + "none was checked for vulnerabilities."
	case len(urgent) == 0:
		return s + "no critical or high findings on the sites that were checked."
	}
	one := t.Findings.Critical+t.Findings.High == 1
	return s + strings.Join(urgent, " and ") + " " + map[bool]string{true: "finding", false: "findings"}[one] + " on " + plural(t.SitesWithUrgent, "site", "sites") + "."
}

// repeatedText accounts for the extra records in per-entry output.
func repeatedText(n int) string {
	if n == 0 {
		return ""
	}
	return " " + plural(n, "repeat from another plugin file is", "repeats from other plugin files are") + " excluded."
}

func hasInformational(s FleetSummary) bool {
	return s.Totals.Findings.Unknown > 0
}

const displayOrderNote = "This filter compares version numbers only. It does not say whether a version is vulnerable."

// ---------------------------------------------------------------- text

type textOut struct {
	b     strings.Builder
	width int
	color bool
}

// heading writes a bold heading. It may carry a site name, so it is
// sanitized here like every other text that reaches the terminal.
func (o *textOut) heading(s string) {
	if o.b.Len() > 0 {
		o.b.WriteString("\n")
	}
	o.b.WriteString(tf.Paint(tf.Truncate(tf.Sanitize(s), max(o.width, 20)), tf.Bold, o.color) + "\n")
}

// AttributionOf returns a view's attribution texts.
func AttributionOf(v any) []string {
	switch x := v.(type) {
	case ClientViews:
		var texts []string
		for _, c := range x.ByClient {
			texts = append(texts, AttributionOf(c.View)...)
		}
		slices.Sort(texts)
		return slices.Compact(texts)
	case FleetSummary:
		return x.Attribution
	case FindResult:
		return x.Attribution
	case FindingList:
		return x.Attribution
	case DiffResult:
		return x.Attribution
	case FleetDiff:
		return x.Attribution
	}
	return nil
}

// attribution prints the data attribution texts at the end of a view.
func (o *textOut) attribution(texts []string) {
	for _, a := range texts {
		o.b.WriteString("\n")
		o.para("Attribution required by the advisory data source: "+a, "", "  ", plain)
	}
}

func mdAttribution(b *strings.Builder, texts []string) {
	for _, a := range texts {
		if !strings.HasSuffix(b.String(), "\n\n") {
			b.WriteString("\n")
		}
		b.WriteString("_Attribution required by the advisory data source: " + tf.EscapeMarkdown(tf.Sanitize(a)) + "_\n")
	}
}

// statusText is the summary STATUS column: "complete" or "partial".
func statusText(s string) string {
	if s == model.StatusPartial {
		return "partial"
	}
	return "complete"
}

// findingsText is the summary's sentence on the number of findings, on how
// many sites, and how many have no fix; "" without findings.
func findingsText(t Totals) string {
	n := rated(&t.Findings)
	if n == 0 {
		return ""
	}
	return fmt.Sprintf(" %s in all on %s, %s without a fix.%s", plural(n, "possible known vulnerability", "possible known vulnerabilities"),
		plural(t.SitesWithFindings, "site", "sites"), report.FormatInt(t.WithoutFix), repeatedText(t.Repeated))
}

func (o *textOut) para(s, first, rest string, st tf.Style) {
	for _, l := range tf.Wrap(s, o.width, first, rest) {
		ind := l[:len(l)-len(strings.TrimLeft(l, " "))]
		o.b.WriteString(ind + tf.Paint(strings.TrimLeft(l, " "), st, o.color) + "\n")
	}
}

func renderText(v any, opts report.Options, credits []string) ([]byte, error) {
	o := &textOut{width: opts.EffectiveWidth(), color: opts.Color}
	switch x := v.(type) {
	case CoverageList:
		o.heading("PLUGIN AND THEME COVERAGE")
		o.para(x.overview(), "  ", "  ", plain)
		if headers, rows := x.rows(); len(rows) > 0 {
			middle := colR("SITES")
			if x.BySite {
				middle = col("SITE", 32, 10, true)
			}
			t := tfTable(2, colK("COMPONENT", 40, 14), middle, col(strings.ToUpper(headers[2]), 0, 16, true))
			for _, r := range rows {
				t.Add(tf2(r[0]), tf2(r[1]), tf2(r[2]))
			}
			t.Render(&o.b, o.width, o.color)
		}
		for _, line := range x.gaps() {
			o.para(line, "  ", "  ", plain)
		}
	case ReleaseList:
		o.heading("UPDATES")
		o.para(x.overview(), "  ", "  ", plain)
		o.para(x.rest(), "  ", "  ", plain)
		table := func(rows []ComponentRelease) {
			if len(rows) == 0 {
				return
			}
			t := tfTable(2, colK("COMPONENT", 40, 14), col("LATEST", 24, 10, false), col("INSTALLED (SITES)", 0, 17, true), col("SITES BEHIND", 0, 12, true))
			t.Columns[2].List = true
			for _, row := range releaseRows(rows) {
				t.Add(tf2(row[0]), tf2(row[1]), tf2(row[2]), tf2(row[3]))
			}
			if t.Len() > 0 {
				t.Render(&o.b, o.width, o.color)
			}
		}
		table(x.Components)
		for _, warning := range x.warnings {
			o.para(warning, "  ", "  ", plain)
		}
		table(x.excluded)
	case FleetSummary:
		o.summary(x, opts.EffectiveNow())
	case FindResult:
		o.find(x)
	case ComponentMatrix:
		o.components(x)
	case FindingList:
		o.findings(x)
	case DiffResult:
		o.diff(x)
	case FleetDiff:
		o.fleetDiff(x)
	default:
		return nil, fmt.Errorf("unsupported view")
	}
	for _, line := range listNotes(v) {
		o.para(line, "  ", "  ", plain)
	}
	o.attribution(credits)
	return []byte(o.b.String()), nil
}

func (o *textOut) summary(s FleetSummary, now time.Time) {
	t := s.Totals
	o.heading("FLEET SUMMARY")
	if t.Sites == 0 {
		o.para("No inventories loaded.", "  ", "  ", plain)
		return
	}
	line := headline(t) + findingsText(t) + fmt.Sprintf(" Partial scans: %s. Sites not checked for vulnerabilities: %s.",
		report.FormatInt(t.Partial), report.FormatInt(t.NoDataset))
	var infoSites []string
	for _, r := range s.Sites {
		if r.Findings != nil && r.Findings.Unknown > 0 {
			infoSites = append(infoSites, r.Name)
		}
	}
	if len(infoSites) > 0 {
		line += fmt.Sprintf(" Not counted as vulnerabilities: %s (no severity rating) on %s.",
			plural(t.Findings.Unknown, "informational notice", "informational notices"), someNames(infoSites))
	}
	if t.AcceptedFindings.Total() > 0 {
		line += fmt.Sprintf(" Accepted, not counted here: %s (%s).", report.FormatInt(t.AcceptedFindings.Total()), t.AcceptedFindings.FullBreakdown())
	}
	line += composerText(s)
	o.para(line, "  ", "  ", tf.Plain)
	for _, s := range datasetLines(s) {
		o.para(s, "  ", "    ", plain)
	}
	if line := s.coverage.String(); line != "" {
		o.para(line, "  ", "    ", plain)
	}
	if s.ReleaseCoverage != nil {
		o.para(s.updateCount(), "  ", "  ", plain)
	}
	if msg := checksumWarning(s); msg != "" {
		o.para(msg, "  ! ", "    ", tf.Yellow)
	}
	if s := missedText(s.missed, someNames); s != "" {
		o.para(s, "  ! ", "    ", tf.Yellow)
	}
	if s, attention := exploitedSummary(s); attention {
		o.para(s, "  ! ", "    ", tf.BoldRed)
	} else if s != "" {
		o.para(s, "  ", "  ", tf.Plain)
	}
	if s := suspendedSites(s); s != "" {
		o.para(s, "  ! ", "    ", tf.Yellow)
	}
	if s := expiredSites(s); s != "" {
		o.para(s, "  ! ", "    ", tf.Yellow)
	}
	if s := expiringText(s); s != "" {
		o.para(s, "  ! ", "    ", tf.Yellow)
	}
	o.topComponents(s)

	o.heading("SITES")
	tbl := tf.Table{Indent: 2, Columns: []tf.Column{
		{Header: "SITE", Max: 40, Min: 8, Want: siteWidth(s.Sites, 40), Keep: true, OwnLine: true},
		{Header: "WP", Max: 12, Keep: true},
		{Header: "PLUGINS", Align: tf.Right, Drop: 1},
		{Header: "THEMES", Align: tf.Right, Drop: 2},
		{Header: "EXPL", Align: tf.Right, OmitEmpty: true},
		{Header: "CRIT", Align: tf.Right},
		{Header: "HIGH", Align: tf.Right},
		{Header: "MED", Align: tf.Right},
		{Header: "LOW", Align: tf.Right},
		{Header: "ACCEPTED", Align: tf.Right, OmitEmpty: true},
		{Header: "STATUS"},
		{Header: "SCANNED", Min: 16, Drop: 3},
		{Header: "DATA", Min: 9},
	}}
	for _, r := range s.Sites {
		status := tf.C(statusText(r.Status))
		if r.Status == model.StatusPartial {
			status.Style = tf.Yellow
		}
		wp := tf.C(verText(r.WordPress))
		if r.WordPress == nil {
			wp.Style = tf.Dim
		}
		scanned := report.FormatDate(r.CollectedAt) + " (" + scanAge(r.CollectedAt, now) + ")"
		data := tf.C(datasetAge(r))
		if r.Findings == nil || r.DatasetStale {
			data.Style = tf.Yellow
		}
		tbl.Add(tf.C(r.Name), wp, countCell(r.Plugins), countCell(r.Themes), exploitedCell(r, t),
			sevCell(r.Findings, model.SeverityCritical), sevCell(r.Findings, model.SeverityHigh),
			sevCell(r.Findings, model.SeverityMedium), sevCell(r.Findings, model.SeverityLow),
			acceptedCell(r, t), status, tf.C(scanned), data)
	}
	tbl.Rule()
	fc := t.Findings
	exploited := tf2("")
	if t.ExploitedChecked > 0 {
		exploited = tf2(report.FormatInt(t.KnownExploited))
	}
	accepted := tf2("")
	if n := t.AcceptedFindings.Total(); n > 0 {
		accepted = tf2(report.FormatInt(n))
	}
	tbl.Add(tf2("TOTAL"), tf2(""), tf2(report.FormatInt(t.Plugins)), tf2(report.FormatInt(t.Themes)), exploited,
		tf2(report.FormatInt(fc.Critical)), tf2(report.FormatInt(fc.High)), tf2(report.FormatInt(fc.Medium)), tf2(report.FormatInt(fc.Low)),
		accepted, tf2(""), tf2(""), tf2(""))
	tbl.Render(&o.b, o.width, o.color)
	o.b.WriteString("\n")
	if len(tbl.Dropped) > 0 {
		o.para("Columns left out to fit the terminal width: "+strings.Join(tbl.Dropped, ", ")+". Widen the terminal (COLUMNS) or use --format=csv for every column.", "  ", "  ", tf.Yellow)
	}
	scannedNote := " SCANNED shows the scan date and its age;"
	if slices.Contains(tbl.Dropped, "SCANNED") {
		scannedNote = ""
	}
	dataNote := " DATA is the advisory data's age when the site was scanned."
	if slices.ContainsFunc(s.Sites, func(r SiteSummary) bool { return r.Rematched }) {
		dataNote = " DATA is the advisory data's age when the comparison ran."
		if scannedNote != "" {
			scannedNote = " SCANNED shows the collection date and its age."
		}
	}
	legend := "- means not available: the list could not be read, or the site was scanned without an advisory dataset." + scannedNote + dataNote + " STATUS partial: some checks were incomplete; see why with: fleetrune report FILE."
	if t.ComposerChecked > 0 {
		legend += composerDataNote
	}
	if t.ExploitedChecked > 0 {
		legend += exploitedNote
	}
	o.para(legend, "  ", "  ", dim)

	o.heading("WORDPRESS VERSIONS")
	vt := tfTable(2, colK("VERSION", 20, 8), colR("SITES"))
	for _, v := range s.CoreVersions {
		c := tf2(v.text())
		if v.Version == nil {
			c.Style = dim
		}
		vt.Add(c, tf2(report.FormatInt(v.Count)))
	}
	vt.Render(&o.b, o.width, o.color)
}

// siteWidth is the width that shows nine of ten site names in one piece, at
// most limit: the others go on a line of their own.
func siteWidth(sites []SiteSummary, limit int) int {
	var w []int
	for _, s := range sites {
		w = append(w, min(tf.Width(tf.Sanitize(s.Name)), limit))
	}
	slices.Sort(w)
	if len(w) == 0 {
		return 0
	}
	return w[(len(w)*9+9)/10-1]
}

// topComponents writes the components with open findings, the worst first.
func (o *textOut) topComponents(s FleetSummary) {
	o.heading("TOP VULNERABLE COMPONENTS")
	t := s.Totals
	if len(s.TopComponents) == 0 {
		if t.NoDataset == t.Sites {
			o.para("No site was checked for vulnerabilities.", "  ", "  ", plain)
		} else {
			o.para(noTopText(t), "  ", "  ", plain)
		}
	} else {
		top := tfTable(2,
			colK("COMPONENT", 40, 12), colR("SITES"), col("WORST", 0, 0, false), colR("FINDINGS"), colR("EXPL"), colK("UPDATE TO", 30, 8))
		top.Columns[4].OmitEmpty = true
		for i, e := range s.TopComponents {
			if i == maxTop {
				break
			}
			top.Add(tf2(report.ComponentLabel(e.ComponentType, e.Slug)), tf2(report.FormatInt(len(e.Sites))),
				sevStyled(e.Worst), tf2(report.FormatInt(e.Findings)), exposureExploited(e), tf2(updateText(e)))
		}
		top.Render(&o.b, o.width, o.color)
		if s := atLeastText(s.TopComponents[:min(len(s.TopComponents), maxTop)]); s != "" {
			o.para(s, "  ", "  ", dim)
		}
		if len(s.TopComponents) > maxTop {
			o.para(fmt.Sprintf("%s more; use the findings view for the full list.", report.FormatInt(len(s.TopComponents)-maxTop)), "  ", "  ", dim)
		}
	}
}

// acceptedCell is the summary's ACCEPTED column, which is left out when no
// site has an accepted finding.
func acceptedCell(r SiteSummary, t Totals) tf.Cell {
	switch {
	case t.AcceptedFindings.Total() == 0:
		return tf2("")
	case r.AcceptedFindings == nil:
		return tf.S("-", tf.Dim)
	case r.AcceptedFindings.Total() == 0:
		return tf.S("0", tf.Dim)
	}
	return tf2(report.FormatInt(r.AcceptedFindings.Total()))
}

// exploitedCell is the summary's EXPL column, which is left out when no
// site was compared with the list.
func exploitedCell(r SiteSummary, t Totals) tf.Cell {
	switch {
	case t.ExploitedChecked == 0:
		return tf2("")
	case r.KnownExploited == nil:
		return tf.S("-", tf.Dim)
	case *r.KnownExploited == 0:
		return tf.S("0", tf.Dim)
	}
	return tf.S(report.FormatInt(*r.KnownExploited), tf.BoldRed)
}

// exposureExploited is the same for a component; empty when none is known.
func exposureExploited(e ComponentExposure) tf.Cell {
	if e.KnownExploited == 0 {
		return tf2("")
	}
	return tf.S(report.FormatInt(e.KnownExploited), tf.BoldRed)
}

const exploitedNote = " EXPL counts findings on the list of known exploited vulnerabilities; - means that the site was scanned without the list."

// noTopText stands in for the list of vulnerable components.
func noTopText(t Totals) string {
	if rated(&t.AcceptedFindings) > 0 {
		return "No open known vulnerabilities on the sites that were checked; the code of the accepted ones is still installed. This is not proof they are secure."
	}
	return "No known vulnerabilities matched on the sites that were checked. This is not proof they are secure."
}

const maxTop = 15

var (
	dim   = tf.Dim
	plain = tf.Plain
)

func tf2(s string) tf.Cell { return tf.C(s) }

func sevStyled(s string) tf.Cell { return tf.S(report.SeverityLabel(s), report.SeverityStyle(s)) }

func col(h string, max, min int, flex bool) tf.Column {
	return tf.Column{Header: h, Max: max, Min: min, Flex: flex}
}

// colK is an identifier column: it gives up width last and wraps, never
// truncates.
func colK(h string, max, min int) tf.Column {
	return tf.Column{Header: h, Max: max, Min: min, Keep: true}
}

func colR(h string) tf.Column { return tf.Column{Header: h, Align: tf.Right} }

func tfTable(indent int, cols ...tf.Column) *tf.Table {
	return &tf.Table{Indent: indent, Columns: cols}
}

func queryText(q Query) string {
	s := q.Type + " " + q.Slug
	if q.Type == TypeAny || q.Type == "" {
		s = q.Slug
	}
	if !q.Constraint.IsZero() {
		s += " " + q.Constraint.String()
	}
	return s
}

func hitSites(hits []Hit) int {
	seen := map[string]bool{}
	for _, h := range hits {
		seen[h.Site] = true
	}
	return len(seen)
}

// matchText is the first sentence of a find: the number of matches, or how
// much was searched without one and what to try.
func matchText(r FindResult) string {
	if r.Query.Active != nil && len(r.Hits) == 0 {
		return r.Query.note() + " No match."
	}
	if len(r.Hits) > 0 {
		prefix := ""
		if r.Query.Active != nil {
			prefix = r.Query.note() + " "
		}
		return prefix + fmt.Sprintf("%s on %s.", plural(len(r.Hits), "match", "matches"), plural(hitSites(r.Hits), "site", "sites"))
	}
	if r.Searched == 0 {
		return "No match, but no inventory has the list that was asked for, so this says nothing."
	}
	s := "No match in " + plural(r.Searched, "inventory", "inventories") + "."
	q := r.Query
	if r.OtherVersions > 0 {
		return s + fmt.Sprintf(" %s in another version.", map[bool]string{true: "1 site has it", false: report.FormatInt(r.OtherVersions) + " sites have it"}[r.OtherVersions == 1])
	}
	star := "'*" + strings.Trim(q.Slug, "*") + "*'"
	if strings.Contains(q.Slug, "*") {
		star = ""
	}
	name, other := "the plugin's folder name", " Themes and Composer packages are searched with --type=any."
	switch q.Type {
	case model.ComponentTheme:
		name, other = "the theme's folder name", ""
	case TypeComposer:
		name, other = "the package's full name, vendor/package", ""
	case model.ComponentCore:
		return s + " The name of WordPress core is wordpress."
	case TypeAny:
		name, other = "the folder name, or vendor/package for a Composer package", ""
	}
	if star == "" {
		return s + " Check the spelling of " + name + "." + other
	}
	return s + " Use " + name + ", or try " + star + "." + other
}

func (o *textOut) find(r FindResult) {
	title := "FIND"
	if r.Query.Slug != "" {
		title += ": " + queryText(r.Query)
	}
	o.heading(title)
	o.para(matchText(r), "  ", "  ", plain)
	if len(r.Hits) > 0 {
		o.b.WriteString("\n")
		t := tfTable(2, colK("SITE", 32, 10), colK("COMPONENT", 50, 14), col("ENTRY", 50, 10, true),
			colK("VERSION", 20, 7), col("KIND", 0, 0, false), col("FINDINGS", 0, 0, false), col("NOTE", 0, 0, false))
		t.Columns[0].OwnLine = true
		t.Columns[2].OmitEmpty, t.Columns[4].OmitEmpty, t.Columns[6].OmitEmpty = true, true, true
		dups := map[string]int{}
		for _, h := range r.Hits {
			dups[h.Site+"\x00"+h.ComponentType+"\x00"+h.Slug]++
		}
		for _, h := range r.Hits {
			entry := ""
			if h.EntryID != nil && dups[h.Site+"\x00"+h.ComponentType+"\x00"+h.Slug] > 1 {
				entry = *h.EntryID
			}
			kind := ""
			if h.Kind == model.PluginMustUse {
				kind = "must-use"
			} else if h.ComponentType == TypeComposer {
				kind = h.Kind
			}
			v := tf2(verText(h.Version))
			if h.Version == nil {
				v.Style = dim
			}
			note := tf.S(hitNote(h), tf.Yellow)
			fc := tf2(hitFindings(h))
			if h.Worst != "" {
				fc.Style = report.SeverityStyle(h.Worst)
			}
			t.Add(tf2(h.Site), tf2(report.ComponentLabel(h.ComponentType, h.Slug)), tf2(entry), v, tf2(kind), fc, note)
		}
		t.Render(&o.b, o.width, o.color)
	}
	for _, line := range gapLines(r.missed, r.NotChecked, r.IncompleteLists) {
		o.b.WriteString("\n")
		o.para(line, "  ", "  ", tf.Yellow)
	}
	if !r.Query.Constraint.IsZero() {
		o.b.WriteString("\n")
		o.para(displayOrderNote, "  ", "  ", dim)
	}
}

// gapLines are the sentences below a list of components: which results miss
// findings, and which lists something is missing from.
func gapLines(missed []PartlyChecked, missing []NotChecked, incomplete []IncompleteList) []string {
	lines := listGapText(missing, incomplete, joinNames)
	if s := missedText(missed, joinNames); s != "" {
		lines = append([]string{s}, lines...)
	}
	return lines
}

// hitNote says why a hit has no answer, or where to find it.
func hitNote(h Hit) string {
	switch {
	case h.CheckedByHand:
		return ""
	case h.VersionUnknown && h.Version != nil:
		return "not comparable: check by hand"
	case h.Undetermined && h.ComponentType == TypeComposer:
		return "could not be compared: check by hand"
	case h.VersionUnknown || h.Undetermined:
		return "version unknown: check by hand"
	case h.corePackage:
		return "checked as WordPress core, not as a package"
	}
	return ""
}

// notCheckedLines groups the unanswered sites by list: "2 sites could not
// answer because their plugin list is missing: a, b."
func notCheckedLines(nc []NotChecked, join func([]string) string) []string {
	var lists []string
	by := map[string][]string{}
	for _, n := range nc {
		if by[n.List] == nil {
			lists = append(lists, n.List)
		}
		by[n.List] = append(by[n.List], n.Site)
	}
	var out []string
	for _, l := range lists {
		sites := by[l]
		verb := "sites could not answer because their"
		if len(sites) == 1 {
			verb = "site could not answer because its"
		}
		out = append(out, fmt.Sprintf("%s %s %s list is missing: %s.", report.FormatInt(len(sites)), verb, listWords[l], join(sites)))
	}
	return out
}

func driftCount(m ComponentMatrix) int {
	n := 0
	for _, c := range m.Components {
		if c.Drift() {
			n++
		}
	}
	return n
}

func (o *textOut) components(m ComponentMatrix) {
	o.heading("COMPONENTS")
	if m.Active != nil {
		o.para(m.note(), "  ", "  ", plain)
	}
	if m.DriftOnly {
		o.para(fmt.Sprintf("%s with version drift (more than one version in use) on %s.",
			plural(len(m.Components), "plugin or theme", "plugins and themes"), plural(m.SiteCount, "site", "sites")), "  ", "  ", plain)
	} else {
		o.para(fmt.Sprintf("%s on %s; %s with version drift.",
			plural(len(m.Components), "distinct plugin or theme", "distinct plugins and themes"), plural(m.SiteCount, "site", "sites"), report.FormatInt(driftCount(m))), "  ", "  ", plain)
	}
	defer func() {
		for _, line := range gapLines(m.missed, m.NotChecked, m.IncompleteLists) {
			o.b.WriteString("\n")
			o.para(line, "  ", "  ", tf.Yellow)
		}
	}()
	if len(m.Components) == 0 {
		return
	}
	o.b.WriteString("\n")
	t := tfTable(2, colK("COMPONENT", 50, 14), colR("SITES"), col("VERSIONS (SITES)", 0, 16, true))
	for _, c := range m.Components {
		vc := tf2(versionList(c.Versions))
		if c.Drift() {
			vc.Style = tf.Yellow
		}
		t.Add(tf2(report.ComponentLabel(c.ComponentType, c.Slug)), tf2(report.FormatInt(c.Sites)), vc)
	}
	t.Render(&o.b, o.width, o.color)
}

// findingNames looks up the entry and kind in the inventory of each site.
// Text groups the main files and lists their names below the finding.
func (l FindingList) findingNames() map[string]report.ComponentNames {
	names := make(map[string]report.ComponentNames)
	for site, inv := range l.sites {
		if len(inv.Findings) > 0 {
			names[site] = report.NamesIn(inv)
		}
	}
	return names
}

func (l FindingList) workList() []string {
	var work report.WorkList
	bySite := map[string][]model.Finding{}
	var names []string
	for _, f := range l.Findings {
		if _, ok := bySite[f.Site]; !ok {
			names = append(names, f.Site)
		}
		bySite[f.Site] = append(bySite[f.Site], f.Finding)
	}
	for _, name := range names {
		if inv := l.sites[name]; inv != nil {
			work.AddSite(name, inv, bySite[name])
		}
	}
	for site, checks := range l.manual {
		work.AddManual(site, checks)
	}
	return work.Lines()
}

func (o *textOut) findings(l FindingList) {
	o.coreFiles(l.CoreFiles)
	names := l.findingNames()
	o.findingsHeadline(l, names)
	if s := l.manualSummary.Text(); s != "" {
		o.para(s, "  ", "  ", tf.Yellow)
	}
	for _, section := range l.workSections() {
		if o.b.Len() > 0 {
			o.b.WriteString("\n")
		}
		style := plain
		if l.BySite != nil {
			style = tf.Bold
		}
		o.para(section.heading, "  ", "  ", style)
		for _, line := range section.lines {
			o.para(line, "  - ", "    ", plain)
		}
	}
	if line := l.noFindings(); line != "" {
		o.b.WriteString("\n")
		o.para(line, "  ", "  ", plain)
	}
	switch {
	case l.WorkOnly:
		if len(l.Findings) == 0 && l.BySite == nil && len(l.manual) == 0 {
			o.para("No work listed.", "  ", "  ", plain)
		}
	case l.BySite != nil:
		for _, d := range l.details(names) {
			o.b.WriteString("\n")
			o.para(d.heading(), "  ", "    ", tf.Bold)
			if d.first.Reference != "" {
				o.b.WriteString("    " + tf.Sanitize(d.first.Reference) + "\n")
			}
			for _, line := range d.lines {
				o.para(joinNames(d.sites[line])+": "+line, "  - ", "    ", plain)
			}
		}
	default:
		o.findingBlocks(l.Findings, names)
		if len(l.Accepted) > 0 {
			o.heading(fmt.Sprintf("ACCEPTED FINDINGS (%s)", report.FormatInt(len(distinct(l.Accepted, names)))))
			o.para("Accepted when the sites were scanned. Not counted above and never a reason for --fail-on, but the affected code is still installed.", "  ", "  ", plain)
			o.findingBlocks(l.Accepted, names)
		}
	}
	gaps, other := notCheckedText(l, joinNames)
	for _, s := range append(gaps, other...) {
		o.b.WriteString("\n")
		o.para(s, "  ", "  ", tf.Yellow)
	}
}

func (o *textOut) findingsHeadline(l FindingList, names map[string]report.ComponentNames) {
	o.heading("FINDINGS")
	if l.Active != nil {
		o.para(l.note(), "  ", "  ", plain)
	}
	if l.Advisory != "" {
		o.para("Advisory: "+l.Advisory, "  ", "  ", plain)
	}
	counted := distinct(l.Findings, names)
	sites := map[string]bool{}
	var c report.SeverityCounts
	for _, f := range counted {
		if f.Severity != model.SeverityUnknown {
			sites[f.Site] = true
		}
		c.Add(f.Severity)
	}
	rated := c.Total() - c.Unknown
	info := ""
	if c.Unknown > 0 {
		info = ", plus " + plural(c.Unknown, "informational notice", "informational notices") + " (no severity rating)"
	}
	scope := ""
	if l.MinSeverity != "" && l.MinSeverity != model.SeverityUnknown {
		scope = " " + scopeText(l)
	}
	none := "No possible known vulnerabilities"
	if l.Active != nil {
		scope += " in the selection"
	}
	if _, r := ratedFindings(l.Accepted); r > 0 {
		none = "No open known vulnerabilities"
	}
	if l.Advisory != "" {
		none = "No open vulnerability matches this advisory"
	}
	if rated == 0 {
		// The notices come before the sentence about proof.
		s := none + scope + " " + checkedSites(l) + info + "."
		if l.nothingChecked() {
			s = nothingCheckedText
		}
		if info == "" {
			s += " This is not proof they are secure."
		}
		o.para(s, "  ", "  ", plain)
	} else {
		o.para(fmt.Sprintf("%s%s on %s: %s%s.", plural(rated, "possible known vulnerability", "possible known vulnerabilities"), scope,
			plural(len(sites), "site", "sites"), c.Breakdown(), info), "  ", "  ", report.SeverityStyle(c.Worst()))
	}
	if s := leftOutText(l); s != "" {
		o.para(s, "  ", "  ", plain)
	}
	if s := exploitedFindings(counted); s != "" {
		o.para(s, "  ! ", "    ", tf.BoldRed)
	}
	if n := suspendedIn(counted); n > 0 {
		o.para(suspendedCount(n)+".", "  ! ", "    ", tf.Yellow)
	}
	if n := expiredIn(counted); n > 0 {
		o.para(report.CountAgain(n)+".", "  ! ", "    ", tf.Yellow)
	}
}

// scopeText says which findings --min-severity lets through.
func scopeText(l FindingList) string {
	switch {
	case l.MinSeverity == MinExploited:
		return "that are known to be exploited"
	case exploitedFindings(l.Findings) != "":
		return "at " + l.MinSeverity + " or above, or known to be exploited,"
	}
	return "at " + l.MinSeverity + " or above"
}

// leftOutText names the filter and counts what it keeps out of the list; ""
// without a filter.
func leftOutText(l FindingList) string {
	var flags []string
	if l.Active != nil {
		flags = append(flags, l.flag())
	}
	if l.Advisory != "" {
		flags = append(flags, "--advisory="+l.Advisory)
	}
	if l.MinSeverity != "" && l.MinSeverity != model.SeverityUnknown {
		flags = append(flags, "--min-severity="+given(l.MinSeverity, l.Given))
	}
	filter := strings.Join(flags, " and ") + "."
	if n := l.noticesLeftOut; n > 0 {
		filter += " " + plural(n, "informational notice is", "informational notices are") + " also left out."
	}
	switch {
	case len(flags) == 0:
		return ""
	case l.LeftOut == 0:
		return "No open finding is left out because of " + filter
	case l.LeftOut == 1:
		return "1 other open finding is not shown because of " + filter
	}
	return report.FormatInt(l.LeftOut) + " other open findings are not shown because of " + filter
}

const nothingCheckedText = "No site was checked for vulnerabilities, so this says nothing."

// unchecked are the sites where nothing was compared with advisory data.
func (l FindingList) unchecked() []string {
	return slices.DeleteFunc(slices.Clone(l.NotChecked), func(s string) bool { return !slices.Contains(l.ComposerNotChecked, s) })
}

func (l FindingList) nothingChecked() bool {
	return len(l.sites) > 0 && len(l.unchecked()) == len(l.sites)
}

// checkedSites says for which sites an empty list is an answer.
func checkedSites(l FindingList) string {
	none, partly := l.unchecked(), map[string]bool{}
	for _, p := range l.PartlyChecked {
		partly[p.Site] = true
	}
	missing := make([]string, len(l.MissingSoftware))
	for i, m := range l.MissingSoftware {
		missing[i] = m.Site
	}
	for _, s := range slices.Concat(l.NotChecked, l.ComposerUnchecked, missing) {
		partly[s] = !slices.Contains(none, s)
	}
	n := 0
	for _, yes := range partly {
		if yes {
			n++
		}
	}
	s := "on the sites that were checked"
	if n > 0 {
		s += " (" + report.FormatInt(n) + " of them only partly)"
	}
	return s
}

// notCheckedText names the sites the list says nothing, or not everything,
// about: gaps are those --fail-on does not pass. Sites whose Composer packages
// were listed but not checked are always named; those without a list only when
// packages were checked on another site: else it is how the fleet is scanned.
func notCheckedText(l FindingList, join func([]string) string) (gaps, other []string) {
	none := l.unchecked()
	var composerOnly, noComposer []string
	for _, s := range l.NotChecked {
		if !slices.Contains(none, s) {
			composerOnly = append(composerOnly, s)
		}
	}
	for _, s := range l.ComposerNotChecked {
		if !slices.Contains(l.NotChecked, s) && !slices.Contains(l.ComposerUnchecked, s) && !optionalLockMissing(l.sites[s]) {
			noComposer = append(noComposer, s)
		}
	}
	if len(none) > 0 {
		gaps = append(gaps, "Not checked for vulnerabilities: "+join(none)+".")
	}
	if len(composerOnly) > 0 {
		gaps = append(gaps, "Only Composer packages checked, not core, plugins and themes: "+join(composerOnly)+".")
	}
	// A site where nothing was checked is named as such already.
	if u := slices.DeleteFunc(slices.Clone(l.ComposerUnchecked), func(s string) bool { return slices.Contains(none, s) }); len(u) > 0 {
		gaps = append(gaps, composerUncheckedText(join(u)))
	}
	gaps = append(gaps, partlyCheckedText(l.PartlyChecked, join)...)
	other = append(other, missingLines(l.MissingSoftware, join)...)
	if len(noComposer) > 0 && len(l.ComposerNotChecked) < len(l.sites) {
		other = append(other, "Composer packages not listed or checked: "+join(noComposer)+".")
	}
	// Without the list on any site it is how the fleet is scanned, unless the
	// question was what is known to be exploited.
	if n := len(l.ExploitedNotChecked); n > 0 && n == len(l.sites) && strings.Contains(given(l.MinSeverity, l.Given), MinExploited) {
		other = append(other, "No site was compared with the list of known exploited vulnerabilities, so this says nothing about them. Scan with --exploited=FILE.")
	} else if n > 0 && n < len(l.sites) {
		other = append(other, "Not compared with the list of known exploited vulnerabilities: "+join(l.ExploitedNotChecked)+".")
	}
	return gaps, other
}

// ratedFindings counts all findings and those with a severity rating.
func ratedFindings(fs []FleetFinding) (all, rated int) {
	for _, f := range fs {
		if f.Severity != model.SeverityUnknown {
			rated++
		}
	}
	return len(fs), rated
}

func expiredIn(fs []FleetFinding) int {
	n := 0
	for _, f := range fs {
		if f.ExpiredAcceptance != nil {
			n++
		}
	}
	return n
}

func suspendedIn(fs []FleetFinding) int {
	n := 0
	for _, f := range fs {
		if f.SuspendedAcceptance != nil {
			n++
		}
	}
	return n
}

// findingBlocks writes the details of findings, all open or all accepted.
func (o *textOut) findingBlocks(fs []FleetFinding, names map[string]report.ComponentNames) {
	// One block per advisory and component, listing the affected sites:
	// on a zero-day morning the question is "which sites", and a table
	// cut the titles and references to nothing useful.
	// A plugin folder with two plugin files gives one finding per
	// file; the site is still one site, and its entries are named.
	type siteHits struct {
		name      string
		expired   string   // last day of an acceptance that no longer counts
		suspended bool     // accepted, but known to be exploited
		hits      []string // "2.0.0" or "2.0.0*"
		entries   []string
	}
	type group struct {
		first FleetFinding
		label string
		fixes Spellings
		sites []*siteHits
		index map[string]*siteHits
		to    []target
	}
	// Spellings of one fix are one release: they share a block.
	type groupKey struct {
		details string
		fix     advisory.VersionKey
		label   string
	}
	blockKey := func(f FleetFinding) groupKey {
		// Sites on different branches can have different fixes of one
		// advisory: each fix gets its own block.
		details := f.ComponentType + "\x00" + f.Slug + "\x00" + f.AdvisoryID + "\x00" + strconv.FormatBool(f.FixedVersionBranchDependent) +
			"\x00" + deref(f.ComposerGroup) + "\x00" + report.ExploitedText(f.Finding) + "\x00" + strings.Join(report.RelatedFleetText(f.Finding), "\x00")
		if a := f.Accepted; a != nil {
			details += "\x00" + a.Expires + "\x00" + a.Reason
		}
		if f.several {
			details += "\x00" + f.Source
		}
		return groupKey{details: details, fix: advisory.Key(f.ComponentType, deref(f.FixedVersion))}
	}
	// A single file can occur in both plugin directories. Keep the two
	// versions together only when this advisory and fix cover both.
	type siteKey struct {
		site  string
		block groupKey
	}
	shared := map[siteKey][]string{}
	for _, f := range fs {
		if f.EntryID == nil || strings.Contains(*f.EntryID, "/") {
			continue
		}
		key := siteKey{f.Site, blockKey(f)}
		label := names[f.Site].Group(f.Finding)
		if !slices.Contains(shared[key], label) {
			shared[key] = append(shared[key], label)
		}
	}
	var groups []*group
	index := map[groupKey]*group{}
	low := false
	for _, f := range fs {
		key := blockKey(f)
		label := names[f.Site].Group(f.Finding)
		if f.EntryID != nil && !strings.Contains(*f.EntryID, "/") {
			label = strings.Join(shared[siteKey{f.Site, key}], " and ")
		}
		key.label = label
		g := index[key]
		if g == nil {
			g = &group{first: f, label: label, fixes: Spellings{}, index: map[string]*siteHits{}}
			index[key] = g
			groups = append(groups, g)
		}
		f.target.site = f.Site
		g.to = append(g.to, f.target)
		if f.FixedVersion != nil {
			g.fixes.Add(*f.FixedVersion, f.Site)
		}
		sh := g.index[f.Site]
		if sh == nil {
			sh = &siteHits{name: tf.Sanitize(f.Site)}
			g.index[f.Site] = sh
			g.sites = append(g.sites, sh)
		}
		if a := f.ExpiredAcceptance; a != nil {
			sh.expired = a.Expires
		}
		sh.suspended = sh.suspended || f.SuspendedAcceptance != nil
		hit := tf.Sanitize(f.InstalledVersion)
		if f.Confidence == model.ConfidenceLow {
			hit += "*"
			low = true
		}
		if !slices.Contains(sh.hits, hit) {
			sh.hits = append(sh.hits, hit)
		}
		// Two plugins of one name, one of them must-use, have the same entry.
		if f.EntryID != nil && !slices.Contains(sh.entries, tf.Sanitize(*f.EntryID)) {
			sh.entries = append(sh.entries, tf.Sanitize(*f.EntryID))
		}
	}
	const indent = "                " // 2 + the widest label ("informational") + 1
	for _, g := range groups {
		f := g.first
		o.b.WriteString("\n")
		sev := report.SeverityLabel(f.Severity)
		fix := tf.Paint("no fix listed", dim, o.color)
		note := ""
		if f.Malicious {
			fix = tf.Paint(report.MaliciousAdvice, tf.BoldRed, o.color)
		} else if f.FixedVersion != nil {
			fix = "fixed in " + tf.Sanitize(g.fixes.Text(f.ComponentType))
			if f.FixedVersionBranchDependent {
				note = report.BranchFixNote
			}
		}
		comp := tf.Sanitize(g.label)
		head := strings.Repeat(" ", max(1, len(indent)-2-len(sev))) + comp + " · "
		if note != "" && tf.Width("  "+sev+head+fix+" "+note) <= o.width {
			fix, note = fix+" "+note, ""
		}
		o.b.WriteString("  " + tf.Paint(sev, report.SeverityStyle(f.Severity), o.color) + head + fix + "\n")
		if note != "" {
			o.para(note, indent, indent, plain)
		}
		if s := updateLine(commonUpdate(f.ComponentType, g.to)); s != "" {
			o.para(s, indent, indent, plain)
		}
		if s := report.ExploitedText(f.Finding); s != "" {
			o.para(tf.Capitalize(s), indent, indent, tf.BoldRed)
		}
		if title := report.ShortTitle(tf.Sanitize(f.Title)); title != "" {
			o.para(title, indent, indent, plain)
		}
		if f.several {
			o.para("Source: "+f.Source, indent, indent, plain)
		}
		label, ref := tf.Sanitize(report.AdvisoryLabel(f.Finding)), tf.Sanitize(f.Reference)
		switch {
		case ref == "":
			o.b.WriteString(indent + label + "\n")
		case tf.Width(indent+label+"  "+ref) <= o.width:
			o.b.WriteString(indent + label + "  " + ref + "\n")
		default:
			o.b.WriteString(indent + label + "\n" + indent + ref + "\n")
		}
		if id := report.AdvisoryIDNote(f.Finding); id != "" {
			o.para("advisory ID: "+id, indent, indent, plain)
		}
		for _, s := range report.RelatedFleetText(f.Finding) {
			o.para(s, indent, indent, plain)
		}
		if a := f.Accepted; a != nil {
			o.para("accepted until "+a.Expires+": "+report.ReasonOf(a), indent, indent, plain)
		}
		names := make([]string, len(g.sites))
		// A plugin with several main files has the same ones on most sites, so
		// the files are named once for all of them.
		var fileLists []string
		inFiles := map[string][]string{} // the sites, by file list
		for i, sh := range g.sites {
			names[i] = sh.name + " " + strings.Join(sh.hits, "/")
			if len(sh.entries) > 1 {
				e := strings.Join(sh.entries, ", ")
				if inFiles[e] == nil {
					fileLists = append(fileLists, e)
				}
				inFiles[e] = append(inFiles[e], sh.name)
			}
		}
		o.para(fmt.Sprintf("%s: %s", plural(len(g.sites), "site", "sites"), strings.Join(names, ", ")), indent, indent+"  ", plain)
		for _, l := range fileLists {
			where := "" // on every site of the block
			if len(inFiles[l]) < len(g.sites) {
				where = " on " + someNames(inFiles[l])
			}
			o.para("in several files of the plugin"+where+": "+l, indent, indent+"  ", plain)
		}
		var expired, suspended []string
		for _, sh := range g.sites {
			if sh.suspended {
				suspended = append(suspended, sh.name)
			}
			if sh.expired != "" {
				expired = append(expired, sh.name+" on "+sh.expired)
			}
		}
		if len(suspended) > 0 {
			o.para("accepted, but that does not cover a known exploited vulnerability: "+strings.Join(suspended, ", "), indent, indent+"  ", tf.Yellow)
		}
		if len(expired) > 0 {
			o.para("acceptance expired: "+strings.Join(expired, ", "), indent, indent+"  ", tf.Yellow)
		}
	}
	if low {
		o.b.WriteString("\n")
		o.para("* Low confidence: the plugin declares its own update source, so it may only share its slug with the plugin the advisory covers.", "  ", "    ", plain)
	}
}

// Markdown diffs use the same component names as a site report.
func mdChangeLabel(c Change) string {
	return report.ComponentNames{}.Finding(model.Finding{ComponentType: c.ComponentType, Slug: c.Slug})
}

func mdFindingLabel(f model.Finding, entry string) string {
	name := report.ComponentNames{}.Finding(f)
	if entry != "" {
		name += " (" + entry + ")"
	}
	return md(name)
}

func changeLabel(c Change) string {
	s := report.ComponentLabel(c.ComponentType, c.Slug)
	if c.ComponentType == TypeComposer {
		s = "composer " + c.Slug
	}
	return s
}

// sharedSlugs are the plugin slugs that have more than one main file in the
// scans. scan names the file of such a plugin in every row, and so do the
// views that compare scans: else two rows would look the same.
func sharedSlugs(invs ...*model.Inventory) map[string]bool {
	entries := map[string]map[string]bool{}
	for _, inv := range invs {
		if inv == nil {
			continue
		}
		for _, p := range inv.Plugins {
			if entries[p.Slug] == nil {
				entries[p.Slug] = map[string]bool{}
			}
			entries[p.Slug][p.EntryID] = true
		}
	}
	out := map[string]bool{}
	for slug, e := range entries {
		if len(e) > 1 {
			out[slug] = true
		}
	}
	return out
}

// sharedEntry is the main file of a plugin whose slug other main files share.
func sharedEntry(typ, slug string, entry *string, shared map[string]bool) string {
	if entry != nil && typ == model.ComponentPlugin && shared[slug] {
		return *entry
	}
	return ""
}

// oddEntry is the entry of a plugin whose slug does not say it, or that
// shares its slug with another main file.
func oddEntry(c Change, shared map[string]bool) string {
	if e := sharedEntry(c.ComponentType, c.Slug, c.EntryID, shared); e != "" {
		return e
	}
	if c.EntryID != nil && c.ComponentType == model.ComponentPlugin && !strings.HasPrefix(*c.EntryID, c.Slug+"/") && *c.EntryID != c.Slug+".php" {
		return *c.EntryID
	}
	return ""
}

// findingLabelIn is report.FindingLabel with the main file of a plugin whose
// slug other main files share.
func findingLabelIn(f model.Finding, shared map[string]bool) string {
	if e := sharedEntry(f.ComponentType, f.Slug, f.EntryID, shared); e != "" {
		return report.FindingLabel(f) + " (" + e + ")"
	}
	return report.FindingLabel(f)
}

func (o *textOut) diff(d DiffResult) {
	o.heading("CHANGES: " + d.Site)
	o.para(report.FormatTime(d.BeforeAt)+" -> "+report.FormatTime(d.AfterAt), "  ", "  ", plain)
	for _, n := range d.Notes {
		o.para(n, "  ! ", "    ", tf.Yellow)
	}
	o.b.WriteString("\n")
	o.coreFiles(d.CoreFiles)
	table, parts, shared := componentTable(""), d.components(), sharedSlugs(d.before, d.after)
	for _, k := range componentKinds {
		for _, c := range parts.rows(k) {
			from, to := k.versions(c)
			table.add([]tf.Cell{tf.S(k.what, k.style), tf2(changeLabel(c)), tf2(oddEntry(c, shared)), tf2(from), tf2(to),
				tf.S(c.direction(), map[string]tf.Style{"downgrade": tf.Yellow}[c.Direction])})
		}
	}
	if len(table.rows) == 0 {
		o.para(parts.noChanges(), "  ", "  ", plain)
	} else {
		table.render(o)
	}
	if !d.FindingsCompared {
		return
	}
	o.heading("VULNERABILITIES")
	o.para(diffHeadline(d), "  ", "  ", plain)
	changes := findingChanges(d)
	if len(changes) == 0 {
		return
	}
	o.b.WriteString("\n")
	ft := findingTable()
	styles := map[string]tf.Style{"finding_resolved": tf.Green, "finding_unconfirmed": tf.Yellow, "finding_new": tf.BoldYellow, "finding_accepted": tf.Cyan,
		"finding_now_exploited": tf.BoldRed, "acceptance_suspended": tf.BoldRed,
		"acceptance_expired": tf.BoldYellow, "acceptance_withdrawn": tf.BoldYellow}
	for _, c := range changes {
		f := c.f
		var under []tf.Cell
		if f.KnownExploited != nil {
			under = append(under, tf.S("Known to be exploited", tf.BoldRed))
		}
		if title := report.ShortTitle(tf.Sanitize(f.Title)); title != "" {
			under = append(under, tf2(title))
		}
		ft.add([]tf.Cell{tf.S(c.what, styles[c.kind]), sevStyled(f.Severity), tf2(findingLabelIn(f, shared)), tf2(report.AdvisoryLabel(f))}, under...)
	}
	ft.render(o)
	first := true
	for _, c := range changes {
		state, expires, reason := acceptanceCells(c.f)
		if state == "" || c.before {
			continue
		}
		if first {
			o.b.WriteString("\n")
			first = false
		}
		until := map[string]string{"accepted": "accepted until ", "expired": "acceptance expired on ",
			"suspended": "known to be exploited, so this does not cover it: accepted until "}[state]
		label := report.ComponentLabel(c.f.ComponentType, c.f.Slug)
		if e := sharedEntry(c.f.ComponentType, c.f.Slug, c.f.EntryID, shared); e != "" {
			label += " (" + e + ")"
		}
		o.para(fmt.Sprintf("%s, %s: %s%s: %s", label, c.f.AdvisoryID, until, expires, reason), "  - ", "    ", plain)
	}
}

// ---------------------------------------------------------------- markdown

func md(s string) string { return tf.EscapeMarkdown(s) }

func renderMarkdown(v any, opts report.Options, credits []string) ([]byte, error) {
	var b strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	now := opts.EffectiveNow()
	switch x := v.(type) {
	case CoverageList:
		p("## Plugin and theme coverage\n\n%s\n\n", md(x.overview()))
		if headers, rows := x.rows(); len(rows) > 0 {
			t := tf.MarkdownTable{Headers: headers[:], Right: []bool{false, !x.BySite}}
			for _, r := range rows {
				t.Add(md(r[0]), md(r[1]), md(r[2]))
			}
			t.Render(&b)
		}
		for _, line := range x.gaps() {
			p("\n%s\n", md(line))
		}
	case FleetSummary:
		t := x.Totals
		p("## Fleet summary (%s)\n\n", now.Format("2006-01-02"))
		if t.Sites > 0 {
			p("%s\n\n", headline(t))
			if line := x.coverage.String(); line != "" {
				p("%s\n\n", line)
			}
		}
		p("- **Sites:** %s\n- **With possible known vulnerabilities:** %s\n- **Partial scans:** %s\n- **Not checked for vulnerabilities:** %s\n- **Possible known vulnerabilities:** %s", report.FormatInt(t.Sites),
			report.FormatInt(t.SitesWithFindings), report.FormatInt(t.Partial), report.FormatInt(t.NoDataset), report.FormatInt(t.Findings.Total()-t.Findings.Unknown))
		if t.Findings.Total()-t.Findings.Unknown > 0 {
			p(" (%s; %s without a fix)", t.Findings.Breakdown(), report.FormatInt(t.WithoutFix))
		}
		if t.Findings.Unknown > 0 {
			p(", plus %s (no severity rating)", plural(t.Findings.Unknown, "informational notice", "informational notices"))
		}
		if t.Repeated > 0 {
			p(".%s", repeatedText(t.Repeated))
		}
		for _, s := range datasetLines(x) {
			p("\n- %s", md(s))
		}
		if s := composerText(x); s != "" {
			p("\n- **Composer packages:**%s", strings.TrimPrefix(strings.TrimPrefix(s, " Composer packages"), " were"))
		}
		if n := t.AcceptedFindings.Total(); n > 0 {
			p("\n- **Accepted findings, not counted above:** %s (%s)", report.FormatInt(n), t.AcceptedFindings.FullBreakdown())
		}
		p("\n\n")
		if x.ReleaseCoverage != nil {
			p("%s\n\n", md(x.updateCount()))
		}
		if msg := checksumWarning(x); msg != "" {
			p("> %s\n\n", md(msg))
		}
		if s := missedText(x.missed, someNames); s != "" {
			p("> **Warning:** %s\n\n", md(s))
		}
		if s, attention := exploitedSummary(x); attention {
			p("> **Known to be exploited:** %s\n\n", md(s))
		} else if s != "" {
			p("%s\n\n", md(s))
		}
		if s := suspendedSites(x); s != "" {
			p("%s\n\n", md(s))
		}
		if s := expiredSites(x); s != "" {
			p("%s\n\n", md(s))
		}
		if s := expiringText(x); s != "" {
			p("%s\n\n", md(s))
		}
		if t.Sites == 0 {
			break
		}
		p("### Top vulnerable components\n\n")
		if len(x.TopComponents) == 0 {
			p("%s\n\n", noTopText(t))
		} else {
			tt := tf.MarkdownTable{Headers: []string{"Component", "Sites", "Worst", "Findings", "Known to be exploited", "Update to"}, Right: []bool{false, true, false, true, true},
				OmitEmpty: []bool{false, false, false, false, true, false}}
			for _, e := range x.TopComponents {
				tt.Add(md(report.ComponentLabel(e.ComponentType, e.Slug)), report.FormatInt(len(e.Sites)), tf.Capitalize(report.SeverityLabel(e.Worst)), report.FormatInt(e.Findings), exposureExploited(e).Text, md(updateText(e)))
			}
			tt.Render(&b)
			p("\n")
			if s := atLeastText(x.TopComponents); s != "" {
				p("%s\n\n", md(s))
			}
		}
		p("### Sites\n\n")
		tbl := tf.MarkdownTable{
			Headers:   []string{"Site", "WordPress", "Plugins", "Themes", "Known to be exploited", "Critical", "High", "Medium", "Low", "Informational", "Accepted", "Status", "Scanned", "Advisory data"},
			OmitEmpty: []bool{false, false, false, false, true, false, false, false, false, true, true},
			Right:     []bool{false, false, true, true, true, true, true, true, true, true, true},
		}
		unrated := hasInformational(x)
		ip := func(n *int) string {
			if n == nil {
				return "-"
			}
			return report.FormatInt(*n)
		}
		for _, r := range x.Sites {
			sev := func(s string) string {
				if r.Findings == nil {
					return "-"
				}
				return report.FormatInt(r.Findings.Get(s))
			}
			un := ""
			if unrated {
				un = sev(model.SeverityUnknown)
			}
			tbl.Add(md(r.Name), md(verText(r.WordPress)), ip(r.Plugins), ip(r.Themes), exploitedCell(r, t).Text, sev(model.SeverityCritical), sev(model.SeverityHigh),
				sev(model.SeverityMedium), sev(model.SeverityLow), un, acceptedCell(r, t).Text, statusText(r.Status), report.FormatDate(r.CollectedAt)+" ("+scanAge(r.CollectedAt, now)+")", md(datasetAge(r)))
		}
		un := ""
		if unrated {
			un = "**" + report.FormatInt(t.Findings.Unknown) + "**"
		}
		bold := func(n int) string { return "**" + report.FormatInt(n) + "**" }
		accepted := ""
		if n := t.AcceptedFindings.Total(); n > 0 {
			accepted = bold(n)
		}
		exploited := ""
		if t.ExploitedChecked > 0 {
			exploited = bold(t.KnownExploited)
		}
		tbl.Add("**Total**", "", bold(t.Plugins), bold(t.Themes), exploited, bold(t.Findings.Critical), bold(t.Findings.High), bold(t.Findings.Medium), bold(t.Findings.Low), un, accepted,
			report.FormatInt(t.Partial)+" partial", "", "")
		tbl.Render(&b)
		p("\n\"-\" means not available: the list could not be read, or the site was scanned without an advisory dataset.")
		if t.ComposerChecked > 0 {
			p("%s", strings.Replace(composerDataNote, "DATA", "\"Advisory data\"", 1))
		}
		if t.ExploitedChecked > 0 {
			p("%s", strings.NewReplacer("EXPL", "\"Known to be exploited\"", "; -", "; \"-\"").Replace(exploitedNote))
		}
		p("\n\n")
		p("### WordPress versions\n\n")
		vt := tf.MarkdownTable{Headers: []string{"Version", "Sites"}, Right: []bool{false, true}}
		for _, v := range x.CoreVersions {
			vt.Add(md(v.text()), report.FormatInt(v.Count))
		}
		vt.Render(&b)
	case FindResult:
		p("## Sites running %s\n\n", md(queryText(x.Query)))
		p("%s\n\n", md(matchText(x)))
		if len(x.Hits) > 0 {
			t := tf.MarkdownTable{Headers: []string{"Site", "Component", "Entry", "Version", "Findings", "Note"}, OmitEmpty: []bool{false, false, true, false, false, true}}
			for _, h := range x.Hits {
				entry := ""
				if h.EntryID != nil && h.Kind == model.PluginMustUse {
					entry = md(*h.EntryID)
				}
				t.Add(md(h.Site), md(report.ComponentLabel(h.ComponentType, h.Slug)), entry, md(verText(h.Version)), md(hitFindings(h)), hitNote(h))
			}
			t.Render(&b)
			p("\n")
		}
		for _, line := range gapLines(x.missed, x.NotChecked, x.IncompleteLists) {
			p("%s\n\n", md(line))
		}
		if !x.Query.Constraint.IsZero() {
			p("%s\n", md(displayOrderNote))
		}
	case ReleaseList:
		p("## Updates\n\n%s\n\n%s\n\n", md(x.overview()), md(x.rest()))
		table := func(rows []ComponentRelease) {
			if len(rows) == 0 {
				return
			}
			t := tf.MarkdownTable{Headers: []string{"Component", "Latest", "Installed (sites)", "Sites behind"}}
			for _, row := range releaseRows(rows) {
				t.Add(md(row[0]), md(row[1]), md(row[2]), md(row[3]))
			}
			t.Render(&b)
		}
		table(x.Components)
		for _, warning := range x.warnings {
			p("\n%s\n\n", md(warning))
		}
		table(x.excluded)
	case ComponentMatrix:
		p("## Components across %s\n\n", plural(x.SiteCount, "site", "sites"))
		if x.Active != nil {
			p("%s\n\n", md(x.note()))
		}
		p("%s components listed; %s with version drift.\n\n", report.FormatInt(len(x.Components)), report.FormatInt(driftCount(x)))
		if len(x.Components) > 0 {
			t := tf.MarkdownTable{Headers: []string{"Component", "Sites", "Versions (sites)"}, Right: []bool{false, true}}
			for _, c := range x.Components {
				t.Add(md(report.ComponentLabel(c.ComponentType, c.Slug)), report.FormatInt(c.Sites), md(versionList(c.Versions)))
			}
			t.Render(&b)
			p("\n")
		}
		for _, line := range gapLines(x.missed, x.NotChecked, x.IncompleteLists) {
			p("%s\n\n", md(line))
		}
	case FindingList:
		names := x.findingNames()
		mdCoreFiles(&b, x.CoreFiles)
		p("## Possible known vulnerabilities across the fleet\n\n")
		if x.Active != nil {
			p("%s\n\n", md(x.note()))
		}
		if x.Advisory != "" {
			p("Advisory: %s\n\n", md(x.Advisory))
		}
		if len(x.Findings) == 0 {
			none := "None matched"
			if _, r := ratedFindings(x.Accepted); r > 0 {
				none = "None open"
			}
			if x.Advisory != "" {
				none = "No open vulnerability matches this advisory"
			}
			if x.MinSeverity != "" && x.MinSeverity != model.SeverityUnknown {
				none += " " + scopeText(x)
			}
			if x.nothingChecked() {
				p("%s\n\n", nothingCheckedText)
			} else {
				p("%s %s. This is not proof they are secure.\n\n", none, checkedSites(x))
			}
		} else {
			counted := distinct(x.Findings, names)
			if all, rated := ratedFindings(counted); all > rated {
				p("%s, plus %s.\n\n", plural(rated, "possible known vulnerability", "possible known vulnerabilities"), plural(all-rated, "informational notice", "informational notices"))
			} else if rated > 0 {
				p("%s.\n\n", plural(rated, "possible known vulnerability", "possible known vulnerabilities"))
			}
			if s := exploitedFindings(counted); s != "" {
				p("> **Known to be exploited:** %s\n\n", md(s))
			}
			if n := suspendedIn(counted); n > 0 {
				p("%s.\n\n", suspendedCount(n))
			}
			if n := expiredIn(counted); n > 0 {
				p("%s.\n\n", report.CountAgain(n))
			}
		}
		if s := x.manualSummary.Text(); s != "" {
			p("%s\n\n", md(s))
		}
		for _, section := range x.workSections() {
			p("### %s\n\n", md(section.heading))
			for _, line := range section.lines {
				p("- %s\n", md(line))
			}
			p("\n")
		}
		if line := x.noFindings(); line != "" {
			p("%s\n\n", md(line))
		}
		switch {
		case x.WorkOnly:
			if len(x.Findings) == 0 && x.BySite == nil && len(x.manual) == 0 {
				p("No work listed.\n\n")
			}
		case x.BySite != nil:
			for _, d := range x.details(names) {
				p("### %s\n\n", tf.MarkdownLink(d.heading(), d.first.Reference))
				for _, line := range d.lines {
					p("- %s: %s\n", md(joinNames(d.sites[line])), md(line))
				}
				p("\n")
			}
		case len(x.Findings) > 0:
			mdFindings(&b, names, x.Findings, []string{"Severity", "Known to be exploited", "Site", "Component", "Installed", "Fixed in", "Update to", "Advisory", "Confidence", "Related", "Acceptance", "Title"},
				func(f FleetFinding) []string { return []string{md(acceptanceText(f.Finding))} })
		}
		if s := leftOutText(x); s != "" {
			p("%s\n\n", md(s))
		}
		if !x.WorkOnly && x.BySite == nil && len(x.Accepted) > 0 {
			p("### Accepted findings\n\nAccepted when the sites were scanned, and not counted above. The affected code is still installed.\n\n")
			mdFindings(&b, names, x.Accepted, []string{"Severity", "Known to be exploited", "Site", "Component", "Installed", "Fixed in", "Update to", "Advisory", "Confidence", "Related", "Accepted until", "Reason", "Title"},
				func(f FleetFinding) []string {
					return []string{md(f.Accepted.Expires), md(report.ReasonOf(f.Accepted))}
				})
		}
		gaps, other := notCheckedText(x, joinNames)
		for i, s := range append(gaps, other...) {
			p("%s%s\n", map[bool]string{true: "\n"}[i > 0], md(s))
		}
	case DiffResult:
		shared := sharedSlugs(x.before, x.after)
		p("## Maintenance changes: %s\n\n", md(x.Site))
		if x.SameCollection {
			p("Collected %s.\n\n", report.FormatTime(x.BeforeAt))
		} else {
			p("Compared scans from %s and %s.\n\n", report.FormatTime(x.BeforeAt), report.FormatTime(x.AfterAt))
		}
		for _, n := range x.Notes {
			p("> %s\n", md(n))
		}
		if len(x.Notes) > 0 {
			p("\n")
		}
		mdCoreFiles(&b, x.CoreFiles)
		section := func(title string, cs []Change, from, to bool) {
			if len(cs) == 0 {
				return
			}
			p("### %s\n\n", title)
			h := []string{"Component"}
			if from {
				h = append(h, "From")
			}
			if to {
				h = append(h, "To")
			}
			t := tf.MarkdownTable{Headers: h}
			for _, c := range cs {
				label := mdChangeLabel(c)
				if e := oddEntry(c, shared); e != "" {
					label += " (" + e + ")"
				}
				row := []string{md(label)}
				if from {
					row = append(row, md(verText(c.Old)))
				}
				if to {
					s := md(verText(c.New))
					if c.Direction == "downgrade" || c.NotComparable {
						s += " (" + c.direction() + ")"
					}
					row = append(row, s)
				}
				t.Add(row...)
			}
			t.Render(&b)
			p("\n")
		}
		parts, rows := x.components(), 0
		for _, k := range componentKinds {
			cs := parts.rows(k)
			rows += len(cs)
			section(tf.Capitalize(k.what), cs, k.from, k.to)
		}
		if rows == 0 {
			p("%s\n\n", parts.noChanges())
		}
		if x.FindingsCompared {
			p("### Vulnerabilities\n\n%s\n\n", diffHeadline(x))
			if changes := findingChanges(x); len(changes) > 0 {
				t := tf.MarkdownTable{Headers: []string{"Change", "Severity", "Component", "Advisory", "Known to be exploited", "Acceptance", "Title"},
					OmitEmpty: []bool{false, false, false, false, true, true, false}}
				for _, c := range changes {
					f, state := c.f, ""
					if !c.before {
						state = acceptanceText(c.f)
					}
					t.Add(tf.Capitalize(c.what), tf.Capitalize(report.SeverityLabel(f.Severity)), mdFindingLabel(f, sharedEntry(f.ComponentType, f.Slug, f.EntryID, shared)),
						tf.MarkdownLink(report.AdvisoryLabel(f), f.Reference), md(exploitedShort(f)), md(state), md(f.Title))
				}
				t.Render(&b)
			}
		}
	case FleetDiff:
		mdFleetDiff(&b, x)
	default:
		return nil, fmt.Errorf("unsupported view")
	}
	for _, line := range listNotes(v) {
		p("\n%s\n", md(line))
	}
	mdAttribution(&b, credits)
	return []byte(strings.TrimRight(b.String(), "\n") + "\n"), nil
}

// mdFindings writes a table of findings. state fills the columns between
// Related and Title.
func mdFindings(b *strings.Builder, names map[string]report.ComponentNames, fs []FleetFinding, headers []string, state func(FleetFinding) []string) {
	t := tf.MarkdownTable{Headers: headers, OmitEmpty: []bool{false, true, false, false, false, false, true, false, true, true, true}}
	for _, f := range fs {
		label := names[f.Site].Finding(f.Finding)
		fixed := "no fix listed"
		if f.Malicious {
			fixed = report.MaliciousAdvice
		} else if s := report.FixedVersionText(f.Finding); s != "" {
			fixed = md(s)
		}
		conf := ""
		if f.Confidence == model.ConfidenceLow {
			conf = "low"
		}
		advisory := tf.MarkdownLink(report.AdvisoryLabel(f.Finding), f.Reference)
		if f.several {
			advisory += " (" + md(f.Source) + ")"
		}
		if id := report.AdvisoryIDNote(f.Finding); id != "" {
			advisory += " (ID " + md(id) + ")"
		}
		cells := []string{tf.Capitalize(report.SeverityLabel(f.Severity)), md(exploitedShort(f.Finding)), md(f.Site), md(label),
			md(f.InstalledVersion), fixed, md(f.target.text()), advisory, conf, md(strings.Join(report.RelatedText(f.Finding), " "))}
		t.Add(append(append(cells, state(f)...), md(f.Title))...)
	}
	t.Render(b)
	b.WriteString("\n")
}

// ---------------------------------------------------------------- csv

// csvCell sanitizes a value and defuses spreadsheet formulas: a cell that
// starts with = + - @ tab or CR (after optional spaces) gets a leading
// single quote. So does one with the full-width form of the four signs, which
// some spreadsheets read as the plain one.
func csvCell(s string) string {
	s = tf.Sanitize(s)
	first, _ := utf8.DecodeRuneInString(strings.TrimLeft(s, " \u3000"))
	if strings.ContainsRune("=+-@\t\r\uff1d\uff0b\uff0d\uff20", first) {
		return "'" + s
	}
	return s
}

func optStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func optInt(p *int) string {
	if p == nil {
		return ""
	}
	return strconv.Itoa(*p)
}

// alsoReportedCell lists the reports merged into a finding: "composer
// vendor/package 1.2.3 GHSA-...", separated by "; ".
func alsoReportedCell(f model.Finding) string {
	var out []string
	for _, r := range f.AlsoReported {
		out = append(out, r.ComponentType+" "+r.Slug+" "+r.InstalledVersion+" "+r.AdvisoryID)
	}
	return strings.Join(out, "; ")
}

// cells11 are the columns update_to, severity_source and accept_exploited,
// which only inventories of format 1.1 have.
func cells11(f model.Finding) []string {
	exploited := ""
	for _, a := range []*model.Acceptance{f.Accepted, f.ExpiredAcceptance, f.SuspendedAcceptance} {
		if a != nil {
			exploited = strconv.FormatBool(a.AcceptExploited)
		}
	}
	return []string{optStr(f.UpdateTo), optStr(f.SeveritySource), exploited}
}

func renderCSV(v any, opts report.Options) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	w.UseCRLF = true
	row := func(cells ...string) {
		for i := range cells {
			cells[i] = csvCell(cells[i])
		}
		_ = w.Write(cells)
	}
	if err := csvRows(v, opts, map[string]bool{}, row); err != nil {
		return nil, err
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, fmt.Errorf("could not write CSV")
	}
	return buf.Bytes(), nil
}

func csvRows(v any, opts report.Options, placed map[string]bool, row func(...string)) error {
	// once returns an attribution text the first time it is asked for, and ""
	// after that. The data licence wants the notice in every copy, so the
	// views that show advisory content carry it in their last column.
	once := func(texts []string) string {
		var out []string
		for _, t := range texts {
			if !placed[t] {
				placed[t] = true
				out = append(out, t)
			}
		}
		return strings.Join(out, " ")
	}
	now := opts.EffectiveNow()
	switch x := v.(type) {
	case ClientViews:
		return x.csv(row, opts, placed)
	case FleetSummary:
		row("site", "file", "wordpress", "plugins", "themes", "critical", "high", "medium", "low", "informational", "status", "incomplete_checks",
			"collected_at", "scan_age_days", "dataset_fetched_at", "dataset_stale", "undetermined", "findings_without_fix",
			"accepted_critical", "accepted_high", "accepted_medium", "accepted_low", "accepted_informational", "expired_acceptances",
			"composer_dataset_fetched_at", "known_exploited", "suspended_acceptances", "exploited_list_fetched_at", "exploited_list_stale",
			"composer_listed_not_checked", "missing_software", "core_differences", "sites_with_core_differences",
			"rematched", "matched_at", "updates", "core_behind", "core_newer_major")
		behind, newer := "", ""
		if c := x.ReleaseCoverage; c != nil {
			behind, newer = strconv.Itoa(c.CoreBehind), strconv.Itoa(c.CoreNewerMajor)
		}
		for _, r := range x.Sites {
			count := func(c *report.SeverityCounts, s string) string {
				if c == nil {
					return ""
				}
				return strconv.Itoa(c.Get(s))
			}
			sev := func(s string) string { return count(r.Findings, s) }
			acc := func(s string) string { return count(r.AcceptedFindings, s) }
			age := ""
			if t, ok := report.ParseTime(r.CollectedAt); ok {
				age = strconv.Itoa(int(now.Sub(t).Hours() / 24))
			}
			cells := []string{r.Name, r.File, optStr(r.WordPress), optInt(r.Plugins), optInt(r.Themes), sev(model.SeverityCritical), sev(model.SeverityHigh),
				sev(model.SeverityMedium), sev(model.SeverityLow), sev(model.SeverityUnknown), r.Status, strings.Join(r.IncompleteChecks, " "),
				r.CollectedAt, age, optStr(r.DatasetFetchedAt), strconv.FormatBool(r.DatasetStale), strconv.Itoa(r.Undetermined), optInt(r.WithoutFix),
				acc(model.SeverityCritical), acc(model.SeverityHigh), acc(model.SeverityMedium), acc(model.SeverityLow), acc(model.SeverityUnknown),
				strconv.Itoa(r.ExpiredAcceptances), optStr(r.ComposerDatasetFetchedAt),
				optInt(r.KnownExploited), strconv.Itoa(r.SuspendedAcceptances), optStr(r.ExploitedListFetchedAt), strconv.FormatBool(r.ExploitedListStale),
				strconv.FormatBool(r.ComposerUnchecked), optInt(r.MissingSoftware),
				optInt(r.CoreDifferences), optInt(x.Totals.SitesWithCoreDifferences)}
			mark := ""
			if r.Rematched {
				mark = "true"
			}
			row(append(cells, mark, optStr(r.MatchedAt), optInt(r.Updates), behind, newer)...)
		}
	case ReleaseList:
		row("component_type", "slug", "latest", "coverage", "installed_version", "version_sites", "site_names", "sites_behind", "known", "total", "stale_sites", "branch_latest", "branch_status", "note", "also_written")
		for _, c := range x.Components {
			for _, v := range c.Versions {
				var others []string
				for _, s := range v.Spellings {
					if s.Version != deref(v.Version) {
						others = append(others, s.Version)
					}
				}
				sites := strings.Join(v.Sites, "; ")
				behind := ""
				if c.Coverage == "compared" && advisory.ReleaseState(c.ComponentType, v.Version, c.Latest) == model.ReleaseAvailable {
					behind = sites
				}
				row(c.ComponentType, c.Slug, optStr(c.Latest), c.Coverage, optStr(v.Version), strconv.Itoa(v.Count),
					sites, behind, strconv.Itoa(x.Coverage.Known), strconv.Itoa(x.Coverage.Total), strconv.Itoa(x.Coverage.StaleSites),
					optStr(c.BranchLatest), optStr(c.BranchStatus), optStr(c.Note), strings.Join(others, "; "))
			}
		}
	case FindResult:
		row("site", "component_type", "slug", "entry_id", "version", "kind", "findings", "worst_severity", "undetermined", "version_unknown", "accepted_findings", "known_exploited", "checked_by_hand")
		for _, h := range x.Hits {
			row(h.Site, h.ComponentType, h.Slug, optStr(h.EntryID), optStr(h.Version), h.Kind, optInt(h.Findings), h.Worst,
				strconv.FormatBool(h.Undetermined), strconv.FormatBool(h.VersionUnknown), optInt(h.AcceptedFindings), optInt(h.KnownExploited), strconv.FormatBool(h.CheckedByHand))
		}
	case CoverageList:
		row("component_type", "slug", "site", "directory")
		for _, r := range x.Components {
			row(r.ComponentType, r.Slug, r.Site, r.Directory)
		}
	case ComponentMatrix:
		row("component_type", "slug", "sites", "distinct_versions", "version", "version_sites", "site_names", "also_written")
		for _, c := range x.Components {
			for _, vc := range c.Versions {
				var others []string
				for _, v := range vc.Spellings {
					if v.Version != deref(vc.Version) {
						others = append(others, v.Version)
					}
				}
				row(c.ComponentType, c.Slug, strconv.Itoa(c.Sites), strconv.Itoa(len(c.Versions)), optStr(vc.Version),
					strconv.Itoa(vc.Count), strings.Join(vc.Sites, "; "), strings.Join(others, "; "))
			}
		}
	case FindingList:
		header := []string{"severity", "site", "component_type", "slug", "entry_id", "installed_version", "fixed_version", "cve", "advisory_id", "cvss", "title", "confidence", "source", "reference", "fixed_version_branch_dependent",
			"acceptance", "acceptance_expires", "acceptance_reason", "composer_group", "malicious", "other_cves", "also_reported",
			"known_exploited", "exploited_cve", "exploited_date_added", "exploited_ransomware", "update_to", "severity_source", "accept_exploited"}
		priority := map[string]SiteWork{}
		if x.BySite != nil {
			header = append(header, "site_severity", "site_exploited", "update")
			for _, s := range x.BySite {
				priority[s.Site] = s
			}
		}
		row(append(header, "attribution")...)
		for _, c := range x.CoreFiles {
			cells := make([]string, len(header)+1)
			cells[1], cells[2], cells[3], cells[10] = c.Site, model.ComponentCore, "wordpress", c.text()
			row(cells...)
		}
		for _, f := range slices.Concat(x.Findings, x.Accepted) {
			cvss := ""
			if f.CVSS != nil {
				cvss = strconv.FormatFloat(*f.CVSS, 'f', -1, 64)
			}
			state, expires, reason := acceptanceCells(f.Finding)
			inv := x.sites[f.Site]
			cells := []string{f.Severity, f.Site, f.ComponentType, f.Slug, optStr(f.EntryID), f.InstalledVersion, optStr(f.FixedVersion), optStr(f.CVE), f.AdvisoryID,
				cvss, f.Title, f.Confidence, f.Source, f.Reference, strconv.FormatBool(f.FixedVersionBranchDependent), state, expires, reason,
				optStr(f.ComposerGroup), strconv.FormatBool(f.Malicious), strings.Join(f.OtherCVEs, " "), alsoReportedCell(f.Finding)}
			cells = append(append(cells, exploitedCells(inv, f.Finding)...), cells11(f.Finding)...)
			if x.BySite != nil {
				s := priority[f.Site]
				exploited := ""
				if s.Site != "" {
					exploited = strconv.FormatBool(s.Exploited)
				}
				update := f.target.text()
				if f.Malicious {
					update = "remove it"
				}
				cells = append(cells, s.Severity, exploited, update)
			}
			row(append(cells, once(attributions(inv, f.Finding)))...)
		}
	case DiffResult:
		row("change", "component_type", "slug", "entry_id", "old_version", "new_version", "direction", "severity", "advisory_id", "cve", "title",
			"acceptance_expires", "acceptance_reason", "known_exploited", "exploited_cve", "exploited_date_added", "exploited_ransomware", "update_to", "severity_source", "accept_exploited", "attribution")
		coreCSV(x.CoreFiles, 21, 0, row)
		ch := func(kind string, c Change) {
			row(kind, c.ComponentType, c.Slug, optStr(c.EntryID), optStr(c.Old), optStr(c.New), c.direction(), "", "", "", "", "", "", "", "", "", "", "", "", "", "")
		}
		if x.Core != nil {
			ch("updated", *x.Core)
		}
		parts := x.components()
		for _, k := range componentKinds {
			for _, c := range *k.of(parts) {
				ch(k.kind, c)
			}
		}
		for _, c := range findingChanges(x) {
			f := c.f
			_, expires, reason := acceptanceCells(f)
			inv := x.after
			if c.before {
				inv = x.before
			}
			cells := []string{c.kind, f.ComponentType, f.Slug, optStr(f.EntryID), f.InstalledVersion, "", "", f.Severity, f.AdvisoryID, optStr(f.CVE), f.Title,
				expires, reason}
			row(append(append(append(cells, exploitedCells(inv, f)...), cells11(f)...), once(x.attributions(c)))...)
		}
	case FleetDiff:
		fleetDiffCSV(x, row, once)
	default:
		return fmt.Errorf("unsupported view")
	}
	return nil
}

func checksumWarning(s FleetSummary) string {
	var changed, partial []string
	checked := 0
	for _, site := range s.Sites {
		if site.CoreDifferences != nil {
			checked++
			if *site.CoreDifferences > 0 {
				changed = append(changed, site.Name)
			}
		}
		if slices.Contains(site.IncompleteChecks, model.CheckCoreChecksums) {
			partial = append(partial, site.Name)
		}
	}
	var parts []string
	if len(changed) > 0 {
		parts = append(parts, "Core files differ or are missing on "+plural(len(changed), "site", "sites")+": "+someNames(changed)+".")
	} else if s.Totals.SitesWithCoreDifferences != nil {
		parts = append(parts, "0 sites with different or missing core files. Core files checked on "+plural(checked, "site", "sites")+".")
	}
	if len(partial) > 0 {
		parts = append(parts, "Core files only partly checked on "+someNames(partial)+".")
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, " ") + " See each site's report for paths and counts."
}
