package report

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

// ValidationError names the JSON path of the first schema violation. It never
// contains the offending value: values are hostile and may be sensitive.
type ValidationError struct {
	Path   string // e.g. "plugins[3].version"
	Reason string // fixed text, e.g. "invalid version"
}

func (e *ValidationError) Error() string {
	if e.Path == "" {
		return e.Reason
	}
	return e.Path + ": " + e.Reason
}

func bad(path, reason string) error { return &ValidationError{Path: path, Reason: reason} }

// Grammar patterns. They are written in the subset shared by Go's RE2 and
// ECMA-262 so that schemas/inventory-v1.json uses the identical strings; a
// test keeps the two in sync. Length limits are separate (maxLength in the
// schema) because RE2 bounded repetition is capped at 1000.
const (
	// Identifier: [A-Za-z0-9._-], not starting with '.' or '-'.
	patternIdentifier = `^[A-Za-z0-9_][A-Za-z0-9._-]*$`
	// Theme slug, theme parent and plugin entry ID: one identifier, or two
	// joined by a single '/' (nested themes; directory plugins).
	patternPath = `^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)?$`
	// Composer package name: vendor/package.
	patternComposerName = `^[A-Za-z0-9_][A-Za-z0-9._-]*/[A-Za-z0-9_][A-Za-z0-9._-]*$`
	// Version: [A-Za-z0-9.+_~-] with at least one digit.
	patternVersion = `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$`
	// Composer version: the version grammar, or a branch version
	// "dev-<branch>" whose branch may lack a digit and may contain '/'
	// (dev-main, dev-feature/login). '/' is allowed only after "dev-".
	patternComposerVersion = `^([A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*|dev-[A-Za-z0-9._~+-][A-Za-z0-9._~+/-]*)$`
	// Scanner version: release versions and development builds ("dev").
	patternScannerVersion = `^[A-Za-z0-9][A-Za-z0-9.+_~-]*$`
	// RFC 3339 in UTC with a literal Z; calendar validity is checked in code.
	patternTimestamp = `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$`
	patternCVE       = `^CVE-[0-9]{4}-[0-9]{4,}$`
	// A date; calendar validity is checked in code.
	patternDate = `^[0-9]{4}-[0-9]{2}-[0-9]{2}$`
	// Advisory ID: printable ASCII without spaces.
	patternAdvisoryID = `^[!-~]+$`
	// Reference: empty, or an https URL made only of RFC 3986 characters
	// (no spaces, quotes, angle brackets, backslashes or pipes).
	patternReference = `^(https://[A-Za-z0-9][A-Za-z0-9.-]*(:[0-9]{1,5})?([/?#][A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*)?)?$`
)

// Length limits. Free-text lengths (title, attribution) are counted in
// Unicode code points, as JSON Schema's maxLength counts them; the advisory
// dataset reader counts the same way, so anything it accepts passes here.
const (
	maxCVELen         = policy.MaxCVELen
	maxReferenceLen   = policy.MaxReferenceLen
	maxAdvisoryIDLen  = policy.MaxAdvisoryIDLen
	maxAttributionLen = policy.MaxAttributionLen // code points
	numChecks         = 5
	maxUndetermined   = policy.MaxComponents + 1 // every component plus core
)

var (
	reIdentifier      = regexp.MustCompile(patternIdentifier)
	rePath            = regexp.MustCompile(patternPath)
	reComposerName    = regexp.MustCompile(patternComposerName)
	reVersion         = regexp.MustCompile(patternVersion)
	reComposerVersion = regexp.MustCompile(patternComposerVersion)
	reScannerVersion  = regexp.MustCompile(patternScannerVersion)
	reTimestamp       = regexp.MustCompile(patternTimestamp)
	reCVE             = regexp.MustCompile(patternCVE)
	reDate            = regexp.MustCompile(patternDate)
	reAdvisoryID      = regexp.MustCompile(patternAdvisoryID)
	reReference       = regexp.MustCompile(patternReference)
)

// Enum value lists. A test compares each with the constant block in
// internal/model and with schemas/inventory-v1.json.
var (
	enumStatusValues     = []string{model.StatusComplete, model.StatusPartial}
	enumLayoutValues     = []string{model.LayoutStandard, model.LayoutBedrock, model.LayoutCustom}
	enumCheckIDValues    = []string{model.CheckCore, model.CheckPlugins, model.CheckThemes, model.CheckComposer, model.CheckAdvisories}
	enumCheckStatuses    = []string{model.CheckOK, model.CheckPartial, model.CheckSkipped, model.CheckFailed, model.CheckStale}
	enumReasonValues     = []string{model.ReasonNotEnabled, model.ReasonNoDataset, model.ReasonStaleDataset, model.ReasonNotFound, model.ReasonUnreadable, model.ReasonSymlinkSkipped, model.ReasonUnsafeEntry, model.ReasonSpecialFile, model.ReasonLimitReached, model.ReasonMalformed, model.ReasonUnknownVersion, model.ReasonUndetermined, model.ReasonDeadline, model.ReasonMultipleReasons}
	enumPluginKinds      = []string{model.PluginStandard, model.PluginMustUse}
	enumOriginHints      = []string{model.OriginUnknown, model.OriginCustomUpdateSource}
	enumComposerGroups   = []string{model.ComposerRuntime, model.ComposerDevelopment}
	enumComponentTypes   = []string{model.ComponentCore, model.ComponentPlugin, model.ComponentTheme}
	enumSeverityValues   = []string{model.SeverityUnknown, model.SeverityLow, model.SeverityMedium, model.SeverityHigh, model.SeverityCritical}
	enumConfidenceValues = []string{model.ConfidenceSlugAndVersion, model.ConfidenceLow}
)

func oneOf(s string, vals []string) bool {
	for _, v := range vals {
		if s == v {
			return true
		}
	}
	return false
}

func matchLen(re *regexp.Regexp, s string, maxLen int) bool {
	return len(s) >= 1 && len(s) <= maxLen && re.MatchString(s)
}

func validTimestamp(s string) bool {
	if len(s) > 40 || !reTimestamp.MatchString(s) {
		return false
	}
	_, err := time.Parse(time.RFC3339Nano, s)
	return err == nil
}

// labelForbidden lists the code points a label may not contain: C0, DEL,
// C1, the line and paragraph separators, and every format character
// (Unicode category Cf: soft hyphen, Arabic number signs, zero-width and
// bidi controls, invisible operators, BOM, interlinear annotation marks,
// tag characters, ...). Any of them can make one label look like another.
// The schema's label pattern encodes the same ranges; a test checks that
// the table covers unicode.Cf of the Unicode version Go ships.
var labelForbidden = [][2]rune{
	{0x00, 0x1f}, {0x7f, 0x9f}, {0xad, 0xad}, {0x600, 0x605}, {0x61c, 0x61c}, {0x6dd, 0x6dd},
	{0x70f, 0x70f}, {0x890, 0x891}, {0x8e2, 0x8e2}, {0x180e, 0x180e}, {0x200b, 0x200f},
	{0x2028, 0x202e}, {0x2060, 0x206f}, {0xfeff, 0xfeff}, {0xfff9, 0xfffb},
	{0x110bd, 0x110bd}, {0x110cd, 0x110cd}, {0x13430, 0x1343f}, {0x1bca0, 0x1bca3},
	{0x1d173, 0x1d17a}, {0xe0001, 0xe0001}, {0xe0020, 0xe007f},
}

func labelRuneOK(r rune) bool {
	for _, rg := range labelForbidden {
		if r >= rg[0] && r <= rg[1] {
			return false
		}
	}
	return true
}

func validLabel(s string) bool { return validLine(s, policy.MaxLabelLen) }

// validLine accepts 1 to maxRunes characters on one line, without control or
// invisible formatting characters.
func validLine(s string, maxRunes int) bool {
	if s == "" || !utf8.ValidString(s) || utf8.RuneCountInString(s) > maxRunes {
		return false
	}
	for _, r := range s {
		if !labelRuneOK(r) {
			return false
		}
	}
	return true
}

// ValidReason reports whether s can be the reason of an accepted finding:
// the characters of a label, up to policy.MaxReasonLen, and at least one that
// can be seen.
func ValidReason(s string) bool {
	return validLine(s, policy.MaxReasonLen) && strings.ContainsFunc(s, visible)
}

// visible reports whether r shows something by itself. Unicode calls some
// blanks letters or symbols: the Hangul fillers, the empty Braille pattern, the
// null notehead and the blank hieroglyphs. Combining marks and variation
// selectors need a base.
func visible(r rune) bool {
	switch r {
	case 0x115f, 0x1160, 0x3164, 0xffa0, 0x2800, 0x1d159, 0x13441, 0x13442:
		return false
	}
	return unicode.In(r, unicode.L, unicode.N, unicode.P, unicode.S)
}

// LatestExpiry is the last day an acceptance may have that is made, or used in
// a scan, at t.
func LatestExpiry(t time.Time) string {
	return t.UTC().AddDate(0, policy.MaxAcceptedMonths, 0).Format(time.DateOnly)
}

// ValidDate reports whether s is a calendar date written YYYY-MM-DD.
func ValidDate(s string) bool {
	if !reDate.MatchString(s) {
		return false
	}
	_, err := time.Parse(time.DateOnly, s)
	return err == nil
}

// ValidLabel reports whether s can be a site label.
func ValidLabel(s string) bool { return validLabel(s) }

// ValidAdvisoryID reports whether s can be an advisory ID.
func ValidAdvisoryID(s string) bool { return matchLen(reAdvisoryID, s, maxAdvisoryIDLen) }

// ValidComponent checks a component type and slug with the rules of
// Finding. The error is a *ValidationError with the path component_type or
// slug.
func ValidComponent(typ, slug string) error {
	err := validateRef(typ, slug, nil, "")
	var ve *ValidationError
	if errors.As(err, &ve) {
		ve.Path = strings.TrimPrefix(ve.Path, ".")
	}
	return err
}

// validFreeText bounds text that is displayed only after Sanitize (advisory
// titles, attribution). Control characters are tolerated here so that one
// hostile advisory title cannot make a whole scan unprintable.
func validFreeText(s string, maxRunes int) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= maxRunes
}

func optVersion(p *string) bool {
	return p == nil || matchLen(reVersion, *p, policy.MaxVersionLen)
}

// Validate checks inv against the inventory schema (schemas/inventory-v1.json)
// plus the cross-field rules the schema cannot express. It returns a
// *ValidationError for the first violation found.
func Validate(inv *model.Inventory) error {
	if inv == nil {
		return bad("", "inventory is null")
	}
	if inv.SchemaVersion != model.SchemaVersion && inv.SchemaVersion != model.SchemaVersionAccepted {
		return bad("schema_version", "unsupported schema version")
	}
	if !matchLen(reScannerVersion, inv.ScannerVersion, policy.MaxVersionLen) {
		return bad("scanner_version", "invalid version")
	}
	if !validTimestamp(inv.CollectedAt) {
		return bad("collected_at", "invalid timestamp (RFC 3339 UTC required)")
	}
	if inv.Label != nil && !validLabel(*inv.Label) {
		return bad("label", "invalid label (1 to 100 printable characters)")
	}
	if !oneOf(inv.Status, enumStatusValues) {
		return bad("status", "invalid value")
	}
	if !oneOf(inv.WordPress.Layout, enumLayoutValues) {
		return bad("wordpress.layout", "invalid value")
	}
	if !optVersion(inv.WordPress.Version) {
		return bad("wordpress.version", "invalid version")
	}
	if n := len(inv.Plugins) + len(inv.Themes) + len(inv.Composer); n > policy.MaxComponents {
		return bad("", fmt.Sprintf("too many components (plugins, themes and composer packages together; limit %d)", policy.MaxComponents))
	}
	for i := range inv.Plugins {
		if err := validatePlugin(&inv.Plugins[i], fmt.Sprintf("plugins[%d]", i)); err != nil {
			return err
		}
	}
	for i := range inv.Themes {
		if err := validateTheme(&inv.Themes[i], fmt.Sprintf("themes[%d]", i)); err != nil {
			return err
		}
	}
	for i, c := range inv.Composer {
		p := fmt.Sprintf("composer[%d]", i)
		if !matchLen(reComposerName, c.Name, policy.MaxIdentifierLen) {
			return bad(p+".name", "invalid package name")
		}
		if !matchLen(reComposerVersion, c.Version, policy.MaxVersionLen) {
			return bad(p+".version", "invalid version")
		}
		if !oneOf(c.Group, enumComposerGroups) {
			return bad(p+".group", "invalid value")
		}
	}
	if err := validateAdvisories(inv); err != nil {
		return err
	}
	if err := validateChecks(inv); err != nil {
		return err
	}
	return validateReferences(inv)
}

// validateReferences checks that every finding and every undetermined
// entry refers to a component listed in the inventory, with that
// component's version: a hand-edited or merged file could otherwise report
// a vulnerability for software that is not there.
func validateReferences(inv *model.Inventory) error {
	if inv.Advisories == nil {
		return nil
	}
	type key struct{ typ, slug, entry string }
	versions := map[key]*string{}
	if inv.WordPress.Version != nil {
		versions[key{model.ComponentCore, "wordpress", ""}] = inv.WordPress.Version
	} else {
		versions[key{model.ComponentCore, "wordpress", ""}] = nil
	}
	for i := range inv.Plugins {
		p := &inv.Plugins[i]
		versions[key{model.ComponentPlugin, p.Slug, p.EntryID}] = p.Version
	}
	for i := range inv.Themes {
		t := &inv.Themes[i]
		versions[key{model.ComponentTheme, t.Slug, ""}] = t.Version
	}
	keyOf := func(typ, slug string, entry *string) key {
		k := key{typ, slug, ""}
		if entry != nil {
			k.entry = *entry
		}
		return k
	}
	for i, f := range inv.Findings {
		v, ok := versions[keyOf(f.ComponentType, f.Slug, f.EntryID)]
		p := fmt.Sprintf("findings[%d]", i)
		if !ok {
			return bad(p, "refers to a component that is not in the inventory")
		}
		if v == nil || *v != f.InstalledVersion {
			return bad(p+".installed_version", "differs from the component's version")
		}
	}
	for i, r := range inv.Advisories.Undetermined {
		if _, ok := versions[keyOf(r.ComponentType, r.Slug, r.EntryID)]; !ok {
			return bad(fmt.Sprintf("advisories.undetermined[%d]", i), "refers to a component that is not in the inventory")
		}
	}
	return nil
}

func validatePlugin(p *model.Plugin, path string) error {
	switch {
	case !matchLen(reIdentifier, p.Slug, policy.MaxIdentifierLen):
		return bad(path+".slug", "invalid identifier")
	case !matchLen(rePath, p.EntryID, policy.MaxIdentifierLen):
		return bad(path+".entry_id", "invalid entry id")
	case !oneOf(p.Kind, enumPluginKinds):
		return bad(path+".kind", "invalid value")
	case !optVersion(p.Version):
		return bad(path+".version", "invalid version")
	case !optVersion(p.RequiresPHP):
		return bad(path+".requires_php", "invalid version")
	case !optVersion(p.RequiresWordPress):
		return bad(path+".requires_wordpress", "invalid version")
	case !oneOf(p.OriginHint, enumOriginHints):
		return bad(path+".origin_hint", "invalid value")
	case p.Active != nil:
		return bad(path+".active", "must be null in schema 1.0")
	}
	return nil
}

func validateTheme(t *model.Theme, path string) error {
	switch {
	case !matchLen(rePath, t.Slug, policy.MaxIdentifierLen):
		return bad(path+".slug", "invalid identifier")
	case !optVersion(t.Version):
		return bad(path+".version", "invalid version")
	case t.Parent != nil && !matchLen(rePath, *t.Parent, policy.MaxIdentifierLen):
		return bad(path+".parent", "invalid identifier")
	case !optVersion(t.RequiresPHP):
		return bad(path+".requires_php", "invalid version")
	case !optVersion(t.RequiresWordPress):
		return bad(path+".requires_wordpress", "invalid version")
	case t.Active != nil:
		return bad(path+".active", "must be null in schema 1.0")
	}
	return nil
}

// validateRef checks the component reference shared by findings and the
// undetermined list.
func validateRef(typ, slug string, entryID *string, path string) error {
	if !oneOf(typ, enumComponentTypes) {
		return bad(path+".component_type", "invalid value")
	}
	switch typ {
	case model.ComponentCore:
		if slug != "wordpress" {
			return bad(path+".slug", `core slug must be "wordpress"`)
		}
	case model.ComponentPlugin:
		if !matchLen(reIdentifier, slug, policy.MaxIdentifierLen) {
			return bad(path+".slug", "invalid identifier")
		}
	case model.ComponentTheme:
		if !matchLen(rePath, slug, policy.MaxIdentifierLen) {
			return bad(path+".slug", "invalid identifier")
		}
	}
	if entryID != nil {
		if typ != model.ComponentPlugin {
			return bad(path+".entry_id", "must be null for non-plugin components")
		}
		if !matchLen(rePath, *entryID, policy.MaxIdentifierLen) {
			return bad(path+".entry_id", "invalid entry id")
		}
	}
	return nil
}

func validateAdvisories(inv *model.Inventory) error {
	a := inv.Advisories
	if a == nil {
		if inv.Findings != nil {
			return bad("findings", "must be null when advisories is null")
		}
		return nil
	}
	if inv.Findings == nil {
		return bad("findings", "must be an array when advisories is present")
	}
	switch {
	case !matchLen(reIdentifier, a.Source, policy.MaxIdentifierLen):
		return bad("advisories.source", "invalid identifier")
	case a.FeedUpdatedAt != nil && !validTimestamp(*a.FeedUpdatedAt):
		return bad("advisories.feed_updated_at", "invalid timestamp (RFC 3339 UTC required)")
	case !validTimestamp(a.FetchedAt):
		return bad("advisories.fetched_at", "invalid timestamp (RFC 3339 UTC required)")
	case a.Records < 0 || a.Records > policy.MaxAdvisoryRecords:
		return bad("advisories.records", "out of range")
	case !validFreeText(a.Attribution, maxAttributionLen):
		return bad("advisories.attribution", fmt.Sprintf("invalid text (UTF-8, at most %d characters)", maxAttributionLen))
	case a.Undetermined == nil:
		return bad("advisories.undetermined", "must be an array")
	case len(a.Undetermined) > maxUndetermined:
		return bad("advisories.undetermined", "too many entries")
	}
	for i, r := range a.Undetermined {
		if err := validateRef(r.ComponentType, r.Slug, r.EntryID, fmt.Sprintf("advisories.undetermined[%d]", i)); err != nil {
			return err
		}
	}
	if len(inv.Findings) > policy.MaxFindings {
		return bad("findings", fmt.Sprintf("too many findings (limit %d)", policy.MaxFindings))
	}
	for i := range inv.Findings {
		p := fmt.Sprintf("findings[%d]", i)
		if err := validateFinding(&inv.Findings[i], p); err != nil {
			return err
		}
		if err := validateAcceptance(inv, &inv.Findings[i], p); err != nil {
			return err
		}
	}
	return nil
}

func validateFinding(f *model.Finding, path string) error {
	if err := validateRef(f.ComponentType, f.Slug, f.EntryID, path); err != nil {
		return err
	}
	switch {
	case !matchLen(reVersion, f.InstalledVersion, policy.MaxVersionLen):
		return bad(path+".installed_version", "invalid version")
	case !matchLen(reAdvisoryID, f.AdvisoryID, maxAdvisoryIDLen):
		return bad(path+".advisory_id", "invalid advisory id")
	case !validFreeText(f.Title, policy.MaxTitleLen):
		return bad(path+".title", fmt.Sprintf("invalid text (UTF-8, at most %d characters)", policy.MaxTitleLen))
	case f.CVE != nil && !matchLen(reCVE, *f.CVE, maxCVELen):
		return bad(path+".cve", "invalid CVE id")
	case !oneOf(f.Severity, enumSeverityValues):
		return bad(path+".severity", "invalid value")
	case f.CVSS != nil && (math.IsNaN(*f.CVSS) || *f.CVSS < 0 || *f.CVSS > 10):
		return bad(path+".cvss", "out of range (0 to 10)")
	case !optVersion(f.FixedVersion):
		return bad(path+".fixed_version", "invalid version")
	case f.FixedVersionBranchDependent && f.FixedVersion == nil:
		return bad(path+".fixed_version_branch_dependent", "true without a fixed_version")
	case !matchLen(reIdentifier, f.Source, policy.MaxIdentifierLen):
		return bad(path+".source", "invalid identifier")
	case len(f.Reference) > maxReferenceLen || !reReference.MatchString(f.Reference):
		return bad(path+".reference", `must be "" or an https URL`)
	case !oneOf(f.Confidence, enumConfidenceValues):
		return bad(path+".confidence", "invalid value")
	}
	return nil
}

// validateAcceptance checks the fields of schema 1.1. The day of the scan
// decides between the two, so an inventory cannot call a lapsed acceptance
// valid.
func validateAcceptance(inv *model.Inventory, f *model.Finding, path string) error {
	a, e := f.Accepted, f.ExpiredAcceptance
	if (a != nil || e != nil) && !inv.WithAcceptance() {
		return bad(path, "accepted and expired_acceptance need schema version "+model.SchemaVersionAccepted)
	}
	if a != nil && e != nil {
		return bad(path, "accepted and expired_acceptance cannot both be set")
	}
	day, latest := FormatDate(inv.CollectedAt), ""
	if t, ok := ParseTime(inv.CollectedAt); ok {
		latest = LatestExpiry(t)
	}
	for _, x := range []struct {
		name string
		acc  *model.Acceptance
	}{{"accepted", a}, {"expired_acceptance", e}} {
		p := path + "." + x.name
		switch {
		case x.acc == nil:
		case !ValidReason(x.acc.Reason):
			return bad(p+".reason", fmt.Sprintf("invalid text (one line, 1 to %d printable characters)", policy.MaxReasonLen))
		case !ValidDate(x.acc.Expires):
			return bad(p+".expires", "invalid date (YYYY-MM-DD)")
		case x.acc == a && x.acc.Expires < day:
			return bad(p+".expires", "is before the day of the scan")
		case x.acc.Expires > latest:
			return bad(p+".expires", fmt.Sprintf("is more than %d months after the scan", policy.MaxAcceptedMonths))
		case x.acc == e && x.acc.Expires >= day:
			return bad(p+".expires", "is not before the day of the scan")
		}
	}
	return nil
}

func validateChecks(inv *model.Inventory) error {
	if inv.Checks == nil {
		return bad("checks", "must be an array")
	}
	if len(inv.Checks) > numChecks {
		return bad("checks", "too many entries")
	}
	seen := map[string]bool{}
	incomplete := false
	for i, c := range inv.Checks {
		p := fmt.Sprintf("checks[%d]", i)
		switch {
		case !oneOf(c.ID, enumCheckIDValues):
			return bad(p+".id", "invalid value")
		case seen[c.ID]:
			return bad(p+".id", "duplicate check id")
		case c.ID != enumCheckIDValues[i]:
			return bad(p+".id", fmt.Sprintf("checks must be in the order %s; expected %q here", strings.Join(enumCheckIDValues, ", "), enumCheckIDValues[i]))
		case !oneOf(c.Status, enumCheckStatuses):
			return bad(p+".status", "invalid value")
		case c.Status == model.CheckStale && c.ID != model.CheckAdvisories:
			return bad(p+".status", `"stale" applies only to the advisories check`)
		case c.Reason != nil && !oneOf(*c.Reason, enumReasonValues):
			return bad(p+".reason", "invalid value")
		case c.Status == model.CheckOK && c.Reason != nil:
			return bad(p+".reason", `must be null when status is "ok"`)
		case c.Status != model.CheckOK && c.Reason == nil:
			return bad(p+".reason", `required when status is not "ok"`)
		}
		if err := validateSkipped(c.Skipped, p+".skipped"); err != nil {
			return err
		}
		seen[c.ID] = true
		if c.Status == model.CheckPartial || c.Status == model.CheckFailed {
			incomplete = true
		}
	}
	if len(inv.Checks) < numChecks {
		return bad("checks", fmt.Sprintf("must list all %d checks (%s)", numChecks, strings.Join(enumCheckIDValues, ", ")))
	}
	if incomplete && inv.Status != model.StatusPartial {
		return bad("status", `must be "partial" when a check is partial or failed`)
	}
	if !incomplete && inv.Status != model.StatusComplete {
		return bad("status", `must be "complete" when no check is partial or failed`)
	}
	return nil
}

// validateSkipped checks a check's skipped list: an array (never null), one
// entry per reason, reasons from model.SkippedReasons in that order, counts
// of at least 1.
func validateSkipped(sk []model.SkippedCount, path string) error {
	if sk == nil {
		return bad(path, "must be an array")
	}
	last := -1
	for i, e := range sk {
		p := fmt.Sprintf("%s[%d]", path, i)
		idx := -1
		for j, r := range model.SkippedReasons {
			if e.Reason == r {
				idx = j
			}
		}
		switch {
		case idx < 0:
			return bad(p+".reason", "invalid value")
		case idx <= last:
			return bad(p+".reason", "duplicate or out of order")
		case e.Count < 1:
			return bad(p+".count", "must be at least 1")
		}
		last = idx
	}
	return nil
}
