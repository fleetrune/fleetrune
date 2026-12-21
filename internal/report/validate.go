package report

import (
	"errors"
	"fmt"
	"math"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report/textfmt"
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
	// The first builds that write 1.2 are on the 0.3.1 line, including
	// 0.3.1-dev. A local build without a release number has no known age.
	patternBefore12 = `^v?0+\.0*([0-2](\.[0-9]+)?|3(\.0+)?)([-+].*)?$`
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
	reBefore12        = regexp.MustCompile(patternBefore12)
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
	enumCheckIDValues    = []string{model.CheckCore, model.CheckPlugins, model.CheckThemes, model.CheckComposer, model.CheckAdvisories, model.CheckCoreChecksums}
	enumCheckStatuses    = []string{model.CheckOK, model.CheckPartial, model.CheckSkipped, model.CheckFailed, model.CheckStale}
	enumReasonValues     = []string{model.ReasonNotEnabled, model.ReasonNoDataset, model.ReasonStaleCollection, model.ReasonStaleDataset, model.ReasonOptionalNotFound, model.ReasonNotFound, model.ReasonUnreadable, model.ReasonSymlinkSkipped, model.ReasonUnsafeEntry, model.ReasonSpecialFile, model.ReasonLimitReached, model.ReasonMalformed, model.ReasonSlugGuess, model.ReasonUnknownVersion, model.ReasonUndetermined, model.ReasonDeadline, model.ReasonVersionMismatch, model.ReasonLocaleMismatch, model.ReasonReleaseMismatch, model.ReasonNoChecksums, model.ReasonMultipleReasons}
	enumPluginKinds      = []string{model.PluginStandard, model.PluginMustUse}
	enumOriginHints      = []string{model.OriginUnknown, model.OriginCustomUpdateSource}
	enumComposerGroups   = []string{model.ComposerRuntime, model.ComposerDevelopment}
	enumComponentTypes   = []string{model.ComponentCore, model.ComponentPlugin, model.ComponentTheme, model.ComponentComposer}
	enumSeverityValues   = []string{model.SeverityUnknown, model.SeverityLow, model.SeverityMedium, model.SeverityHigh, model.SeverityCritical}
	enumConfidenceValues = []string{model.ConfidenceSlugAndVersion, model.ConfidenceLow}
	enumAdviceStates     = []string{model.AdviceClean, model.AdviceUnfixed, model.AdviceUncertain, model.AdviceNoneKnown}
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

// LatestExpiry is the last day of an acceptance or branch review at t.
func LatestExpiry(t time.Time) string {
	return t.UTC().AddDate(0, policy.MaxAcceptedMonths, 0).Format(time.DateOnly)
}

// ExpiryLimitMessage explains the limit for a date supplied today.
func ExpiryLimitMessage(latest string) string {
	return fmt.Sprintf("is more than %d months ahead; today the latest date is %s", policy.MaxAcceptedMonths, latest)
}

// ValidDate reports whether s is a calendar date written YYYY-MM-DD.
func ValidDate(s string) bool {
	if !reDate.MatchString(s) {
		return false
	}
	_, err := time.Parse(time.DateOnly, s)
	return err == nil
}

// ValidTimestamp reports whether s is an RFC 3339 time in UTC.
func ValidTimestamp(s string) bool { return validTimestamp(s) }

// ValidClient reports whether s is a client ID.
func ValidClient(s string) bool { return matchLen(reIdentifier, s, policy.MaxLabelLen) }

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
	if !slices.Contains(model.SchemaVersions, inv.SchemaVersion) {
		return bad("schema_version", "unsupported schema version")
	}
	if !matchLen(reScannerVersion, inv.ScannerVersion, policy.MaxVersionLen) {
		return bad("scanner_version", "invalid version")
	}
	if !validTimestamp(inv.CollectedAt) {
		return bad("collected_at", "invalid timestamp (RFC 3339 UTC required)")
	}
	if inv.Rematched || inv.MatchedAt != "" || inv.MatchedBy != "" || inv.CollectionStale {
		if !inv.Advised() || !inv.Rematched || !validTimestamp(inv.MatchedAt) {
			return bad("matched_at", "requires format 1.2 or later, rematched true and a UTC timestamp")
		}
		collected, _ := ParseTime(inv.CollectedAt)
		matched, _ := ParseTime(inv.MatchedAt)
		if !matchLen(reScannerVersion, inv.MatchedBy, policy.MaxVersionLen) {
			return bad("matched_by", "expected a FleetRune version")
		}
		if collected.Sub(matched) > policy.MaxClockSkew {
			return bad("matched_at", "more than 24 hours before collected_at")
		}
		if inv.ComposerAdvisories != nil && len(inv.Composer) == 0 {
			return bad("composer_advisories", "requires stored packages for a rematch")
		}
	}
	if inv.Advised() && reBefore12.MatchString(inv.MatcherVersion()) {
		return bad(pick(inv.Rematched, "matched_by", "scanner_version"), "inconsistent with format "+inv.SchemaVersion+": this FleetRune version predates 0.3.1")
	}
	siteFields := model.HasFieldsOf(inv.SchemaVersion, model.SchemaVersionSite)
	if inv.Client != "" && (!siteFields || !ValidClient(inv.Client)) {
		return bad("client", "expected a client ID in format 1.3 or later")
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
		if err := validatePlugin(&inv.Plugins[i], siteFields, fmt.Sprintf("plugins[%d]", i)); err != nil {
			return err
		}
	}
	for i := range inv.Themes {
		if err := validateTheme(&inv.Themes[i], siteFields, fmt.Sprintf("themes[%d]", i)); err != nil {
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
	if err := validateReleases(inv); err != nil {
		return err
	}
	if err := validateAdvisories(inv); err != nil {
		return err
	}
	if err := validateMissing(inv); err != nil {
		return err
	}
	if err := validateDevelopmentLeftOut(inv); err != nil {
		return err
	}
	if err := validateChecks(inv); err != nil {
		return err
	}
	if err := validateScanDetails(inv); err != nil {
		return err
	}
	if !inv.WordPress.Component && inv.WordPress.SlugSource != "" {
		return bad("wordpress.slug_source", "requires a component scan")
	}
	if inv.WordPress.Component {
		if err := validateComponent(inv); err != nil {
			return err
		}
	}
	return validateReferences(inv)
}

// validateScanDetails checks what a saved list or a coverage comparison
// can say about the components in this inventory.
func validateScanDetails(inv *model.Inventory) error {
	supported := model.HasFieldsOf(inv.SchemaVersion, model.SchemaVersionCoverage)
	if m := inv.WPCLI; m != nil {
		switch {
		case !supported:
			return bad("wp_cli", "needs format 1.4 or later")
		case !advisory.ValidIdentifier(m.File):
			return bad("wp_cli.file", "expected a file name")
		case !validTimestamp(m.ExportedAt):
			return bad("wp_cli.exported_at", "expected a UTC timestamp")
		case m.Unmatched < 0 || m.Unmatched > policy.MaxComponents:
			return bad("wp_cli.unmatched", "expected 0 to 5000 names")
		case (m.Unmatched == 0) != (m.Warning == nil):
			return bad("wp_cli.warning", "expected a warning code only for unmatched names")
		case m.Warning != nil && *m.Warning != model.WPCLIUnmatched && *m.Warning != model.WPCLIDropPHP:
			return bad("wp_cli.warning", "unknown warning code")
		}
	}
	c := inv.PluginCoverage
	if c == nil {
		return nil
	}
	if !supported || inv.Advisories == nil {
		return bad("plugin_coverage", "needs format 1.4 or later and WordPress advisory data")
	}
	check := func(typ string, names []string, unavailable bool) error {
		path := "plugin_coverage." + typ + "s"
		if (names == nil) != unavailable || len(names) > policy.MaxComponents {
			return bad(path, "inconsistent with the installed list")
		}
		possible := map[string]bool{}
		for item := range inv.Installations() {
			if item.Type == typ {
				possible[item.Slug] = true
			}
		}
		for _, f := range inv.Findings {
			if f.ComponentType == typ {
				delete(possible, f.Slug)
			}
		}
		for _, d := range Datasets(inv) {
			for _, u := range d.Undetermined {
				if u.ComponentType == typ && len(u.Details) > 0 {
					delete(possible, u.Slug)
				}
			}
		}
		for i, s := range names {
			if !possible[s] || i > 0 && names[i-1] >= s {
				return bad(path, "expected sorted distinct installed slugs without advisory records")
			}
		}
		return nil
	}
	if err := check(model.ComponentPlugin, c.Plugins, inv.Plugins == nil); err != nil {
		return err
	}
	if err := check(model.ComponentTheme, c.Themes, inv.Themes == nil); err != nil {
		return err
	}
	if !reflect.DeepEqual(c.NotListed, inv.MissingFromDirectory()) {
		return bad("plugin_coverage.not_listed", "inconsistent with release data")
	}
	return nil
}

func validateComponent(inv *model.Inventory) error {
	const path = "wordpress.component"
	switch inv.WordPress.SlugSource {
	case model.SlugFlag, model.SlugHeader, model.SlugFolder:
	default:
		return bad("wordpress.slug_source", "expected flag, header or folder")
	}
	if !model.HasFieldsOf(inv.SchemaVersion, model.SchemaVersionCoverage) || inv.WordPress.Layout != model.LayoutCustom ||
		inv.WordPress.Version != nil || inv.ReleaseData != nil || inv.WPCLI != nil || inv.ChecksumsRequested() {
		return bad(path, "requires format 1.4, a custom layout and no core, release or activation data")
	}
	if len(inv.Plugins)+len(inv.Themes) != 1 || (inv.Plugins == nil) == (inv.Themes == nil) {
		return bad(path, "expected one plugin or theme and null for the other list")
	}
	selected := model.CheckThemes
	if len(inv.Plugins) == 1 {
		selected = model.CheckPlugins
		p := inv.Plugins[0]
		if p.Active != nil || p.Kind != model.PluginStandard || !strings.HasPrefix(p.EntryID, p.Slug+"/") || !strings.HasSuffix(p.EntryID, ".php") {
			return bad(path, "expected one standard plugin entry without activation data")
		}
	} else if inv.Themes[0].Active != nil || strings.Contains(inv.Themes[0].Slug, "/") {
		return bad(path, "expected one theme without activation data")
	}
	for _, c := range inv.Checks[:3] {
		if c.ID == selected {
			if inv.WordPress.SlugSource == model.SlugFolder && (c.Status != model.CheckPartial ||
				deref(c.Reason) != model.ReasonSlugGuess && deref(c.Reason) != model.ReasonMultipleReasons) {
				return bad(path, "a guessed slug requires a partial component check")
			}
			if c.Status != model.CheckOK && c.Status != model.CheckPartial {
				return bad(path, "expected the component check to have run")
			}
		} else if c.Status != model.CheckSkipped || deref(c.Reason) != model.ReasonNotEnabled || len(c.Skipped) != 0 {
			return bad(path, "expected checks outside the repository to be skipped")
		}
	}
	return nil
}

// validateDevelopmentLeftOut checks composer_development_left_out: only in
// schema 1.2, and then no development package is listed, found or undetermined.
func validateDevelopmentLeftOut(inv *model.Inventory) error {
	const path = "composer_development_left_out"
	switch {
	case !inv.ComposerDevelopmentLeftOut:
		return nil
	case !inv.Advised():
		return bad(path, "needs schema version "+model.SchemaVersionAdvice)
	case slices.ContainsFunc(inv.Composer, func(p model.ComposerPackage) bool { return p.Group == model.ComposerDevelopment }):
		return bad(path, "is true, but composer lists a development package")
	case slices.ContainsFunc(inv.Findings, func(f model.Finding) bool { return deref(f.ComposerGroup) == model.ComposerDevelopment }):
		return bad(path, "is true, but a finding is about a development package")
	case inv.ComposerAdvisories != nil && slices.ContainsFunc(inv.ComposerAdvisories.Undetermined, func(r model.ComponentRef) bool {
		return deref(r.ComposerGroup) == model.ComposerDevelopment
	}):
		return bad(path, "is true, but composer_advisories.undetermined has a development package")
	}
	return nil
}

// validateMissing checks missing_software against the lists it was counted
// from. A copy without the Composer packages has only the number.
func validateMissing(inv *model.Inventory) error {
	const path = "missing_software"
	n, listed := inv.MissingSoftware, inv.Plugins != nil && inv.Themes != nil
	switch {
	case !inv.Extended() && n != nil:
		return bad(path, "needs schema version "+model.SchemaVersionExtended)
	case !inv.Extended() || n == nil && !(listed && inv.Composer != nil):
		return nil
	case n == nil:
		return bad(path, "must be a number when plugins, themes and composer are arrays")
	case !listed:
		return bad(path, "must be null when plugins or themes is null")
	case *n < 0 || *n > policy.MaxComponents:
		return bad(path, "out of range")
	case inv.Composer != nil && *n != len(model.MissingSoftware(inv)):
		return bad(path, "is not the number of such packages in composer")
	}
	return nil
}

// validateReferences checks that every finding and every undetermined
// entry refers to a component listed in the inventory, with that
// component's version: a hand-edited or merged file could otherwise report
// a vulnerability for software that is not there.
func validateReferences(inv *model.Inventory) error {
	if inv.Findings == nil {
		return nil
	}
	type key struct{ typ, slug, entry string }
	// Two components can have one key, each with a version of its own:
	// plugins/foo.php and mu-plugins/foo.php.
	versions := map[key][]*string{}
	if !inv.WordPress.Component {
		versions[key{model.ComponentCore, "wordpress", ""}] = []*string{inv.WordPress.Version}
	}
	for i := range inv.Plugins {
		p := &inv.Plugins[i]
		k := key{model.ComponentPlugin, p.Slug, p.EntryID}
		versions[k] = append(versions[k], p.Version)
	}
	for i := range inv.Themes {
		t := &inv.Themes[i]
		versions[key{model.ComponentTheme, t.Slug, ""}] = []*string{t.Version}
	}
	type pkg struct{ name, version, group string }
	packages := map[pkg]bool{}
	for _, c := range inv.Composer {
		packages[pkg{c.Name, c.Version, c.Group}] = true
	}
	folders := map[key]bool{}
	for k := range versions {
		folders[key{k.typ, k.slug, ""}] = true
	}
	keyOf := func(typ, slug string, entry *string) key {
		k := key{typ, slug, ""}
		if entry != nil {
			k.entry = *entry
		}
		return k
	}
	for i, f := range inv.Findings {
		p := fmt.Sprintf("findings[%d]", i)
		for j, r := range f.AlsoReported {
			if r.ComponentType == model.ComponentComposer && !packages[pkg{r.Slug, r.InstalledVersion, deref(r.ComposerGroup)}] {
				return bad(fmt.Sprintf("%s.also_reported[%d]", p, j), "refers to a package that is not in the inventory")
			}
		}
		if f.ComponentType == model.ComponentComposer {
			if !packages[pkg{f.Slug, f.InstalledVersion, deref(f.ComposerGroup)}] {
				return bad(p, "refers to a package that is not in the inventory with this version and group")
			}
			if a := f.InstalledAs; a != nil && !folders[key{a.ComponentType, a.Slug, ""}] {
				return bad(p+".installed_as", "refers to a component that is not in the inventory")
			}
			continue
		}
		v, ok := versions[keyOf(f.ComponentType, f.Slug, f.EntryID)]
		if !ok {
			return bad(p, "refers to a component that is not in the inventory")
		}
		if !slices.ContainsFunc(v, func(v *string) bool { return v != nil && *v == f.InstalledVersion }) {
			return bad(p+".installed_version", "differs from the component's version")
		}
	}
	for _, d := range Datasets(inv) {
		if d.Composer {
			continue
		}
		for i, r := range d.Undetermined {
			if _, ok := versions[keyOf(r.ComponentType, r.Slug, r.EntryID)]; !ok {
				return bad(fmt.Sprintf("advisories.undetermined[%d]", i), "refers to a component that is not in the inventory")
			}
		}
	}
	if inv.ComposerAdvisories != nil {
		collected, _ := ParseTime(inv.CollectedAt)
		latest := LatestExpiry(collected)
		for i, r := range inv.ComposerAdvisories.Undetermined {
			if r.Until != "" && (!r.CheckedByHand || !ValidDate(r.Until) || r.Until < FormatDate(inv.CollectedAt)) {
				return bad(fmt.Sprintf("composer_advisories.undetermined[%d].until", i), "requires a branch review and a valid date on or after the scan day")
			}
			if r.Until > latest {
				return bad(fmt.Sprintf("composer_advisories.undetermined[%d].until", i), fmt.Sprintf("is more than %d months after the scan", policy.MaxAcceptedMonths))
			}
			if r.CheckedByHand && (!model.HasFieldsOf(inv.SchemaVersion, model.SchemaVersionCoverage) || inv.Rematched || !advisory.Reviewable(r)) {
				return bad(fmt.Sprintf("composer_advisories.undetermined[%d].checked_by_hand", i), "requires a dev branch with advisory details in an original scan in format 1.4")
			}
			if !packages[pkg{r.Slug, deref(r.InstalledVersion), deref(r.ComposerGroup)}] {
				return bad(fmt.Sprintf("composer_advisories.undetermined[%d]", i), "refers to a package that is not in the inventory with this version and group")
			}
		}
	}
	return nil
}

func validatePlugin(p *model.Plugin, siteFields bool, path string) error {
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
	case p.Active != nil && !siteFields:
		return bad(path+".active", "must be null before format 1.3")
	case p.Kind == model.PluginMustUse && p.Active != nil && !*p.Active:
		return bad(path+".active", "a must-use plugin cannot be inactive")
	}
	return nil
}

func validateTheme(t *model.Theme, siteFields bool, path string) error {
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
	case t.Active != nil && !siteFields:
		return bad(path+".active", "must be null before format 1.3")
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
	case model.ComponentComposer:
		if !matchLen(reComposerName, slug, policy.MaxIdentifierLen) {
			return bad(path+".slug", "invalid package name")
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
	if !inv.Extended() && (inv.ComposerAdvisories != nil || inv.AcceptedFile || inv.KnownExploited != nil) {
		return bad("", "composer_advisories, known_exploited and accepted_file need schema version "+model.SchemaVersionExtended)
	}
	if err := validateExploitedMeta(inv.KnownExploited); err != nil {
		return err
	}
	var wp uncheckedCounts
	if inv.AdditionalAdvisories != nil {
		if inv.SchemaVersion != model.SchemaVersionCoverage || inv.Advisories == nil || len(inv.AdditionalAdvisories) == 0 || len(inv.AdditionalAdvisories) >= policy.MaxWordPressDatasets {
			return bad("additional_advisories", "expected one to seven further datasets with advisories in format 1.4")
		}
		seen := map[string]bool{inv.Advisories.Source: true}
		for i := range inv.AdditionalAdvisories {
			a := &inv.AdditionalAdvisories[i]
			p := fmt.Sprintf("additional_advisories[%d]", i)
			if err := wp.validateMeta(a, p, false, true); err != nil {
				return err
			}
			if seen[a.Source] {
				return bad(p+".source", "repeated WordPress source")
			}
			seen[a.Source] = true
		}
	}
	if inv.Advisories == nil && inv.ComposerAdvisories == nil {
		if inv.Findings != nil {
			return bad("findings", "must be null when advisories is null")
		}
		return nil
	}
	if inv.Findings == nil {
		return bad("findings", "must be an array when advisories is present")
	}
	if err := wp.validateMeta(inv.Advisories, "advisories", false, inv.Advised()); err != nil {
		return err
	}
	var packages uncheckedCounts
	if err := packages.validateMeta(inv.ComposerAdvisories, "composer_advisories", true, inv.Advised()); err != nil {
		return err
	}
	if inv.Advised() && !inv.Rematched {
		collected, _ := ParseTime(inv.CollectedAt)
		for i, d := range Datasets(inv) {
			fetched, _ := ParseTime(d.FetchedAt)
			if fetched.Sub(collected) > policy.MaxClockSkew {
				path := pick(d.Composer, "composer_advisories", "advisories")
				if !d.Composer && i > 0 {
					path = fmt.Sprintf("additional_advisories[%d]", i-1)
				}
				return bad(path+".fetched_at", "inconsistent with a scan: more than 24 hours after collected_at without a rematch")
			}
		}
	}
	if len(inv.Findings) > policy.MaxFindings {
		return bad("findings", fmt.Sprintf("too many findings (limit %d)", policy.MaxFindings))
	}
	for i := range inv.Findings {
		p := fmt.Sprintf("findings[%d]", i)
		f := &inv.Findings[i]
		if f.ComponentType == model.ComponentComposer && !inv.Extended() {
			return bad(p+".component_type", "invalid value in schema version "+model.SchemaVersion)
		}
		if err := validateFinding(f, p); err != nil {
			return err
		}
		if f.ComponentType == model.ComponentComposer && inv.ComposerAdvisories == nil || f.ComponentType != model.ComponentComposer && inv.Advisories == nil {
			return bad(p+".component_type", "no dataset of this inventory covers it")
		}
		if err := validateExtended(inv, f, p); err != nil {
			return err
		}
		if err := validateExploited(inv, f, p); err != nil {
			return err
		}
		if err := validateAcceptance(inv, f, p); err != nil {
			return err
		}
	}
	if err := validateUpdates(inv.Findings); err != nil {
		return err
	}
	return validateAdvice(inv)
}

// validateUpdates checks update_to: the highest fixed_version of the
// component, on all of its findings that an update clears or on none.
func validateUpdates(fs []model.Finding) error {
	high := advisory.FormatHighestFixes(fs)
	has := map[string]bool{}
	for i := range fs {
		f := &fs[i]
		path := fmt.Sprintf("findings[%d].update_to", i)
		if !advisory.Updatable(f) {
			if f.UpdateTo != nil {
				return bad(path, "must be null on a finding that no update clears")
			}
			continue
		}
		if f.UpdateTo != nil && *f.UpdateTo != high(f) {
			return bad(path, "is not the highest fixed_version of the component's findings")
		}
		k := componentKey(f.ComponentType, f.Slug, f.EntryID, f.InstalledVersion)
		if seen, ok := has[k]; ok && seen != (f.UpdateTo != nil) {
			return bad(path, "is there on some findings of the component only")
		}
		has[k] = f.UpdateTo != nil
	}
	return nil
}

// validateAdvice checks update_advice: since schema 1.2, the same on
// all findings of a component that an update clears or on none. It names the
// highest fixed_version of them, as version or, when that is a later one, as
// instead_of, and says the same as update_to where that is set.
func validateAdvice(inv *model.Inventory) error {
	fs := inv.Findings
	high, seen := advisory.HighestFixes(fs), map[string]*model.UpdateAdvice{}
	for i := range fs {
		f, path := &fs[i], fmt.Sprintf("findings[%d].update_advice", i)
		a := f.UpdateAdvice
		switch {
		case a != nil && !inv.Advised():
			return bad(path, "needs schema version "+model.SchemaVersionAdvice)
		case !advisory.Updatable(f):
			if a != nil {
				return bad(path, "must be null on a finding that no update clears")
			}
			continue
		case !inv.Advised():
			continue
		case f.UpdateTo != nil && (a == nil || a.Version != *f.UpdateTo || a.InsteadOf != nil || a.State != model.AdviceClean):
			return bad(path, "must say update_to, as clean, when update_to is set")
		}
		k := componentKey(f.ComponentType, f.Slug, f.EntryID, f.InstalledVersion)
		if other, ok := seen[k]; ok && !reflect.DeepEqual(other, a) {
			return bad(path, "is not the same on all findings of the component")
		}
		seen[k] = a
		if a == nil {
			continue
		}
		h := high(f)
		switch {
		case !optVersion(&a.Version):
			return bad(path+".version", "invalid version")
		case !optVersion(a.InsteadOf):
			return bad(path+".instead_of", "invalid version")
		case !oneOf(a.State, enumAdviceStates):
			return bad(path+".state", "invalid value")
		case a.InsteadOf == nil && a.Version != h:
			return bad(path+".version", "is not the highest fixed_version of the component's findings, and instead_of is null")
		case a.InsteadOf == nil:
		case *a.InsteadOf != h:
			return bad(path+".instead_of", "is not the highest fixed_version of the component's findings")
		case a.State == model.AdviceNoneKnown:
			return bad(path+".state", "is none_known, which names the highest fixed_version itself, but instead_of is set")
		case a.Version == h || advisory.HigherVersion(f.ComponentType, h, a.Version) != a.Version:
			return bad(path+".version", "is not later than instead_of")
		}
	}
	return nil
}

type uncheckedCounts struct{ details, versions int }

// validateMeta checks one dataset description. composer says which kind of
// components it lists.
func (counts *uncheckedCounts) validateMeta(a *model.AdvisoryMeta, path string, composer, advised bool) error {
	switch {
	case a == nil:
		return nil
	case !matchLen(reIdentifier, a.Source, policy.MaxIdentifierLen):
		return bad(path+".source", "invalid identifier")
	case a.FeedUpdatedAt != nil && !validTimestamp(*a.FeedUpdatedAt):
		return bad(path+".feed_updated_at", "invalid timestamp (RFC 3339 UTC required)")
	case !validTimestamp(a.FetchedAt):
		return bad(path+".fetched_at", "invalid timestamp (RFC 3339 UTC required)")
	case a.Records < 0 || a.Records > policy.MaxAdvisoryRecords:
		return bad(path+".records", "out of range")
	case !validFreeText(a.Attribution, maxAttributionLen):
		return bad(path+".attribution", fmt.Sprintf("invalid text (UTF-8, at most %d characters)", maxAttributionLen))
	case a.Undetermined == nil:
		return bad(path+".undetermined", "must be an array")
	case len(a.Undetermined) > maxUndetermined:
		return bad(path+".undetermined", "too many entries")
	}
	for i, r := range a.Undetermined {
		field := fmt.Sprintf("%s.undetermined[%d].details", path, i)
		if r.Details != nil && (!advised || len(r.Details) == 0 || len(r.Details) > a.Records) {
			return bad(field, "expected one or more records in format 1.2 or later")
		}
		counts.details += len(r.Details)
		for j, d := range r.Details {
			counts.versions += len(d.Affected) + len(d.AffectedVersions) + len(d.FixedVersions)
			if counts.details > policy.MaxFindings || counts.versions > advisory.MaxUncheckedVersions {
				return bad(field, "too many records or versions")
			}
			if !validUnchecked(r.ComponentType, d) {
				return bad(fmt.Sprintf("%s[%d]", field, j), "invalid advisory or version list")
			}
		}
		if err := validateRef(r.ComponentType, r.Slug, r.EntryID, fmt.Sprintf("%s.undetermined[%d]", path, i)); err != nil {
			return err
		}
		if !composer && (r.CheckedByHand || r.Until != "") {
			return bad(field, "only a Composer package can be marked as checked by hand")
		}
		if (r.ComponentType == model.ComponentComposer) != composer {
			return bad(fmt.Sprintf("%s.undetermined[%d].component_type", path, i), "this dataset does not cover it")
		}
		if err := validateInstalled(r, composer, fmt.Sprintf("%s.undetermined[%d]", path, i)); err != nil {
			return err
		}
	}
	return nil
}

// Use the dataset reader's rules for bounds and fixes, including Composer
// versions. The inventory slug can differ from the record slug.
func validUnchecked(typ string, d model.UncheckedAdvisory) bool {
	if d.Affected == nil || d.AffectedVersions == nil || d.FixedVersions == nil {
		return false
	}
	return ValidAdvisoryID(d.AdvisoryID) && oneOf(d.Severity, enumSeverityValues) &&
		advisory.ValidateVersions(typ, d.Affected, d.AffectedVersions, d.FixedVersions, d.Incomplete) == nil &&
		slices.Equal(d.FixedVersions, advisory.SortVersions(typ, d.FixedVersions))
}

// validateInstalled checks the version and group of a reference, which only one
// to a Composer package that could not be compared has.
func validateInstalled(r model.ComponentRef, want bool, path string) error {
	switch v, g := r.InstalledVersion, r.ComposerGroup; {
	case !want && (v != nil || g != nil):
		return bad(path, "installed_version and composer_group are only for packages in composer_advisories")
	case !want:
		return nil
	case v == nil || !matchLen(reComposerVersion, *v, policy.MaxVersionLen):
		return bad(path+".installed_version", "invalid version")
	case g == nil || !oneOf(*g, enumComposerGroups):
		return bad(path+".composer_group", "invalid value")
	}
	return nil
}

// validateExtended checks the fields of schema 1.1 other than acceptances.
func validateExtended(inv *model.Inventory, f *model.Finding, path string) error {
	composer := f.ComponentType == model.ComponentComposer
	if !inv.Extended() {
		if len(f.OtherCVEs) > 0 || f.ComposerGroup != nil || f.Malicious || f.InstalledAs != nil || len(f.AlsoReported) > 0 || f.SeveritySource != nil || f.UpdateTo != nil {
			return bad(path, "other_cves, severity_source, update_to, composer_group, malicious, installed_as and also_reported need schema version "+model.SchemaVersionExtended)
		}
		return nil
	}
	switch {
	case f.OtherCVEs == nil:
		return bad(path+".other_cves", "must be an array")
	case len(f.OtherCVEs) > policy.MaxOtherCVEs || len(f.OtherCVEs) > 0 && f.CVE == nil:
		return bad(path+".other_cves", "too many entries, or cve is null")
	case composer != (f.ComposerGroup != nil):
		return bad(path+".composer_group", "must be set for a Composer package and null for anything else")
	case composer && !oneOf(*f.ComposerGroup, enumComposerGroups):
		return bad(path+".composer_group", "invalid value")
	case f.InstalledAs != nil && !composer:
		return bad(path+".installed_as", "must be null unless the finding is about a Composer package")
	case f.AlsoReported == nil:
		return bad(path+".also_reported", "must be an array")
	case len(f.AlsoReported) > policy.MaxOtherReports:
		return bad(path+".also_reported", "too many entries")
	case len(f.AlsoReported) > 0 && (composer || f.ComponentType == model.ComponentCore && len(inv.AdditionalAdvisories) == 0):
		return bad(path+".also_reported", "must be empty unless the finding is about a plugin or theme")
	}
	wpSource := func(source string) bool {
		return inv.Advisories != nil && (source == inv.Advisories.Source || slices.ContainsFunc(inv.AdditionalAdvisories, func(a model.AdvisoryMeta) bool { return a.Source == source }))
	}
	if len(inv.AdditionalAdvisories) > 0 && !composer && !wpSource(f.Source) {
		return bad(path+".source", "unknown WordPress source")
	}
	if err := validateSeveritySource(f, path); err != nil {
		return err
	}
	for i, c := range f.OtherCVEs {
		if !matchLen(reCVE, c, maxCVELen) {
			return bad(fmt.Sprintf("%s.other_cves[%d]", path, i), "invalid CVE id")
		}
	}
	if a := f.InstalledAs; a != nil {
		if err := validateRef(a.ComponentType, a.Slug, a.EntryID, path+".installed_as"); err != nil {
			return err
		}
		if a.EntryID != nil || a.ComponentType != model.ComponentPlugin && a.ComponentType != model.ComponentTheme {
			return bad(path+".installed_as", "must name a plugin or theme, without an entry_id")
		}
		if a.Details != nil {
			return bad(path+".installed_as.details", "only for unchecked components")
		}
		if err := validateInstalled(*a, false, path+".installed_as"); err != nil {
			return err
		}
	}
	for i := range f.AlsoReported {
		r, p := &f.AlsoReported[i], fmt.Sprintf("%s.also_reported[%d]", path, i)
		var entry *string
		if r.ComponentType == model.ComponentComposer {
			if f.ComponentType == model.ComponentCore || r.ComposerGroup == nil || !oneOf(*r.ComposerGroup, enumComposerGroups) {
				return bad(p, "must be a report about a Composer package, with its group")
			}
		} else {
			if len(inv.AdditionalAdvisories) == 0 || f.CVE == nil || f.Malicious || r.ComponentType != f.ComponentType || r.Slug != f.Slug || r.InstalledVersion != f.InstalledVersion || r.ComposerGroup != nil || r.Source == f.Source || !wpSource(r.Source) {
				return bad(p, "expected the same installed component and another WordPress source")
			}
			entry = f.EntryID
		}
		// A report is checked as the finding it would otherwise have been.
		if err := validateFinding(&model.Finding{ComponentType: r.ComponentType, Slug: r.Slug, EntryID: entry, InstalledVersion: r.InstalledVersion, AdvisoryID: r.AdvisoryID,
			Severity: r.Severity, CVSS: r.CVSS, FixedVersion: r.FixedVersion, Source: r.Source, Reference: r.Reference, Confidence: f.Confidence}, p); err != nil {
			return err
		}
	}
	return nil
}

// validateSeveritySource checks whose severity a finding has. The report it is
// from is in also_reported, unless that was left out of this copy.
func validateSeveritySource(f *model.Finding, path string) error {
	s := f.SeveritySource
	for _, r := range f.AlsoReported {
		if model.SeverityRank(r.Severity) > model.SeverityRank(f.Severity) {
			return bad(path+".severity", "is lower than in also_reported")
		}
	}
	path += ".severity_source"
	switch {
	case s == nil:
		return nil
	case f.ComponentType != model.ComponentPlugin && f.ComponentType != model.ComponentTheme && !(f.ComponentType == model.ComponentCore && len(f.AlsoReported) > 0):
		return bad(path, "must be null unless the finding is about a plugin or theme")
	case !matchLen(reIdentifier, *s, policy.MaxIdentifierLen):
		return bad(path, "invalid identifier")
	case *s == f.Source:
		return bad(path, "must be null when it is the finding's own source")
	case len(f.AlsoReported) > 0 && !slices.ContainsFunc(f.AlsoReported, func(r model.OtherReport) bool {
		return r.Source == *s && r.Severity == f.Severity && (r.CVSS == nil) == (f.CVSS == nil) && (r.CVSS == nil || *r.CVSS == *f.CVSS)
	}):
		return bad(path, "no report in also_reported has this source, severity and cvss")
	}
	return nil
}

// installedVersion returns the grammar of an installed version. Only a Composer
// package can be installed from a branch, such as dev-main.
func installedVersion(typ string) *regexp.Regexp {
	if typ == model.ComponentComposer {
		return reComposerVersion
	}
	return reVersion
}

func validateFinding(f *model.Finding, path string) error {
	if err := validateRef(f.ComponentType, f.Slug, f.EntryID, path); err != nil {
		return err
	}
	switch {
	case !matchLen(installedVersion(f.ComponentType), f.InstalledVersion, policy.MaxVersionLen):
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

func validateExploitedMeta(m *model.ExploitedMeta) error {
	switch {
	case m == nil:
	case !matchLen(reIdentifier, m.Source, policy.MaxIdentifierLen):
		return bad("known_exploited.source", "invalid identifier")
	case !validTimestamp(m.ReleasedAt):
		return bad("known_exploited.released_at", "invalid timestamp (RFC 3339 UTC)")
	case !validTimestamp(m.FetchedAt):
		return bad("known_exploited.fetched_at", "invalid timestamp (RFC 3339 UTC)")
	case m.Entries < 1 || m.Entries > policy.MaxExploitedEntries:
		return bad("known_exploited.entries", fmt.Sprintf("out of range (1 to %d)", policy.MaxExploitedEntries))
	}
	return nil
}

// validateExploited checks a finding's mark: it names one of the finding's own
// CVE numbers.
func validateExploited(inv *model.Inventory, f *model.Finding, path string) error {
	e := f.KnownExploited
	path += ".known_exploited"
	switch {
	case e == nil:
	case !inv.Extended():
		return bad(path, "needs schema version "+model.SchemaVersionExtended)
	case inv.KnownExploited == nil:
		return bad(path, "must be null when the inventory's known_exploited is null")
	case f.CVE == nil || e.CVE != *f.CVE && !slices.Contains(f.OtherCVEs, e.CVE):
		return bad(path+".cve", "is not a CVE number of this finding")
	case !ValidDate(e.DateAdded):
		return bad(path+".date_added", "invalid date (YYYY-MM-DD)")
	}
	return nil
}

// validateAcceptance checks the fields of schema 1.1. The day of the scan
// decides between accepted and expired, so an inventory cannot call a lapsed
// acceptance valid.
func validateAcceptance(inv *model.Inventory, f *model.Finding, path string) error {
	a, e, s := f.Accepted, f.ExpiredAcceptance, f.SuspendedAcceptance
	n := 0
	for _, x := range []*model.Acceptance{a, e, s} {
		if x != nil {
			n++
		}
	}
	switch {
	case n == 0:
		return nil
	case !inv.Extended():
		return bad(path, "accepted, expired_acceptance and suspended_acceptance need schema version "+model.SchemaVersionExtended)
	case !inv.AcceptedFile:
		return bad(path, "accepted, expired_acceptance and suspended_acceptance need accepted_file to be true")
	case n > 1:
		return bad(path, "only one of accepted, expired_acceptance and suspended_acceptance can be set")
	case s != nil && f.KnownExploited == nil:
		return bad(path+".suspended_acceptance", "must be null when known_exploited is null")
	}
	day, latest := FormatDate(inv.ComparisonTime()), ""
	if t, ok := ParseTime(inv.ComparisonTime()); ok {
		latest = LatestExpiry(t)
	}
	for _, x := range []struct {
		name string
		acc  *model.Acceptance
	}{{"accepted", a}, {"expired_acceptance", e}, {"suspended_acceptance", s}} {
		p := path + "." + x.name
		switch {
		case x.acc == nil:
		case x.acc.Reason != "" && !ValidReason(x.acc.Reason):
			return bad(p+".reason", fmt.Sprintf("invalid text (one line, 1 to %d printable characters)", policy.MaxReasonLen))
		case !ValidDate(x.acc.Expires):
			return bad(p+".expires", "invalid date (YYYY-MM-DD)")
		case x.acc != e && x.acc.Expires < day:
			return bad(p+".expires", "is before the day of the scan")
		case x.acc.Expires > latest:
			return bad(p+".expires", fmt.Sprintf("is more than %d months after the scan", policy.MaxAcceptedMonths))
		case x.acc == e && x.acc.Expires >= day:
			return bad(p+".expires", "is not before the day of the scan")
		case x.acc == s && x.acc.AcceptExploited:
			return bad(p+".accept_exploited", "must be false: the entry would cover this finding")
		case x.acc == a && f.KnownExploited != nil && !x.acc.AcceptExploited:
			return bad(p+".accept_exploited", "must be true when known_exploited is set")
		}
	}
	return nil
}

func validDirectoryDetail(inv *model.Inventory, c model.Check) bool {
	if !inv.Advised() || c.Reason == nil {
		return false
	}
	prefix := ""
	switch inv.WordPress.Layout {
	case model.LayoutStandard:
		prefix = "wp-content/"
	case model.LayoutBedrock:
		prefix = "web/app/"
	}
	if c.ID == model.CheckPlugins && c.Status == model.CheckPartial {
		return *c.ReasonDetail == prefix+policy.MUPluginsDir &&
			(*c.Reason == model.ReasonUnreadable || *c.Reason == model.ReasonMultipleReasons)
	}
	return c.Status == model.CheckFailed && *c.Reason == model.ReasonUnreadable &&
		(c.ID == model.CheckPlugins || c.ID == model.CheckThemes) && *c.ReasonDetail == prefix+c.ID
}

func validateChecks(inv *model.Inventory) error {
	if inv.Checks == nil {
		return bad("checks", "must be an array")
	}
	n := numChecks
	if inv.Advised() {
		n++
	} else if inv.CoreChecksums != nil || inv.MismatchedChecksumVersion != nil {
		return bad("core_checksums", "needs schema version 1.2")
	}
	if len(inv.Checks) > n {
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
			return bad(p+".id", fmt.Sprintf("checks must be in the order %s; expected %q here", strings.Join(enumCheckIDValues[:n], ", "), enumCheckIDValues[i]))
		case !oneOf(c.Status, enumCheckStatuses):
			return bad(p+".status", "invalid value")
		case c.Status == model.CheckStale && c.ID != model.CheckAdvisories:
			return bad(p+".status", `"stale" applies only to the advisories check`)
		case c.Reason != nil && !oneOf(*c.Reason, enumReasonValues):
			return bad(p+".reason", "invalid value")
		case c.ReasonDetail != nil && !validDirectoryDetail(inv, c):
			return bad(p+".reason_detail", "expected an unreadable directory for this check and layout in format 1.2 or later")
		case deref(c.Reason) == model.ReasonSlugGuess && (inv.WordPress.SlugSource != model.SlugFolder ||
			c.Status != model.CheckPartial || c.ID != model.CheckPlugins && c.ID != model.CheckThemes):
			return bad(p+".reason", "only for a partial plugin or theme check with a guessed slug")
		case deref(c.Reason) == model.ReasonOptionalNotFound && (!inv.Advised() || !c.NoLockfile() || len(c.Skipped) > 0 || inv.Composer != nil || inv.MissingSoftware != nil):
			return bad(p+".reason", "only for a missing optional composer.lock in format 1.2 or later")
		case c.Status == model.CheckOK && c.Reason != nil:
			return bad(p+".reason", `must be null when status is "ok"`)
		case c.Status != model.CheckOK && c.Reason == nil:
			return bad(p+".reason", `required when status is not "ok"`)
		}
		if deref(c.Reason) == model.ReasonStaleCollection && (c.ID != model.CheckAdvisories || !inv.CollectionStale || c.Status != model.CheckPartial) {
			return bad(p+".reason", "only for a partial comparison of a stale collection")
		}
		if c.ID == model.CheckAdvisories && inv.Rematched {
			if c.Status == model.CheckSkipped || (inv.Advisories == nil) != (c.Status == model.CheckFailed) {
				return bad(p+".status", "a rematch needs a WordPress dataset or a failed comparison")
			}
			if inv.CollectionStale && c.Status != model.CheckFailed && (c.Status != model.CheckPartial ||
				deref(c.Reason) != model.ReasonStaleCollection && deref(c.Reason) != model.ReasonMultipleReasons) {
				return bad(p+".status", "a stale collection makes the comparison partial")
			}
		}
		if err := validateSkipped(c.Skipped, p+".skipped"); err != nil {
			return err
		}
		if c.ID == model.CheckCoreChecksums {
			if err := validateCoreChecksums(inv, c); err != nil {
				return err
			}
		} else if r := deref(c.Reason); r == model.ReasonVersionMismatch || r == model.ReasonLocaleMismatch || r == model.ReasonReleaseMismatch || r == model.ReasonNoChecksums {
			return bad(p+".reason", "only for core checksums")
		}
		seen[c.ID] = true
		if c.Status == model.CheckPartial || c.Status == model.CheckFailed {
			incomplete = true
		}
	}
	if len(inv.Checks) < n {
		return bad("checks", fmt.Sprintf("must list all %d checks (%s)", n, strings.Join(enumCheckIDValues[:n], ", ")))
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

const patternPathSet = `^[0-9a-f]{64}$`

var pathSet = regexp.MustCompile(patternPathSet)

// validateCoreChecksums checks the totals and exceptions against the sixth
// check. No path or value from a rejected report goes into the error.
func validateCoreChecksums(inv *model.Inventory, c model.Check) error {
	const path = "core_checksums"
	x, r, v := inv.CoreChecksums, deref(c.Reason), inv.WordPress.Version
	if file := inv.MismatchedChecksumVersion; file != nil {
		if r != model.ReasonVersionMismatch || !policy.CoreRelease(*file) || v == nil || advisory.SameVersion(model.ComponentCore, *file, *v) {
			return bad("mismatched_checksum_version", "expected a different release")
		}
	} else if r == model.ReasonVersionMismatch {
		return bad("mismatched_checksum_version", "expected the supplied release")
	}
	if x == nil {
		ok := c.Status == model.CheckSkipped && r == model.ReasonNotEnabled ||
			c.Status == model.CheckPartial && (v == nil && r == model.ReasonUnknownVersion ||
				v != nil && (r == model.ReasonVersionMismatch || r == model.ReasonLocaleMismatch || r == model.ReasonNoChecksums))
		if !ok || len(c.Skipped) != 0 {
			return bad(path, "missing comparison")
		}
		return nil
	}
	if !policy.CoreRelease(x.Version) || v == nil || !advisory.SameVersion(model.ComponentCore, *v, x.Version) {
		return bad(path+".version", "expected the installed release")
	}
	if x.Files < 1 || x.Files > policy.MaxChecksumEntries || x.Different < 0 || x.Different > x.Compared || x.NotCompared >= x.Files || !pathSet.MatchString(x.PathSet) {
		return bad(path, "invalid totals or path set")
	}
	left := x.Files
	for _, n := range []int{x.Compared, x.Missing, x.NotCompared, x.TooLarge, x.NotRead} {
		if n < 0 || n > left {
			return bad(path, "invalid file counts")
		}
		left -= n
	}
	if x.AllExamined != (x.Compared+x.Missing == x.Files-x.NotCompared) {
		return bad(path+".all_examined", "does not agree with the counts")
	}
	seen := map[string]bool{}
	for _, l := range []struct {
		paths    []string
		count    int
		excluded bool
	}{
		{x.DifferentPaths, x.Different, false}, {x.MissingPaths, x.Missing, false},
		{x.TooLargePaths, x.TooLarge, false}, {x.NotReadPaths, x.NotRead, false},
		{x.NotComparedPaths, x.NotCompared, true},
	} {
		if l.paths == nil || len(l.paths) > l.count || !l.excluded && len(l.paths) != l.count || !slices.IsSortedFunc(l.paths, textfmt.NaturalCompare) {
			return bad(path, "invalid path list")
		}
		for _, p := range l.paths {
			if seen[p] || l.excluded && !policy.ExcludedPath(p) || !l.excluded && !policy.CorePath(p) {
				return bad(path, "invalid or repeated path")
			}
			seen[p] = true
		}
	}
	var reasons []string
	if slices.Contains(x.DifferentPaths, policy.CoreVersionFile) {
		if deref(x.Reason) != model.ReasonReleaseMismatch {
			return bad(path, "expected release mismatch")
		}
		reasons = append(reasons, model.ReasonReleaseMismatch)
	} else if x.Reason != nil {
		return bad(path+".reason", "unexpected outcome")
	}
	for _, s := range c.Skipped {
		if s.Count > left {
			return bad(path, "too many skipped files")
		}
		left -= s.Count
		reasons = append(reasons, s.Reason)
	}
	if left != 0 {
		return bad(path, "unaccounted files")
	}
	if x.TooLarge > 0 {
		reasons = append(reasons, model.ReasonLimitReached)
	}
	if x.NotRead > 0 {
		// A file that would exceed the site budget and the remaining
		// paths count as unread. That shares limit_reached with a file
		// over its own limit. A deadline after such a file gives two reasons.
		if r == model.ReasonDeadline || r == model.ReasonMultipleReasons && x.TooLarge > 0 {
			reasons = append(reasons, model.ReasonDeadline)
		} else if x.TooLarge == 0 {
			reasons = append(reasons, model.ReasonLimitReached)
		}
	}
	if len(reasons) == 0 && c.Status == model.CheckOK {
		return nil
	}
	if len(reasons) > 0 && c.Status == model.CheckPartial && (len(reasons) == 1 && r == reasons[0] || len(reasons) > 1 && r == model.ReasonMultipleReasons) {
		return nil
	}
	return bad(path, "check status or reason does not agree with the comparison")
}

// ErrFutureCollection is a clock error in an otherwise usable inventory.
var ErrFutureCollection = bad("collected_at", "collection time is more than 24 hours in the future, check the clocks")

// ValidateCollection checks a decoded inventory before using its components
// for a new comparison. The schema allows more entry IDs than a scan writes.
// This checks the spelling and identity of entries, not who wrote the file.
func ValidateCollection(inv *model.Inventory, now time.Time) error {
	plugins := map[[2]string]bool{}
	for i, p := range inv.Plugins {
		slug, _, nested := strings.Cut(p.EntryID, "/")
		if !nested {
			slug = strings.TrimSuffix(slug, ".php")
		}
		key := [2]string{p.Kind, p.EntryID}
		if !strings.HasSuffix(p.EntryID, ".php") || slug != p.Slug || plugins[key] {
			return bad(fmt.Sprintf("plugins[%d].entry_id", i), "expected a distinct PHP entry for this slug and kind")
		}
		plugins[key] = true
	}
	themes := map[string]bool{}
	for i, t := range inv.Themes {
		if themes[t.Slug] {
			return bad(fmt.Sprintf("themes[%d].slug", i), "duplicate theme")
		}
		themes[t.Slug] = true
	}
	collected, ok := ParseTime(inv.CollectedAt)
	if !ok {
		return bad("collected_at", "invalid collection time")
	}
	if collected.Sub(now) > policy.MaxClockSkew {
		return ErrFutureCollection
	}
	return nil
}

// validateReleases rechecks the comparison on saved inventories. The theme
// header itself is private, so only the scan knows a theme's update source.
func validateReleases(inv *model.Inventory) error {
	m := inv.ReleaseData
	if m != nil {
		if !inv.Advised() || len(m.GeneratedAt) != len("2006-01-02T15:04:05Z") || !validTimestamp(m.GeneratedAt) || !advisory.ValidIdentifier(m.File) {
			return bad("release_data", "invalid release metadata or schema version")
		}
		// Release data is written at collection. A rematch keeps it, so the
		// collector itself must be able to write 1.2.
		if reBefore12.MatchString(inv.ScannerVersion) {
			return bad("scanner_version", "inconsistent with release_data: this FleetRune version predates 0.3.1")
		}
		if !m.Plugins.Covered() || !m.Themes.Covered() || m.Plugins.Results+m.Themes.Results > policy.MaxReleaseEntries {
			return bad("release_data", "invalid directory counts")
		}
		now, _ := time.Parse(time.RFC3339, inv.CollectedAt)
		generated, _ := time.Parse(time.RFC3339, m.GeneratedAt)
		if int64(m.Age) != now.Unix()-generated.Unix() || !model.ValidReleaseTime(generated, now) || m.Stale && m.Age <= 0 {
			return bad("release_data.age", "inconsistent with the scan time")
		}
	}
	checkState := func(typ, state string, v, latest *string, path string) error {
		if v == nil && state == model.ReleaseNotComparable {
			// Malformed headers are discarded before the inventory is written.
			return nil
		}
		if state != advisory.ReleaseState(typ, v, latest) {
			return bad(path, "inconsistent release state")
		}
		return nil
	}
	wp := inv.WordPress
	if (m == nil) != (wp.Release == nil) {
		return bad("wordpress.release", "release and release_data must be present together")
	}
	if r := wp.Release; r != nil {
		if model.CoreBranch(r.Latest) == "" || r.RequiresWP != nil || r.RequiresPHP != nil {
			return bad("wordpress.release", "invalid core release")
		}
		if b := r.BranchLatest; b != nil {
			cmp, ok := advisory.CompareReleases(*b, r.Latest)
			if !ok || cmp > 0 || wp.Version == nil || model.CoreBranch(*b) == "" || model.CoreBranch(*b) != model.InstalledBranch(*wp.Version) {
				return bad("wordpress.release.branch_latest", "invalid release for the installed branch")
			}
		}
		if err := checkState(model.ComponentCore, r.State, wp.Version, &r.Latest, "wordpress.release"); err != nil {
			return err
		}
	}
	check := func(typ string, r *model.Release, v *string, path, reason, note string) error {
		if (m == nil) != (r == nil) {
			return bad(path, "release and release_data must be present together")
		}
		if r == nil {
			return nil
		}
		if deref(r.Note) != note || r.Note != nil && note == "" {
			return bad(path, "inconsistent release note")
		}
		if !optVersion(r.Latest) || !optVersion(r.RequiresWP) || !optVersion(r.RequiresPHP) {
			return bad(path, "invalid release version or requirement")
		}
		if r.State == model.ReleaseOwnSource {
			if reason == "" || deref(r.Reason) != reason {
				return bad(path, "inconsistent update source")
			}
		} else if reason != "" || r.Reason != nil {
			return bad(path, "inconsistent update source")
		}
		if r.State == model.ReleaseNotListed || r.State == model.ReleaseOwnSource {
			if r.Latest != nil || r.RequiresWP != nil || r.RequiresPHP != nil {
				return bad(path, "unlisted release has version or requirements")
			}
			return nil
		}
		return checkState(typ, r.State, v, r.Latest, path)
	}
	var folders map[string]model.PluginFolder
	if m != nil {
		folders = inv.PluginFolders()
	}
	for i, p := range inv.Plugins {
		if err := check(model.ComponentPlugin, p.Release, p.Version, fmt.Sprintf("plugins[%d].release", i), p.ReleaseReason(folders), p.ReleaseNote(folders)); err != nil {
			return err
		}
	}
	for i, t := range inv.Themes {
		// An unlisted child has no public match. The inventory does not
		// carry the theme's Update URI or the directory itself.
		listed := t.Release != nil && t.Release.State != model.ReleaseNotListed && deref(t.Release.Reason) != model.ReleaseCustom
		custom := t.Release != nil && deref(t.Release.Reason) == model.ReleaseCustom
		if err := check(model.ComponentTheme, t.Release, t.Version, fmt.Sprintf("themes[%d].release", i), t.ReleaseReason(listed, custom), ""); err != nil {
			return err
		}
	}
	for i, p := range inv.Composer {
		if err := check(model.ComponentComposer, p.Release, &p.Version, fmt.Sprintf("composer[%d].release", i), model.ReleaseComposer, ""); err != nil {
			return err
		}
	}
	return nil
}
