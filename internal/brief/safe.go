package brief

import (
	"regexp"
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
)

// What may pass from an inventory into a brief. Each function returns either a
// value that fits a narrow grammar or a fixed substitute, so that free text
// cannot get through a field that was not meant for it.

// LeftOut stands for what was left out of a version: "2.1.0*" for
// "2.1.0-acme". No version contains it.
const LeftOut = "*"

// versionWords has the longer ones first: an expression takes the first that fits.
const versionWords = `alpha|beta|build|dev|free|hotfix|lite|patch|stable|pro|rev|ls|pl|rc|sp|a|b|p|r`

var (
	// A version of numbers, with the words that releases commonly use. Anything
	// else could be the name of a client or a message: both are possible in the
	// header of a plugin.
	reVersion = regexp.MustCompile(`^([vV]\.?)?[0-9]{1,14}(\.[0-9]{1,14}){0,5}([-+._~]?((?i)` + versionWords + `)[-._]?[0-9]{0,8}|[-+_~][0-9]{1,8}){0,2}$`)
	reNumbers = regexp.MustCompile(`^([vV]\.?)?[0-9]{1,14}(\.[0-9]{1,14}){0,5}`)

	reSlug    = regexp.MustCompile(`^[a-z0-9_][a-z0-9._-]{0,99}$`)
	rePackage = regexp.MustCompile(`^[a-z0-9_][a-z0-9._-]{0,99}/[a-z0-9_][a-z0-9._-]{0,99}$`)
	// Wordfence uses UUIDs, the OSV data the others. The last are those of
	// FleetRune's synthetic inventories. A dataset of one's own can have IDs that
	// say whose it is.
	reAdvisoryID = regexp.MustCompile(`^([0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}|(GHSA|PKSA)(-[0-9a-z]{4}){3}|(CVE|MAL|OSV)-[0-9]{4}-[0-9]{1,12}|` +
		`wf-(astra|cf7|core|elem|gf|hello|redir|woo)-000[12])$`)
	reCVE     = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,12}$`)
	reProgram = regexp.MustCompile(`^[0-9][0-9A-Za-z.+-]{0,63}$`)
	// The pages that the known sources have for their advisories, and those of
	// FleetRune's synthetic test data. A dataset of one's own could have its
	// advisories at an address that says whose it is.
	reLink = regexp.MustCompile(`^https://(www\.wordfence\.com/threat-intel/vulnerabilities/id/\{advisory_id\}(\?source=api(-[a-z]{1,10})?)?|` +
		`github\.com/advisories/\{advisory_id\}|osv\.dev/vulnerability/\{advisory_id\}|example\.test/advisories/\{advisory_id\})$`)
)

// safeVersion returns an ordinary version as it is, and of any other only the
// numbers it starts with, marked with LeftOut.
func safeVersion(s string) string {
	if len(s) <= 40 && reVersion.MatchString(s) {
		return s
	}
	return reNumbers.FindString(s) + LeftOut
}

func safeVersionPtr(s *string) *string {
	if s == nil {
		return nil
	}
	v := safeVersion(*s)
	return &v
}

const nameLeftOut = "(name left out)"

// safeSlug returns the name that the advisory data uses for a component: the
// letters in lower case, and of a theme in a folder of a group only the theme.
func safeSlug(typ, slug string) string {
	switch typ {
	case model.ComponentCore:
		return "wordpress"
	case model.ComponentComposer:
		if s := model.LowerASCII(slug); rePackage.MatchString(s) {
			return s
		}
	default:
		if s := model.MatchSlug(typ, slug); reSlug.MatchString(s) {
			return s
		}
	}
	return nameLeftOut
}

func safeAdvisoryID(s string) *string {
	if !reAdvisoryID.MatchString(s) {
		return nil
	}
	return &s
}

func safeCVE(s string) (string, bool) { return s, reCVE.MatchString(s) }

// sources are the names that fleetrune-advisories gives its datasets.
var sources = []string{"wordfence", "osv-packagist", "cisa-kev"}

func safeProgram(s string) string {
	if !reProgram.MatchString(s) {
		return "unknown"
	}
	return s
}

// safeDate returns the day of an RFC 3339 time, else "".
func safeDate(s string) string {
	if t, ok := report.ParseTime(s); ok {
		return t.Format("2006-01-02")
	}
	return ""
}

func safeDay(s string) string {
	if report.ValidDate(s) {
		return s
	}
	return ""
}

var (
	componentTypes = []string{model.ComponentCore, model.ComponentPlugin, model.ComponentTheme, model.ComponentComposer}
	severities     = []string{model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow, model.SeverityUnknown}
	checkIDs       = []string{model.CheckCore, model.CheckPlugins, model.CheckThemes, model.CheckComposer, model.CheckAdvisories}
	checkStatuses  = []string{model.CheckPartial, model.CheckFailed}
	reasonCodes    = []string{model.ReasonNotEnabled, model.ReasonNoDataset, model.ReasonStaleDataset, model.ReasonNotFound, model.ReasonUnreadable,
		model.ReasonSymlinkSkipped, model.ReasonUnsafeEntry, model.ReasonSpecialFile, model.ReasonLimitReached, model.ReasonMalformed,
		model.ReasonUnknownVersion, model.ReasonUndetermined, model.ReasonDeadline, model.ReasonMultipleReasons}
)

// oneOf returns s when it is one of the known codes, else "other".
func oneOf(s string, known []string) string {
	if slices.Contains(known, s) {
		return s
	}
	return "other"
}

// linkTemplate returns the address of an advisory's page with linkID for the
// ID; "" when the address says more than the ID, such as a title.
func linkTemplate(reference, id string) string {
	if safeAdvisoryID(id) == nil || strings.Count(reference, id) != 1 {
		return ""
	}
	if t := strings.Replace(reference, id, linkID, 1); reLink.MatchString(t) {
		return t
	}
	return ""
}
