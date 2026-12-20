package report

import (
	"fmt"
	"iter"
	"slices"
	"strings"
	"time"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report/textfmt"
)

// reasonText explains each stable reason code in plain English. A test makes
// sure every reason constant in internal/model has an entry.
var reasonText = map[string]string{
	model.ReasonVersionMismatch:  "The checksum file is for another release. Fetch the file for the installed version and locale.",
	model.ReasonReleaseMismatch:  "wp-includes/version.php differs from the supplied file. Either the file is for another release or locale, or version.php was changed. Verify the release and locale before trusting the comparison.",
	model.ReasonLocaleMismatch:   "No checksum file matches the package locale. Fetch the file for the installed version and package locale.",
	model.ReasonNoChecksums:      "The directory has no checksum file for the installed version. Fetch it and scan again.",
	model.ReasonNotEnabled:       "This optional check was not requested.",
	model.ReasonNoDataset:        "No advisory dataset was given, so no vulnerability check was run.",
	model.ReasonStaleCollection:  "The collection is older than the allowed age. Scan the site again.",
	model.ReasonStaleDataset:     "The advisory dataset is older than the allowed age; advisories published since it was fetched are missing.",
	model.ReasonOptionalNotFound: "The site has no composer.lock. The Composer check was optional.",
	model.ReasonNotFound:         "An expected file or directory was not found.",
	model.ReasonUnreadable:       "A file or directory could not be read (permissions or an I/O error).",
	model.ReasonSymlinkSkipped:   "One or more symbolic links were not followed.",
	model.ReasonUnsafeEntry:      "One or more entries were skipped because their name has characters outside the safe set, or because a folder stands where a file should be (or the reverse).",
	model.ReasonSpecialFile:      "One or more special files (FIFOs, sockets or devices) were found where plugins, themes or their files belong; they are never opened.",
	model.ReasonLimitReached:     "A size, count or time limit was reached, so the list may be incomplete.",
	model.ReasonMalformed:        "Metadata was present but could not be parsed.",
	model.ReasonSlugGuess:        "The component slug is a guess from the folder name. Check the installed slug by hand.",
	model.ReasonUnknownVersion:   "One or more versions are missing or not in a recognised format.",
	model.ReasonUndetermined:     "Some installed versions could not be compared with the advisory data.",
	model.ReasonDeadline:         "The scan ran out of time before this check finished.",
	model.ReasonMultipleReasons:  "More than one kind of problem occurred, such as skipped symlinks, special files or unsafe names, unreadable files, limits or unknown versions.",
}

// ReasonText returns a one-sentence explanation of a reason code.
func ReasonText(reason string) string {
	if s, ok := reasonText[reason]; ok {
		return s
	}
	return "Unrecognised reason code."
}

// CheckExplanation includes the installed and supplied releases when known.
func CheckExplanation(inv *model.Inventory, c model.Check) string {
	if inv.WordPress.Component && c.ID == model.CheckAdvisories {
		switch deref(c.Reason) {
		case model.ReasonNoDataset:
			return composerOnlyText(inv)
		case model.ReasonStaleCollection:
			return "The collection is older than the allowed age. Scan the repository again."
		case model.ReasonUndetermined:
			return "Some versions could not be compared with the advisory data."
		}
	}
	if c.ID == model.CheckAdvisories && inv.CollectionStale && deref(c.Reason) == model.ReasonMultipleReasons {
		return "A stale collection and other problems left the comparison incomplete."
	}
	if c.ID == model.CheckCoreChecksums && inv.WordPress.Version != nil {
		v := *inv.WordPress.Version
		switch deref(c.Reason) {
		case model.ReasonVersionMismatch:
			if inv.Rematched {
				return fmt.Sprintf("WordPress was %s at collection. The checksum file was for %s.", v, deref(inv.MismatchedChecksumVersion))
			}
			return fmt.Sprintf("WordPress is %s now. The supplied checksum file is for %s. Fetch the file for %s.", v, deref(inv.MismatchedChecksumVersion), v)
		case model.ReasonNoChecksums:
			return fmt.Sprintf("The directory has no checksum file for WordPress %s. Fetch the file for %s and the installed locale.", v, v)
		case model.ReasonLocaleMismatch:
			return fmt.Sprintf("No checksum file matches the package locale. Fetch the file for WordPress %s and the installed locale.", v)
		}
	}
	return CheckText(c)
}

// CheckText explains why a check is not complete.
func CheckText(c model.Check) string {
	if c.ReasonDetail != nil {
		msg := "Could not read " + *c.ReasonDetail + ". Run the scan as the site's user or check directory permissions."
		if deref(c.Reason) == model.ReasonMultipleReasons {
			msg += " Other problems also affected this check."
		}
		return msg
	}
	if c.ID == model.CheckCoreChecksums {
		switch deref(c.Reason) {
		case model.ReasonUnknownVersion:
			return "The installed core version is unknown. Check wp-includes/version.php and scan again."
		case model.ReasonMultipleReasons:
			return "Several problems prevented a full core comparison."
		case model.ReasonSpecialFile, model.ReasonSymlinkSkipped, model.ReasonUnreadable, model.ReasonUnsafeEntry:
			n := 0
			for _, s := range c.Skipped {
				n += s.Count
			}
			switch *c.Reason {
			case model.ReasonSpecialFile:
				return plural(n, "listed core file was skipped because it is a special file.", "listed core files were skipped because they are special files.")
			case model.ReasonSymlinkSkipped:
				return plural(n, "listed core file was skipped", "listed core files were skipped") + " because the scanner never follows links in a site."
			case model.ReasonUnsafeEntry:
				return plural(n, "listed core path was unsafe.", "listed core paths were unsafe.")
			}
			return plural(n, "listed core file could not be read.", "listed core files could not be read.")
		}
	}
	if c.ID == model.CheckAdvisories && c.Status == model.CheckPartial && deref(c.Reason) == model.ReasonNoDataset {
		return textComposerOnly
	}
	return ReasonText(deref(c.Reason))
}

// checkHint adds check-specific advice for skipped checks.
func checkHint(c model.Check) string {
	if c.Reason == nil {
		return ""
	}
	switch {
	case c.ID == model.CheckComposer && *c.Reason == model.ReasonNotEnabled:
		return "Not requested. Add --include-composer to list Composer packages."
	case c.ID == model.CheckComposer && *c.Reason == model.ReasonNotFound:
		return "No composer.lock in the scan directory, so no Composer packages are listed."
	case c.ID == model.CheckAdvisories && *c.Reason == model.ReasonNoDataset:
		return "No advisory dataset given. See: fleetrune help advisories"
	}
	return CheckText(c)
}

// maxCauses bounds the components one message names.
const maxCauses = 5

// CheckCause names the components that made a check incomplete because their
// version is unknown or cannot be compared; "" when there is none to name.
func CheckCause(inv *model.Inventory, c model.Check) string {
	return joinCauses(checkCauses(inv, c))
}

func joinCauses(causes []string) string {
	if more := len(causes) - maxCauses; more > 0 {
		causes = append(causes[:maxCauses:maxCauses], FormatInt(more)+" more")
	}
	return textfmt.Sanitize(strings.Join(causes, ", "))
}

func checkCauses(inv *model.Inventory, c model.Check) []string {
	var out []string
	for _, r := range displayUndetermined(checkRefs(inv, c)) {
		for _, c := range causesOf(inv, r) {
			if !slices.Contains(out, c.text) {
				out = append(out, c.text)
			}
		}
	}
	return out
}

// checkRefs returns the components that made a check incomplete because their
// version is unknown or cannot be compared.
func checkRefs(inv *model.Inventory, c model.Check) []model.ComponentRef {
	var refs []model.ComponentRef
	switch c.ID {
	case model.CheckAdvisories:
		for _, d := range Datasets(inv) {
			for _, r := range d.Undetermined {
				if !r.CheckedByHand {
					refs = append(refs, r)
				}
			}
		}
	case model.CheckCore:
		if inv.WordPress.Version == nil {
			refs = append(refs, model.ComponentRef{ComponentType: model.ComponentCore, Slug: "wordpress"})
		}
	case model.CheckPlugins:
		for _, p := range inv.Plugins {
			if p.Version == nil {
				refs = append(refs, model.ComponentRef{ComponentType: model.ComponentPlugin, Slug: p.Slug, EntryID: &p.EntryID})
			}
		}
	case model.CheckThemes:
		for _, t := range inv.Themes {
			if t.Version == nil {
				refs = append(refs, model.ComponentRef{ComponentType: model.ComponentTheme, Slug: t.Slug})
			}
		}
	}
	if c.ID != model.CheckAdvisories && deref(c.Reason) != model.ReasonUnknownVersion && deref(c.Reason) != model.ReasonMultipleReasons {
		return nil
	}
	return refs
}

// cause is a component without a usable version. kind is that of a plugin.
type cause struct{ kind, text string }

func causeText(what, version string) string {
	if version != "" {
		return what + " has a version that cannot be compared (" + version + ")"
	}
	return what + " has no usable version"
}

func unusableVersion(p *model.Plugin) bool {
	return p.Version == nil || !advisory.ValidVersion(*p.Version)
}

// causesOf returns what r stands for: one component, or two plugins of one name,
// plugins/foo.php and mu-plugins/foo.php, when neither has a usable version.
func causesOf(inv *model.Inventory, r model.ComponentRef) []cause {
	if r.ComponentType != model.ComponentPlugin {
		return []cause{{"", causeText(causeOf(inv, r))}}
	}
	var unusable, all []cause
	for _, p := range inv.Plugins {
		if p.Slug != r.Slug || r.EntryID != nil && p.EntryID != *r.EntryID {
			continue
		}
		name := r.Slug + " (plugin)"
		if p.Kind == model.PluginMustUse {
			name = r.Slug + " (must-use plugin)"
		}
		c := cause{p.Kind, causeText(name, deref(p.Version))}
		all = append(all, c)
		if unusableVersion(&p) {
			unusable = append(unusable, c)
		}
	}
	switch {
	case len(unusable) > 0:
		return unusable
	case len(all) > 0: // the advisory data cannot be compared with its version
		return all
	}
	return []cause{{"", causeText(r.Slug+" (plugin)", "")}}
}

// causeOf names a component that is no plugin, and its version when it has one.
func causeOf(inv *model.Inventory, r model.ComponentRef) (what, version string) {
	switch r.ComponentType {
	case model.ComponentCore:
		return "WordPress core", deref(inv.WordPress.Version)
	case model.ComponentTheme:
		for _, t := range inv.Themes {
			if t.Slug == r.Slug {
				version = deref(t.Version)
			}
		}
	case model.ComponentComposer:
		return r.Slug + " (Composer package)", deref(r.InstalledVersion)
	}
	return r.Slug + " (" + r.ComponentType + ")", version
}

// PartialCause says in a few words why a scan is partial: the components
// without a usable version, else the checks that are incomplete.
func PartialCause(inv *model.Inventory) string {
	var causes, checks []string
	if inv.CollectionStale {
		checks = append(checks, "stale collection")
	}
	for _, c := range IncompleteChecks(inv) {
		found := checkCauses(inv, c)
		for _, s := range found {
			if !slices.Contains(causes, s) {
				causes = append(causes, s)
			}
		}
		if deref(c.Reason) == model.ReasonStaleCollection {
			continue
		}
		if len(found) == 0 || deref(c.Reason) == model.ReasonMultipleReasons {
			checks = append(checks, c.ID+" check: "+deref(c.Reason))
		}
	}
	if len(causes) > 0 {
		checks = append([]string{joinCauses(causes)}, checks...)
	}
	return strings.Join(checks, "; ")
}

// CheckName returns the display name of a check ID.
func CheckName(id string) string {
	switch id {
	case model.CheckCoreChecksums:
		return "Core checksums"
	case model.CheckCore:
		return "WordPress core"
	case model.CheckPlugins:
		return "Plugins"
	case model.CheckThemes:
		return "Themes"
	case model.CheckComposer:
		return "Composer"
	case model.CheckAdvisories:
		return "Vulnerability check"
	}
	return "Unknown check"
}

func noFindingsReason(inv *model.Inventory) string {
	c := findCheck(inv, model.CheckAdvisories)
	if c == nil || c.Reason == nil || *c.Reason == model.ReasonNoDataset {
		return textNoDataset
	}
	if c.Status == model.CheckFailed {
		return "Vulnerability check failed. " + ReasonText(*c.Reason)
	}
	return "Vulnerability check not run. " + ReasonText(*c.Reason)
}

// IncompleteChecks returns the checks that are partial or failed, in
// inventory order.
func IncompleteChecks(inv *model.Inventory) []model.Check {
	var out []model.Check
	for _, c := range inv.Checks {
		if c.Status == model.CheckPartial || c.Status == model.CheckFailed {
			out = append(out, c)
		}
	}
	return out
}

func incompleteText(checks []model.Check) string {
	failed := 0
	for _, c := range checks {
		if c.Status == model.CheckFailed {
			failed++
		}
	}
	var parts []string
	if n := len(checks) - failed; n > 0 {
		parts = append(parts, plural(n, "check is partial", "checks are partial"))
	}
	if failed > 0 {
		parts = append(parts, plural(failed, "check failed", "checks failed"))
	}
	return strings.Join(parts, " and ")
}

func findCheck(inv *model.Inventory, id string) *model.Check {
	for i := range inv.Checks {
		if inv.Checks[i].ID == id {
			return &inv.Checks[i]
		}
	}
	return nil
}

// severityLabel shows severity "unknown" as "informational": the advisory
// carried no rating, or a CVSS score of 0 / rating None, which sources use
// for notices rather than vulnerabilities. Such findings stay in JSON but
// are sorted last, kept out of headline counts and never trip --fail-on.
func severityLabel(s string) string {
	if s == model.SeverityUnknown {
		return "informational"
	}
	return s
}

// IsInformational reports whether f is an informational notice rather than
// a rated vulnerability (severity unknown).
func IsInformational(f model.Finding) bool { return f.Severity == model.SeverityUnknown }

// SplitInformational separates rated findings from informational notices,
// keeping order.
func SplitInformational(fs []model.Finding) (rated, info []model.Finding) {
	for _, f := range fs {
		if IsInformational(f) {
			info = append(info, f)
		} else {
			rated = append(rated, f)
		}
	}
	return rated, info
}

// skippedPhrase describes refused entries of one reason, for n of them.
func skippedPhrase(reason string, n int) string {
	switch reason {
	case model.ReasonSymlinkSkipped:
		return plural(n, "symbolic link", "symbolic links")
	case model.ReasonUnsafeEntry:
		if n == 1 {
			return "1 with a name outside the safe character set, or a folder in place of a file"
		}
		return FormatInt(n) + " with names outside the safe character set, or folders in place of files"
	case model.ReasonSpecialFile:
		return plural(n, "special file: a FIFO, socket or device", "special files: FIFOs, sockets or devices")
	case model.ReasonUnreadable:
		return FormatInt(n) + " unreadable"
	}
	return FormatInt(n) + " other"
}

// SkippedText explains a check's refused entries in one or two sentences,
// or returns "" when nothing was refused. Example: "3 plugin folders or
// files were not inspected (2 special files: FIFOs, sockets or devices;
// 1 symbolic link). They are not listed below and
// were not checked for vulnerabilities. Rename or resolve them and rescan,
// or check them by hand."
func SkippedText(c model.Check) string {
	total := 0
	var parts []string
	for _, sk := range c.Skipped {
		total += sk.Count
		parts = append(parts, skippedPhrase(sk.Reason, sk.Count))
	}
	if total == 0 {
		return ""
	}
	var what string
	switch c.ID {
	case model.CheckCoreChecksums:
		return fmt.Sprintf("%s not compared (%s).", plural(total, "core file was", "core files were"), strings.Join(parts, "; "))
	case model.CheckPlugins:
		what = plural(total, "plugin folder or file was", "plugin folders or files were")
	case model.CheckThemes:
		what = plural(total, "theme folder or stylesheet was", "theme folders or stylesheets were")
	case model.CheckComposer:
		what = "composer.lock was"
	default:
		what = plural(total, "entry was", "entries were")
	}
	return fmt.Sprintf("%s not inspected (%s). %s not listed below and %s not checked for vulnerabilities. Rename or resolve %s and rescan, or check %s by hand.",
		what, strings.Join(parts, "; "),
		pick(total == 1, "It is", "They are"), pick(total == 1, "was", "were"), pick(total == 1, "it", "them"), pick(total == 1, "it", "them"))
}

func pick[T any](cond bool, a, b T) T {
	if cond {
		return a
	}
	return b
}

// Dataset is one of the advisory datasets of a scan.
type Dataset struct {
	*model.AdvisoryMeta
	Composer bool // covers Composer packages, not core, plugins and themes
}

// Name is how messages call the data: "advisory data", "Composer advisory
// data".
func (d Dataset) Name() string {
	if d.Composer {
		return "Composer advisory data"
	}
	return "advisory data"
}

// Datasets returns the datasets inv was matched against, the WordPress files first.
func Datasets(inv *model.Inventory) []Dataset {
	var out []Dataset
	if inv.Advisories != nil {
		out = append(out, Dataset{inv.Advisories, false})
		for i := range inv.AdditionalAdvisories {
			out = append(out, Dataset{&inv.AdditionalAdvisories[i], false})
		}
	}
	if inv.ComposerAdvisories != nil {
		out = append(out, Dataset{inv.ComposerAdvisories, true})
	}
	return out
}

// SourceName distinguishes the WordPress files in a scan with several.
func (d Dataset) SourceName(inv *model.Inventory) string {
	if len(inv.AdditionalAdvisories) > 0 {
		return d.Source + " " + d.Name()
	}
	return d.Name()
}

// Credits keeps each distinct required notice once.
func (opts Options) Credits(inv *model.Inventory) []Dataset {
	var out []Dataset
	seen := opts.ShownAttribution
	if seen == nil {
		seen = map[string]bool{}
	}
	for _, d := range Datasets(inv) {
		if d.Attribution != "" && !seen[d.Attribution] {
			out = append(out, d)
			seen[d.Attribution] = true
		}
	}
	return out
}

// Undetermined visits every comparison that needs a manual check,
// including records in later WordPress files.
func Undetermined(inv *model.Inventory) iter.Seq[model.ComponentRef] {
	return func(yield func(model.ComponentRef) bool) {
		for _, d := range Datasets(inv) {
			for _, u := range d.Undetermined {
				if !yield(u) {
					return
				}
			}
		}
	}
}

// StaleDatasets returns the datasets that were stale at scan time, whether or
// not the advisories check is partial for another reason.
func StaleDatasets(inv *model.Inventory) []Dataset {
	var out []Dataset
	all := Datasets(inv)
	for _, d := range all {
		if d.Stale || len(all) == 1 && IsStale(inv) {
			out = append(out, d)
		}
	}
	return out
}

// DatasetAhead reports whether a dataset timestamp (fetched_at or
// feed_updated_at) is more than policy.MaxClockSkew after the scan's
// the comparison time: the rule that makes such a dataset stale
// (advisory.Staleness).
func DatasetAhead(inv *model.Inventory, a Dataset) bool {
	st, ok := ParseTime(inv.ComparisonTime())
	if !ok {
		return false
	}
	times := []string{a.FetchedAt}
	if a.FeedUpdatedAt != nil {
		times = append(times, *a.FeedUpdatedAt)
	}
	for _, s := range times {
		// collected_at is truncated to the second; allow for it.
		if t, ok := ParseTime(s); ok && t.Sub(st) > policy.MaxClockSkew+time.Second {
			return true
		}
	}
	return false
}

// StaleStatus qualifies a scan status without changing the saved status.
// Either the download or the feed itself can be too old.
func StaleStatus(inv *model.Inventory) string {
	var parts []string
	add := func(name, when, first, second string, ahead bool) {
		age := "date in the future"
		if !ahead {
			end, _ := ParseTime(when)
			start, _ := ParseTime(first)
			if t, ok := ParseTime(second); ok && t.Before(start) {
				start = t
			}
			age = Age(start, end)
		}
		parts = append(parts, name+" stale: "+age)
	}
	if len(inv.AdditionalAdvisories) > 0 {
		for _, d := range Datasets(inv) {
			parts = append(parts, d.Source+" "+FormatDate(d.FetchedAt))
		}
	}
	for _, d := range StaleDatasets(inv) {
		add(d.SourceName(inv), inv.ComparisonTime(), d.FetchedAt, deref(d.FeedUpdatedAt), DatasetAhead(inv, d))
	}
	if k := inv.KnownExploited; k != nil && k.Stale {
		add("exploited list", inv.ComparisonTime(), k.FetchedAt, k.ReleasedAt, ExploitedAhead(inv))
	}
	if m := inv.ReleaseData; m != nil && m.Stale {
		add("release data", inv.CollectedAt, m.GeneratedAt, "", false)
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

// RefreshDirs holds safe relative directories supplied on the command line.
// Saved inventories have no such paths. Never put dataset text in a command.
type RefreshDirs map[string]string

func (dirs RefreshDirs) Fetch(source string) string {
	switch source {
	case "wordfence", "osv-packagist", "cisa-kev", "releases":
	default:
		return "ask the provider for a fresh file"
	}
	dir := dirs[source]
	if dir == "" {
		dir = `"$HOME/fleetrune/data"`
	}
	return "fleetrune-advisories fetch --source=" + source + " --out-dir=" + dir
}

// StaleText is the warning for stale advisory data: too old, or (see
// DatasetAhead) stamped more than 24 hours in the future.
func (dirs RefreshDirs) StaleText(inv *model.Inventory, d Dataset) string {
	s := textStale
	if DatasetAhead(inv, d) {
		s = textStaleFuture
	}
	return strings.Replace(comparisonWording(inv, s), "advisory data", d.SourceName(inv), 1) + dirs.Fetch(d.Source)
}

// IsStale reports whether any advisory data was stale at scan time, whether
// or not the advisories check is partial for another reason.
func IsStale(inv *model.Inventory) bool {
	for _, d := range Datasets(inv) {
		if d.Stale {
			return true
		}
	}
	c := findCheck(inv, model.CheckAdvisories)
	return c != nil && c.Status == model.CheckStale
}
