// Package model defines the inventory data contract shared by every other
// package. It mirrors schemas/inventory-v1.json. Changing a JSON field name or
// type here is a schema change and needs a schema_version bump.
//
// Conventions:
//   - A nil slice serializes as null and means "not available / not checked".
//   - An empty non-nil slice serializes as [] and means "checked, none found".
//   - A nil *string means "unknown". Unknown is never "absent", "safe" or "inactive".
package model

import (
	"bytes"
	"encoding/json"
	"slices"
)

// Inventory schema versions. A scan that uses nothing newer than FleetRune 0.1
// writes SchemaVersion, byte for byte as 0.1 did, so that older readers keep
// working. A scan with an accepted file or a Composer dataset
// writes SchemaVersionExtended, which adds the fields tagged since:"1.1" below.
// Such a scan writes SchemaVersionAdvice instead when update_to cannot
// say which version to update to: the highest fix is vulnerable itself, or no
// version is known to be clean. A scan with core checksums, or one that
// leaves out the development packages of composer.lock, writes it too. All of
// them include the fields tagged since:"1.2". A client ID or a known
// plugin or theme state needs SchemaVersionSite. Saved coverage, WP-CLI
// list details, a component scan or a branch checked by hand need SchemaVersionCoverage.
const (
	SchemaVersion         = "1.0"
	SchemaVersionExtended = "1.1"
	SchemaVersionAdvice   = "1.2"
	SchemaVersionSite     = "1.3"
	SchemaVersionCoverage = "1.4"
)

// SchemaVersions are the inventory versions, oldest first. Each has every field
// of the one before it, with the same meaning.
var SchemaVersions = []string{SchemaVersion, SchemaVersionExtended, SchemaVersionAdvice, SchemaVersionSite, SchemaVersionCoverage}

// HasFieldsOf reports whether an inventory of format version has the fields
// tagged since:"since". An unknown version has none of them.
func HasFieldsOf(version, since string) bool {
	if since == "" {
		return true
	}
	v, s := slices.Index(SchemaVersions, version), slices.Index(SchemaVersions, since)
	return v >= 0 && s >= 0 && s <= v
}

// Inventory status values.
const (
	StatusComplete = "complete"
	StatusPartial  = "partial"
)

// Source of the installed slug in a component scan.
const (
	SlugFlag   = "flag"
	SlugHeader = "header"
	SlugFolder = "folder"
)

// Layout values.
const (
	LayoutStandard = "standard"
	LayoutBedrock  = "bedrock"
	LayoutCustom   = "custom"
)

// Check IDs.
const (
	CheckCore          = "core"
	CheckPlugins       = "plugins"
	CheckThemes        = "themes"
	CheckComposer      = "composer"
	CheckAdvisories    = "advisories"
	CheckCoreChecksums = "core_checksums"
)

// Check status values.
const (
	CheckOK      = "ok"      // ran to completion
	CheckPartial = "partial" // ran, but something eligible was skipped or limited
	CheckSkipped = "skipped" // not run by policy or because input was not supplied
	CheckFailed  = "failed"  // no usable result
	CheckStale   = "stale"   // advisories only: dataset older than the allowed age (still used)
)

// Stable reason codes. Reasons are machine-readable; never put raw OS errors,
// paths or file contents in them.
const (
	ReasonNotEnabled       = "not_enabled"        // optional check not requested
	ReasonNoDataset        = "no_dataset"         // --advisories not given
	ReasonStaleCollection  = "stale_collection"   // rematch: the component list is too old
	ReasonStaleDataset     = "stale_dataset"      // dataset older than max age
	ReasonOptionalNotFound = "optional_not_found" // no composer.lock with --include-composer=if-present
	ReasonNotFound         = "not_found"          // expected file or directory missing
	ReasonUnreadable       = "unreadable"         // permission denied or I/O error
	ReasonSymlinkSkipped   = "symlink_skipped"    // one or more symlinks were refused
	ReasonUnsafeEntry      = "unsafe_entry"       // bad name, traversal attempt, or a directory in place of a file
	ReasonSpecialFile      = "special_file"       // FIFO, socket or device; never opened
	ReasonLimitReached     = "limit_reached"      // entry, record, size or time bound hit
	ReasonMalformed        = "malformed"          // metadata present but not parseable
	ReasonSlugGuess        = "slug_guess"         // component slug taken from the folder name
	ReasonUnknownVersion   = "unknown_version"    // version missing or outside the grammar
	ReasonUndetermined     = "undetermined"       // advisories: some versions could not be compared
	ReasonDeadline         = "deadline_exceeded"  // scan deadline hit
	ReasonVersionMismatch  = "version_mismatch"
	ReasonLocaleMismatch   = "locale_mismatch"
	ReasonReleaseMismatch  = "release_mismatch"
	ReasonNoChecksums      = "no_checksums_for_version"
	ReasonMultipleReasons  = "multiple" // more than one of the above applied
)

// Plugin kinds.
const (
	PluginStandard = "standard"
	PluginMustUse  = "must_use"
)

// Origin hints derived from the plugin's Update URI header.
const (
	OriginUnknown            = "unknown"
	OriginCustomUpdateSource = "custom_update_source"
)

// Composer groups.
const (
	ComposerRuntime     = "runtime"
	ComposerDevelopment = "development"
)

// Component types used in findings and advisory records.
const (
	ComponentCore     = "core"
	ComponentPlugin   = "plugin"
	ComponentTheme    = "theme"
	ComponentComposer = "composer" // a Composer package; the slug is its name, vendor/package. Since 1.1.
)

// Severity values, ordered low to high. "unknown" sorts lowest.
const (
	SeverityUnknown  = "unknown"
	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"
)

// Values of UpdateAdvice.State: what is known about UpdateAdvice.Version.
const (
	AdviceClean     = "clean"      // no advisory that counts covers it
	AdviceUnfixed   = "unfixed"    // it clears every finding with a fix, but an advisory without a fix covers it too
	AdviceUncertain = "uncertain"  // as unfixed, but the data does not say of every advisory whether it covers it
	AdviceNoneKnown = "none_known" // the highest fix, and every later fix in the data, is covered: update to a later version
)

// Finding confidence values.
const (
	ConfidenceSlugAndVersion = "slug_and_version"
	ConfidenceLow            = "low"
)

// PluginCoverage lists distinct slugs with no record in the WordPress
// dataset. NotListed is the subset also missing from the public directories.
type PluginCoverage struct {
	Plugins   []string `json:"plugins"`
	Themes    []string `json:"themes"`
	NotListed *Slugs   `json:"not_listed,omitempty" since:"1.4" optional:"true"`
}

type Slugs struct {
	Plugins []string `json:"plugins"`
	Themes  []string `json:"themes"`
}

// MissingFromDirectory intersects saved coverage with the release
// comparison. An excluded or custom source is not proof of absence.
func (inv *Inventory) MissingFromDirectory() *Slugs {
	if inv.ReleaseData == nil || inv.PluginCoverage == nil {
		return nil
	}
	absent := map[string]bool{}
	for item := range inv.Installations() {
		if item.Release != nil && item.Release.State == ReleaseNotListed {
			absent[item.Type+" "+item.Slug] = true
		}
	}
	subset := func(typ string, names []string) []string {
		if names == nil {
			return nil
		}
		out := []string{}
		for _, name := range names {
			if absent[typ+" "+name] {
				out = append(out, name)
			}
		}
		return out
	}
	return &Slugs{Plugins: subset(ComponentPlugin, inv.PluginCoverage.Plugins), Themes: subset(ComponentTheme, inv.PluginCoverage.Themes)}
}

// WPCLIMeta describes the export at collection time. Keep no unmatched names.
type WPCLIMeta struct {
	File       string  `json:"file"`
	ExportedAt string  `json:"exported_at"`
	Unmatched  int     `json:"unmatched"`
	Warning    *string `json:"warning"`
	Stale      bool    `json:"stale"`
}

const (
	WPCLIUnmatched = "unmatched"
	WPCLIDropPHP   = "drop_php"
)

// Inventory is the single JSON document a scan emits.
type Inventory struct {
	SchemaVersion  string `json:"schema_version"`
	ScannerVersion string `json:"scanner_version"`
	CollectedAt    string `json:"collected_at"` // RFC 3339 UTC
	// Only a comparison of a saved inventory has these fields. A scan
	// still writes exactly the same document, including in format 1.2.
	MatchedAt       string            `json:"matched_at,omitempty" since:"1.2" optional:"true"`
	MatchedBy       string            `json:"matched_by,omitempty" since:"1.2" optional:"true"`
	Rematched       bool              `json:"rematched,omitempty" since:"1.2" optional:"true"`
	CollectionStale bool              `json:"collection_stale,omitempty" since:"1.2" optional:"true"`
	Client          string            `json:"client,omitempty" since:"1.3" optional:"true"`
	PluginCoverage  *PluginCoverage   `json:"plugin_coverage,omitempty" since:"1.4" optional:"true"`
	WPCLI           *WPCLIMeta        `json:"wp_cli,omitempty" since:"1.4" optional:"true"`
	Label           *string           `json:"label"` // opaque, user-supplied via --label; null if not given
	Status          string            `json:"status"`
	ReleaseData     *ReleaseMeta      `json:"release_data,omitempty" since:"1.2" optional:"true"`
	WordPress       WordPress         `json:"wordpress"`
	Plugins         []Plugin          `json:"plugins"`
	Themes          []Theme           `json:"themes"`
	Composer        []ComposerPackage `json:"composer"`
	// ComposerDevelopmentLeftOut: the scan was told to leave the development
	// packages of composer.lock out (--no-composer-dev), so Composer and the
	// findings have none of them. The option needs at least schema 1.2.
	ComposerDevelopmentLeftOut bool `json:"composer_development_left_out" since:"1.2"`
	// MissingSoftware is the number of plugins and themes that composer.lock
	// names and that are not in Plugins and Themes (see the function
	// MissingSoftware): they were not compared with the dataset for plugins and
	// themes. Null when one of the three lists was not read. It stays when
	// Composer is left out of a copy.
	MissingSoftware      *int           `json:"missing_software" since:"1.1"`
	Advisories           *AdvisoryMeta  `json:"advisories"` // first dataset for core, plugins and themes
	AdditionalAdvisories []AdvisoryMeta `json:"additional_advisories,omitempty" since:"1.4" optional:"true"`
	// ComposerAdvisories is the dataset for Composer packages; null when none
	// was given, which means that Composer packages were not checked.
	ComposerAdvisories *AdvisoryMeta `json:"composer_advisories" since:"1.1"`
	// KnownExploited is the list of vulnerabilities known to be exploited that
	// the findings were compared with; null when none was given, which means
	// that nothing is known about it.
	KnownExploited *ExploitedMeta `json:"known_exploited" since:"1.1"`
	// AcceptedFile is true when the scan was given an accepted file,
	// whether or not it matched anything.
	AcceptedFile              bool           `json:"accepted_file" since:"1.1"`
	Findings                  []Finding      `json:"findings"`
	MismatchedChecksumVersion *string        `json:"mismatched_checksum_version" since:"1.2"`
	CoreChecksums             *CoreChecksums `json:"core_checksums" since:"1.2"`
	Checks                    []Check        `json:"checks"`
}

// MatcherVersion identifies the build responsible for the findings.
func (inv *Inventory) MatcherVersion() string {
	if inv.Rematched {
		return inv.MatchedBy
	}
	return inv.ScannerVersion
}

// ComparisonTime is the UTC timestamp for data age and acceptance expiry.
func (inv *Inventory) ComparisonTime() string {
	if inv.Rematched {
		return inv.MatchedAt
	}
	return inv.CollectedAt
}

// CoreChecksums counts all listed files. Compared includes Different.
type CoreChecksums struct {
	Version          string   `json:"version"`
	Files            int      `json:"files"`
	Compared         int      `json:"compared"`
	Different        int      `json:"different"`
	Missing          int      `json:"missing"`
	NotCompared      int      `json:"not_compared"`
	TooLarge         int      `json:"too_large"`
	Reason           *string  `json:"reason"`
	DifferentPaths   []string `json:"different_paths"`
	MissingPaths     []string `json:"missing_paths"`
	NotComparedPaths []string `json:"not_compared_paths"`
	TooLargePaths    []string `json:"too_large_paths"`
	NotRead          int      `json:"not_read"`
	NotReadPaths     []string `json:"not_read_paths"`
	AllExamined      bool     `json:"all_examined"`
	PathSet          string   `json:"path_set"`
}

func (x *CoreChecksums) Changes() int {
	if x == nil {
		return 0
	}
	return x.Different + x.Missing
}

// WordPress holds core metadata.
type WordPress struct {
	Component  bool         `json:"component,omitempty" since:"1.4" optional:"true"`
	SlugSource string       `json:"slug_source,omitempty" since:"1.4" optional:"true"`
	Release    *CoreRelease `json:"release,omitempty" since:"1.2" optional:"true"`
	Layout     string       `json:"layout"`
	Version    *string      `json:"version"`
}

// Plugin is one plugin entry point (a PHP file with a Plugin Name header).
type Plugin struct {
	Release           *Release `json:"release,omitempty" since:"1.2" optional:"true"`
	Slug              string   `json:"slug"`     // directory name, or file name without .php for single-file plugins
	EntryID           string   `json:"entry_id"` // path relative to the plugins (or mu-plugins) directory
	Kind              string   `json:"kind"`
	Version           *string  `json:"version"`
	RequiresPHP       *string  `json:"requires_php"`
	RequiresWordPress *string  `json:"requires_wordpress"`
	OriginHint        string   `json:"origin_hint"`
	Active            *bool    `json:"active"` // null unless known from --wp-cli (1.3)
}

// Theme is one theme directory with a style.css header.
type Theme struct {
	Release           *Release `json:"release,omitempty" since:"1.2" optional:"true"`
	Slug              string   `json:"slug"`
	Version           *string  `json:"version"`
	Parent            *string  `json:"parent"`
	RequiresPHP       *string  `json:"requires_php"`
	RequiresWordPress *string  `json:"requires_wordpress"`
	Active            *bool    `json:"active"` // null unless known from --wp-cli (1.3)
}

// ComposerPackage is one entry from composer.lock.
type ComposerPackage struct {
	Release *Release `json:"release,omitempty" since:"1.2" optional:"true"`
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Group   string   `json:"group"`
}

// Check reports how one check went.
type Check struct {
	ID           string  `json:"id"`
	Status       string  `json:"status"`
	Reason       *string `json:"reason"`
	ReasonDetail *string `json:"reason_detail,omitempty" since:"1.2" optional:"true"`
	// Skipped counts the directory entries (or files) the check refused to
	// inspect, by reason: [] when nothing was refused. Only counts are
	// exported; the refused names are hostile input and never appear.
	Skipped []SkippedCount `json:"skipped"`
}

// NoLockfile reports whether the scanner looked for composer.lock and found none.
func (c Check) NoLockfile() bool {
	return c.ID == CheckComposer && c.Status == CheckSkipped && c.Reason != nil &&
		(*c.Reason == ReasonNotFound || *c.Reason == ReasonOptionalNotFound)
}

// SkippedCount is the number of entries one check refused for one reason.
type SkippedCount struct {
	Reason string `json:"reason"` // one of SkippedReasons
	Count  int    `json:"count"`  // 1 or more
}

// SkippedReasons are the reason codes a Check.Skipped entry may carry, in
// output order.
var SkippedReasons = []string{ReasonSpecialFile, ReasonSymlinkSkipped, ReasonUnreadable, ReasonUnsafeEntry}

// AdvisoryMeta describes the advisory dataset a scan was matched against.
type AdvisoryMeta struct {
	Source        string  `json:"source"`
	FeedUpdatedAt *string `json:"feed_updated_at"` // RFC 3339 UTC, as reported by the feed; null if unknown
	FetchedAt     string  `json:"fetched_at"`      // RFC 3339 UTC
	// Stale is true when the dataset was older than the allowed age at scan
	// time (fetched_at or feed_updated_at). It is kept even when the
	// advisories check is partial for another reason, so it is never lost.
	Stale        bool           `json:"stale"`
	Records      int            `json:"records"`
	Attribution  string         `json:"attribution"`
	Undetermined []ComponentRef `json:"undetermined"` // components whose version could not be compared; [] if none
}

// ComponentRef points at one inventory component.
type ComponentRef struct {
	CheckedByHand bool    `json:"checked_by_hand,omitempty" since:"1.4" optional:"true" within:"composer_advisories"`
	Until         string  `json:"until,omitempty" since:"1.4" optional:"true" within:"composer_advisories"`
	ComponentType string  `json:"component_type"`
	Slug          string  `json:"slug"`     // "wordpress" for core
	EntryID       *string `json:"entry_id"` // plugins only
	// InstalledVersion and ComposerGroup tell two entries of one package apart,
	// in ComposerAdvisories.Undetermined. Anywhere else they are nil, and the
	// JSON does not have them.
	InstalledVersion *string             `json:"installed_version,omitempty" since:"1.1" within:"composer_advisories"`
	ComposerGroup    *string             `json:"composer_group,omitempty" since:"1.1" within:"composer_advisories"`
	Details          []UncheckedAdvisory `json:"details,omitempty" since:"1.2" optional:"true" within:"advisories,additional_advisories,composer_advisories"`
}

// UncheckedAdvisory lists the versions to check by hand. Without an
// installed version there is no way to choose a branch's fix.
type UncheckedAdvisory struct {
	AdvisoryID       string          `json:"advisory_id"`
	Severity         string          `json:"severity"`
	Affected         []AffectedRange `json:"affected"`
	AffectedVersions []string        `json:"affected_versions"`
	Incomplete       bool            `json:"incomplete"`
	FixedVersions    []string        `json:"fixed_versions"`
}

// Finding is one possible known vulnerability.
type Finding struct {
	ComponentType    string  `json:"component_type"`
	Slug             string  `json:"slug"`
	EntryID          *string `json:"entry_id"`
	InstalledVersion string  `json:"installed_version"`
	AdvisoryID       string  `json:"advisory_id"`
	Title            string  `json:"title"`
	CVE              *string `json:"cve"`
	// OtherCVEs are further CVE numbers of the same vulnerability, ascending.
	OtherCVEs []string `json:"other_cves" since:"1.1"`
	Severity  string   `json:"severity"`
	CVSS      *float64 `json:"cvss"`
	// SeveritySource is the source of Severity and CVSS when they are not from
	// Source but from the report of another dataset (see AlsoReported). It stays
	// when that report is left out of a copy. Null means that they are from
	// Source.
	SeveritySource *string `json:"severity_source" since:"1.1"`
	FixedVersion   *string `json:"fixed_version"` // lowest listed fix above InstalledVersion; null when none
	// FixedVersionBranchDependent: the advisory lists several fixes (one per
	// maintained branch) and FixedVersion lies inside its affected ranges:
	// it fixes its own branch only, newer branches need their own fix.
	FixedVersionBranchDependent bool `json:"fixed_version_branch_dependent"`
	// UpdateTo is the version that clears every finding of this component that
	// has a fix: the highest FixedVersion of them, when no advisory for the
	// component covers it, whether that one matches InstalledVersion or not. A
	// finding whose advisory names no fix at all does not count: it stays. Each
	// of the findings with a fix has it. Null when the highest FixedVersion may have a
	// known vulnerability, and on a finding that no update clears. 0.2.0 looked
	// only at the advisories that match (see report.Decode).
	UpdateTo *string `json:"update_to" since:"1.1"`
	// UpdateAdvice is what the scan found when it compared versions to update to
	// with every advisory for the component: the same on each finding that has
	// UpdateTo, or that would have it if the highest FixedVersion were clean.
	// Null on a finding that no update clears, and when the scan does not know
	// (its search was cut short). It says more than UpdateTo when that is null.
	UpdateAdvice *UpdateAdvice `json:"update_advice" since:"1.2"`
	Source       string        `json:"source"`
	Reference    string        `json:"reference"`
	Confidence   string        `json:"confidence"`
	// ComposerGroup is the package's group for a finding about a Composer
	// package, else null.
	ComposerGroup *string `json:"composer_group" since:"1.1"`
	// Malicious: the installed package is itself malware. The advice is to
	// remove it, whatever FixedVersion says.
	Malicious bool `json:"malicious" since:"1.1"`
	// InstalledAs names the plugin or theme that a Composer package provides,
	// by its folder (entry_id is null), when the inventory lists one.
	InstalledAs *ComponentRef `json:"installed_as" since:"1.1"`
	// AlsoReported are reports of the same vulnerability in the same software
	// from other WordPress datasets or the package it came from.
	// They are part of this finding and not findings of their own.
	AlsoReported []OtherReport `json:"also_reported" since:"1.1"`
	// KnownExploited is the entry of the list in Inventory.KnownExploited that
	// has one of this finding's CVE numbers. Null means that none is on that
	// list, or that there was no list or no CVE number: never "not exploited".
	KnownExploited *Exploited `json:"known_exploited" since:"1.1"`
	// Accepted is set when an entry of the accepted file
	// covers this finding on the day of the scan. ExpiredAcceptance is set
	// instead when the entry's last day has passed, and SuspendedAcceptance
	// when the vulnerability is known to be exploited and the entry does not
	// say that it covers that: the finding counts. At most one of the three.
	// They exist only in schema 1.1 (see SchemaVersion); in a 1.0 inventory
	// they are nil and not written.
	Accepted            *Acceptance `json:"accepted" since:"1.1"`
	ExpiredAcceptance   *Acceptance `json:"expired_acceptance" since:"1.1"`
	SuspendedAcceptance *Acceptance `json:"suspended_acceptance" since:"1.1"`
}

// ReportedByComposer says whether a package also has this vulnerability.
func (f Finding) ReportedByComposer() bool {
	return slices.ContainsFunc(f.AlsoReported, func(r OtherReport) bool { return r.ComponentType == ComponentComposer })
}

// UpdateAdvice is the version to update a component to, as the text report of
// the scan names it.
type UpdateAdvice struct {
	// Version is the version to update to: with State AdviceClean free of every
	// known vulnerability that counts, else the least one. With AdviceNoneKnown
	// it is the highest fix, and a later version is needed.
	Version string `json:"version"`
	// InsteadOf is the highest FixedVersion of the component's findings when
	// Version is a later one, because an advisory covers that one too; else null.
	InsteadOf *string `json:"instead_of"`
	State     string  `json:"state"` // one of the Advice values
}

// ExploitedMeta describes the list of known exploited vulnerabilities a scan
// used.
type ExploitedMeta struct {
	Source     string `json:"source"`
	ReleasedAt string `json:"released_at"` // RFC 3339 UTC, as the list says
	FetchedAt  string `json:"fetched_at"`  // RFC 3339 UTC
	Stale      bool   `json:"stale"`       // at scan time; see exploited.Stale
	Entries    int    `json:"entries"`
}

// Exploited is one entry of a list of known exploited vulnerabilities.
type Exploited struct {
	CVE       string `json:"cve"`
	DateAdded string `json:"date_added"` // YYYY-MM-DD: when the list's publisher added it
	// Ransomware: known to be used in ransomware campaigns. False means that
	// the list does not know of any.
	Ransomware bool `json:"ransomware"`
}

// ExploitedList is the file written by fleetrune-advisories for the list of
// known exploited vulnerabilities (schemas/exploited-v1.json).
type ExploitedList struct {
	Format     string      `json:"format"`  // always "fleetrune-exploited"
	Version    string      `json:"version"` // "1.0"
	Source     string      `json:"source"`
	ReleasedAt string      `json:"released_at"`
	FetchedAt  string      `json:"fetched_at"`
	Entries    []Exploited `json:"entries"`
}

// Format and version of ExploitedList.
const (
	ExploitedFormat  = "fleetrune-exploited"
	ExploitedVersion = "1.0"
)

// OtherReport is another dataset's report of a finding's vulnerability.
type OtherReport struct {
	ComponentType    string   `json:"component_type"`
	Slug             string   `json:"slug"`
	ComposerGroup    *string  `json:"composer_group"`
	InstalledVersion string   `json:"installed_version"`
	AdvisoryID       string   `json:"advisory_id"`
	Severity         string   `json:"severity"`
	CVSS             *float64 `json:"cvss"`
	FixedVersion     *string  `json:"fixed_version"`
	Source           string   `json:"source"`
	Reference        string   `json:"reference"`
}

// Acceptance is what the accepted file says about a finding.
type Acceptance struct {
	// Reason is untrusted free text on one line. "" is null in the JSON: the
	// reason was left out, as fleetrune-upload does when asked.
	Reason  string `json:"reason" nullable:"true"`
	Expires string `json:"expires"` // YYYY-MM-DD; the last day (UTC) it counts
	// AcceptExploited: the entry also covers a vulnerability that is known to
	// be exploited.
	AcceptExploited bool `json:"accept_exploited"`
}

// MarshalJSON writes a missing reason as null.
func (a Acceptance) MarshalJSON() ([]byte, error) {
	type plain Acceptance
	out := struct {
		Reason *string `json:"reason"`
		plain
	}{plain: plain(a)}
	if a.Reason != "" {
		out.Reason = &a.Reason
	}
	// The caller's encoder decides whether to escape HTML.
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	err := enc.Encode(out)
	return b.Bytes(), err
}

// Extended reports whether inv has the fields tagged since:"1.1".
func (inv *Inventory) Extended() bool { return HasFieldsOf(inv.SchemaVersion, SchemaVersionExtended) }

// Advised reports whether inv has the fields tagged since:"1.2".
func (inv *Inventory) Advised() bool { return HasFieldsOf(inv.SchemaVersion, SchemaVersionAdvice) }

// HasBranchReview reports whether this comparison includes a branch checked by hand.
func (inv *Inventory) HasBranchReview() bool {
	return inv.ComposerAdvisories != nil && slices.ContainsFunc(inv.ComposerAdvisories.Undetermined, func(r ComponentRef) bool { return r.CheckedByHand })
}

// ChecksumsRequested includes a comparison prevented by lack of a matching file.
func (inv *Inventory) ChecksumsRequested() bool {
	for _, c := range inv.Checks {
		if c.ID == CheckCoreChecksums {
			return c.Reason == nil || *c.Reason != ReasonNotEnabled
		}
	}
	return false
}

// Extend makes inv an inventory with the fields tagged since:"1.1". Lists that
// nothing has filled become [], "none found", and the missing software is
// counted. Calling it again is harmless, also on newer inventories.
func (inv *Inventory) Extend() {
	if !inv.Extended() {
		inv.SchemaVersion = SchemaVersionExtended
	}
	if inv.Plugins != nil && inv.Themes != nil && inv.Composer != nil {
		n := len(MissingSoftware(inv))
		inv.MissingSoftware = &n
	}
	for i := range inv.Findings {
		f := &inv.Findings[i]
		if f.OtherCVEs == nil {
			f.OtherCVEs = []string{}
		}
		if f.AlsoReported == nil {
			f.AlsoReported = []OtherReport{}
		}
	}
}

// Extend12 adds the fields of format 1.2, including the sixth check,
// skipped until --core-checksums fills it in. ComposerDevelopmentLeftOut keeps
// what the scan set: false unless --no-composer-dev was given.
func (inv *Inventory) Extend12() {
	if inv.Advised() {
		return
	}
	inv.Extend()
	inv.SchemaVersion = SchemaVersionAdvice
	inv.Checks = append(inv.Checks, Check{ID: CheckCoreChecksums, Status: CheckSkipped, Reason: Str(ReasonNotEnabled), Skipped: []SkippedCount{}})
}

// Extend13 adds the fields of format 1.3 for a client ID or a known state.
func (inv *Inventory) Extend13() {
	inv.Extend12()
	if !HasFieldsOf(inv.SchemaVersion, SchemaVersionSite) {
		inv.SchemaVersion = SchemaVersionSite
	}
}

// Extend14 adds the fields for multiple WordPress datasets, coverage, activation lists, components and branch reviews.
func (inv *Inventory) Extend14() {
	inv.Extend13()
	inv.SchemaVersion = SchemaVersionCoverage
}

// AdvisoryDataset is the normalized dataset written by fleetrune-advisories and
// read by the scanner (schemas/advisories-v1.json). Header fields come before
// "records" in the file so a reader can stream the records.
//
// Fields tagged since:"1.1" exist only in files of format version 1.1. A
// dataset about WordPress is still written as 1.0, so that older scanners
// keep reading it.
type AdvisoryDataset struct {
	Format        string           `json:"format"`             // always "fleetrune-advisories"
	Version       string           `json:"version"`            // "1.0" or "1.1"
	Covers        string           `json:"covers" since:"1.1"` // what the records are about: CoversWordPress or CoversComposer
	Source        string           `json:"source"`
	FeedUpdatedAt *string          `json:"feed_updated_at"`
	FetchedAt     string           `json:"fetched_at"`
	Attribution   string           `json:"attribution"`
	Records       []AdvisoryRecord `json:"records"`
}

// AdvisoryDatasetFormat and AdvisoryDatasetVersion identify the dataset
// format. Composer data needs AdvisoryDatasetVersionComposer.
const (
	AdvisoryDatasetFormat          = "fleetrune-advisories"
	AdvisoryDatasetVersion         = "1.0"
	AdvisoryDatasetVersionComposer = "1.1"
)

// What a dataset covers. One dataset covers one of them, and a scan takes at
// most one dataset for each, so a missing record means "no advisory known"
// only for the components its dataset covers.
const (
	CoversWordPress = "wordpress" // core, plugins and themes; every 1.0 file
	CoversComposer  = "composer"  // Composer packages
)

// AdvisoryRecord is one advisory for one piece of software. A feed advisory
// that affects several plugins becomes several records.
type AdvisoryRecord struct {
	ID    string  `json:"id"`
	Type  string  `json:"type"` // core | plugin | theme; composer since 1.1
	Slug  string  `json:"slug"` // "wordpress" for core, vendor/package in lower case for composer
	Title string  `json:"title"`
	CVE   *string `json:"cve"`
	// OtherCVEs are further CVE numbers of the same vulnerability, ascending.
	OtherCVEs []string        `json:"other_cves" since:"1.1"`
	CVSS      *float64        `json:"cvss"`
	Severity  string          `json:"severity"`
	Affected  []AffectedRange `json:"affected"`
	// AffectedVersions are single affected versions outside all ranges of
	// Affected. A version is affected when a range or this list has it.
	AffectedVersions []string `json:"affected_versions" since:"1.1"`
	// Incomplete: the source names affected versions that could not be
	// written as ranges or versions. An installed version that does not match
	// is then undetermined, not unaffected.
	Incomplete bool `json:"incomplete" since:"1.1"`
	// Malicious: the software itself is malware. Removing it is the fix.
	Malicious bool `json:"malicious" since:"1.1"`
	// FixedVersions lists every patched version the source names, ascending
	// and without duplicates ([] when none is listed). Software with several
	// maintained branches has one fix per branch (4.7.22, 5.8.3, 6.0.1); a
	// finding reports the lowest one above the installed version.
	FixedVersions []string `json:"fixed_versions"`
	Reference     string   `json:"reference"`
}

// AffectedRange is one affected version range. An empty From means "from the
// first version"; an empty To means "no upper bound".
type AffectedRange struct {
	From          string `json:"from"`
	FromInclusive bool   `json:"from_inclusive"`
	To            string `json:"to"`
	ToInclusive   bool   `json:"to_inclusive"`
}

// Str returns a pointer to s. Helper for optional fields.
func Str(s string) *string { return &s }

// SeverityRank orders severities; higher is worse. Unknown values rank 0.
func SeverityRank(s string) int {
	switch s {
	case SeverityLow:
		return 1
	case SeverityMedium:
		return 2
	case SeverityHigh:
		return 3
	case SeverityCritical:
		return 4
	}
	return 0
}
