// Package model defines the inventory data contract shared by every other
// package. It mirrors schemas/inventory-v1.json. Changing a JSON field name or
// type here is a schema change and needs a schema_version bump.
//
// Conventions:
//   - A nil slice serializes as null and means "not available / not checked".
//   - An empty non-nil slice serializes as [] and means "checked, none found".
//   - A nil *string means "unknown". Unknown is never "absent", "safe" or "inactive".
package model

// Inventory schema versions. A scan without an accepted vulnerabilities file
// writes SchemaVersion, byte for byte as FleetRune 0.1 did, so that older
// readers keep working. A scan with one (--accepted) writes
// SchemaVersionAccepted, which adds the fields tagged since:"1.1" below.
const (
	SchemaVersion         = "1.0"
	SchemaVersionAccepted = "1.1"
)

// Inventory status values.
const (
	StatusComplete = "complete"
	StatusPartial  = "partial"
)

// Layout values.
const (
	LayoutStandard = "standard"
	LayoutBedrock  = "bedrock"
	LayoutCustom   = "custom"
)

// Check IDs.
const (
	CheckCore       = "core"
	CheckPlugins    = "plugins"
	CheckThemes     = "themes"
	CheckComposer   = "composer"
	CheckAdvisories = "advisories"
)

// Check status values.
const (
	CheckOK      = "ok"      // ran to completion
	CheckPartial = "partial" // ran, but something eligible was skipped or limited
	CheckSkipped = "skipped" // not run by policy or because input was not supplied
	CheckFailed  = "failed"  // could not produce a usable result
	CheckStale   = "stale"   // advisories only: dataset older than the allowed age (still used)
)

// Stable reason codes. Reasons are machine-readable; never put raw OS errors,
// paths or file contents in them.
const (
	ReasonNotEnabled      = "not_enabled"       // optional check not requested
	ReasonNoDataset       = "no_dataset"        // --advisories not given
	ReasonStaleDataset    = "stale_dataset"     // dataset older than max age
	ReasonNotFound        = "not_found"         // expected file or directory missing
	ReasonUnreadable      = "unreadable"        // permission denied or I/O error
	ReasonSymlinkSkipped  = "symlink_skipped"   // one or more symlinks were refused
	ReasonUnsafeEntry     = "unsafe_entry"      // bad name, traversal attempt, or a directory in place of a file
	ReasonSpecialFile     = "special_file"      // FIFO, socket or device; never opened
	ReasonLimitReached    = "limit_reached"     // entry, record, size or time bound hit
	ReasonMalformed       = "malformed"         // metadata present but not parseable
	ReasonUnknownVersion  = "unknown_version"   // version missing or outside the grammar
	ReasonUndetermined    = "undetermined"      // advisories: some versions could not be compared
	ReasonDeadline        = "deadline_exceeded" // scan deadline hit
	ReasonMultipleReasons = "multiple"          // more than one of the above applied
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
	ComponentCore   = "core"
	ComponentPlugin = "plugin"
	ComponentTheme  = "theme"
)

// ComponentComposer is the type of a Composer package; its slug is the package
// name, vendor/package. Inventories have it since schema 1.1, advisory
// datasets since format 1.1.
const ComponentComposer = "composer"

// Severity values, ordered low to high. "unknown" sorts lowest.
const (
	SeverityUnknown  = "unknown"
	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"
)

// Finding confidence values.
const (
	ConfidenceSlugAndVersion = "slug_and_version"
	ConfidenceLow            = "low"
)

// Inventory is the single JSON document a scan emits.
type Inventory struct {
	SchemaVersion  string            `json:"schema_version"`
	ScannerVersion string            `json:"scanner_version"`
	CollectedAt    string            `json:"collected_at"` // RFC 3339 UTC
	Label          *string           `json:"label"`        // opaque, user-supplied via --label; null if not given
	Status         string            `json:"status"`
	WordPress      WordPress         `json:"wordpress"`
	Plugins        []Plugin          `json:"plugins"`
	Themes         []Theme           `json:"themes"`
	Composer       []ComposerPackage `json:"composer"`
	Advisories     *AdvisoryMeta     `json:"advisories"`
	Findings       []Finding         `json:"findings"`
	Checks         []Check           `json:"checks"`
}

// WordPress holds core metadata.
type WordPress struct {
	Layout  string  `json:"layout"`
	Version *string `json:"version"`
}

// Plugin is one plugin entry point (a PHP file with a Plugin Name header).
type Plugin struct {
	Slug              string  `json:"slug"`     // directory name, or file name without .php for single-file plugins
	EntryID           string  `json:"entry_id"` // path relative to the plugins (or mu-plugins) directory
	Kind              string  `json:"kind"`
	Version           *string `json:"version"`
	RequiresPHP       *string `json:"requires_php"`
	RequiresWordPress *string `json:"requires_wordpress"`
	OriginHint        string  `json:"origin_hint"`
	Active            *bool   `json:"active"` // always null in schema 1.0
}

// Theme is one theme directory with a style.css header.
type Theme struct {
	Slug              string  `json:"slug"`
	Version           *string `json:"version"`
	Parent            *string `json:"parent"`
	RequiresPHP       *string `json:"requires_php"`
	RequiresWordPress *string `json:"requires_wordpress"`
	Active            *bool   `json:"active"` // always null in schema 1.0
}

// ComposerPackage is one entry from composer.lock.
type ComposerPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Group   string `json:"group"`
}

// Check reports how one check went.
type Check struct {
	ID     string  `json:"id"`
	Status string  `json:"status"`
	Reason *string `json:"reason"`
	// Skipped counts the directory entries (or files) the check refused to
	// inspect, by reason: [] when nothing was refused. Only counts are
	// exported; the refused names are hostile input and never appear.
	Skipped []SkippedCount `json:"skipped"`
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
	ComponentType string  `json:"component_type"`
	Slug          string  `json:"slug"`     // "wordpress" for core
	EntryID       *string `json:"entry_id"` // plugins only
}

// Finding is one possible known vulnerability.
type Finding struct {
	ComponentType    string   `json:"component_type"`
	Slug             string   `json:"slug"`
	EntryID          *string  `json:"entry_id"`
	InstalledVersion string   `json:"installed_version"`
	AdvisoryID       string   `json:"advisory_id"`
	Title            string   `json:"title"`
	CVE              *string  `json:"cve"`
	Severity         string   `json:"severity"`
	CVSS             *float64 `json:"cvss"`
	FixedVersion     *string  `json:"fixed_version"` // lowest listed fix above InstalledVersion; null when none
	// FixedVersionBranchDependent: the advisory lists several fixes (one per
	// maintained branch) and FixedVersion lies inside its affected ranges:
	// it fixes its own branch only, newer branches need their own fix.
	FixedVersionBranchDependent bool   `json:"fixed_version_branch_dependent"`
	Source                      string `json:"source"`
	Reference                   string `json:"reference"`
	Confidence                  string `json:"confidence"`
	// Accepted is set when an entry of the accepted vulnerabilities file
	// covers this finding on the day of the scan. ExpiredAcceptance is set
	// instead when the entry's last day has passed: the finding counts again.
	// Never both. Both fields exist only in schema 1.1 (see SchemaVersion);
	// in a 1.0 inventory they are nil and not written.
	Accepted          *Acceptance `json:"accepted" since:"1.1"`
	ExpiredAcceptance *Acceptance `json:"expired_acceptance" since:"1.1"`
}

// Acceptance is what the accepted vulnerabilities file says about a finding.
type Acceptance struct {
	Reason  string `json:"reason"`  // untrusted free text, one line
	Expires string `json:"expires"` // YYYY-MM-DD; the last day (UTC) it counts
}

// WithAcceptance reports whether inv was scanned with an accepted
// vulnerabilities file.
func (inv *Inventory) WithAcceptance() bool { return inv.SchemaVersion == SchemaVersionAccepted }

// AdvisoryDataset is the normalized dataset written by fleetrune-advisories and
// read by the scanner (schemas/advisories-v1.json). Header fields come before
// "records" in the file so a reader can stream the records.
type AdvisoryDataset struct {
	Format        string           `json:"format"`  // always "fleetrune-advisories"
	Version       string           `json:"version"` // "1.0"
	Source        string           `json:"source"`
	FeedUpdatedAt *string          `json:"feed_updated_at"`
	FetchedAt     string           `json:"fetched_at"`
	Attribution   string           `json:"attribution"`
	Records       []AdvisoryRecord `json:"records"`
}

// AdvisoryDatasetFormat and AdvisoryDatasetVersion identify the dataset format.
const (
	AdvisoryDatasetFormat  = "fleetrune-advisories"
	AdvisoryDatasetVersion = "1.0"
)

// AdvisoryRecord is one advisory for one piece of software. A feed advisory
// that affects several plugins becomes several records.
type AdvisoryRecord struct {
	ID       string          `json:"id"`
	Type     string          `json:"type"` // core | plugin | theme
	Slug     string          `json:"slug"` // "wordpress" for core
	Title    string          `json:"title"`
	CVE      *string         `json:"cve"`
	CVSS     *float64        `json:"cvss"`
	Severity string          `json:"severity"`
	Affected []AffectedRange `json:"affected"`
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
