// Package policy holds the fixed limits and path rules of the scanner. These
// are compile-time constants on purpose: nothing at run time (flags,
// environment, config files) may widen them.
package policy

import "time"

// LayoutHint pairs a possible core directory with its content directories.
type LayoutHint struct {
	Core    string
	Content []string
}

// LayoutHints lists the only extra paths probed after layout detection
// fails. Check types only, never list a directory to discover a site.
func LayoutHints() []LayoutHint {
	return []LayoutHint{
		{"wp", []string{"app", "content", "wp-content", "wp/wp-content"}},
		{"wordpress", []string{"content", "wp-content", "wordpress/wp-content"}},
		{"public/wp", []string{"public/app", "public/content", "public/wp-content", "public/wp/wp-content"}},
		{"public", []string{"public/wp-content"}},
		{"web", []string{"web/wp-content"}},
		{"htdocs", []string{"htdocs/wp-content"}},
		{"public_html", []string{"public_html/wp-content"}},
	}
}

const (
	MaxHeaderBytes        = 8 << 10   // per plugin entry file / theme style.css
	MaxCoreVersionBytes   = 64 << 10  // wp-includes/version.php
	MaxComposerLockBytes  = 16 << 20  // composer.lock
	MaxDirEntries         = 10000     // total directory entries enumerated per scan
	MaxComponents         = 5000      // total plugin + theme + composer records
	MaxOutputBytes        = 8 << 20   // serialized JSON inventory
	MaxReleaseBytes       = 32 << 20  // normalized release file
	ReleasePageSize       = 250       // plugins or themes per request
	MaxReleasePages       = 1000      // per directory
	MaxReleaseEntries     = 150000    // plugins and themes together
	MaxWordPressDatasets  = 8         // plus one for Composer
	MaxAdvisoryBytes      = 256 << 20 // normalized advisory dataset file
	MaxAdvisoryRecords    = 500000    // records in an advisory dataset
	MaxFindings           = 20000     // findings in one inventory
	MaxIdentifierLen      = 200       // slug, entry ID, package name
	MaxVersionLen         = 64        // any version string
	MaxLabelLen           = 100       // --label
	MaxTitleLen           = 300       // advisory title
	MaxAttributionLen     = 8192      // advisory attribution text (licence notices must be kept whole)
	MaxReferenceLen       = 2048      // advisory reference URL
	MaxCVELen             = 32        // CVE identifier
	MaxAdvisoryIDLen      = 200       // advisory ID
	MaxOtherCVEs          = 32        // further CVE numbers of one advisory or finding
	MaxOtherReports       = 20        // reports of one vulnerability merged into a finding
	MaxFixedVersions      = 1024      // patched versions per advisory record (real ones reach 102: one per branch)
	MaxMatchComparisons   = 50000000  // version comparisons per scan's advisory matching
	MaxClientNamesBytes   = 1 << 20   // --client-names
	MaxSitesFileBytes     = 1 << 20   // scan-all --sites-file
	MaxSitesFileLines     = 5000      // scan-all --sites-file
	MaxWPCLIBytes         = 2 << 20   // one WP-CLI export
	MaxWPCLITotalBytes    = 32 << 20  // distinct exports in one scan-all
	MaxWPCLITotalEntries  = 100000    // rows across those exports
	MaxAcceptedBytes      = 1 << 20   // --accepted file
	MaxAcceptedEntries    = 5000      // entries in an accepted file, and labels in one entry
	MaxExploitedBytes     = 8 << 20   // --exploited file (the real list makes about 130 KiB)
	MaxExploitedEntries   = 50000     // entries in a list of known exploited vulnerabilities
	MaxAcceptedMonths     = 12        // longest time an entry's expiry date may lie ahead
	ExpiresSoonDays       = 30        // an acceptance that ends within this many days is named in advance
	MaxReasonLen          = 500       // reason of an accepted finding
	ScanDeadline          = 30 * time.Second
	DefaultMaxWPCLIAge    = 7 * 24 * time.Hour
	DefaultMaxAdvisoryAge = 7 * 24 * time.Hour
	// DefaultMaxCollectionAge applies to saved component lists only.
	DefaultMaxCollectionAge = 7 * 24 * time.Hour

	// MaxExploitedReleaseAge: a list of known exploited vulnerabilities whose
	// publisher released it longer ago than this is stale, however recently
	// it was fetched. CISA's gaps since 2022 were 18 days at most.
	MaxExploitedReleaseAge = 30 * 24 * time.Hour
	// MaxClockSkew allows for different clocks. Further ahead, a dataset
	// counts as stale and a collection is refused for rematching.
	MaxClockSkew = 24 * time.Hour
)

// Fixed relative paths.
const (
	CoreVersionFile = "wp-includes/version.php"
	ComposerLock    = "composer.lock"
	PluginsDir      = "plugins"
	MUPluginsDir    = "mu-plugins"
	ThemesDir       = "themes"
	ThemeStylesheet = "style.css"
)
