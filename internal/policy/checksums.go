package policy

import (
	"regexp"
	"strings"
)

const (
	MaxChecksumBytes      = 2 << 20 // one response
	MaxChecksumEntries    = 10000   // including wp-content
	MaxChecksumDirEntries = 1024
	MaxChecksumFiles      = 256      // distinct responses held by scan-all
	MaxChecksumInputBytes = 32 << 20 // all responses in one run
	MaxChecksumFileBytes  = MaxComposerLockBytes
	MaxChecksumTotalBytes = 128 << 20 // per site
	MaxChecksumPaths      = 20        // per category in reports and per change in fleet views
	ExcludedPathPattern   = `^wp-(admin|includes)/[A-Za-z0-9_][A-Za-z0-9_.,+-]*(/[A-Za-z0-9_][A-Za-z0-9_.,+-]*)*$`
	CoreReleasePattern    = `^[0-9]+(\.[0-9]+)+$`
	CorePathPattern       = `^(wp-includes/sodium_compat/LICENSE|index\.php|license\.txt|readme\.html|xmlrpc\.php|wp-(activate|blog-header|comments-post|config-sample|cron|links-opml|load|login|mail|settings|signup|trackback)\.php|wp-(admin|includes)/([A-Za-z0-9_][A-Za-z0-9._-]*/)*[A-Za-z0-9_][A-Za-z0-9._-]*\.(php|css|scss|js|mjs|json|map|html|htm|txt|xml|xsl|svg|gif|png|jpg|jpeg|webp|ico|woff|woff2|ttf|eot|otf|mp3|ogg|wav|mp4|webm|swf|crt))$`
)

var (
	locale       = regexp.MustCompile("^[a-z]{2,3}(_[A-Za-z0-9]+)*$")
	excludedPath = regexp.MustCompile(ExcludedPathPattern)
	coreRelease  = regexp.MustCompile(CoreReleasePattern)
	corePath     = regexp.MustCompile(CorePathPattern)
)

// CoreRelease accepts a numbered release, never a branch or a pre-release.
func CoreRelease(s string) bool { return len(s) <= MaxVersionLen && coreRelease.MatchString(s) }

func CoreLocale(s string) bool { return len(s) <= MaxVersionLen && locale.MatchString(s) }

// ChecksumPath also applies to paths that will never be opened. Keep
// credential names protected on case-insensitive filesystems too.
func ChecksumPath(s string) bool {
	if s == "" || strings.ContainsAny(s, "\\\x00") || len(s) >= 2 && s[1] == ':' {
		return false
	}
	for part := range strings.SplitSeq(s, "/") {
		lower := strings.ToLower(part)
		switch lower {
		case "", ".", "..", "wp-config.php", "auth.json", "composer.json", ".env":
			return false
		}
		if strings.HasPrefix(lower, ".env.") {
			return false
		}
	}
	return true
}

// ExcludedPath names unexpected exclusions only. Count bundled libraries
// and files outside the two core directories without printing their names.
func ExcludedPath(s string) bool {
	if len(s) > MaxIdentifierLen || !excludedPath.MatchString(s) || !ChecksumPath(s) || CorePath(s) {
		return false
	}
	for part := range strings.SplitSeq(s, "/") {
		switch strings.ToLower(part) {
		case "vendor", "library", "node_modules", "wp-content", "tinymce", "sodium_compat", "simplepie":
			return false
		}
	}
	return true
}

// CorePath is the fixed read policy, also applied to saved paths. A checksum
// file can select among these paths but cannot add another kind of file.
func CorePath(s string) bool {
	if len(s) > MaxIdentifierLen || !corePath.MatchString(s) || !ChecksumPath(s) {
		return false
	}
	// Only these three directories named Cache hold core classes. Keep
	// checking their descendants, including any further cache directory.
	rest := strings.TrimPrefix(s, "wp-includes/SimplePie/Cache/")
	if rest == s {
		rest = strings.TrimPrefix(s, "wp-includes/SimplePie/src/Cache/")
	}
	if rest == s {
		rest = strings.TrimPrefix(s, "wp-includes/SimplePie/library/SimplePie/Cache/")
	}
	for part := range strings.SplitSeq(rest, "/") {
		switch strings.ToLower(part) {
		case "cache", "wp-content", "uploads", "logs", "backups", "backup", "node_modules", "vendor":
			return false
		}
	}
	return !strings.HasSuffix(s, ".crt") || s == "wp-includes/certificates/ca-bundle.crt"
}
