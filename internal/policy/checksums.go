package policy

import (
	"regexp"
	"strings"
)

const (
	MaxChecksumBytes      = 2 << 20 // one response
	MaxChecksumEntries    = 10000   // including wp-content
	MaxChecksumFiles      = 16      // distinct responses held by scan-all
	MaxChecksumFileBytes  = MaxComposerLockBytes
	MaxChecksumTotalBytes = 128 << 20 // per site
	MaxChecksumPaths      = 20        // per list in a report
	CoreReleasePattern    = `^[0-9]+(\.[0-9]+)+$`
	CorePathPattern       = `^(index\.php|license\.txt|readme\.html|xmlrpc\.php|wp-(activate|blog-header|comments-post|config-sample|cron|links-opml|load|login|mail|settings|signup|trackback)\.php|wp-(admin|includes)/([A-Za-z0-9_][A-Za-z0-9._-]*/)*[A-Za-z0-9_][A-Za-z0-9._-]*\.(php|css|scss|js|mjs|json|map|html|htm|txt|xml|xsl|svg|gif|png|jpg|jpeg|webp|ico|woff|woff2|ttf|eot|otf|mp3|ogg|wav|mp4|webm|swf|crt))$`
)

var (
	coreRelease = regexp.MustCompile(CoreReleasePattern)
	corePath    = regexp.MustCompile(CorePathPattern)
)

// CoreRelease accepts a numbered release, never a branch or a pre-release.
func CoreRelease(s string) bool { return len(s) <= MaxVersionLen && coreRelease.MatchString(s) }

// CorePath is the fixed read policy, also applied to saved paths. A checksum
// file can select among these paths but cannot add another kind of file.
func CorePath(s string) bool {
	if len(s) > MaxIdentifierLen || !corePath.MatchString(s) {
		return false
	}
	for part := range strings.SplitSeq(strings.ToLower(s), "/") {
		switch part {
		case "wp-config.php", "auth.json", "composer.json", "wp-content", "uploads", "logs", "cache", "node_modules", "vendor":
			return false
		}
	}
	return !strings.HasSuffix(s, ".crt") || s == "wp-includes/certificates/ca-bundle.crt"
}
