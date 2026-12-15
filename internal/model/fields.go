package model

// Field documents one JSON field of the inventory for
// "fleetrune scan --list-data-fields". fields_test.go fails when a field is
// added to Inventory (at any depth) without an entry here, so the list the
// tool prints is always complete.
type Field struct {
	Path    string // JSON path; "[]" marks array elements
	Type    string // JSON type as emitted; "|null" when it can be null
	Meaning string
}

// Fields lists every field of Inventory in document order.
var Fields = []Field{
	{"schema_version", "string", `Inventory format version, "1.0".`},
	{"scanner_version", "string", "FleetRune version that produced the file."},
	{"collected_at", "string", "When the scan ran, RFC 3339 UTC, from the local clock. Not a trusted attestation."},
	{"label", "string|null", "Your --label text (for example a site name); null when not given. Never derived from the site."},
	{"status", "string", `"complete", or "partial" when any check is partial or failed: lists may be missing items.`},
	{"wordpress", "object", "WordPress core."},
	{"wordpress.layout", "string", `"standard", "bedrock" or "custom" (--core-dir/--content-dir given).`},
	{"wordpress.version", "string|null", "Literal $wp_version from wp-includes/version.php; null when unknown. Self-reported, not proof of integrity."},
	{"plugins", "array|null", "Installed plugins and must-use plugins; null when the plugins directory could not be read (never means \"none\")."},
	{"plugins[].slug", "string", "Directory name, or file name without .php for single-file and must-use plugins. Not proof of a WordPress.org identity."},
	{"plugins[].entry_id", "string", "Entry file relative to the plugins (or mu-plugins) directory, e.g. woocommerce/woocommerce.php."},
	{"plugins[].kind", "string", `"standard" or "must_use".`},
	{"plugins[].version", "string|null", "Version header; null when missing or not in the version grammar."},
	{"plugins[].requires_php", "string|null", "Requires PHP header; null when absent or not a version."},
	{"plugins[].requires_wordpress", "string|null", "Requires at least header; null when absent or not a version."},
	{"plugins[].origin_hint", "string", `"custom_update_source" when an Update URI header points somewhere other than WordPress.org, else "unknown". The URI itself is never exported.`},
	{"plugins[].active", "null", "Always null: activation is stored in the database, which FleetRune never reads."},
	{"themes", "array|null", "Installed themes; null when the themes directory could not be read."},
	{"themes[].slug", "string", "Theme directory name; \"group/theme\" for a theme one level deeper."},
	{"themes[].version", "string|null", "Version header from style.css; null when unknown."},
	{"themes[].parent", "string|null", "Template header (parent theme slug) of a child theme; null otherwise."},
	{"themes[].requires_php", "string|null", "Requires PHP header; null when absent or not a version."},
	{"themes[].requires_wordpress", "string|null", "Requires at least header; null when absent or not a version."},
	{"themes[].active", "null", "Always null: the active theme is stored in the database."},
	{"composer", "array|null", "Packages from composer.lock; null unless --include-composer was given and the file could be read."},
	{"composer[].name", "string", "Package name, vendor/package. May reveal private package names."},
	{"composer[].version", "string", "Locked version, e.g. 1.2.3, v2.0.0 or dev-main."},
	{"composer[].group", "string", `"runtime" (packages) or "development" (packages-dev).`},
	{"advisories", "object|null", "The advisory dataset the scan was matched against; null when --advisories was not given."},
	{"advisories.source", "string", `Feed the dataset came from, e.g. "wordfence".`},
	{"advisories.feed_updated_at", "string|null", "Newest update time reported by the feed, RFC 3339 UTC; null if unknown."},
	{"advisories.fetched_at", "string", "When the dataset was downloaded. Advisories published after this are missing."},
	{"advisories.stale", "boolean", "true when fetched_at or feed_updated_at was older than --max-advisory-age at scan time. Kept even when the advisories check is partial for another reason."},
	{"advisories.records", "integer", "Number of advisory records in the dataset."},
	{"advisories.attribution", "string", "Copyright and licence text the source requires every report to carry."},
	{"advisories.undetermined", "array", "Components that have advisories (and core, always) whose version is unknown or could not be compared: check them by hand. [] if none."},
	{"advisories.undetermined[].component_type", "string", `"core", "plugin" or "theme".`},
	{"advisories.undetermined[].slug", "string", `Component slug; "wordpress" for core.`},
	{"advisories.undetermined[].entry_id", "string|null", "Plugin entry_id; null for core and themes."},
	{"findings", "array|null", "Possible known vulnerabilities, by installed version. null when no dataset was given; [] when none matched (which does not mean the site is secure)."},
	{"findings[].component_type", "string", `"core", "plugin" or "theme".`},
	{"findings[].slug", "string", `Component slug; "wordpress" for core.`},
	{"findings[].entry_id", "string|null", "Plugin entry_id; null for core and themes."},
	{"findings[].installed_version", "string", "The version found on disk that falls in an affected range."},
	{"findings[].advisory_id", "string", "The source's advisory identifier."},
	{"findings[].title", "string", "Advisory title from the dataset. Untrusted free text: escape before display."},
	{"findings[].cve", "string|null", "CVE identifier; null when the advisory has none."},
	{"findings[].severity", "string", `"critical", "high", "medium", "low" or "unknown" (no rating in the dataset).`},
	{"findings[].cvss", "number|null", "CVSS base score 0-10; null when the dataset has none."},
	{"findings[].fixed_version", "string|null", "Lowest listed fix above installed_version (for software with several maintained branches, the fix on the installed branch); null when no fix is listed for this version."},
	{"findings[].fixed_version_branch_dependent", "boolean", "true when the advisory lists several fixes and fixed_version itself lies inside its affected ranges: it is the fix of its own branch (for WordPress core, for example 6.3.3 for 6.3.x), and newer branches have their own fix; see the advisory. Always false when fixed_version is null."},
	{"findings[].source", "string", "Same as advisories.source."},
	{"findings[].reference", "string", `https URL of the advisory page, or "".`},
	{"findings[].confidence", "string", `"slug_and_version", or "low" when the plugin has a custom update source and may be a different product with the same slug.`},
	{"checks", "array", "Exactly five entries, in the order core, plugins, themes, composer, advisories."},
	{"checks[].id", "string", `"core", "plugins", "themes", "composer" or "advisories".`},
	{"checks[].status", "string", `"ok", "partial", "skipped", "failed", or "stale" (advisories only: dataset older than --max-advisory-age, still used).`},
	{"checks[].reason", "string|null", "Stable reason code (see fleetrune scan --list-checks); null exactly when status is ok."},
	{"checks[].skipped", "array", "Directory entries the check refused to inspect, counted by reason; [] when none. Refused entries are not listed and were not checked for vulnerabilities. Their names are never exported."},
	{"checks[].skipped[].reason", "string", `"special_file" (FIFO, socket or device), "symlink_skipped", "unreadable" or "unsafe_entry" (name outside the safe character set, or a directory in place of a file).`},
	{"checks[].skipped[].count", "integer", "How many entries were refused for this reason (1 or more)."},
}
