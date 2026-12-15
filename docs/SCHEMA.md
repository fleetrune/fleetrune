# Inventory schema 1.0

For integrators who read FleetRune's JSON output. The authoritative
definition is the JSON Schema (Draft 2020-12) shipped in the binary and in
the repository:

```sh
fleetrune schema inventory > "$HOME/fleetrune-inventory-v1.json"
```

It is identical to `schemas/inventory-v1.json`. The advisory dataset format
is described in [ADVISORIES.md](ADVISORIES.md#the-dataset-format)
(`fleetrune schema advisories`). Every inventory below was checked against
the schema with Python's `jsonschema` (Draft 2020-12 validator) as well as
with `fleetrune validate`.

- [Rules that hold for every inventory](#rules-that-hold-for-every-inventory)
- [Fields](#fields)
- [Null, empty and unknown](#null-empty-and-unknown)
- [Sorting](#sorting)
- [Compatibility policy](#compatibility-policy)
- [Complete example](#complete-example)
- [Reading inventories safely](#reading-inventories-safely)

## Rules that hold for every inventory

- One JSON object, UTF-8, at most 8 MiB. Every field is always present (no
  optional keys); absent data is `null`.
- No additional properties anywhere. `fleetrune validate` rejects unknown
  fields.
- `status` is `partial` if and only if at least one check is `partial` or
  `failed`; otherwise `complete`. `stale` and `skipped` checks do not make
  an inventory partial.
- `checks` always has exactly five entries, in this order: `core`,
  `plugins`, `themes`, `composer`, `advisories`.
- `findings` and `advisories` are both `null` (no dataset given) or both
  non-null.
- Strings that come from the site (slugs, versions) match strict ASCII
  grammars. Strings that come from the dataset (titles, attribution) and the
  label contain no control characters and no Unicode format (Cf)
  characters (bidi controls, zero-width characters, soft hyphen, tags).
- Findings and undetermined entries refer to components in the lists: a
  plugin or theme finding names a listed component (by `slug` and, for
  plugins, `entry_id`) and repeats its version as `installed_version`; a
  core finding repeats `wordpress.version`.

## Fields

| Field | Type | Constraints |
| --- | --- | --- |
| `schema_version` | string | `"1.0"` |
| `scanner_version` | string | at most 64; `0.1.0-dev` for source builds without a version |
| `collected_at` | string | RFC 3339 UTC, `Z` suffix |
| `label` | string or null | 1 to 100 printable characters without control or Unicode format (Cf) characters, from `--label` (or the directory's base name in `scan-all`) |
| `status` | string | `complete` or `partial` |
| `wordpress.layout` | string | `standard`, `bedrock` or `custom` |
| `wordpress.version` | version or null | |
| `plugins` | array or null | at most 5,000 |
| `plugins[].slug` | identifier | |
| `plugins[].entry_id` | path | `dir/file.php` or `file.php`, relative to `plugins/` or `mu-plugins/` |
| `plugins[].kind` | string | `standard` or `must_use` |
| `plugins[].version`, `requires_php`, `requires_wordpress` | version or null | |
| `plugins[].origin_hint` | string | `unknown` or `custom_update_source` |
| `plugins[].active` | null | always null in 1.0 |
| `themes` | array or null | at most 5,000 |
| `themes[].slug` | path | `theme` or `group/theme` |
| `themes[].version`, `requires_php`, `requires_wordpress` | version or null | |
| `themes[].parent` | path or null | parent theme from the `Template` header |
| `themes[].active` | null | always null in 1.0 |
| `composer` | array or null | at most 5,000 |
| `composer[].name` | string | `vendor/package`, identifier grammar on both sides |
| `composer[].version` | string | version grammar, or `dev-<branch>` (branch may contain `/`) |
| `composer[].group` | string | `runtime` or `development` |
| `advisories` | object or null | |
| `advisories.source` | string | `[a-z][a-z0-9_-]{0,63}` |
| `advisories.feed_updated_at` | timestamp or null | |
| `advisories.fetched_at` | timestamp | |
| `advisories.stale` | boolean | `fetched_at` or `feed_updated_at` older than the maximum age at scan time, or more than 24 hours after it; independent of the check status |
| `advisories.records` | integer | 0 to 500,000 |
| `advisories.attribution` | string | at most 8,192 |
| `advisories.undetermined` | array | component references (below) |
| `findings` | array or null | at most 20,000 |
| `findings[].component_type` | string | `core`, `plugin` or `theme` |
| `findings[].slug` | path | `wordpress` for core |
| `findings[].entry_id` | path or null | plugins only |
| `findings[].installed_version` | version | |
| `findings[].advisory_id` | string | printable ASCII, at most 200 |
| `findings[].title` | string | at most 300 |
| `findings[].cve` | string or null | `CVE-YYYY-NNNN...` |
| `findings[].severity` | string | `unknown` (an informational notice), `low`, `medium`, `high`, `critical` |
| `findings[].cvss` | number or null | 0 to 10 |
| `findings[].fixed_version` | version or null | lowest patched version above `installed_version` from the record's `fixed_versions`; null when none is above it. Not used for matching |
| `findings[].fixed_version_branch_dependent` | boolean | true when the record lists several patched versions and `fixed_version` is itself inside one of its affected ranges: it fixes its own branch, and newer branches have their own fix. false when `fixed_version` is null |
| `findings[].source` | string | same as `advisories.source` |
| `findings[].reference` | string | `https://...` or `""` |
| `findings[].confidence` | string | `slug_and_version` or `low` |
| `checks[].id` | string | `core`, `plugins`, `themes`, `composer`, `advisories` |
| `checks[].status` | string | `ok`, `partial`, `failed`, `skipped`, `stale` |
| `checks[].reason` | string or null | null exactly when status is `ok`; reason codes in [USAGE.md](USAGE.md#partial-results-and-reason-codes) |
| `checks[].skipped` | array | entries the check refused: `{"reason": "special_file" \| "symlink_skipped" \| "unreadable" \| "unsafe_entry", "count": N}`, `count` at least 1, each reason at most once, sorted by reason; `[]` when none. Never names an entry |

Grammars:

| Name | Pattern | Length |
| --- | --- | --- |
| identifier | `^[A-Za-z0-9_][A-Za-z0-9._-]*$` | 1 to 200 |
| path | identifier, optionally `/` and a second identifier | 1 to 200 |
| version | `[A-Za-z0-9.+_~-]` with at least one digit | 1 to 64 |
| timestamp | `YYYY-MM-DDThh:mm:ss[.fraction]Z` | at most 40 |

A component reference (`advisories.undetermined[]`) has `component_type`,
`slug` and `entry_id` with the same rules as in findings.

What each field means and where it comes from:
[DATA-COLLECTION.md](DATA-COLLECTION.md#output-field-by-field).

## Null, empty and unknown

The distinction is the point of the format. Never collapse them.

| Value | Means | Example |
| --- | --- | --- |
| `"plugins": []` | the plugins directory was read and holds no plugins | an empty `plugins/` |
| `"plugins": null` | the plugin list is not available | `plugins/` missing (`failed not_found`) or unreadable (`failed unreadable`) |
| `"composer": null` | no Composer list | not requested (`skipped not_enabled`), no `composer.lock` (`skipped not_found`), or the lockfile unusable (`failed`) |
| `"composer": []` | the lockfile was read and lists no packages | `"packages": []`, or one of `packages`/`packages-dev` `null` or missing and the other empty |
| `"version": null` on a plugin | the plugin has no `Version` header, or one that is not a valid version | `register-theme-directory` in the example below |
| `"findings": null` | no vulnerability check was done | no `--advisories` |
| `"findings": []` | checked; nothing matched | |
| `"active": null` | not known (always, in 1.0) | |
| `"label": null` | no `--label` given | |

How to tell "no `Version` header" from "an invalid one": the first is
normal and leaves the check `ok`; the second makes the check `partial
unknown_version` (`malformed` for `requires_*` and `parent`). Neither tells
you the plugin is safe: a component with advisories and an unknown version
is listed in `advisories.undetermined`.

A `partial` or `failed` check means its list may be incomplete. The entries
that are there are still correct observations.

## Sorting

Output is deterministic: two scans of an unchanged tree with the same
build and dataset differ only in `collected_at`. Order:

| Array | Sorted by |
| --- | --- |
| `plugins` | `kind` (`standard` before `must_use`), then `slug`, then `entry_id` |
| `themes` | `slug` |
| `composer` | `name`, then `group` |
| `findings` | component type (`core`, `plugin`, `theme`), `slug`, `entry_id` (null first), `advisory_id` |
| `advisories.undetermined` | same as findings, without the advisory ID |
| `checks` | fixed order (see above) |

String comparison is byte-wise: `Zeta` sorts before `alpha`. Findings are
**not** sorted by severity; sort yourself or use `fleetrune fleet findings`.
Object keys appear in the order of the field table above.

This order is for machines and does not change. The text and Markdown
reports and fleet views show the same rows in natural order instead
(`plugin-2` before `plugin-10`); do not compare their order with the JSON.

## Compatibility policy

As of FleetRune 0.1 (pre-release; this policy may still change before
FleetRune 1.0):

- **`schema_version` changes only when the format changes**, not with every
  FleetRune release. `scanner_version` tells you which build wrote it.
- **Minor version (1.0 to 1.1)**: additions only. New fields, new
  `checks[].reason` values. No field removed, renamed, retyped or given a
  different meaning; `null` stays allowed where it was.
- **Major version (2.0)**: anything else, including new values for `status`,
  `checks[].status`, `checks[].id`, `severity` or `kind`, tighter
  constraints, or a changed sort order.
- **Until the first release**, schema 1.0 is not frozen: pre-release
  builds added the required fields `advisories.stale`, `checks[].skipped`
  and `findings[].fixed_version_branch_dependent` without changing the version, so inventories from
  earlier pre-release builds fail `validate`; re-scan. From the first
  release on, the rules below apply.
- **Readers in FleetRune** (`validate`, `fleet`) are strict: 0.1 accepts
  exactly `"1.0"` and rejects unknown fields. A newer inventory will be
  refused by an older FleetRune with "unsupported schema version" or
  "unknown field", never misread. Upgrade FleetRune to read newer files.
- **Your readers** should ignore unknown fields and unknown reason codes,
  reject a different major version, and treat any `null` as "not known".
- A change to the Go types in `internal/model` is a schema change by
  definition and needs a version decision in the same pull request
  ([CONTRIBUTING.md](../CONTRIBUTING.md)).

## Complete example

`fleetrune scan testdata/sites/bedrock --include-composer --label="Acme Ltd"
--advisories=testdata/advisories/sample-advisories.json --format=json`,
exit code 0. Only the attribution string is shortened:

```json
{
  "schema_version": "1.0",
  "scanner_version": "0.1.0-dev",
  "collected_at": "2026-12-15T05:28:19Z",
  "label": "Acme Ltd",
  "status": "complete",
  "wordpress": {
    "layout": "bedrock",
    "version": "6.6.2"
  },
  "plugins": [
    {
      "slug": "akismet",
      "entry_id": "akismet/akismet.php",
      "kind": "standard",
      "version": "5.3.5",
      "requires_php": "5.6.20",
      "requires_wordpress": "5.8",
      "origin_hint": "unknown",
      "active": null
    },
    {
      "slug": "query-monitor",
      "entry_id": "query-monitor/query-monitor.php",
      "kind": "standard",
      "version": "3.17.0",
      "requires_php": "7.4",
      "requires_wordpress": "6.1",
      "origin_hint": "unknown",
      "active": null
    },
    {
      "slug": "wordpress-seo",
      "entry_id": "wordpress-seo/wp-seo.php",
      "kind": "standard",
      "version": "23.9",
      "requires_php": "7.2.5",
      "requires_wordpress": "6.5",
      "origin_hint": "unknown",
      "active": null
    },
    {
      "slug": "bedrock-autoloader",
      "entry_id": "bedrock-autoloader.php",
      "kind": "must_use",
      "version": "1.0.4",
      "requires_php": null,
      "requires_wordpress": null,
      "origin_hint": "unknown",
      "active": null
    },
    {
      "slug": "disallow-indexing",
      "entry_id": "disallow-indexing.php",
      "kind": "must_use",
      "version": "2.0.0",
      "requires_php": null,
      "requires_wordpress": null,
      "origin_hint": "unknown",
      "active": null
    },
    {
      "slug": "register-theme-directory",
      "entry_id": "register-theme-directory.php",
      "kind": "must_use",
      "version": null,
      "requires_php": null,
      "requires_wordpress": null,
      "origin_hint": "unknown",
      "active": null
    }
  ],
  "themes": [
    {
      "slug": "agency-theme",
      "version": "2.1.0",
      "parent": null,
      "requires_php": "8.1",
      "requires_wordpress": null,
      "active": null
    }
  ],
  "composer": [
    { "name": "acme/private-toolkit", "version": "dev-main", "group": "runtime" },
    { "name": "composer/installers", "version": "v2.3.0", "group": "runtime" },
    { "name": "roave/security-advisories", "version": "dev-latest", "group": "development" },
    { "name": "roots/bedrock-autoloader", "version": "1.0.4", "group": "runtime" },
    { "name": "roots/bedrock-disallow-indexing", "version": "2.0.0", "group": "runtime" },
    { "name": "roots/wordpress", "version": "6.6.2", "group": "runtime" },
    { "name": "squizlabs/php_codesniffer", "version": "3.11.2", "group": "development" },
    { "name": "vlucas/phpdotenv", "version": "v5.6.1", "group": "runtime" },
    { "name": "wpackagist-plugin/akismet", "version": "5.3.5", "group": "runtime" },
    { "name": "wpackagist-plugin/query-monitor", "version": "3.17.0", "group": "development" },
    { "name": "wpackagist-plugin/wordpress-seo", "version": "23.9", "group": "runtime" }
  ],
  "advisories": {
    "source": "wordfence",
    "feed_updated_at": "2026-12-14T06:00:00Z",
    "fetched_at": "2026-12-15T00:00:00Z",
    "stale": false,
    "records": 15,
    "attribution": "Vulnerability data: Wordfence Intelligence. Copyright 2012-2...",
    "undetermined": []
  },
  "findings": [
    {
      "component_type": "core",
      "slug": "wordpress",
      "entry_id": null,
      "installed_version": "6.6.2",
      "advisory_id": "00000000-0000-4000-8000-000000000009",
      "title": "WordPress Core 6.5 - 6.7.1 - Authenticated (Author+) Path Traversal in media handling",
      "cve": "CVE-2026-90009",
      "severity": "medium",
      "cvss": 6.5,
      "fixed_version": "6.7.2",
      "fixed_version_branch_dependent": false,
      "source": "wordfence",
      "reference": "https://www.wordfence.com/threat-intel/vulnerabilities/id/00000000-0000-4000-8000-000000000009?source=api-prod",
      "confidence": "slug_and_version"
    }
  ],
  "checks": [
    { "id": "core", "status": "ok", "reason": null, "skipped": [] },
    { "id": "plugins", "status": "ok", "reason": null, "skipped": [] },
    { "id": "themes", "status": "ok", "reason": null, "skipped": [] },
    { "id": "composer", "status": "ok", "reason": null, "skipped": [] },
    { "id": "advisories", "status": "ok", "reason": null, "skipped": [] }
  ]
}
```

(The real output is indented with two spaces and one key per line
throughout; the Composer and check entries are folded onto one line here to
save space.)

A partial example, from the hostile fixture:

```console
$ fleetrune scan testdata/sites/hostile --format=json 2>/dev/null | jq -c '{status, version: .wordpress.version, checks}'
{"status":"partial","version":null,"checks":[{"id":"core","status":"partial","reason":"unknown_version","skipped":[]},{"id":"plugins","status":"partial","reason":"multiple","skipped":[{"reason":"unsafe_entry","count":2}]},{"id":"themes","status":"partial","reason":"malformed","skipped":[]},{"id":"composer","status":"skipped","reason":"not_enabled","skipped":[]},{"id":"advisories","status":"skipped","reason":"no_dataset","skipped":[]}]}
```

## Reading inventories safely

- Validate first: `fleetrune validate FILE` (exit 0 valid, 4 invalid or
  unreadable, 2 usage error). Beyond the JSON Schema it checks the
  cross-field rules: `status` against the checks, `reason` against
  `status`, `stale` only on the advisories check, `findings` against
  `advisories`, each check id once, `skipped` counts positive and not
  repeated, and findings and undetermined entries against the component
  lists (the error names the JSON path, for example
  `findings[0].installed_version: differs from the component's version`).
  It does not check array order.
- Treat every string as untrusted data even though it is sanitized: escape
  it for HTML, do not interpolate it into shell commands or SQL, defuse
  spreadsheet formulas (`fleet ... --format=csv` does this for you).
- Do not infer "inactive" from `active: null`, "no plugins" from `null`, or
  "safe" from an empty `findings` without checking `checks`.
