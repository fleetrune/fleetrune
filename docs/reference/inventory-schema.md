---
title: "Inventory schema"
description: "The JSON format of an inventory for integrators: fields, what null means, sort order, compatibility and an example."
weight: 70
---

# Inventory schema

For integrators who read FleetRune's JSON output. The authoritative
definition is the JSON Schema (Draft 2020-12) shipped in the binary and in
the repository as [schemas/inventory-v1.json](../../schemas/inventory-v1.json):

```sh
fleetrune schema inventory > "$HOME/fleetrune-inventory-v1.json"
```

There are two versions. A scan writes **1.0**, and **1.1** when it is given
`--accepted`. 1.1 adds two fields to each finding
([below](#accepted-findings)) and changes nothing else. `schemas/inventory-v1.json`
covers both; [schemas/inventory-v1.0.json](../../schemas/inventory-v1.0.json) is the
1.0 schema as FleetRune 0.1 published it.

The inventories on this page were checked against the schema with Python's
`jsonschema` (Draft 2020-12 validator) as well as with `fleetrune validate`.

## Rules that hold for every inventory

- One JSON object, UTF-8, at most 8 MiB. Every field of the version is always
  present (no optional keys); absent data is `null`.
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

These tables are made from the schema. What each field means and where its
value comes from is in [data collection](../security/data-collection.md#output-field-by-field).

<!-- BEGIN GENERATED: schema-fields inventory -->

One WordPress site inventory emitted by fleetrune scan. A null array means not available or not checked; an empty array means checked and none found. Unknown is never safe, absent or inactive. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `schema_version` | string | yes | one of `1.0`, `1.1` | 1.1 when the scan was given an accepted vulnerabilities file (`--accepted`), otherwise 1.0. |
| `scanner_version` | string | yes | 1 to 64 characters; pattern `^[A-Za-z0-9][A-Za-z0-9.+_~-]*$` |  |
| `collected_at` | string | yes | 1 to 40 characters; format `date-time`; pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$` | RFC 3339 timestamp in UTC with a literal Z. |
| `label` | string | yes, nullable | 1 to 100 characters; a long pattern, see the schema file | Opaque label from `--label`; null if not given. Control characters, line and paragraph separators and every format character (Unicode category Cf) are refused; the supplementary-plane ranges are written as literal code points. |
| `status` | string | yes | one of `complete`, `partial` |  |
| `wordpress` | object | yes |  |  |
| `plugins` | array of object | yes, nullable | at most 5000 items |  |
| `themes` | array of object | yes, nullable | at most 5000 items |  |
| `composer` | array of object | yes, nullable | at most 5000 items |  |
| `advisories` | object | yes, nullable |  |  |
| `findings` | array of object | yes, nullable | at most 20000 items |  |
| `checks` | array of object | yes | exactly 5 items; `id` in this order: `core`, `plugins`, `themes`, `composer`, `advisories` | Exactly five checks, always in this order: core, plugins, themes, composer, advisories. |

When `schema_version` is `1.1`, every finding has accepted and expired\_acceptance; otherwise no finding has them.

Fields of `wordpress`. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `wordpress.layout` | string | yes | one of `standard`, `bedrock`, `custom` |  |
| `wordpress.version` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` | Parsed core version; null when unknown. |

Fields of `plugins[]`. One plugin entry point. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `plugins[].slug` | string | yes | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*$` | Identifier grammar: \[A-Za-z0-9.\_-\], 1 to 200 bytes, not starting with '.' or '-'. |
| `plugins[].entry_id` | string | yes | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)?$` | Path relative to the plugins or mu-plugins directory. |
| `plugins[].kind` | string | yes | one of `standard`, `must_use` |  |
| `plugins[].version` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` |  |
| `plugins[].requires_php` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` |  |
| `plugins[].requires_wordpress` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` |  |
| `plugins[].origin_hint` | string | yes | one of `unknown`, `custom_update_source` |  |
| `plugins[].active` | null | yes, nullable |  | Always null in schema 1.0 and 1.1: activation is not determined. |

Fields of `themes[]`. One theme directory with a style.css header. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `themes[].slug` | string | yes | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)?$` | Theme directory name, or \<group\>/\<theme\> for nested themes. |
| `themes[].version` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` |  |
| `themes[].parent` | string | yes, nullable | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)?$` | Template header: identifier or \<group\>/\<theme\>. |
| `themes[].requires_php` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` |  |
| `themes[].requires_wordpress` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` |  |
| `themes[].active` | null | yes, nullable |  | Always null in schema 1.0 and 1.1. |

Fields of `composer[]`. One package from composer.lock. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `composer[].name` | string | yes | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*/[A-Za-z0-9_][A-Za-z0-9._-]*$` |  |
| `composer[].version` | string | yes | 1 to 64 characters; pattern `^([A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*\|dev-[A-Za-z0-9._~+-][A-Za-z0-9._~+/-]*)$` | The version grammar, or a branch version dev-\<branch\> whose branch may lack a digit and may contain '/' (dev-main, dev-feature/login). |
| `composer[].group` | string | yes | one of `runtime`, `development` |  |

Fields of `advisories`. The advisory dataset the scan was matched against. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `advisories.source` | string | yes | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*$` | Identifier grammar: \[A-Za-z0-9.\_-\], 1 to 200 bytes, not starting with '.' or '-'. |
| `advisories.feed_updated_at` | string | yes, nullable | 1 to 40 characters; format `date-time`; pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$` | RFC 3339 timestamp in UTC with a literal Z. |
| `advisories.fetched_at` | string | yes | 1 to 40 characters; format `date-time`; pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$` | RFC 3339 timestamp in UTC with a literal Z. |
| `advisories.stale` | boolean | yes |  | True when fetched\_at or feed\_updated\_at was older than the allowed age at scan time. Kept even when the advisories check is partial for another reason. |
| `advisories.records` | integer | yes | 0 to 500000 |  |
| `advisories.attribution` | string | yes | at most 8192 characters | Attribution text required by the source. Free text: display only after escaping. |
| `advisories.undetermined` | array of object | yes | at most 5001 items | Components whose version could not be compared; \[\] if none. |

Fields of `advisories.undetermined[]`. A component in the inventory. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `advisories.undetermined[].component_type` | string | yes | one of `core`, `plugin`, `theme` |  |
| `advisories.undetermined[].slug` | string | yes | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)?$` | "wordpress" for core; theme slugs may contain one '/'. |
| `advisories.undetermined[].entry_id` | string | yes, nullable | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)?$` | Plugins only; null otherwise. |

Fields of `findings[]`. One possible known vulnerability. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `findings[].component_type` | string | yes | one of `core`, `plugin`, `theme` |  |
| `findings[].slug` | string | yes | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)?$` | One identifier, or two joined by a single '/'. Used for theme slugs, theme parents and plugin entry IDs. |
| `findings[].entry_id` | string | yes, nullable | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)?$` |  |
| `findings[].installed_version` | string | yes | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` | Version grammar: 1 to 64 bytes of \[A-Za-z0-9.+\_\~-\] containing at least one digit. |
| `findings[].advisory_id` | string | yes | 1 to 200 characters; pattern `^[!-~]+$` |  |
| `findings[].title` | string | yes | at most 300 characters | Free text from the advisory dataset: display only after escaping. |
| `findings[].cve` | string | yes, nullable | 1 to 32 characters; pattern `^CVE-[0-9]{4}-[0-9]{4,}$` |  |
| `findings[].severity` | string | yes | one of `unknown`, `low`, `medium`, `high`, `critical` |  |
| `findings[].cvss` | number | yes, nullable | 0 to 10 |  |
| `findings[].fixed_version` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` |  |
| `findings[].fixed_version_branch_dependent` | boolean | yes |  |  |
| `findings[].source` | string | yes | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*$` | Identifier grammar: \[A-Za-z0-9.\_-\], 1 to 200 bytes, not starting with '.' or '-'. |
| `findings[].reference` | string | yes | at most 2048 characters; a long pattern, see the schema file | Empty, or an https URL. |
| `findings[].confidence` | string | yes | one of `slug_and_version`, `low` |  |
| `findings[].accepted` | object | no, nullable |  | Format 1.1 only. The entry of the accepted vulnerabilities file that accepts this finding; null when none does. |
| `findings[].expired_acceptance` | object | no, nullable |  | Format 1.1 only. The entry for this finding when its last day was before the day of the scan; otherwise null. The finding counts again. |

Fields of `findings[].accepted`. An entry of the accepted vulnerabilities file. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `findings[].accepted.reason` | string | yes | 1 to 500 characters; a long pattern, see the schema file | Why the finding is accepted. Free text on one line: display only after escaping. |
| `findings[].accepted.expires` | string | yes | exactly 10 characters; format `date`; pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}$` | The last day the entry counts, in UTC. |

Fields of `findings[].expired_acceptance`. An entry of the accepted vulnerabilities file. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `findings[].expired_acceptance.reason` | string | yes | 1 to 500 characters; a long pattern, see the schema file | Why the finding is accepted. Free text on one line: display only after escaping. |
| `findings[].expired_acceptance.expires` | string | yes | exactly 10 characters; format `date`; pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}$` | The last day the entry counts, in UTC. |

Fields of `checks[]`. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `checks[].id` | string | yes | one of `core`, `plugins`, `themes`, `composer`, `advisories` |  |
| `checks[].status` | string | yes | one of `ok`, `partial`, `skipped`, `failed`, `stale` |  |
| `checks[].reason` | string | yes, nullable | one of `not_enabled`, `no_dataset`, `stale_dataset`, `not_found`, `unreadable`, `symlink_skipped`, `unsafe_entry`, `special_file`, `limit_reached`, `malformed`, `unknown_version`, `undetermined`, `deadline_exceeded`, `multiple` |  |
| `checks[].skipped` | array of object | yes | at most 4 items | Directory entries (or files) this check refused to inspect, counted by reason; \[\] when none. Names are never exported. Refused entries are not listed anywhere and were not checked for vulnerabilities. |

Fields of `checks[].skipped[]`. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `checks[].skipped[].reason` | string | yes | one of `special_file`, `symlink_skipped`, `unreadable`, `unsafe_entry` |  |
| `checks[].skipped[].count` | integer | yes | at least 1 |  |

<!-- END GENERATED -->

Not visible in the tables:

- In `scan-all` inventories, `label` is the label from the sites file or one
  [made from the directory's path](cli/scan-all.md#labels-and-file-names); it is
  never `null`.
- `checks[].reason` is `null` exactly when the status is `ok`
  ([reason codes](output.md#partial-results-and-reason-codes)).
- `checks[].skipped` has each reason at most once, sorted by reason.
- `findings[].fixed_version` is not used for matching
  ([how it is chosen](matching.md#which-fix-is-shown)).
- `findings[].source` is the same as `advisories.source`.
- `advisories.stale` is also `true` when a dataset date is more than 24 hours
  after the scan. It does not depend on the status of the check.
- An `entry_id` is `dir/file.php` or `file.php`, relative to `plugins/` or
  `mu-plugins/`; it is `null` in findings for core and themes.

The patterns have names that other pages and error messages use:

| Name | Pattern | Length |
| --- | --- | --- |
| identifier | `^[A-Za-z0-9_][A-Za-z0-9._-]*$` | 1 to 200 |
| path | identifier, optionally `/` and a second identifier | 1 to 200 |
| version | `[A-Za-z0-9.+_~-]` with at least one digit | 1 to 64 |
| timestamp | `YYYY-MM-DDThh:mm:ss[.fraction]Z` | at most 40 |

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
unknown_version` (`malformed` for a theme's `parent`). Neither tells
you the plugin is safe: a component with advisories and an unknown version
is listed in `advisories.undetermined`.

A `partial` or `failed` check means its list may be incomplete. The entries
that are there are still correct observations.

## Accepted findings

Only in version 1.1, from scans with
[`--accepted`](../guides/accept-findings.md). Each finding has both fields:

| `accepted` | `expired_acceptance` | The finding |
| --- | --- | --- |
| `null` | `null` | is open |
| `{"reason": "...", "expires": "2027-06-30"}` | `null` | is accepted; not counted for `--fail-on` |
| `null` | `{"reason": "...", "expires": "2026-01-31"}` | is open again: the acceptance had run out on the day of the scan |

They are never both set. `expires` is the last day the acceptance counts, compared
with the UTC day of `collected_at`; `validate` and `fleet` refuse an inventory in
which the two disagree, or in which `expires` is more than 12 months after the
scan. A file
that was current when the site was scanned can have run out since, so compare
`expires` with today before you act on an old inventory. The fleet views do.

`reason` is text from your accepted file: one line of at most 500 characters,
not blank, without control or invisible characters. Escape it like any other text before you
put it into HTML or Markdown.

Open findings, in either version:

```sh
jq '[.findings[]? | select(.accepted == null)] | length' testdata/inventories/acme-shop.json
```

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

As of FleetRune 0.1 (this policy may still change before FleetRune 1.0):

- **`schema_version` changes only when the format changes**, not with every
  FleetRune release. `scanner_version` tells you which build wrote it.
- **Minor version (1.0 to 1.1)**: additions only. New fields, new
  `checks[].reason` values. No field removed, renamed, retyped or given a
  different meaning; `null` stays allowed where it was.
- **Major version (2.0)**: anything else, including new values for `status`,
  `checks[].status`, `checks[].id`, `severity` or `kind`, tighter
  constraints, or a changed sort order.
- **Before 0.1.0**, schema 1.0 was not frozen: pre-release
  builds added the required fields `advisories.stale`, `checks[].skipped`
  and `findings[].fixed_version_branch_dependent` without changing the version, so inventories from
  earlier pre-release builds fail `validate`; re-scan. From 0.1.0
  on, these rules apply.
- **A scan writes the oldest version that can hold its result**, so 1.0 without
  `--accepted`. Nothing changes for your readers until you use the flag.
- **Readers in FleetRune** (`validate`, `fleet`) are strict: 0.1 accepts
  exactly `"1.0"`, later versions also `"1.1"`, and both reject unknown fields. A newer inventory will be
  refused by an older FleetRune with "unsupported schema version" or
  "unknown field", never misread. Upgrade FleetRune to read newer files.
- **Your readers** should ignore unknown fields and unknown reason codes,
  reject a different major version, and treat any `null` as "not known".
- A change to the Go types in `internal/model` is a schema change by
  definition and needs a version decision in the same pull request
  ([CONTRIBUTING.md](../../CONTRIBUTING.md)).

## Complete example

`fleetrune scan testdata/sites/bedrock --include-composer --label="Acme Ltd"
--advisories=testdata/advisories/sample-advisories.json --format=json`,
exit code 0. Only the attribution string is shortened:

```json
{
  "schema_version": "1.0",
  "scanner_version": "0.1.1",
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
