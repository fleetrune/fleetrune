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

A scan writes **1.0** by default or **1.1** with `--accepted`, `--exploited`
or a Composer dataset. It writes **1.2** with `--releases`, `--core-checksums`
or `--no-composer-dev`, when `--include-composer=if-present` finds no lockfile,
when it names an unreadable directory, when it has advisories to check by hand,
or instead of 1.1 when `update_advice` says more than `update_to`.
A client ID from `--client` needs **1.3**. A scan writes **[1.4](#what-14-adds)**
with several WordPress datasets, saved coverage, a WP-CLI list,
a component scan or a Composer branch checked by hand.
A [rematch](cli/rematch.md) writes at least 1.2.

1.1 has all fields of 1.0
with the same meaning, and adds four at the top and eleven in each finding
([below](#what-11-adds)). They are always there in 1.1 and never in 1.0.
1.2 has all fields of 1.1, a core
comparison, a sixth check, `composer_development_left_out` at the top and one more field in each
finding ([below](#what-12-adds)). [1.3](#what-13-adds) keeps the fields of 1.2 and adds a
client ID and known activation states. [1.4](#what-14-adds) adds optional
fields. `schemas/inventory-v1.json` covers all five versions.
[schemas/inventory-v1.0.json](../../schemas/inventory-v1.0.json) is the 1.0 schema as FleetRune
0.1 published it. [schemas/inventory-v1.1.json](../../schemas/inventory-v1.1.json)
is the schema shipped with 0.3.1.
[schemas/inventory-v1.2.json](../../schemas/inventory-v1.2.json) is the
schema shipped with 0.4.0. [schemas/inventory-v1.3.json](../../schemas/inventory-v1.3.json)
is the schema shipped with 0.5.0.
[Upgrade readers first](../start/upgrade.md#from-05-to-06).

A custom [WordPress dataset](advisory-dataset.md) can also give a finding
extra CVE numbers (`other_cves`) or mark it as `malicious`. Either needs
at least 1.1.

Two consequences for anything that reads the JSON:

- **With the Wordfence dataset alone, `scan --advisories=FILE` can write 1.0.** In 1.0 the findings have
  `fixed_version`, but not the version to update to. Add `--exploited` (or `--accepted`, or a
  Composer dataset) to get at least 1.1 with `update_to`. Versions from 1.2 have `update_advice`.
- **The version can change from night to night with the same options.** Whether a scan writes 1.1
  or 1.2 can depend on that night's data. Read `schema_version` on every file.

The examples use a long age limit for the fixed sample dates only.

```console
$ fleetrune scan testdata/sites/bedrock --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d --format=json 2>/dev/null | jq -c '[.schema_version, (.findings[0] | has("update_to"))]'
["1.0",false]
$ fleetrune scan testdata/sites/bedrock --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d --exploited=testdata/advisories/sample-exploited.json --format=json 2>/dev/null | jq -c '[.schema_version, .findings[0].update_to]'
["1.1","6.7.2"]
$ fleetrune scan testdata/sites/standard --advisories=testdata/advisories/sample-update-advice.json --max-advisory-age=3650d --exploited=testdata/advisories/sample-exploited.json --format=json 2>/dev/null | jq -c '.schema_version'
"1.2"
```

The inventories on this page were checked against the schema with Python's
`jsonschema` (Draft 2020-12 validator) as well as with `fleetrune validate`.

## Rules that hold for every inventory

Version fields keep the spelling read from the site or the dataset.
Derive a [comparison key](matching.md#version-comparison) when grouping or
ordering versions. The key is never written to an inventory.

- One JSON object, UTF-8, at most 8 MiB. Every field of the version is always
  present apart from the optional fields in [1.2](#what-12-adds),
  [1.3](#what-13-adds) and [1.4](#what-14-adds). Absent data is `null`.
- No additional properties anywhere. `fleetrune validate` rejects unknown
  fields.
- `status` is `partial` if and only if at least one check is `partial` or
  `failed`; otherwise `complete`. `stale` and `skipped` checks do not make
  an inventory partial.
- `checks` starts with `core`, `plugins`, `themes`, `composer`, `advisories`,
  in that order. From 1.2 there is a sixth check, `core_checksums`.
- `findings` is `null` when the scan had no dataset, else a list. `advisories` is
  `null` when it had none for core, plugins and themes, and in 1.1 `composer_advisories` is
  `null` when it had none for Composer packages. So in 1.0 `findings` and `advisories` are both
  `null` or both not.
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

One WordPress site inventory emitted by fleetrune scan or rematch. A null array means not available or not checked; an empty array means checked and none found. Unknown is never safe, absent or inactive. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `schema_version` | string | yes | one of `1.0`, `1.1`, `1.2`, `1.3`, `1.4` | A scan writes 1.0 by default or 1.1 with `--accepted`, `--exploited` or a Composer dataset. It writes 1.2 with `--releases`, `--core-checksums` or `--no-composer-dev`, when a check names an unreadable directory, when `--include-composer`=if-present finds no lockfile, when there are advisory records to check by hand, or instead of 1.1 when update\_advice says more than update\_to. A client ID from `--client` needs 1.3. A scan writes 1.4 with several WordPress datasets, `--wp-cli`, saved `--plugin-coverage`, `--component` or a Composer branch checked by hand. A rematch keeps the component scope, client ID, activation states and list details. It recalculates saved coverage, drops branch reviews and writes at least 1.2. |
| `scanner_version` | string | yes | 1 to 64 characters; pattern `^[A-Za-z0-9][A-Za-z0-9.+_~-]*$` | FleetRune build that collected the components. A rematch keeps it, even for an older scan. |
| `collected_at` | string | yes | 1 to 40 characters; format `date-time`; pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$` | RFC 3339 timestamp in UTC with a literal Z. |
| `matched_at` | string | no | 1 to 40 characters; format `date-time`; pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$` | Since 1.2, rematch only. When the saved list was compared with the data. Use this time for data age and acceptance expiry. |
| `matched_by` | string | no | 1 to 64 characters; pattern `^[A-Za-z0-9][A-Za-z0-9.+_~-]*$` | Since 1.2, rematch only. FleetRune build that made the latest comparison and wrote the inventory. |
| `rematched` | boolean | no | always `true` | Since 1.2, rematch only. The site was last read at collected\_at. |
| `collection_stale` | boolean | no | always `true` | Present and true only when the collection was older than `--max-collection-age` at matched\_at. Coverage is partial. |
| `client` | string | no | 1 to 100 characters; excluded pattern, see the schema file; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*$` | Since 1.3. Client ID from `--client`. Absent when not given. |
| `plugin_coverage` | object | no |  |  |
| `wp_cli` | object | no |  |  |
| `label` | string | yes, nullable | 1 to 100 characters; a long pattern, see the schema file | Opaque label from `--label`; null if not given. Control characters, line and paragraph separators and every format character (Unicode category Cf) are refused; the supplementary-plane ranges are written as literal code points. |
| `status` | string | yes | one of `complete`, `partial` |  |
| `release_data` | object | no |  |  |
| `wordpress` | object | yes |  |  |
| `plugins` | array of object | yes, nullable | at most 5000 items |  |
| `themes` | array of object | yes, nullable | at most 5000 items |  |
| `composer` | array of object | yes, nullable | at most 5000 items |  |
| `composer_development_left_out` | boolean | no |  | Since 1.2. true when `--no-composer-dev` left the development packages of composer.lock out of composer and out of the check for vulnerabilities, whether or not there were any. Then no package in composer, no finding and nothing in composer\_advisories.undetermined has the group development. |
| `missing_software` | integer | no, nullable | 0 to 5000 | Format 1.1 only. How many plugins and themes composer.lock names for the live site (packages wpackagist-plugin/... and wpackagist-theme/... in the runtime group) that are not in plugins or themes. They were not compared with the advisories for plugins and themes. null when plugins, themes or composer.lock was not read. The number can be there when composer is null: the list was then left out of this copy. |
| `advisories` | object | yes, nullable |  | The first dataset that core, plugins and themes were matched against; null when none was given. |
| `additional_advisories` | array of object | no | 1 to 7 items | Since 1.4. Further WordPress datasets in argument order. Each WordPress source must be distinct. |
| `composer_advisories` | object | no, nullable |  | Format 1.1 only. The dataset that Composer packages were matched against; null when none was given, which means that the packages were not checked. |
| `known_exploited` | object | no, nullable |  | Format 1.1 only. The list of vulnerabilities known to be exploited that findings were compared with, by CVE number; null when the scan was given none: nothing is known about it. |
| `accepted_file` | boolean | no |  | Format 1.1 only. true when the scan was given an accepted file, whether or not an entry matched. |
| `findings` | array of object | yes, nullable | at most 20000 items |  |
| `mismatched_checksum_version` | string | no, nullable | at most 64 characters; pattern `^[0-9]+(\.[0-9]+)+$` | Since 1.2. Release named by a single file for another version. Otherwise null. |
| `core_checksums` | object | no, nullable |  | Since 1.2. Comparison with the supplied checksums, null when no comparison ran. |
| `checks` | array of object | yes | 5 to 6 items; `id` in this order: `core`, `plugins`, `themes`, `composer`, `advisories`, `core_checksums` | Five checks in 1.0 and 1.1. Format 1.2 adds core\_checksums last. |

Additional WordPress datasets require advisories and format 1.4. Without them also\_reported can hold only Composer reports.

Only format 1.4 allows plugin\_coverage and wp\_cli.

Plugin coverage requires WordPress advisory data. Only with release\_data does it include not\_listed.

Only format 1.4 records a component repository or a Composer branch checked by hand.

A rematch drops the checked\_by\_hand mark.

A component scan has one plugin or theme, a custom layout, no core version and no release data.

A guess from the folder name makes the plugin or theme check partial.

Format 1.3 or later allows a client ID or a known plugin or theme state. Earlier formats require null for active.

Format 1.2 or later can name an unreadable directory. The prefix is wp-content/ for standard, web/app/ for Bedrock and empty for a custom layout.

Format 1.2 or later can report an absent optional composer.lock.

Format 1.2 or later requires a writer no older than the 0.3.1 line. This allows source builds after 0.3.1. The 0.3.1 release itself supports only 1.0 and 1.1. On a scan, validate also checks that neither dataset was fetched more than 24 hours after collected\_at.

Only a rematch has matched\_at, matched\_by and rematched. It writes 1.2 or later. A stale collection makes the result partial.

A stale collection requires partial coverage and a partial or failed advisory check. Only then can the reason be stale\_collection.

Release data and comparisons appear together, starting in 1.2. A rematch keeps them as collected, so the collector cannot predate the 0.3.1 line either.

In format 1.1 and later the fields of format 1.1 are there. In 1.0 none of them is, and no finding is about a Composer package.

In format 1.2 and later each finding has update\_advice and the inventory has composer\_development\_left\_out, mismatched\_checksum\_version, core\_checksums and six checks. In 1.0 and 1.1 these fields are absent and there are five checks.

Fields of `plugin_coverage`. Since 1.4. Installed slugs without a record in the WordPress dataset, sorted and distinct. With `--releases`, not\_listed gives the subset missing from the public directories too. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `plugin_coverage.plugins` | array of string | yes, nullable | at most 5000 items; unique items; each item: 1 to 200 characters, pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*$` |  |
| `plugin_coverage.themes` | array of string | yes, nullable | at most 5000 items; unique items; each item: 1 to 200 characters, pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)?$` |  |
| `plugin_coverage.not_listed` | object | no |  |  |

Fields of `plugin_coverage.not_listed`. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `plugin_coverage.not_listed.plugins` | array of string | yes, nullable | at most 5000 items; unique items; each item: 1 to 200 characters, pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*$` |  |
| `plugin_coverage.not_listed.themes` | array of string | yes, nullable | at most 5000 items; unique items; each item: 1 to 200 characters, pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)?$` |  |

Fields of `wp_cli`. Since 1.4. Saved activation list. exported\_at is the file modification time. stale compares it with collected\_at. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `wp_cli.file` | string | yes | at most 200 characters; excluded pattern, see the schema file; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*$` |  |
| `wp_cli.exported_at` | string | yes | 1 to 40 characters; format `date-time`; pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$` | RFC 3339 timestamp in UTC with a literal Z. |
| `wp_cli.unmatched` | integer | yes | 0 to 5000 |  |
| `wp_cli.warning` | string | yes, nullable | one of `unmatched`, `drop_php` |  |
| `wp_cli.stale` | boolean | yes |  |  |

When `wp_cli.unmatched` is `0`, warning is null; otherwise warning gives the reason code.

Fields of `release_data`. Snapshot used with `--releases`. Age is in seconds at scan time. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `release_data.generated_at` | string | yes | format `date-time`; a long pattern, see the schema file | Time of generation in UTC, from 2003-01-01 through 24 hours after the scan. |
| `release_data.age` | integer | yes | at least -86400 |  |
| `release_data.stale` | boolean | yes |  |  |
| `release_data.file` | string | yes | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*$` | Identifier grammar: \[A-Za-z0-9.\_-\], 1 to 200 bytes, not starting with '.' or '-'. |
| `release_data.plugins` | object | yes |  |  |
| `release_data.themes` | object | yes |  |  |

Fields of `release_data.plugins`. Different slugs saved and largest reported total. At least 99% of each directory must be present. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `release_data.plugins.records` | integer | yes | 1 to 150000 | Different slugs saved. |
| `release_data.plugins.results` | integer | yes | 1 to 150000 | Largest total reported during the fetch. |

Fields of `release_data.themes`. Different slugs saved and largest reported total. At least 99% of each directory must be present. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `release_data.themes.records` | integer | yes | 1 to 150000 | Different slugs saved. |
| `release_data.themes.results` | integer | yes | 1 to 150000 | Largest total reported during the fetch. |

Fields of `wordpress`. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `wordpress.component` | boolean | no | always `true` | Since 1.4. One plugin or theme repository. |
| `wordpress.slug_source` | string | no | one of `flag`, `header`, `folder` | Since 1.4. How the component slug was chosen. |
| `wordpress.release` | object | no |  |  |
| `wordpress.layout` | string | yes | one of `standard`, `bedrock`, `custom` |  |
| `wordpress.version` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` | Parsed core version; null when unknown. |

Fields of `wordpress.release`. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `wordpress.release.latest` | string | yes | at most 64 characters; pattern `^[0-9]+[.][0-9]+([.][0-9]+)?$` | Newest release across all branches. |
| `wordpress.release.branch_latest` | string | no | at most 64 characters; pattern `^[0-9]+[.][0-9]+([.][0-9]+)?$` | Newest release on the installed major.minor branch, when listed. |
| `wordpress.release.state` | string | yes | one of `update_available`, `up_to_date`, `newer_than_listed`, `version_unknown`, `not_comparable` |  |
| `wordpress.release.requires_wp` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` | Version grammar: 1 to 64 bytes of \[A-Za-z0-9.+\_\~-\] containing at least one digit. |
| `wordpress.release.requires_php` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` | Version grammar: 1 to 64 bytes of \[A-Za-z0-9.+\_\~-\] containing at least one digit. |

Fields of `plugins[]`. One plugin entry point. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `plugins[].release` | object | no |  |  |
| `plugins[].slug` | string | yes | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*$` | Identifier grammar: \[A-Za-z0-9.\_-\], 1 to 200 bytes, not starting with '.' or '-'. |
| `plugins[].entry_id` | string | yes | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)?$` | Path relative to the plugins or mu-plugins directory. |
| `plugins[].kind` | string | yes | one of `standard`, `must_use` |  |
| `plugins[].version` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` |  |
| `plugins[].requires_php` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` |  |
| `plugins[].requires_wordpress` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` |  |
| `plugins[].origin_hint` | string | yes | one of `unknown`, `custom_update_source` |  |
| `plugins[].active` | boolean | yes, nullable |  | Format 1.3 or later can give the state from `--wp-cli`. Must-use plugins are then active. Otherwise null. |

When `plugins[].kind` is `must_use`, active is true or null.

Fields of `plugins[].release`. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `plugins[].release.latest` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` | Version grammar: 1 to 64 bytes of \[A-Za-z0-9.+\_\~-\] containing at least one digit. |
| `plugins[].release.state` | string | yes | one of `update_available`, `up_to_date`, `newer_than_listed`, `not_listed`, `not_checked_source`, `version_unknown`, `not_comparable` |  |
| `plugins[].release.note` | string | no | always `main file unknown: several plugin entries in this folder` | Only for plugin folders with several entries and no unique main file. |
| `plugins[].release.reason` | string | no | one of `identity uncertain: single-file plugin`, `identity uncertain: extra plugin entry`, `identity uncertain: nested theme`, `identity uncertain: child theme`, `custom update source`, `must-use plugin`, `Composer package` | Only for not\_checked\_source. |
| `plugins[].release.requires_wp` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` | Version grammar: 1 to 64 bytes of \[A-Za-z0-9.+\_\~-\] containing at least one digit. |
| `plugins[].release.requires_php` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` | Version grammar: 1 to 64 bytes of \[A-Za-z0-9.+\_\~-\] containing at least one digit. |

A reason is required exactly when the state is not\_checked\_source.

Unlisted and excluded components have no latest version or requirements. A comparison needs a listed version.

Fields of `themes[]`. One theme directory with a style.css header. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `themes[].release` | object | no |  |  |
| `themes[].slug` | string | yes | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)?$` | Theme directory name, or \<group\>/\<theme\> for nested themes. |
| `themes[].version` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` |  |
| `themes[].parent` | string | yes, nullable | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)?$` | Template header: identifier or \<group\>/\<theme\>. |
| `themes[].requires_php` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` |  |
| `themes[].requires_wordpress` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` |  |
| `themes[].active` | boolean | yes, nullable |  | Format 1.3 or later can give the state from `--wp-cli`. Otherwise null. |

Fields of `themes[].release`. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `themes[].release.latest` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` | Version grammar: 1 to 64 bytes of \[A-Za-z0-9.+\_\~-\] containing at least one digit. |
| `themes[].release.state` | string | yes | one of `update_available`, `up_to_date`, `newer_than_listed`, `not_listed`, `not_checked_source`, `version_unknown`, `not_comparable` |  |
| `themes[].release.note` | string | no | always `main file unknown: several plugin entries in this folder` | Only for plugin folders with several entries and no unique main file. |
| `themes[].release.reason` | string | no | one of `identity uncertain: single-file plugin`, `identity uncertain: extra plugin entry`, `identity uncertain: nested theme`, `identity uncertain: child theme`, `custom update source`, `must-use plugin`, `Composer package` | Only for not\_checked\_source. |
| `themes[].release.requires_wp` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` | Version grammar: 1 to 64 bytes of \[A-Za-z0-9.+\_\~-\] containing at least one digit. |
| `themes[].release.requires_php` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` | Version grammar: 1 to 64 bytes of \[A-Za-z0-9.+\_\~-\] containing at least one digit. |

A reason is required exactly when the state is not\_checked\_source.

Unlisted and excluded components have no latest version or requirements. A comparison needs a listed version.

Fields of `composer[]`. One package from composer.lock. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `composer[].release` | object | no |  |  |
| `composer[].name` | string | yes | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*/[A-Za-z0-9_][A-Za-z0-9._-]*$` |  |
| `composer[].version` | string | yes | 1 to 64 characters; pattern `^([A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*\|dev-[A-Za-z0-9._~+-][A-Za-z0-9._~+/-]*)$` | The version grammar, or a branch version dev-\<branch\> whose branch may lack a digit and may contain '/' (dev-main, dev-feature/login). |
| `composer[].group` | string | yes | one of `runtime`, `development` |  |

Fields of `composer[].release`. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `composer[].release.latest` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` | Version grammar: 1 to 64 bytes of \[A-Za-z0-9.+\_\~-\] containing at least one digit. |
| `composer[].release.state` | string | yes | one of `update_available`, `up_to_date`, `newer_than_listed`, `not_listed`, `not_checked_source`, `version_unknown`, `not_comparable` |  |
| `composer[].release.note` | string | no | always `main file unknown: several plugin entries in this folder` | Only for plugin folders with several entries and no unique main file. |
| `composer[].release.reason` | string | no | one of `identity uncertain: single-file plugin`, `identity uncertain: extra plugin entry`, `identity uncertain: nested theme`, `identity uncertain: child theme`, `custom update source`, `must-use plugin`, `Composer package` | Only for not\_checked\_source. |
| `composer[].release.requires_wp` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` | Version grammar: 1 to 64 bytes of \[A-Za-z0-9.+\_\~-\] containing at least one digit. |
| `composer[].release.requires_php` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` | Version grammar: 1 to 64 bytes of \[A-Za-z0-9.+\_\~-\] containing at least one digit. |

A reason is required exactly when the state is not\_checked\_source.

Unlisted and excluded components have no latest version or requirements. A comparison needs a listed version.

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
| `advisories.undetermined[].component_type` | string | yes | one of `core`, `plugin`, `theme`, `composer` |  |
| `advisories.undetermined[].slug` | string | yes | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)?$` | "wordpress" for core; theme slugs may contain one '/'. |
| `advisories.undetermined[].entry_id` | string | yes, nullable | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)?$` | Plugins only; null otherwise. |
| `advisories.undetermined[].details` | array of object | no | 1 to 20000 items | Since 1.2. Records to check by hand, in dataset order. |

Fields of `advisories.undetermined[].details[]`. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `advisories.undetermined[].details[].advisory_id` | string | yes | 1 to 200 characters; pattern `^[!-~]+$` |  |
| `advisories.undetermined[].details[].severity` | string | yes | one of `unknown`, `low`, `medium`, `high`, `critical` |  |
| `advisories.undetermined[].details[].affected` | array of object | yes | at most 1024 items |  |
| `advisories.undetermined[].details[].affected_versions` | array of string | yes | at most 2048 items; each item: 1 to 64 characters, pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` |  |
| `advisories.undetermined[].details[].incomplete` | boolean | yes |  |  |
| `advisories.undetermined[].details[].fixed_versions` | array of string | yes | at most 1024 items; each item: 1 to 64 characters, pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` |  |

When both lists of affected versions are empty, incomplete must be true.

Fields of `advisories.undetermined[].details[].affected[]`. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `advisories.undetermined[].details[].affected[].from` | string | yes | at most 64 characters; pattern `^([A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*)?$` | Empty for an open bound. |
| `advisories.undetermined[].details[].affected[].from_inclusive` | boolean | yes |  |  |
| `advisories.undetermined[].details[].affected[].to` | string | yes | at most 64 characters; pattern `^([A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*)?$` | Empty for an open bound. |
| `advisories.undetermined[].details[].affected[].to_inclusive` | boolean | yes |  |  |

Fields of `additional_advisories[]`. The advisory dataset the scan was matched against. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `additional_advisories[].source` | string | yes | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*$` | Identifier grammar: \[A-Za-z0-9.\_-\], 1 to 200 bytes, not starting with '.' or '-'. |
| `additional_advisories[].feed_updated_at` | string | yes, nullable | 1 to 40 characters; format `date-time`; pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$` | RFC 3339 timestamp in UTC with a literal Z. |
| `additional_advisories[].fetched_at` | string | yes | 1 to 40 characters; format `date-time`; pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$` | RFC 3339 timestamp in UTC with a literal Z. |
| `additional_advisories[].stale` | boolean | yes |  | True when fetched\_at or feed\_updated\_at was older than the allowed age at scan time. Kept even when the advisories check is partial for another reason. |
| `additional_advisories[].records` | integer | yes | 0 to 500000 |  |
| `additional_advisories[].attribution` | string | yes | at most 8192 characters | Attribution text required by the source. Free text: display only after escaping. |
| `additional_advisories[].undetermined` | array of object | yes | at most 5001 items | Components whose version could not be compared; \[\] if none. |

Fields of `additional_advisories[].undetermined[]`. A component in the inventory. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `additional_advisories[].undetermined[].component_type` | string | yes | one of `core`, `plugin`, `theme`, `composer` |  |
| `additional_advisories[].undetermined[].slug` | string | yes | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)?$` | "wordpress" for core; theme slugs may contain one '/'. |
| `additional_advisories[].undetermined[].entry_id` | string | yes, nullable | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)?$` | Plugins only; null otherwise. |
| `additional_advisories[].undetermined[].details` | array of object | no | 1 to 20000 items | Since 1.2. Records to check by hand, in dataset order. |

Fields of `additional_advisories[].undetermined[].details[]`. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `additional_advisories[].undetermined[].details[].advisory_id` | string | yes | 1 to 200 characters; pattern `^[!-~]+$` |  |
| `additional_advisories[].undetermined[].details[].severity` | string | yes | one of `unknown`, `low`, `medium`, `high`, `critical` |  |
| `additional_advisories[].undetermined[].details[].affected` | array of object | yes | at most 1024 items |  |
| `additional_advisories[].undetermined[].details[].affected_versions` | array of string | yes | at most 2048 items; each item: 1 to 64 characters, pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` |  |
| `additional_advisories[].undetermined[].details[].incomplete` | boolean | yes |  |  |
| `additional_advisories[].undetermined[].details[].fixed_versions` | array of string | yes | at most 1024 items; each item: 1 to 64 characters, pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` |  |

When both lists of affected versions are empty, incomplete must be true.

Fields of `additional_advisories[].undetermined[].details[].affected[]`. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `additional_advisories[].undetermined[].details[].affected[].from` | string | yes | at most 64 characters; pattern `^([A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*)?$` | Empty for an open bound. |
| `additional_advisories[].undetermined[].details[].affected[].from_inclusive` | boolean | yes |  |  |
| `additional_advisories[].undetermined[].details[].affected[].to` | string | yes | at most 64 characters; pattern `^([A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*)?$` | Empty for an open bound. |
| `additional_advisories[].undetermined[].details[].affected[].to_inclusive` | boolean | yes |  |  |

Fields of `composer_advisories`. The dataset that the Composer packages were matched against. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `composer_advisories.source` | string | yes | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*$` | Identifier grammar: \[A-Za-z0-9.\_-\], 1 to 200 bytes, not starting with '.' or '-'. |
| `composer_advisories.feed_updated_at` | string | yes, nullable | 1 to 40 characters; format `date-time`; pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$` | RFC 3339 timestamp in UTC with a literal Z. |
| `composer_advisories.fetched_at` | string | yes | 1 to 40 characters; format `date-time`; pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$` | RFC 3339 timestamp in UTC with a literal Z. |
| `composer_advisories.stale` | boolean | yes |  | True when fetched\_at or feed\_updated\_at was older than the allowed age at scan time. Kept even when the advisories check is partial for another reason. |
| `composer_advisories.records` | integer | yes | 0 to 500000 |  |
| `composer_advisories.attribution` | string | yes | at most 8192 characters | Attribution text required by the source. Free text: display only after escaping. |
| `composer_advisories.undetermined` | array of object | yes | at most 5001 items | Packages that have advisories and could not be compared with all of them; \[\] if none. |

Fields of `composer_advisories.undetermined[]`. A Composer package that could not be compared, in one version. When both groups have it in that version, the runtime one stands for both. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `composer_advisories.undetermined[].until` | string | no | format `date`; pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}$` | Since 1.4. Last day of the branch review in UTC. Code checks that it is on or after the scan day and at most 12 months ahead. |
| `composer_advisories.undetermined[].checked_by_hand` | boolean | no | always `true` | Since 1.4. The operator reviewed this branch for this scan. |
| `composer_advisories.undetermined[].component_type` | string | yes | one of `composer` |  |
| `composer_advisories.undetermined[].slug` | string | yes | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*/[A-Za-z0-9_][A-Za-z0-9._-]*$` |  |
| `composer_advisories.undetermined[].entry_id` | null | yes, nullable |  |  |
| `composer_advisories.undetermined[].installed_version` | string | yes | 1 to 64 characters; pattern `^([A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*\|dev-[A-Za-z0-9._~+-][A-Za-z0-9._~+/-]*)$` | The version grammar, or a branch version such as dev-main. |
| `composer_advisories.undetermined[].composer_group` | string | yes | one of `runtime`, `development` |  |
| `composer_advisories.undetermined[].details` | array of object | no | 1 to 20000 items | Since 1.2. Records to check by hand, in dataset order. |

A package marked as checked by hand needs a branch and complete advisory details.

Only a package marked as checked by hand can have an expiry date.

Fields of `composer_advisories.undetermined[].details[]`. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `composer_advisories.undetermined[].details[].advisory_id` | string | yes | 1 to 200 characters; pattern `^[!-~]+$` |  |
| `composer_advisories.undetermined[].details[].severity` | string | yes | one of `unknown`, `low`, `medium`, `high`, `critical` |  |
| `composer_advisories.undetermined[].details[].affected` | array of object | yes | at most 1024 items |  |
| `composer_advisories.undetermined[].details[].affected_versions` | array of string | yes | at most 2048 items; each item: 1 to 64 characters, pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` |  |
| `composer_advisories.undetermined[].details[].incomplete` | boolean | yes |  |  |
| `composer_advisories.undetermined[].details[].fixed_versions` | array of string | yes | at most 1024 items; each item: 1 to 64 characters, pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` |  |

When both lists of affected versions are empty, incomplete must be true.

Fields of `composer_advisories.undetermined[].details[].affected[]`. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `composer_advisories.undetermined[].details[].affected[].from` | string | yes | at most 64 characters; pattern `^([A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*)?$` | Empty for an open bound. |
| `composer_advisories.undetermined[].details[].affected[].from_inclusive` | boolean | yes |  |  |
| `composer_advisories.undetermined[].details[].affected[].to` | string | yes | at most 64 characters; pattern `^([A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*)?$` | Empty for an open bound. |
| `composer_advisories.undetermined[].details[].affected[].to_inclusive` | boolean | yes |  |  |

Fields of `known_exploited`. A list of vulnerabilities known to be exploited. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `known_exploited.source` | string | yes | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*$` | Identifier grammar: \[A-Za-z0-9.\_-\], 1 to 200 bytes, not starting with '.' or '-'. |
| `known_exploited.released_at` | string | yes | 1 to 40 characters; format `date-time`; pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$` | RFC 3339 timestamp in UTC with a literal Z. |
| `known_exploited.fetched_at` | string | yes | 1 to 40 characters; format `date-time`; pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$` | RFC 3339 timestamp in UTC with a literal Z. |
| `known_exploited.stale` | boolean | yes |  | true when the list was too old at scan time: fetched longer ago than the allowed age, or released more than 30 days ago. |
| `known_exploited.entries` | integer | yes | 1 to 50000 | CVE numbers on the list. |

Fields of `findings[]`. One possible known vulnerability. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `findings[].component_type` | string | yes | one of `core`, `plugin`, `theme`, `composer` |  |
| `findings[].slug` | string | yes | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)?$` | One identifier, or two joined by a single '/'. Used for theme slugs, theme parents and plugin entry IDs. |
| `findings[].entry_id` | string | yes, nullable | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)?$` |  |
| `findings[].installed_version` | string | yes | 1 to 64 characters; pattern `^([A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*\|dev-[A-Za-z0-9._~+-][A-Za-z0-9._~+/-]*)$` | The version grammar; only a Composer package can have a branch version such as dev-main. |
| `findings[].advisory_id` | string | yes | 1 to 200 characters; pattern `^[!-~]+$` |  |
| `findings[].title` | string | yes | at most 300 characters | Free text from the advisory dataset: display only after escaping. |
| `findings[].cve` | string | yes, nullable | 1 to 32 characters; pattern `^CVE-[0-9]{4}-[0-9]{4,}$` |  |
| `findings[].other_cves` | array of string | no | at most 32 items; each item: at most 32 characters, pattern `^CVE-[0-9]{4}-[0-9]{4,}$` | Format 1.1 only. Further CVE numbers of the same vulnerability, ascending; \[\] when there is at most one. |
| `findings[].severity` | string | yes | one of `unknown`, `low`, `medium`, `high`, `critical` |  |
| `findings[].cvss` | number | yes, nullable | 0 to 10 |  |
| `findings[].severity_source` | string | no, nullable | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*$` | Format 1.1 only. The source that severity and cvss are from when that is not source: the other dataset rates the same vulnerability higher. Otherwise null. |
| `findings[].fixed_version` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` |  |
| `findings[].fixed_version_branch_dependent` | boolean | yes |  |  |
| `findings[].update_to` | string | no, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` | Format 1.1 and later. The version to update this component to: the highest fixed\_version of its findings, when no advisory for the component covers that version, also none that does not match the installed one; findings of the site for which nobody has a fix do not count, and stay after the update. null when one covers it or may cover it, and on a finding that no update clears: without a fix, informational or about a malicious package. In format 1.2, update\_advice then says more. |
| `findings[].update_advice` | object | no, nullable |  | Since 1.2. The version to update this component to as the text report of the scan names it, also where update\_to is null; the same on each of its findings that an update clears. null on a finding that no update clears, and when the scan does not know. |
| `findings[].source` | string | yes | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*$` | Identifier grammar: \[A-Za-z0-9.\_-\], 1 to 200 bytes, not starting with '.' or '-'. |
| `findings[].reference` | string | yes | at most 2048 characters; a long pattern, see the schema file | Empty, or an https URL. |
| `findings[].confidence` | string | yes | one of `slug_and_version`, `low` |  |
| `findings[].composer_group` | string | no, nullable | one of `runtime`, `development` | Format 1.1 only. For a Composer package, the group it is locked in; null for anything else. |
| `findings[].malicious` | boolean | no |  | Format 1.1 only. true when the installed package is itself malware: remove it, do not update it. |
| `findings[].installed_as` | object | no, nullable |  | Format 1.1 only. For a Composer package, the installed plugin or theme it probably provides (the folder has the package's name); entry\_id is null. |
| `findings[].also_reported` | array of object | no | at most 20 items | Reports with a shared CVE from the Composer package providing this plugin or theme. Since 1.4 also reports from other WordPress datasets for the same installed component. |
| `findings[].known_exploited` | object | no, nullable |  | Format 1.1 only. The list's entry for one of this finding's CVE numbers. null when none is on the list, when the finding has no CVE number, or when the scan was given no list: it never means "not exploited". |
| `findings[].accepted` | object | no, nullable |  | Format 1.1 only. The entry of the accepted file that accepts this finding; null when none does. |
| `findings[].expired_acceptance` | object | no, nullable |  | Format 1.1 only. The entry for this finding when its last day was before the day of the scan; otherwise null. The finding counts again. |
| `findings[].suspended_acceptance` | object | no, nullable |  | Format 1.1 only. The entry for this finding when the vulnerability is known to be exploited and the entry does not say accept\_exploited; otherwise null. The finding counts. |

Fields of `findings[].update_advice`. The version to update a component to, as the text report of the scan names it: "6.7.1", "6.7.2, not 6.7.1", "at least 6.7.2" or "later than 6.7.1". No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `findings[].update_advice.version` | string | yes | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` | The version to update to, or with state none\_known the highest fixed\_version, after which a later version is needed. |
| `findings[].update_advice.instead_of` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` | The highest fixed\_version of the component's findings when version is a later one, because an advisory covers it too; otherwise null. |
| `findings[].update_advice.state` | string | yes | one of `clean`, `unfixed`, `uncertain`, `none_known` | clean: no advisory covers version, apart from findings without a fix that the site has already. unfixed: version clears every finding that has a fix, but an advisory without a fix covers it too, and the data names no later version without it. uncertain: as unfixed, but the data does not say of every advisory whether it covers version. none\_known: an advisory covers version and every later fix in the data. |

When `findings[].update_advice.state` is `none_known`, `findings[].update_advice.instead_of` is `null`.

Fields of `findings[].installed_as`. A component in the inventory. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `findings[].installed_as.component_type` | string | yes | one of `core`, `plugin`, `theme`, `composer` |  |
| `findings[].installed_as.slug` | string | yes | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)?$` | "wordpress" for core; theme slugs may contain one '/'. |
| `findings[].installed_as.entry_id` | string | yes, nullable | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)?$` | Plugins only; null otherwise. |

Fields of `findings[].also_reported[]`. Another dataset's report of a finding's vulnerability. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `findings[].also_reported[].component_type` | string | yes | one of `core`, `plugin`, `theme`, `composer` |  |
| `findings[].also_reported[].slug` | string | yes | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)?$` | One identifier, or two joined by a single '/'. Used for theme slugs, theme parents and plugin entry IDs. |
| `findings[].also_reported[].composer_group` | string | yes, nullable | one of `runtime`, `development` |  |
| `findings[].also_reported[].installed_version` | string | yes | 1 to 64 characters; pattern `^([A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*\|dev-[A-Za-z0-9._~+-][A-Za-z0-9._~+/-]*)$` | The version grammar; only a Composer package can have a branch version such as dev-main. |
| `findings[].also_reported[].advisory_id` | string | yes | 1 to 200 characters; pattern `^[!-~]+$` |  |
| `findings[].also_reported[].severity` | string | yes | one of `unknown`, `low`, `medium`, `high`, `critical` |  |
| `findings[].also_reported[].cvss` | number | yes, nullable | 0 to 10 |  |
| `findings[].also_reported[].fixed_version` | string | yes, nullable | 1 to 64 characters; pattern `^[A-Za-z.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` |  |
| `findings[].also_reported[].source` | string | yes | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*$` | Identifier grammar: \[A-Za-z0-9.\_-\], 1 to 200 bytes, not starting with '.' or '-'. |
| `findings[].also_reported[].reference` | string | yes | at most 2048 characters; a long pattern, see the schema file | Empty, or an https URL. |

When `findings[].also_reported[].component_type` is `composer`, the slug is a package name and the group is required; otherwise the group is null and the installed version is a WordPress version.

Fields of `findings[].known_exploited`. One entry of the list of vulnerabilities known to be exploited. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `findings[].known_exploited.cve` | string | yes | 1 to 32 characters; pattern `^CVE-[0-9]{4}-[0-9]{4,}$` | The CVE number on the list. Of several, the one with ransomware true, else the one added first. |
| `findings[].known_exploited.date_added` | string | yes | exactly 10 characters; format `date`; pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}$` | When the publisher added it to the list. |
| `findings[].known_exploited.ransomware` | boolean | yes |  | true when the list says that ransomware campaigns use it; false when it does not know of any. |

Fields of `findings[].accepted`. An entry of the accepted file. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `findings[].accepted.reason` | string | yes, nullable | 1 to 500 characters; a long pattern, see the schema file | Why the finding is accepted; null when the reason was left out of this report. Free text on one line: display only after escaping. |
| `findings[].accepted.expires` | string | yes | exactly 10 characters; format `date`; pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}$` | The last day the entry counts, in UTC. |
| `findings[].accepted.accept_exploited` | boolean | yes |  | true when the entry says that it also covers a vulnerability known to be exploited. |

Fields of `findings[].expired_acceptance`. An entry of the accepted file. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `findings[].expired_acceptance.reason` | string | yes, nullable | 1 to 500 characters; a long pattern, see the schema file | Why the finding is accepted; null when the reason was left out of this report. Free text on one line: display only after escaping. |
| `findings[].expired_acceptance.expires` | string | yes | exactly 10 characters; format `date`; pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}$` | The last day the entry counts, in UTC. |
| `findings[].expired_acceptance.accept_exploited` | boolean | yes |  | true when the entry says that it also covers a vulnerability known to be exploited. |

Fields of `findings[].suspended_acceptance`. An entry of the accepted file. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `findings[].suspended_acceptance.reason` | string | yes, nullable | 1 to 500 characters; a long pattern, see the schema file | Why the finding is accepted; null when the reason was left out of this report. Free text on one line: display only after escaping. |
| `findings[].suspended_acceptance.expires` | string | yes | exactly 10 characters; format `date`; pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}$` | The last day the entry counts, in UTC. |
| `findings[].suspended_acceptance.accept_exploited` | boolean | yes |  | true when the entry says that it also covers a vulnerability known to be exploited. |

Fields of `core_checksums`. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `core_checksums.version` | string | yes | at most 64 characters; pattern `^[0-9]+(\.[0-9]+)+$` | Release in the supplied checksum file. |
| `core_checksums.files` | integer | yes | 1 to 10000 | All entries in the supplied file. |
| `core_checksums.compared` | integer | yes | 0 to 10000 | Files read in full, including those that differ. |
| `core_checksums.different` | integer | yes | 0 to 10000 | Compared files that differ. |
| `core_checksums.missing` | integer | yes | 0 to 10000 | Listed core files not found. |
| `core_checksums.not_compared` | integer | yes | 0 to 10000 | Listed paths outside the read rules. |
| `core_checksums.too_large` | integer | yes | 0 to 10000 | Files over the per-file size limit. |
| `core_checksums.reason` | string | yes, nullable | one of `release_mismatch` | release\_mismatch when wp-includes/version.php differs. Otherwise null. |
| `core_checksums.different_paths` | array of string | yes | at most 10000 items; unique items; each item: at most 200 characters, exclusions in the schema file, a long pattern, see the schema file | All such paths in natural order. |
| `core_checksums.missing_paths` | array of string | yes | at most 10000 items; unique items; each item: at most 200 characters, exclusions in the schema file, a long pattern, see the schema file | All such paths in natural order. |
| `core_checksums.not_compared_paths` | array of string | yes | at most 10000 items; unique items; each item: at most 200 characters, exclusions in the schema file, a long pattern, see the schema file | Unexpected exclusions under wp-admin and wp-includes, in natural order. |
| `core_checksums.too_large_paths` | array of string | yes | at most 10000 items; unique items; each item: at most 200 characters, exclusions in the schema file, a long pattern, see the schema file | All such paths in natural order. |
| `core_checksums.not_read` | integer | yes | 0 to 10000 | Files left unread at the byte or time limit, including the first file that would exceed the site budget. |
| `core_checksums.not_read_paths` | array of string | yes | at most 10000 items; unique items; each item: at most 200 characters, exclusions in the schema file, a long pattern, see the schema file | All such paths in natural order. |
| `core_checksums.all_examined` | boolean | yes |  | True if every listed path within the read rules was compared or found missing. |
| `core_checksums.path_set` | string | yes | pattern `^[0-9a-f]{64}$` | One SHA-256 digest of all eligible paths together, for fleet diff. |

The reason is release\_mismatch exactly when wp-includes/version.php is in different\_paths.

An oversized file or a file left unread at a limit rules out all\_examined.

Fields of `checks[]`. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `checks[].id` | string | yes | one of `core`, `plugins`, `themes`, `composer`, `advisories`, `core_checksums` |  |
| `checks[].status` | string | yes | one of `ok`, `partial`, `skipped`, `failed`, `stale` |  |
| `checks[].reason` | string | yes, nullable | one of `not_enabled`, `no_dataset`, `stale_collection`, `stale_dataset`, `optional_not_found`, `not_found`, `unreadable`, `symlink_skipped`, `unsafe_entry`, `special_file`, `limit_reached`, `malformed`, `slug_guess`, `unknown_version`, `undetermined`, `deadline_exceeded`, `version_mismatch`, `locale_mismatch`, `release_mismatch`, `no_checksums_for_version`, `multiple` |  |
| `checks[].reason_detail` | string | no |  | Since 1.2. An unreadable directory, relative to the site or, for a custom layout, to the content directory. |
| `checks[].skipped` | array of object | yes | at most 4 items | Directory entries (or files) this check refused to inspect, counted by reason; \[\] when none. Names are never exported. Refused entries are not listed anywhere and were not checked for vulnerabilities. |

An unreadable plugins or themes directory fails that check. An unreadable mu-plugins directory makes the plugins check partial.

slug\_guess applies only to a partial plugin or theme check.

optional\_not\_found applies only to a skipped Composer check with no refused entries.

When `checks[].reason` is `stale_collection`, `checks[].id` is `advisories` and `checks[].status` is `partial`.

Only core\_checksums can have a release or locale mismatch or no\_checksums\_for\_version.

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
- `findings[].source` is the same as `advisories.source`, or as
  `composer_advisories.source` for a finding about a Composer package.
- `advisories.stale` is also `true` when a dataset date is more than 24 hours
  after the scan. It does not depend on the status of the check.
- An `entry_id` is `dir/file.php` or `file.php`, relative to `plugins/` or
  `mu-plugins/`; it is `null` in findings for core, themes and Composer packages.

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
| `"composer": null` | no Composer list | not requested (`skipped not_enabled`), no `composer.lock` (`skipped not_found` or `skipped optional_not_found`), or the lockfile unusable (`failed`) |
| `"composer": []` | the lockfile was read and lists no packages | `"packages": []`, or one of `packages`/`packages-dev` `null` or missing and the other empty |
| `"version": null` on a plugin | the plugin has no `Version` header, or one that is not a valid version | `register-theme-directory` in the example below |
| `"findings": null` | no vulnerability check was done | no `--advisories` |
| `"composer_advisories": null` (1.1) | Composer packages were not checked, whatever `findings` has | no dataset about them |
| `"known_exploited": null` at the top (1.1) | nothing is known about exploitation | no `--exploited` |
| `"known_exploited": null` in a finding (1.1) | not on the list, or no list, or no CVE number. Never "not exploited" | |
| `"findings": []` | checked; nothing matched | |
| `"active": null` | not known (always through 1.2) | |
| `"label": null` | no `--label` given | |

The [coverage summary](../start/read-a-report.md#coverage) needs no new
field. Count core and the entries in `plugins`, `themes` and `composer`.
A null version is unknown even when `undetermined` is empty. Read `checks`
for skipped, partial and failed checks. Check `stale` in each dataset and
list that is present. Use `collected_at` as the reference for their ages.
[`--fail-on=incomplete`](exit-codes.md#incomplete-coverage) works with
all three inventory versions. A missing must-use version header alone
does not count. A positive `missing_software` counts even without the
package list. With older files the scan lists suffice to make that count.

How to tell "no `Version` header" from "an invalid one": the first is
normal and leaves the check `ok`; the second makes the check `partial
unknown_version` (`malformed` for a theme's `parent`). Neither tells
you the plugin is safe: a component with advisories and an unknown version
is listed in `advisories.undetermined` (a Composer package in
`composer_advisories.undetermined`, with its `installed_version` and `composer_group`: the same
package can be there in another version that was compared).

A `partial` or `failed` check means its list may be incomplete. The entries
that are there are still correct observations.

## What 1.1 adds

| Field | With which option | Where it is described |
| --- | --- | --- |
| `composer_advisories`; in findings `composer_group`, `malicious`, `installed_as`, `also_reported`, `other_cves`, `severity_source` | a dataset about Composer packages | [below](#findings-about-composer-packages) |
| `update_to`, in findings | any of the others in this table (not `--advisories` alone) | [below](#which-version-to-update-to) |
| `missing_software` | `--include-composer`, with any of the others | [below](#plugins-and-themes-without-a-folder) |
| `known_exploited`, at the top and in findings | `--exploited` | [below](#known-exploited-vulnerabilities) |
| `accepted_file`; in findings `accepted`, `expired_acceptance`, `suspended_acceptance` | `--accepted` | [below](#accepted-findings) |

`--include-composer` alone still writes 1.0. Without the option the fields are `null`, `false`
or `[]`. `component_type` can also be `composer` in 1.1.

## What 1.2 adds

`checks[].reason_detail` names an unreadable `plugins`, `mu-plugins`
or `themes` directory. The prefix is `wp-content/` for standard and
`web/app/` for Bedrock. A custom layout gives only the directory name
under the selected content directory. A failed plugin or theme listing
gives `unreadable`. A failed must-use listing makes the plugins check
partial with `unreadable` or `multiple`. No detail is written for
individual entries, other checks or readable directories. Older
inventories lack the field.

An entry in `advisories.undetermined` or `composer_advisories.undetermined`
can have `details`, one record per advisory to check by hand. It keeps
the ID, severity, affected ranges, individual versions, whether the
list is incomplete and all listed fixes. An empty bound is open. An
empty list of fixes means none was given. Older reports have only the
component. The ranges cannot be recovered from the findings.

There is no `details` without a record, for example when core has no
version and the dataset has no core advisories. If the fetch time is
over a day after collection, a scan that otherwise fits 1.0 or 1.1
keeps that format and its clock warning. A scan that needs 1.2 for
another reason still refuses those dates.

With `--include-composer=if-present`, only an absent lockfile needs a
new reason. The Composer check is `skipped optional_not_found` with an
empty `skipped` list. Both `composer` and `missing_software` are null.
A saved report can tell this from `skipped not_found` with an explicit
`--include-composer`. If a file exists, both options give the same result.

When `data/osv-packagist.json` is present, `check-sites.sh` and `nightly.sh`
check Composer automatically. They write at least 1.2 for every site
without `composer.lock`. FleetRune through 0.3.1 cannot read those files.

[`rematch`](cli/rematch.md) writes 1.2 for inputs through 1.2 and keeps the client ID and activation states of 1.3. See [1.4](#what-14-adds) for newer inputs.
Only a rematch has the following fields. A scan leaves them out.

- `rematched` is true and `matched_at` is the UTC time of the comparison.
  The comparison time can be up to 24 hours before `collected_at` to
  allow for different clocks.
- `matched_by` names the build that made the comparison. It is required
  with `rematched` and `matched_at`. The original `scanner_version` stays
  with the collected components.
- `collection_stale` is present and true only when the collection exceeded
  the age limit. The result is partial. The advisory check says
  `stale_collection`, `multiple` with another reason, or keeps the reason
  for a failed comparison. Each dataset's `stale` still describes the data.

`collected_at`, the component lists and file checks stay as collected.
A 1.0 or 1.1 input gets a skipped `core_checksums` check. The count in
`missing_software` can be derived from the saved lists. An empty or
absent package list gives `composer_advisories: null`. A further rematch
keeps the original collection time and replaces the comparison.

The version check allows builds from the 0.3.1 line because some source
builds after that release wrote 1.2. The 0.3.1 release itself writes
only 1.0 and 1.1. Check
`scanner_version` on a scan and `matched_by` on a rematch. The original
collector can be older. A local build name such as `dev` gives no date.

On a scan in 1.2 or later, `advisories.fetched_at` and `composer_advisories.fetched_at`
can be at most 24 hours after `collected_at`. A rematch can use data
fetched much later. All readers check this time limit in Go. JSON Schema
cannot compare two dates. These checks cannot authenticate the file.

Only a scan with [`--releases`](../guides/find-updates.md) adds
`release_data` and a `release` object to `wordpress` and every entry of
`plugins`, `themes` and `composer`. They appear together. There is no
additional check ID. Without the option they are absent even in 1.2.

- `release_data.generated_at` is the UTC fetch time. `age` counts seconds
  to `collected_at` and is negative for a future date. `stale` is decided
  at scan time against `--max-release-age`. Dates before 2003-01-01 UTC or
  more than 24 hours after the scan are invalid. `file` holds just the file
  name, or `withheld` if it does not fit the identifier grammar. Use a
  neutral name.
- `release_data.plugins` and `release_data.themes` each hold `records`
  (distinct slugs saved) and `results` (largest reported total). For an
  older complete file without totals, both equal the saved count. Each
  directory must have 99% to 100% of its total before rounding. The two
  totals together cannot exceed 150,000. Scan again if an older
  comparison lacks these counts.
- `release.latest` is the listed version or null. `requires_wp` and
  `requires_php` are the listed release's requirements or null. The outer
  fields come from the installed headers. No PHP version is detected.
- `wordpress.release.latest` is the newest core release across all branches.
  `branch_latest` is present only when the file lists the installed numbered
  major.minor branch. A leading `v` or `V` and a suffix such as `-RC1` do
  not change the branch. The branch release cannot exceed `latest`.
  Both requirements are null.
- `release.reason` is present only for `not_checked_source`. It names the
  source or says why the [identity is uncertain](../guides/find-updates.md#check-the-source).
  The listed version and requirements are null. Scan again if an older
  inventory lacks these reasons.
- `plugins[].release.note` says "main file unknown: several plugin entries in this folder"
  when several standard entries share a folder and no single file matches
  the folder name ignoring case. Each gets the usual comparison unless
  it has a custom update source. With one matching file, the others get
  `not_checked_source` and the extra entry reason. Scan again if an older
  inventory used the previous rule.
- `release.state` is independent of `fixed_version`, `update_to` and
  `update_advice`. The comparison uses the [version key](matching.md#version-comparison)
  of the component type, as the fleet views do: `v7.2` and `7.2` are one
  release. A trailing zero alone does not count as an update. For a plugin
  or theme, two different tags that tie in release order, such as `2.0`
  and `2.0.0` or `1.0-p1` and `1.0-patch1`, give `not_comparable`, not
  `up_to_date`.
- A [`rematch`](cli/rematch.md) keeps `release_data` and every `release`
  object exactly as collected. They describe the release file used at scan
  time, and `release_data.age` still counts to `collected_at`. Scan again
  with a newer release file to compare with newer releases.

| State | Meaning |
| --- | --- |
| `update_available` | A listed release is newer than installed, on the installed core branch or overall |
| `up_to_date` | Same release, in any spelling of it |
| `newer_than_listed` | Installed is newer |
| `not_listed` | No matching slug in this copy of the directory. It may be premium, custom, closed or missed by the fetch |
| `not_checked_source` | Uncertain identity, own update source, must-use plugin or Composer package |
| `version_unknown` | No installed version available |
| `not_comparable` | Malformed installed version, no usable version for a listed slug, or a different plugin or theme tag that ties in release order |

With [`--core-checksums`](../guides/core-checksums.md), a scan needs at least 1.2 even
without advisories. In **every** inventory from 1.2 on, `core_checksums` is required
at the top level and is the sixth entry in `checks`. Both are absent in 1.0 and 1.1.

When no comparison ran, `core_checksums` is `null`. Read the sixth check.

- `skipped not_enabled` means no comparison was requested.
- `partial unknown_version` means the installed version is unknown.
- `partial version_mismatch` means a single file was for another release.
  The top-level `mismatched_checksum_version` gives its numbered release.
  This field is required from 1.2 on, null in every other case and absent in 1.0 and 1.1.
- `partial no_checksums_for_version` means the directory had no matching release.
  `partial locale_mismatch` means the package locale could not be matched.
  A missing `$wp_local_package` means `en_US`.

When the comparison ran, every field of the object is required. Only `reason`
can be null. Empty arrays are `[]`.

- `version` is the numbered release of the file. It matches the installed
  release, allowing the two spellings described in [matching](matching.md#two-spellings-of-one-release).
- `files` counts all 1 to 10,000 entries. `not_compared` counts those outside
  the read rules. At least one path must be eligible. `compared` counts files
  read in full, including `different`. `missing` counts eligible files not found.
  `too_large` counts files over the per-file limit. If a file within that
  limit would exceed the remaining site budget, the comparison stops.
  `not_read` counts that file and the rest, or files left at the deadline.
  These counts, except `different`, plus the sixth check's `skipped` counts
  for refused or unreadable files, add up to `files`.
- A finished comparison is `ok` even with differences or missing files.
  Read errors and limits give `partial`. If `wp-includes/version.php` differs,
  `reason` is `release_mismatch` and the scan is partial. The other paths
  are still checked. Verify the release and locale before trusting the results.
  The check reason is `multiple` if there was also another problem.
- `different_paths`, `missing_paths`, `too_large_paths` and `not_read_paths`
  give every path counted by the corresponding field. `not_compared_paths`
  lists only unexpected exclusions inside `wp-admin/` and `wp-includes/` that
  meet the [reporting rules](../security/data-collection.md#what-is-opened).
  The remaining exclusions count together. All five arrays are disjoint,
  at most 10,000 paths together, relative to core, at most 200 ASCII bytes
  each, in natural order.
- `all_examined` is true exactly when `compared + missing = files - not_compared`.
  For a path known to be eligible and listed, true and no exception mean it
  matched. False leaves doubt. Absence alone never proves a path was listed.
- `path_set` is one SHA-256 digest of all eligible relative names in natural
  order, each followed by a zero byte, in 64 lowercase hexadecimal digits.
  It identifies the list as a whole. It cannot tell you which paths matched.
  `fleet diff` marks a previously different or missing file as resolved only
  if it now matches, the set is the same, the new comparison examined it all
  and the release check did not fail. A match after `too_large` or `not_read`
  only means the file was examined this time. If an already different file
  changes again and still differs, `fleet diff` does not report that change.
  The inventory keeps no file contents or hashes of file contents.

Format 1.2 also adds `update_advice` in each finding ([below](#which-version-to-update-to)).
If none of the other options requires 1.2, a scan writes 1.2 when it would write 1.1 and
`update_to` is `null` on a finding that an update clears: the scan's answer is a later version than
the highest fix, "at least" or "later than" that fix, or a highest fix that the format orders
differently. Otherwise it writes 1.1 as before.

`composer_development_left_out`, at the top: `true` when `--no-composer-dev` left the development
packages of `composer.lock` out of `composer` and out of the check. A scan with that option always
needs at least 1.2. Without the option the field is `false`. Such a
scan without `--core-checksums` has `core_checksums: null` and a sixth check `skipped not_enabled`,
like every file from 1.2 on without a comparison. Every field of 1.1 keeps its meaning: `update_to` is
still `null` where it was.

## What 1.3 adds

Reading inventory 1.3 needs FleetRune 0.5.0 or later.

`client` is an optional top-level string. Only a site given
[`--client=ID`](../guides/scan-many-sites.md#group-sites-by-client)
has it. Use 1 to 100 ASCII letters, digits, underscores, dots or hyphens.
A dot or hyphen cannot come first. Compare client IDs exactly. An empty
string, `null` and the field in earlier formats are invalid. A rematch keeps
the ID. The site `label` still identifies the site.

```console
$ fleetrune scan testdata/sites/bedrock --client=north --format=json | jq -c '[.schema_version, .client]'
["1.3","north"]
```

`plugins[].active` and `themes[].active` are still required. Through 1.2
they can only be `null`. In 1.3 a [saved WP-CLI list](cli/scan.md#wp-cli-lists)
can give `true` for active or `false` for inactive. With that input a
must-use plugin always gets `true`. Unmatched ordinary plugins and themes
stay `null`. Without the input every state stays `null`. In 0.5.0 the option alone did not change the format if no state was known. A rematch keeps
the states. There is no new check. Findings and severity are unchanged.

[Briefs](brief-and-answer.md) leave out both the client ID and activation.
The unreleased [uploader](../guides/upload-to-cloud.md#report-formats) on `next` removes
`client` and sets every `active` to `null` before sending 1.2.

## What 1.4 adds

Reading inventory 1.4 needs FleetRune 0.6.0 or later.
Format 1.4 keeps the six checks of 1.3.
Leave out fields that do not apply. None of the new fields can be
`null`. The two marks take only `true`.

- With [several WordPress datasets](matching.md#several-wordpress-datasets),
  `advisories` holds the first. `additional_advisories` holds one to seven
  more, in argument order, with the same fields. Each has a different
  `source`, its own dates, stale flag, count, attribution and undetermined
  components. Omit the array with one WordPress dataset or none.
  A report in `also_reported` can now name another WordPress source for
  the same type, slug and installed version. It shares the entry ID of
  the finding. Its `composer_group` is `null`.
- [`plugin_coverage`](../guides/premium-and-custom-plugins.md) needs
  `--plugin-coverage` and a WordPress dataset. Its `plugins` and `themes`
  list installed slugs with no record for any version. Must-use plugins
  count too. An unavailable list gives `null`. A checked list with no such
  slugs gives `[]`. With `--releases`, `not_listed` has the same two lists
  for the subset also marked `not_listed` in the release comparison.
  A custom update source alone does not qualify. A rematch repeats the
  check with the new advisory data and the saved release comparisons.
  If matching fails, no coverage is saved.
- [`wp_cli`](cli/scan.md#wp-cli-lists) is present with `--wp-cli`, even
  for an empty array or no matches. `file` is the basename or `withheld`
  if it fails the identifier rules. `exported_at` is the file modification
  time in UTC. `unmatched` counts distinct names absent from the installed
  lists. `warning` is `null` for zero, `drop_php` for a possible extra
  `.php` suffix and `unmatched` otherwise. `stale` means the file was
  older than `--max-wp-cli-age` at `collected_at` (default seven days).
  Compare both times in whole seconds. A later second is after the
  scan. Keep the original precision in `exported_at`. A rematch keeps
  this object unchanged.
- `wordpress.component` marks [one repository](cli/scan.md#component-repositories).
  The layout is `custom`, core version `null`. One of `plugins` and
  `themes` holds one entry. The other is `null`. The core check and the
  other component check say `skipped not_enabled`. A plugin has kind
  `standard` and entry ID `SLUG/FILE.php`. Activation stays `null`.
  There is no core, release or checksum comparison. The scope carries
  over to a rematch. Absence from this list cannot prove that a site
  removed a plugin or theme.
- `wordpress.slug_source` is required with `wordpress.component` and
  forbidden on a site. Values are `flag` for `--slug`, `header` for
  `Text Domain` and `folder` for a guess from the checkout name. A rematch
  keeps the source. A guess makes the selected check and the scan
  partial. The reason is `slug_guess` or `multiple` with another problem.
- `composer_advisories.undetermined[].checked_by_hand` records the
  [operator's review](../guides/check-composer-packages.md#check-a-branch-by-hand)
  of the named branch. It needs a `dev-` branch or a numeric branch such
  as `2.x-dev` and nonempty `details` with no incomplete records.
  The package stays undetermined. This entry alone no longer makes
  the advisory check partial. A rematch checks the new data without
  the mark.
- `composer_advisories.undetermined[].until` is the optional last day
  of that review in UTC (`YYYY-MM-DD`). It needs `checked_by_hand: true`.
  The reader checks that it is a real date on or after the UTC day of
  `collected_at` and at most 12 months later. An undated review has no expiry. An expired review
  saves neither field and alone does not require 1.4.

Use [`fleet coverage`](cli/fleet.md#coverage) to read the saved lists.
A rematch writes 1.4 for several WordPress datasets, a component scan, saved coverage or a saved
WP-CLI list. Otherwise it writes 1.3 with a client ID or known activation
state and 1.2 without either.

Briefs use the same source, date and attribution rules for all files. The [uploader](../guides/upload-to-cloud.md#report-formats)
refuses component scans. For a site it combines WordPress metadata,
leaves out extra WordPress reports, coverage, list details, branch marks and dates,
the client ID and activation states. With Composer packages included,
a branch without its mark makes the advisory check partial again.

## Findings about Composer packages

From scans with [a dataset for them](../guides/check-composer-packages.md):

- `component_type` is `composer`, `slug` the package name as in `composer`, and
  `composer_group` `runtime` or `development`.
- `malicious` is `true` when the package itself is malware. Do not show `fixed_version` as
  the remedy then: it has to be removed.
- `installed_as` names the plugin or theme that the package probably provides.
- `also_reported` lists reports of the same vulnerability from the other dataset. They are part
  of this finding: do not count them. The finding's `severity` is the highest of them
  ([the rule](matching.md#composer-packages)).
- `severity_source` says whose rating that is, when it is not the one of `source`: the other
  dataset rates the vulnerability higher, and `severity` and `cvss` are from there. `null` means
  that both are from `source`. The name stays when `also_reported` is emptied, as
  `fleetrune-upload --remove-composer` does, so a copy can say "high, rated by osv-packagist"
  without naming a package.
- `cve` and `other_cves` together are all CVE numbers of the vulnerability.
- WordPress core as a package (`roots/wordpress`, `roots/wordpress-full`,
  `roots/wordpress-no-content`, `johnpbloch/wordpress`, `johnpbloch/wordpress-core`) is never
  compared as one, and has no entry in `undetermined` either. Show it as "see WordPress core",
  not as checked.

## Which version to update to

`update_to` is the version that clears every finding of a component that has a fix, and that no
other advisory for the component covers. FleetRune took the highest `fixed_version` of the findings and
compared it with every advisory in the data, also with those that do not match the installed
version ([how](matching.md#what-to-update-the-action-table)). A reader cannot do that: those advisories
are not in the report. Findings whose advisory names no fix at all do not count: they stay after the
update, so say how many there are (`fixed_version` is `null`) next to the version. Each finding that the update clears has the same value, also an accepted one.

`null` on a finding with a `fixed_version` means that the highest one has a known vulnerability itself, or may
have one that the site does not have yet. Say "at least" then, and do not offer that version as the one to update
to. The text or Markdown report of the same scan names a later version when the data has one, such as
"6.7.2, not 6.7.1".

Since format 1.2, `update_advice` says what that report says. It is on each finding that an update clears,
also where `update_to` has a value, so a reader of 1.2 can use it alone:

| `state` | `instead_of` | The report says | Meaning |
| --- | --- | --- | --- |
| `clean` | `null` | `6.7.1` | Update to `version`, the highest fix. `update_to` has the same value, unless the format counts another `fixed_version` as the highest: of `1.9` and `v2.0`, FleetRune takes `v2.0` and the order of the format `1.9`. `update_to` is then `null`. |
| `clean` | `6.7.1` | `6.7.2, not 6.7.1` | Update to `version`. The highest fix has a known vulnerability itself; this later fix does not. |
| `unfixed` | `null` or a version | `at least 6.7.2` | `version` clears every finding that has a fix, but an advisory without a fix covers it as well. |
| `uncertain` | `null` or a version | `at least 6.7.2` | As `unfixed`, but the data does not say of every advisory whether it covers `version`. |
| `none_known` | `null` | `later than 6.7.1` | `version` is the highest fix. It and every later fix in the data have a known vulnerability: look for a newer release. |

With `unfixed` and `uncertain`, `instead_of` is the highest fix when `version` is a later one
("at least 6.7.2, not 6.7.1"). `update_advice` is `null` where `update_to` is `null` for the other
reasons below, and in every finding of 1.0 and 1.1 it is not there at all.

**Accepted findings.** Like `update_to`, `update_advice` is about all findings of the component, the
accepted ones too, and it is on the accepted ones as well. The report of the scan lists the versions
for the open findings only. When an accepted finding has the highest fix, so that `update_to`, or
`instead_of` or else `version`, is above the highest `fixed_version` of the open findings, the report
says "at least" and that highest open fix instead. A reader that shows only open findings should do the
same; `fleet` does.

`update_to` is also `null` on a finding without a fix, on an informational one (`severity` `unknown`) and
on one that says that the package is malicious. Another finding about the same package can have a value. Do not offer
it: when one finding of a package has `malicious: true`, the package has to be removed.

**Files written by 0.2.0** can have an `update_to` that has a known vulnerability: that version compared it only with
the findings. Check `matched_by` on a rematch and `scanner_version` on a scan. FleetRune itself reads `update_to` as `null` in files from
0.2.0 and [builds that count as old](matching.md#two-spellings-of-one-release). Scan again for a checked answer.

They can also have too few findings. 0.2.0 and earlier missed vulnerabilities of a WordPress version with two numbers,
such as `6.9`, and of some plugins and themes ([why](matching.md#two-spellings-of-one-release)). The format is the same, and
`installed_version` is always what the site has: `6.9` stays `6.9`.

```sh
fleetrune scan testdata/sites/bedrock --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d \
  --exploited=testdata/advisories/sample-exploited.json --format=json |
  jq -r '[.findings[]? | select(.update_to != null) | "\(.slug) \(.installed_version) -> \(.update_to)"] | unique[]'
```

To read both formats, use `update_advice` when it is there and fall back to `update_to`. In this
sample dataset the highest fix of woocommerce, 9.4.3, is vulnerable itself:

```sh
fleetrune scan testdata/sites/standard --advisories=testdata/advisories/sample-update-advice.json --max-advisory-age=3650d \
  --exploited=testdata/advisories/sample-exploited.json --format=json |
  jq -r '[.findings[]? | (.update_advice // (.update_to | values | {version: ., instead_of: null, state: "clean"}))
    as $a | select($a != null) | "\(.slug) \(.installed_version) -> \($a.version) \($a.state)"
    + (if $a.instead_of then ", not \($a.instead_of)" else "" end)] | unique[]'
```

It prints `woocommerce 9.4.2 -> 9.4.4 clean, not 9.4.3`.

## Plugins and themes without a folder

`missing_software` counts the packages of the WordPress Packagist mirror
(`wpackagist-plugin/NAME`, `wpackagist-theme/NAME`) in `composer` that have no plugin or theme
of that name in `plugins` or `themes`. Only the `runtime` group counts, because development
packages are often left out of a deployment. Letter case does not matter, and
`wpackagist-plugin/hello-dolly` is the plugin `hello`. These were not compared with the data
about plugins and themes: the folder may be missing, have another name or be in a place that
the scan does not read. So a number above 0 belongs beside the findings.

It is `null` when `plugins`, `themes` or `composer.lock` was not read. `validate` counts again and
refuses another number. When `composer` is `null` and the number is there, the list was left out
of this copy with `fleetrune-upload --remove-composer`.

## Known exploited vulnerabilities

From scans with [`--exploited`](../guides/known-exploited.md). The top-level `known_exploited`
describes the list: its source and dates, whether it was stale, and its number of entries. In a
finding, `known_exploited` is the entry of the list for one of its CVE numbers. `date_added` is
the day its publisher added it, not the day of the first attack. `ransomware` `false` means that
the list knows of no such use.

```sh
jq '[.findings[]? | select(.known_exploited != null)] | length' testdata/inventories/acme-shop.json
```

## Accepted findings

From scans with [`--accepted`](../guides/accept-findings.md):

| `accepted` | `expired_acceptance` | `suspended_acceptance` | The finding |
| --- | --- | --- | --- |
| `null` | `null` | `null` | is open |
| `{"reason": "...", "expires": "2027-06-30", "accept_exploited": false}` | `null` | `null` | is accepted; not counted for `--fail-on` |
| `null` | `{"reason": "...", "expires": "2026-01-31", "accept_exploited": false}` | `null` | is open again: the acceptance had run out on the day of the scan |
| `null` | `null` | `{"reason": "...", "expires": "2027-06-30", "accept_exploited": false}` | is open: it is known to be exploited, and the entry does not [cover that](../guides/known-exploited.md#accepted-findings) |

At most one of them is set. `expires` is the last day the acceptance counts, compared
with the UTC day of `matched_at` when present, otherwise `collected_at`.
`validate` and `fleet` refuse an inventory in
which the two disagree, or in which `expires` is more than 12 months after the
comparison. A file
that was current when the site was scanned can have run out since, so compare
`expires` with today before you act on an old inventory. The fleet views do.

`reason` is text from your accepted file: one line of at most 500 characters,
not blank, without control or invisible characters. Escape it like any other text before you
put it into HTML or Markdown. It is `null` when the reason was left out of this copy of the
report, as `fleetrune-upload --remove-reasons` does. The finding is accepted all the same.

`accept_exploited` is `true` when your entry says that it also covers a vulnerability that is
known to be exploited. It is always `false` in `suspended_acceptance`, and always `true` in
`accepted` when the finding has `known_exploited`. `false` on an accepted finding means that
the acceptance ends when the vulnerability gets on the list.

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
| Lists in `plugin_coverage` | distinct slugs in byte order |
| `composer` | `name`, then `group` |
| `findings` | component type (`core`, `plugin`, `theme`, `composer`), `slug`, `entry_id` (null first), `advisory_id`, `installed_version` |
| `advisories.undetermined` | same as findings, without the advisory ID and version |
| `composer_advisories.undetermined` | `slug`, `installed_version`. One entry for each version; `runtime` stands for both groups, as in findings |
| The five `core_checksums` path lists | each in natural path order, so `2.php` precedes `10.php` |
| `checks` | fixed order (see above) |

Except for core path order, string comparison is byte-wise: `Zeta` sorts before `alpha`. Findings are
**not** sorted by severity; sort yourself or use `fleetrune fleet findings`.
Object keys appear in the order of the field table above.

This order is for machines and does not change. The text and Markdown
reports and fleet views show the same rows in natural order instead
(`plugin-2` before `plugin-10`); do not compare their order with the JSON.

## Compatibility policy

As of FleetRune 0.1 (this policy may still change before FleetRune 1.0):

- **`schema_version` changes only when the format changes**, not with every
  FleetRune release. `scanner_version` identifies the build that collected the components.
- **Minor version (1.0 to 1.1, 1.1 to 1.2, 1.2 to 1.3, 1.3 to 1.4)**: additions only. New fields, new
  `checks[].reason` values. No field removed, renamed, retyped or given a
  different meaning; `null` stays allowed where it was.
- **Major version (2.0)**: anything else, including new values for `status`,
  `checks[].status`, `checks[].id`, `severity` or `kind`, tighter
  constraints, or a changed sort order.
- **Format 1.4 is frozen.** FleetRune 0.6.0 shipped it.
- **Format 1.3 is frozen.** FleetRune 0.5.0 shipped it.
- **Format 1.2 is frozen.** FleetRune 0.4.0 shipped it.
- **Before 0.1.0**, schema 1.0 was not frozen: pre-release
  builds added the required fields `advisories.stale`, `checks[].skipped`
  and `findings[].fixed_version_branch_dependent` without changing the version, so inventories from
  earlier pre-release builds fail `validate`; re-scan. From 0.1.0
  on, these rules apply.
- **A scan writes the oldest version that can hold its result.** A plain
  scan still writes 1.0. With advisory data the result can need 1.2
  for `details` even with the same options as a previous scan.
- **Readers in FleetRune** (`validate`, `report`, `fleet`) reject unknown
  fields. FleetRune 0.1 reads only 1.0, and 0.2 and 0.3 read through 1.1.
  They name the first unknown field. Examples include `missing_software`
  in 1.1 and `matched_at`, `release_data` or `composer_development_left_out`
  in 1.2. FleetRune 0.4 reads through 1.2. FleetRune 0.5 reads through 1.3.
  FleetRune 0.4.0 reports `schema_version: 1.3 is newer than this FleetRune reads (up to 1.2); update FleetRune`.
  FleetRune 0.5.0 reports `schema_version: 1.4 is newer than this FleetRune reads (up to 1.3); update FleetRune`.
  FleetRune 0.6 reads through 1.4.
  `fleetrune-upload` reads original scans through 1.4 and sends through 1.2.
- **Your readers** should ignore unknown fields and unknown reason codes,
  reject a different major version, and treat any `null` as "not known".
- A change to the Go types in `internal/model` is a schema change by
  definition and needs a version decision in the same pull request
  ([CONTRIBUTING.md](../../CONTRIBUTING.md)).

## Complete example

`fleetrune scan testdata/sites/bedrock --include-composer --label="Acme Ltd"
--advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d --format=json`,
exit code 0. Only the attribution string is shortened:

```json
{
  "schema_version": "1.0",
  "scanner_version": "0.6.0",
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
  It checks the order of the core path samples.
- Treat every string as untrusted data even though it is sanitized: escape
  it for HTML, do not interpolate it into shell commands or SQL, defuse
  spreadsheet formulas (`fleet ... --format=csv` does this for you).
- Do not infer "inactive" from `active: null`, "no plugins" from `null`, or
  "safe" from an empty `findings` without checking `checks`.
