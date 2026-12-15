---
title: "Advisory dataset"
description: "The dataset file that scans read: format, how the Wordfence feed is converted, and what was checked against the live feed."
weight: 80
---

# Advisory dataset

The file that `fleetrune-advisories` writes and `fleetrune scan --advisories`
reads. It is plain JSON with a published schema, so you can check it, and you
can produce it [from another source](../contributing/adding-a-source.md). To get one, see
[get vulnerability data](../guides/vulnerability-data.md).

## The dataset format

Format `fleetrune-advisories`, version `1.0`. One JSON object; the reader
streams it and refuses files over 256 MiB or 500,000 records. Unknown
fields anywhere make it invalid.

An annotated record from `testdata/advisories/sample-advisories.json` (JSON
has no comments; the `//` lines are explanation):

```text
{
  "format": "fleetrune-advisories",      // constant
  "version": "1.0",                      // readers accept 1.x
  "source": "wordfence",                 // [a-z][a-z0-9_-]{0,63}; shown in reports
  "feed_updated_at": "2026-12-14T06:00:00Z",  // newest record change in the feed, or null
  "fetched_at": "2026-12-15T00:00:00Z",  // when it was downloaded; staleness uses both times
  "attribution": "Vulnerability data: Wordfence Intelligence. Copyright 2012-2026 Defiant Inc. ...",
                                         // up to 8,192 characters; copied into every report
  "records": [
    {
      "id": "00000000-0000-4000-8000-000000000001",  // source's advisory ID, printable ASCII, <= 200
      "type": "plugin",                  // core | plugin | theme
      "slug": "acme-forms",              // plugin/theme folder name; "wordpress" for core
      "title": "Acme Forms <= 2.3.1 - Unauthenticated Stored Cross-Site Scripting via form label",
                                         // <= 300 characters, no control characters
      "cve": "CVE-2026-90001",           // or null
      "cvss": 6.1,                       // 0-10 or null
      "severity": "medium",              // unknown (informational notice) | low | medium | high | critical
      "affected": [                      // 1 to 1,024 ranges; matched if the version is in any
        {"from": "", "from_inclusive": false,       // "" = open bound (any version)
         "to": "2.3.1", "to_inclusive": true}
      ],
      "fixed_versions": ["2.3.2"],       // every patched version, ascending, at most 1,024; [] if none
                                         // not used for matching; see How matching works
      "reference": "https://www.wordfence.com/threat-intel/vulnerabilities/id/...?source=api-prod"
                                         // https URL or ""; the only link reports print
    }
  ]
}
```

A range with both bounds empty covers every version. A dataset written by an
earlier 0.1 pre-release build (with `fixed_version` instead of
`fixed_versions`) is refused as invalid; recreate it with `fetch` or `convert`.

[`fleetrune-advisories inspect FILE`](cli/fleetrune-advisories.md#inspect) validates a file with the same
reader the scanner uses.

## Fields

Every field is required; `null` is allowed where the table says so. The tables
are made from [schemas/advisories-v1.json](../../schemas/advisories-v1.json), which
`fleetrune schema advisories` prints.

<!-- BEGIN GENERATED: schema-fields advisories -->

Normalized vulnerability advisories written by fleetrune-advisories and read, as a stream, by the offline scanner. Header fields come before "records", and "records" is the last member. Field limits and grammars are the inventory's (schemas/inventory-v1.json), so every value the reader accepts can be copied into an inventory; free-text lengths are counted in Unicode code points in both the reader and this schema. Readers also remove control and bidi characters from title and attribution and replace a reference that is not a valid https URL by ""; files written by fleetrune-advisories already satisfy this schema. A file over 256 MiB (policy.MaxAdvisoryBytes) is refused regardless of content. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `format` | string | yes | always `fleetrune-advisories` |  |
| `version` | string | yes | pattern `^1\.[0-9]{1,6}$` | Format version. Readers accept major version 1 only. |
| `source` | string | yes | at most 64 characters; pattern `^[a-z][a-z0-9_-]{0,63}$` | Feed the records came from, e.g. "wordfence". |
| `feed_updated_at` | string | yes, nullable | at most 64 characters; format `date-time`; pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$` | Newest update time reported by the feed (RFC 3339, UTC with a literal Z); null when the feed reports none. |
| `fetched_at` | string | yes | at most 64 characters; format `date-time`; pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$` | When the feed was downloaded (RFC 3339, UTC with a literal Z). The scanner marks the dataset stale from this time. |
| `attribution` | string | yes | 1 to 8192 characters; pattern `^[^\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]*$` | Copyright notices and licence text the source requires every copy and report to carry. |
| `records` | array of object | yes | at most 500000 items |  |

Fields of `records[]`. One advisory for one piece of software. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `records[].id` | string | yes | at most 200 characters; pattern `^[!-~]{1,200}$` | Advisory identifier assigned by the source. |
| `records[].type` | string | yes | one of `core`, `plugin`, `theme` |  |
| `records[].slug` | string | yes | at most 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]{0,199}$` | Identifier grammar; "wordpress" for core. |
| `records[].title` | string | yes | at most 300 characters; pattern `^[^\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]*$` |  |
| `records[].cve` | string | yes, nullable | at most 32 characters; pattern `^CVE-[0-9]{4}-[0-9]{4,}$` |  |
| `records[].cvss` | number | yes, nullable | 0 to 10 |  |
| `records[].severity` | string | yes | one of `unknown`, `low`, `medium`, `high`, `critical` |  |
| `records[].affected` | array of object | yes | 1 to 1024 items |  |
| `records[].fixed_versions` | array of string | yes | at most 1024 items; each item: 1 to 64 characters, pattern `^[A-Za-z0-9.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` | Every patched version the source lists, ascending (PHP version\_compare) without duplicates; \[\] when none is listed. Software with several maintained branches has one fix per branch. A finding reports the lowest one above the installed version. |
| `records[].reference` | string | yes | at most 2048 characters; a long pattern, see the schema file | https URL of the source's advisory page, or "". Same grammar as the inventory's finding reference: RFC 3986 characters only, a host name, no userinfo. |

When `records[].type` is `core`, `records[].slug` is `wordpress`.

Fields of `records[].affected[]`. One affected version range. A range with both bounds empty covers every version. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `records[].affected[].from` | string | yes | `""`, or 1 to 64 characters, pattern `^[A-Za-z0-9.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` | A range bound; "" means unbounded. |
| `records[].affected[].from_inclusive` | boolean | yes |  |  |
| `records[].affected[].to` | string | yes | `""`, or 1 to 64 characters, pattern `^[A-Za-z0-9.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` | A range bound; "" means unbounded. |
| `records[].affected[].to_inclusive` | boolean | yes |  |  |

<!-- END GENERATED -->

## How the Wordfence feed is converted

The rules, from `internal/feed/wordfence.go`:

- One dataset record per (advisory, software type, slug). The same software
  listed twice in one advisory is merged.
- A software entry is **skipped** (counted in the "software entries skipped"
  message) when its type is not core/plugin/theme, its slug is outside the
  identifier grammar, any version bound is outside the version grammar (one
  bad range drops the whole entry rather than under-reporting), it has no
  ranges, or the advisory ID is not printable ASCII.
- `fixed_versions` keeps **every** valid entry of `patched_versions` when
  `patched` is true, sorted with PHP's ordering, duplicates removed
  (software with several maintained branches, such as WordPress core and
  Jetpack, lists one fix per branch). The limit is 1,024 per record, ten
  times the most seen in the real feed. Should a record exceed it, the lowest
  are left out and `fetch` and `convert` say so on stderr.
- HTML entities in titles are decoded once (`&amp;` becomes `&`), then
  control and formatting characters are removed and the title is cut to 300
  characters.
- Severity: from `cvss.rating`; without a usable rating, from the CVSS v3
  score (9.0+ critical, 7.0+ high, 4.0+ medium, above 0 low); otherwise
  `unknown`. Rating `None` gives `unknown`.
- Advisories marked `informational` are **kept**, not filtered. In the
  sample feed one appears as severity `unknown` with CVSS 0. Reports call
  these "informational notices": they are listed last and are not counted
  as vulnerabilities.

## What is documented and what is assumed

From Wordfence's documentation "V3: Accessing and Consuming the Vulnerability
Data Feed" (read through the Internet Archive copy of 9 December 2026,
because wordfence.com answers scripted requests with a JavaScript
challenge) and the v2 page (archive copy of 13 July 2026), whose record
format is identical:

| Verified from documentation | |
| --- | --- |
| Endpoint | `GET .../api/intelligence/v3/vulnerabilities/production`, no parameters, complete feed per request |
| Authentication | `Authorization: Bearer <API key>` |
| Rate limiting | HTTP 429; no other status codes documented |
| Body | one JSON object keyed by advisory UUID; each value has `id`, `title`, `software[]`, `informational`, `description`, `references[]`, `cwe`, `cvss {vector, score, rating}` or null, `cve` or null, `cve_link`, `researchers[]`, `published`, `updated`, `copyrights` or null |
| `software[]` | `type` (core, plugin, theme), `name`, `slug`, `affected_versions` (object of ranges with `from_version`, `from_inclusive`, `to_version`, `to_inclusive`), `patched`, `patched_versions[]`, `remediation` |
| `"*"` bound | means any version (open bound); `"1.*"` is literal |
| Attribution | the notice in each record asks for a hyperlink to the record and Defiant's copyright and licence in any copy; MITRE's notice for CVE data |

| Not documented | What FleetRune does |
| --- | --- |
| Core slug | forced to `wordpress` for type `core` |
| Feed timestamp | none documented; `feed_updated_at` = newest `updated` (else `published`) of any record |
| Compression | gzip may be used; Go's HTTP client negotiates and decompresses |
| `Retry-After` on 429 | shown if present and sane |
| Size | over 100 MB uncompressed expected, the raw size was not recorded; capped at 1 GiB. The dataset made from it is 24 MB |
| Reference URL | the first reference on `www.wordfence.com` under `/threat-intel/vulnerabilities/`, `http` upgraded to `https`; others ignored |

## Tested against the live feed

The fetcher is developed against a local stand-in server with fixtures in the
documented format, and the live API is never called by the test suite. On
15 December 2026 the project's owner fetched the real feed once, and the
result was checked:

- The dataset has 49,954 records (46,096 for plugins, 3,423 for themes, 435
  for WordPress core) and is 24 MB. 12,117 records list no fixed version.
- Six sites assembled from real WordPress, plugin and theme releases, and one
  generated site with 3,000 plugins and 500 themes, were scanned with it. An
  independent matcher written in PHP, using PHP's own `version_compare()`,
  agreed on all 11,044 findings. Time and memory with this dataset are in
  [Performance](performance.md).
- It showed three mistakes that are fixed now: a limit of 64 fixed versions
  per record cut three Jetpack records (they have up to 102 affected
  ranges), so an old Jetpack could be told a later fix than its own
  branch's; HTML entities such as `&amp;` were left in 32 titles; and the
  text report of a neglected site was unusably long.

What this does not show: it was one fetch of one day's feed, and the sites
were built from real releases, not taken from clients. Agreement between two
matchers says nothing about advisories that are missing or wrong in the feed.
If the feed's types or structure change, `fetch` fails with exit 5 ("the feed
content is not valid Wordfence feed JSON") rather than writing a wrong
dataset; a change in meaning (for example another slug convention) would not
be detected.
