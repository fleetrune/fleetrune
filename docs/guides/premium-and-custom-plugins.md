---
title: "Premium and custom plugins"
description: "Check the installed slug against the advisory data, follow the publisher's notices and keep a local dataset."
weight: 15
---

# Premium and custom plugins

A paid plugin can have a finding. A free plugin can be missing from the
data. FleetRune reads the same headers for both. It cannot tell which
edition you bought or ask a publisher about your licence.

## Check the slug

1. Find the plugin in the inventory. Check `slug`, `entry_id` and
   `version` against the package you installed. A folder supplies the
   slug. A single file such as `forms-pro.php` gives `forms-pro`.
   Must-use plugins count as plugins too. A missing entry calls for a
   check of the [layout](../reference/layouts.md) and skipped files.
2. Check the name in the publisher's advisory. Wordfence Intelligence
   supplies records for core, plugins and themes. These can include
   commercial software. The [converter](../reference/advisory-dataset.md#how-the-wordfence-feed-is-converted)
   uses the software slugs and affected versions in the feed. A private
   notice, a disclosure after the fetch or a skipped entry can be missing.
3. Compare editions. `forms`, `forms-pro` and `bundle-forms` are three
   slugs, even if they have the same display name. Letter case does
   not matter. There is no general lookup of aliases. The bundled
   `hello.php` also matches `hello-dolly`. A fork that uses the public
   folder name can get a finding for different software.
4. Check the update source. A plugin that declares its own `Update URI`
   can have `origin_hint: custom_update_source`. Findings for it have
   confidence `low`. The header can be absent or wrong. Confirm the
   publisher before installing any fix.

## Look for missing records

Add `--plugin-coverage` to a scan with WordPress advisory data. Try
the sample first. Its dates are fixed. Use the long age limit only here.

<!-- docs-check: exit 1 (one sample version is unknown) -->
```console
$ fleetrune scan testdata/sites/standard --plugin-coverage --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d
[...]
  Plugin slugs with no advisory record (5): agency-loader, akismet, contact-form-7, hello,
    woocommerce.
  Theme slugs with no advisory record (1): twentytwentyfive.
  Public directories were not checked. Add --releases to narrow the list. A slug alone cannot
    identify the software.
[...]
```

The counts are for this site's listed plugins and themes across all the WordPress datasets. A slug is missing only if no file has a record for it. With `--releases`, a second list shows which of these slugs are missing from the WordPress.org snapshot too.
It counts each installed slug once and names up to ten. A record for
another version counts as a record. So does an informational notice.
Zero cannot tell you whether the publisher disclosed every issue.
An absent slug alone leaves the scan status and `--fail-on=incomplete`
unchanged.

| What you see | What to check |
| --- | --- |
| Slug with no record | Check the publisher's notices and the folder spelling. The dataset has no ranges to compare for that slug |
| `advisories.undetermined` or `additional_advisories[].undetermined` | A record exists for the plugin but the comparison could not decide. Check the version and ranges by hand |
| No finding | No affected version matched. Check the edition and the age and scope of the data |
| `not_listed` with `--releases` | The slug was missing from the public release directory snapshot. This says nothing about advisory records |

[Inventory 1.4](../reference/inventory-schema.md#what-14-adds) keeps the
full lists. `report` shows the counts again. For a fleet, give
`--plugin-coverage` to `scan-all` or put it after the directory and a
tab on selected lines of `--sites-file`.

```sh
out=$(mktemp -d)
fleetrune scan-all --out="$out" testdata/sites/bedrock --plugin-coverage \
  --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d
fleetrune fleet coverage "$out"
fleetrune fleet coverage "$out" --by=site
fleetrune fleet coverage "$out" --by=client
fleetrune fleet coverage "$out" --format=csv
```

Read the [counts](../reference/cli/fleet.md#coverage) first. Each plugin
or theme has one row. Use `--by=site` to see where a name has no record.
CSV and JSON always list those sites. Use `--by=client` for separate
groups or `--client=north` for sites tagged `north`.

A site without saved coverage gets a separate warning. Its findings alone cannot tell you which
slugs had no record. A rematch checks saved coverage against the new
dataset. A Composer advisory checks a package name and version from
the lockfile separately. An exploited list only marks existing findings.

## Keep a local advisory file

With FleetRune 0.6.0 or later, keep the regular WordPress check and
add your file with another `--advisories`. Give each file a different `source`. Use up to
eight WordPress files and one [Composer dataset](check-composer-packages.md).
Keep them outside every site. A local file alone leaves out the rest of
the feed.

Here is one made-up notice for the sample plugin. The publisher says
versions below 3.2.0 are affected. Save the header before `records`.
Use a stable ID of your own and the actual installed slug. Record a
second slug only after checking that the same notice applies to it.

```sh
work=$(mktemp -d "$HOME/plugin-check.XXXXXXXX")
printf '%s\n' '{
  "format": "fleetrune-advisories",
  "version": "1.0",
  "source": "local",
  "feed_updated_at": null,
  "fetched_at": "2026-12-15T00:00:00Z",
  "attribution": "Sample plugin notices.",
  "records": [
    {
      "id": "LOCAL-1",
      "type": "plugin",
      "slug": "acme-premium",
      "title": "Missing permission check",
      "cve": null,
      "cvss": null,
      "severity": "high",
      "affected": [
        {"from": "", "from_inclusive": false, "to": "3.2.0", "to_inclusive": false}
      ],
      "fixed_versions": ["3.2.0"],
      "reference": ""
    }
  ]
}' > "$work/local.json"
fleetrune-advisories inspect "$work/local.json" --max-age=3650d --fail-if-stale
```

Check both files in one scan. The sample has a plugin with no version.
The result is partial. Use the long age limit only for these fixed dates.

<!-- docs-check: exit 1 (one sample version is unknown) -->
```sh
fleetrune scan testdata/sites/standard --advisories=testdata/advisories/sample-advisories.json \
  --advisories="$work/local.json" --max-advisory-age=3650d --format=json > "$work/local-scan.json"
```

```sh
fleetrune validate "$work/local-scan.json"
fleetrune report "$work/local-scan.json"
```

Look for `LOCAL-1`. The [dataset reference](../reference/advisory-dataset.md)
and [schema](../../schemas/advisories-v1.json) give the fields and limits.
`inspect` validates the whole dataset offline with the scanner's reader.
Use `fleetrune validate` for the resulting inventory. Neither can verify the publisher's
claim. Keep licence and attribution text with the records. Never put a
private download link or licence key in a reference.

The sample and `LOCAL-1` both name the plugin. Neither has a CVE number,
so both findings stay. With a shared CVE on the same installed component,
the first file supplies the finding. Look in `also_reported` for the
other source and ID. The [higher severity counts](../reference/matching.md#several-wordpress-datasets).
Keep the file order the same from run to run.

A separate scan still works, including on 0.5. Run the command above
once with just the regular file and once with just the local file.
Save the results under different names. For two nightly jobs use separate
job folders. `FLEETRUNE_WORDFENCE` selects the WordPress file for each job.

## Why a local finding says low confidence

Look for `high*` beside `LOCAL-1`. The severity is high. The star means
low confidence that the installed plugin is the one in the notice.
A fork or another edition can use the same slug and version. Even if
you wrote the file, the scanner cannot verify which package is on disk.

The [header reader](../../internal/wordpress/header.go) sets
`origin_hint: custom_update_source` for a nonempty `Update URI` outside
the recognised update hosts. This includes `false`. The
[matcher](../../internal/advisory/match.go) sets confidence to `low`
for that hint and `slug_and_version` otherwise, before it reads any
records. A file marked `"source": "local"` changes the note in the report
only. There is no override. The finding still counts for `--fail-on`.

Compare the installed files with a trusted copy of the publisher's
release. Check the edition, slug and affected versions in your file.
Correct a wrong record and scan again. If the notice applies, get the
fix from the publisher. For a different edition or a verified backport,
[record a reviewed exception](#record-a-reviewed-exception).

## Keep it fresh

Use `--max-advisory-age` for the shared limit (default seven days).
If you review the file above every 30 days, give its `source` a
separate limit. The regular file still gets seven days.

<!-- docs-check: exit 1 (one sample version is unknown) -->
```sh
fleetrune scan testdata/sites/standard --advisories=testdata/advisories/sample-advisories.json \
  --advisories="$work/local.json" --max-advisory-age=7d --advisory-age=local:30d
```

The sample dates are fixed. Expect warnings as the files age.
Use `--advisory-age=SOURCE:AGE` once per source with `scan`, `scan-all`
or `rematch`. Use the source in the file, even if you rename it.
Give a positive duration such as `36h` or `30d`, up to 3,650 days.
The limit applies to both dates in that dataset. It leaves the
exploited list and the clock check unchanged. An absent source has
no effect. The inventory stores the result in `stale`. Give the
limits again on a rematch.

- Assign someone to follow the publisher's security notices and release
  notes. Check after each release and before the age limit. Review
  affected ranges, fixes, renamed folders and backports. Keep old records
  for sites still on old versions.
- Record the actual retrieval time in `fetched_at`. Use the newest change
  time the source supplies for `feed_updated_at`, or `null` if none.
  Copying a file does not refresh its dates.
- Stage the replacement in a private directory outside every site.
  Run `fleetrune-advisories inspect FILE --fail-if-stale` before replacing
  the working file. With the default seven days, either old date gives
  1. Check the source and the clock. Invalid data gives 5. Keep the last
  good copy and flag a failed refresh.
- Scan again or [rematch](find-affected-sites.md#a-new-advisory-arrived-which-sites-does-it-hit)
  the saved inventory with the same list of files. Repeat `--advisories`
  for WordPress and use `--composer-advisories` for packages. Check the
  dates for each source. A rematch keeps each site's WordPress sources
  in order. To add the local file to an earlier scan, give both files
  and `--replace-advisories` for that inventory.
  A finding missing from a smaller file proves
  no fix.
- For [nightly scans](schedule.md#local-advisories), set
  `FLEETRUNE_EXTRA_ADVISORIES` to the path of your file. Set
  `FLEETRUNE_ADVISORY_AGES=local:30d` for the same limit on scans and
  rematches. For several limits give one pair per line. To check just
  one site, add `--advisories=FILE` after the directory and a tab in
  [sites.txt](scan-many-sites.md#make-a-list).

## Record a reviewed exception

If a finding belongs to another edition or you verified a backport,
[accept that finding](accept-findings.md) with its advisory ID, type,
slug, a site label where possible, a reason and an expiry date. Use
`--accepted=FILE` on the relevant check. Scan again after upgrades. A rule
can apply to a later version too. The finding stays visible. An
[accepted file](../reference/accepted-file.md) cannot add a missing
advisory, map a slug or attest that a plugin is safe.
