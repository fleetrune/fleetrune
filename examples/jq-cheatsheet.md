# jq cheat sheet for FleetRune inventories

Run these commands from the repository root. `make docs-check` runs them
against the sample inventories in `testdata/inventories/` and checks the output. Field meanings are in the [inventory schema](../docs/reference/inventory-schema.md).

Two rules make these filters correct, not just convenient:

- `null` means "not available or not checked", `[]` means "checked, none
  found". `.plugins[]?` skips a `null` list silently, so when a missing list
  matters, test for `null` explicitly (see "not checked" below).
- `label` is optional. `.label // input_filename` falls back to the file
  name.

## One site

Site name, falling back to the file name:

```console
$ jq -r '.label // input_filename' testdata/inventories/dental.json
testdata/inventories/dental.json
```

Checks that did not finish (`skipped` is normal and left out):

```console
$ jq -r '.checks[] | select(.status != "ok" and .status != "skipped") | "\(.id): \(.status) (\(.reason))"' testdata/inventories/clinic.json
plugins: partial (symlink_skipped)
themes: failed (not_found)
```

High and critical findings with the fix:

```console
$ jq -r '.findings[]? | select(.severity == "critical" or .severity == "high") | [.severity, .slug, .installed_version, (.fixed_version // "no fix"), (.cve // .advisory_id)] | @tsv' testdata/inventories/acme-shop.json
critical	contact-form-7	5.3.1	5.3.2	CVE-2020-35489
high	woocommerce	8.2.0	8.2.1	CVE-2023-52222
```

Components that could not be checked against a WordPress dataset (check them by
hand):

```console
$ jq -r '(.advisories, .additional_advisories[]?) | .undetermined[]? | "\(.component_type) \(.slug) \(.entry_id // "")"' testdata/inventories/clinic.json
plugin legacy-booking legacy-booking/legacy-booking.php
```

Plugins with a custom update source (premium or forked; findings for them
are low confidence):

```console
$ jq -r '.plugins[]? | select(.origin_hint == "custom_update_source") | .entry_id' testdata/inventories/events.json
gravityforms/gravityforms.php
```

Which WordPress datasets a scan used:

```console
$ jq -r '(.advisories, .additional_advisories[]?) | if . == null then "no dataset" else "\(.source), fetched \(.fetched_at)" end' testdata/inventories/florist.json testdata/inventories/dental.json
wordfence, fetched 2026-11-30T08:00:00Z
no dataset
```

Plugin list as CSV with a header:

```console
$ jq -r '["site","slug","version"], ((.label // input_filename) as $l | .plugins[]? | [$l, .slug, (.version // "")]) | @csv' testdata/inventories/dental.json
"site","slug","version"
"testdata/inventories/dental.json","akismet","5.3"
"testdata/inventories/dental.json","woocommerce","7.9.0"
```

`@csv` quotes every value but does not defuse spreadsheet formulas; for
spreadsheets prefer `fleetrune fleet ... --format=csv`, which does.

## Many sites

Status and finding count per site; "not checked" when the site was scanned
without a dataset (a count of 0 would be wrong):

```console
$ jq -r '[(.label // input_filename), .status, (if .findings == null then "not checked" else (.findings | length | tostring) end)] | @tsv' testdata/inventories/*.json
acme-shop	complete	3
Bäckerei Müller	complete	2
clinic	partial	1
testdata/inventories/dental.json	complete	not checked
events	complete	4
florist	complete	0
gallery	complete	3
gallery	complete	3
```

(`gallery` appears twice because the directory holds a before and an after
scan of one site. Keep one inventory per site per directory.)

Sites running one exact plugin version:

```console
$ jq -r 'select(any(.plugins[]?; .slug == "woocommerce" and .version == "8.2.0")) | .label // input_filename' testdata/inventories/*.json
acme-shop
gallery
gallery
```

For version ranges use `fleetrune fleet find SLUG DIR --version='<8.2.1'`;
jq compares versions as strings, which gets `8.10` vs `8.9` wrong.

Most common plugins across the fleet:

```console
$ jq -s -r '[.[] | .plugins[]? | .slug] | group_by(.) | map([length, .[0]]) | sort_by(-.[0], .[1]) | .[:5][] | @tsv' testdata/inventories/*.json
8	akismet
6	woocommerce
5	contact-form-7
2	elementor
1	bedrock-autoloader
```

## Comparing two scans byte for byte

To ignore the time of the scan, drop `collected_at` and sort the keys. A change
in the age of the data can still change the result of the advisory check.
These two scans differ, so `diff` ends with 1. For identical files it prints
nothing and ends with 0.

In any POSIX shell, save the two files in a private temporary directory:

```console
$ before=testdata/inventories/gallery-before.json
$ after=testdata/inventories/gallery-after.json
$ dir=$(mktemp -d)
$ jq -S 'del(.collected_at)' "$before" > "$dir/before.json"
$ jq -S 'del(.collected_at)' "$after" > "$dir/after.json"
```

<!-- docs-check: exit 1 (the gallery site changed) -->
```console
$ diff "$dir/before.json" "$dir/after.json"
[...]
<       "installed_version": "5.3.1",
[...]
```

In Bash or zsh, compare the same files without saving the output of jq:

<!-- docs-check: exit 1 (the gallery site changed) -->
```console
$ diff <(jq -S 'del(.collected_at)' "$before") <(jq -S 'del(.collected_at)' "$after")
[...]
<       "installed_version": "5.3.1",
[...]
```

For a readable component-level diff use `fleetrune fleet diff BEFORE AFTER`.
