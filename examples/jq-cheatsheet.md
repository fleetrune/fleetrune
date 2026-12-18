# jq cheat sheet for FleetRune inventories

Every line below was run against the sample inventories in
`testdata/inventories/` (run from the repository root), with the output shown
underneath. Field meanings are in the [inventory schema](../docs/reference/inventory-schema.md).

Two rules make these filters correct, not just convenient:

- `null` means "not available or not checked", `[]` means "checked, none
  found". `.plugins[]?` skips a `null` list silently, so when a missing list
  matters, test for `null` explicitly (see "not checked" below).
- `label` is optional. `.label // input_filename` falls back to the file
  name.

## One site

Site name, falling back to the file name:

```sh
jq -r '.label // input_filename' testdata/inventories/dental.json
```

```text
testdata/inventories/dental.json
```

Checks that did not finish (`skipped` is normal and left out):

```sh
jq -r '.checks[] | select(.status != "ok" and .status != "skipped") | "\(.id): \(.status) (\(.reason))"' testdata/inventories/clinic.json
```

```text
plugins: partial (symlink_skipped)
themes: failed (not_found)
```

High and critical findings with the fix:

```sh
jq -r '.findings[]? | select(.severity == "critical" or .severity == "high") | [.severity, .slug, .installed_version, (.fixed_version // "no fix"), (.cve // .advisory_id)] | @tsv' testdata/inventories/acme-shop.json
```

```text
critical	contact-form-7	5.3.1	5.3.2	CVE-2020-35489
high	woocommerce	8.2.0	8.2.1	CVE-2023-52222
```

Components that could not be checked against the dataset (check them by
hand):

```sh
jq -r '.advisories.undetermined[]? | "\(.component_type) \(.slug) \(.entry_id // "")"' testdata/inventories/clinic.json
```

```text
plugin legacy-booking legacy-booking/legacy-booking.php
```

Plugins with a custom update source (premium or forked; findings for them
are low confidence):

```sh
jq -r '.plugins[]? | select(.origin_hint == "custom_update_source") | .entry_id' testdata/inventories/events.json
```

```text
gravityforms/gravityforms.php
```

Which dataset a scan used:

```sh
jq -r '.advisories | if . == null then "no dataset" else "\(.source), fetched \(.fetched_at)" end' testdata/inventories/florist.json testdata/inventories/dental.json
```

```text
wordfence, fetched 2026-11-30T08:00:00Z
no dataset
```

Plugin list as CSV with a header:

```sh
jq -r '["site","slug","version"], (.label as $l | .plugins[]? | [$l, .slug, (.version // "")]) | @csv' testdata/inventories/acme-shop.json
```

```text
"site","slug","version"
"acme-shop","akismet","5.3"
"acme-shop","contact-form-7","5.3.1"
"acme-shop","woocommerce","8.2.0"
"acme-shop","wordpress-seo","21.5"
```

`@csv` quotes every value but does not defuse spreadsheet formulas; for
spreadsheets prefer `fleetrune fleet ... --format=csv`, which does.

## Many sites

Status and finding count per site; "not checked" when the site was scanned
without a dataset (a count of 0 would be wrong):

```sh
jq -r '[(.label // input_filename), .status, (if .findings == null then "not checked" else (.findings | length | tostring) end)] | @tsv' testdata/inventories/*.json
```

```text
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

```sh
jq -r 'select(any(.plugins[]?; .slug == "woocommerce" and .version == "8.2.0")) | .label // input_filename' testdata/inventories/*.json
```

```text
acme-shop
gallery
gallery
```

For version ranges use `fleetrune fleet find SLUG DIR --version='<8.2.1'`;
jq compares versions as strings, which gets `8.10` vs `8.9` wrong.

Most common plugins across the fleet:

```sh
jq -s -r '[.[] | .plugins[]? | .slug] | group_by(.) | map([length, .[0]]) | sort_by(-.[0]) | .[:5][] | @tsv' testdata/inventories/*.json
```

```text
8	akismet
6	woocommerce
5	contact-form-7
2	elementor
1	bedrock-autoloader
```

## Comparing two scans byte for byte

For two scans of an unchanged site with the same FleetRune build and the
same dataset, `collected_at` is the only field that differs (unless the
dataset crossed the staleness limit in between, which changes the
advisories check). Drop it and sort keys (any POSIX shell):

<!-- docs-check: skip (before.json and after.json are your own files) -->
```sh
jq -S 'del(.collected_at)' before.json > before.cmp.json
jq -S 'del(.collected_at)' after.json > after.cmp.json
diff before.cmp.json after.cmp.json
```

In bash or zsh the same fits on one line:
`diff <(jq -S 'del(.collected_at)' before.json) <(jq -S 'del(.collected_at)' after.json)`.

For a readable component-level diff use `fleetrune fleet diff BEFORE AFTER`.
