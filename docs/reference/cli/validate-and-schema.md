---
title: "fleetrune validate, schema, version"
description: "Check inventory files and accepted files, print the JSON Schemas, and show the version."
weight: 40
---

# fleetrune validate, schema, version

For scripts and integrations: check a file before you trust it, and get the
schema it must follow.

## fleetrune validate

<!-- BEGIN GENERATED: help validate -->

```text {class=flow}
Usage: fleetrune validate FILES-OR-DIRS... [--no-color]

Checks that each file is a valid FleetRune inventory: strict JSON (no unknown
or duplicate keys), every limit and grammar of schemas/inventory-v1.json, and
the cross-field rules (status matches the checks, findings present exactly
when a dataset was given). A directory stands for the *.json files directly in it,
as in the fleet views. For a rematch the line gives both dates, when the site
was read and when the saved versions were compared.

This build reads inventories through 1.4. Reading 1.3 needs FleetRune 0.5.0
or later. In 1.2 or later a numbered writer must be from the 0.3.1 line or
later. On a rematch that is matched_by. A scan in these formats cannot have
advisory data fetched more than 24 hours after collected_at.

An accepted vulnerabilities file (for --accepted) is recognised by its format
field and checked with the rules of a scan. The line says how many entries are
current, expire within 30 days or have expired; an expired entry is no error.
Only a scan can check that the file is outside the site.

Prints one line per file: valid files on stdout, invalid ones as errors on
stderr. Exit code 0 only when every file is valid, 4 when one is not, 2 for
invalid usage. --no-color is accepted for symmetry; the output is never
coloured.

Examples:
  fleetrune validate example.com.json
  fleetrune validate "$HOME/fleetrune/inventories/2026-12-15"
  fleetrune validate "$HOME/fleetrune/accepted.json"
```

<!-- END GENERATED -->

```console
$ fleetrune validate testdata/inventories
testdata/inventories/acme-shop.json: valid FleetRune inventory (schema 1.0, complete, scanned 2026-12-15 09:00 UTC)
[...]
```

<!-- docs-check: exit 4 -->
```console
$ fleetrune validate testdata/advisories/sample-advisories.json
fleetrune: error: testdata/advisories/sample-advisories.json: invalid: not a valid FleetRune inventory (unknown field "format")
```

Besides the schema, `validate` checks that the document is consistent:
every finding's installed version is the version of the component it names,
every undetermined component exists, each check appears once, and the
`skipped` counts are positive and not repeated. The error names the JSON
path (`findings[0].installed_version: differs from the component's
version`).

Absolute paths are shown by base name only.

An [accepted vulnerabilities file](../accepted-file.md) is checked too, with the rules
of a scan. Give the sample entries 90 days from today in a temporary copy.

```sh
accepted=$(mktemp -d)/accepted.json
jq '.accepted[].expires = (now + 90 * 86400 | strftime("%Y-%m-%d"))' examples/accepted.json > "$accepted"
```

```console
$ fleetrune validate "$accepted"
accepted.json: valid accepted vulnerabilities file (2 entries: 2 current)
```

The line also says how many entries expire within 30 days and how many have expired,
for example `5 entries: 4 current, 2 of them expiring within 30 days; 1 expired`. An
expired entry is valid, so the exit code is 0. Only a scan can tell that the file is
inside the site, or that an entry matches no finding.

## fleetrune schema

<!-- BEGIN GENERATED: help schema -->

```text {class=flow}
Usage: fleetrune schema inventory|advisories|exploited|accepted|brief|answer

Prints the JSON Schema (draft 2020-12) built into this binary:
  inventory    the output of fleetrune scan --format=json, versions 1.0 through 1.4
  advisories   a dataset written by fleetrune-advisories
  exploited    the list of known exploited vulnerabilities, also written by it
  accepted     the file of accepted findings you write for --accepted
  brief        the output of fleetrune fleet brief, versions 1.0 and 1.1
  answer       what an AI assistant writes for fleetrune fleet check-answer
```

<!-- END GENERATED -->

The output is identical to the files in `schemas/`. The fields are described in
[inventory schema](../inventory-schema.md), [advisory dataset](../advisory-dataset.md),
[known exploited vulnerabilities list](../exploited-list.md), [accepted vulnerabilities file](../accepted-file.md)
and [brief and answer](../brief-and-answer.md).

```sh
fleetrune schema inventory > "$HOME/fleetrune-inventory-v1.json"
fleetrune schema advisories
fleetrune schema exploited
fleetrune schema accepted
fleetrune schema brief
fleetrune schema answer
```

## fleetrune version

<!-- BEGIN GENERATED: help version -->

```text {class=flow}
Usage: fleetrune version   (or fleetrune --version)

Prints the FleetRune version, Go version and platform.
```

<!-- END GENERATED -->

`fleetrune --version`, `-v` and `version` are the same, and print the same
version as `fleetrune-advisories --version` (`0.5.0-dev` for a source build).

```sh
fleetrune version
```
