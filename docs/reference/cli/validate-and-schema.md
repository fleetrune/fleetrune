---
title: "fleetrune validate, schema, version"
description: "Check inventory files, print the JSON Schemas, and show the version."
weight: 40
---

# fleetrune validate, schema, version

For scripts and integrations: check a file before you trust it, and get the
schema it must follow.

## fleetrune validate

<!-- BEGIN GENERATED: help validate -->

```text
Usage: fleetrune validate FILES-OR-DIRS... [--no-color]

Checks that each file is a valid FleetRune inventory: strict JSON (no unknown
or duplicate keys), every limit and grammar of schemas/inventory-v1.json, and
the cross-field rules (status matches the checks, findings present exactly
when advisories are). A directory stands for the *.json files directly in it,
as in the fleet views.

Prints one line per file: valid files on stdout, invalid ones as errors on
stderr. Exit code 0 only when every file is valid, 4 when one is not, 2 for
invalid usage. --no-color is accepted for symmetry; the output is never
coloured.

Examples:
  fleetrune validate example.com.json
  fleetrune validate "$HOME/fleetrune/2026-12-15"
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

`validate` checks inventories, not an accepted file. To check that one, scan with
it: every mistake is found before the scan starts.

## fleetrune schema

<!-- BEGIN GENERATED: help schema -->

```text
Usage: fleetrune schema inventory|advisories|accepted

Prints the JSON Schema (draft 2020-12) built into this binary:
  inventory    the output of fleetrune scan --format=json
  advisories   the dataset written by fleetrune-advisories
  accepted     the file of accepted findings you write for --accepted
```

<!-- END GENERATED -->

The output is identical to the files in `schemas/`. The fields are described in
[inventory schema](../inventory-schema.md), [advisory dataset](../advisory-dataset.md)
and [accepted vulnerabilities file](../accepted-file.md).

```sh
fleetrune schema inventory > "$HOME/fleetrune-inventory-v1.json"
fleetrune schema advisories
fleetrune schema accepted
```

## fleetrune version

<!-- BEGIN GENERATED: help version -->

```text
Usage: fleetrune version   (or fleetrune --version)

Prints the FleetRune version, Go version and platform.
```

<!-- END GENERATED -->

`fleetrune --version`, `-v` and `version` are the same, and print the same
version as `fleetrune-advisories --version` (`0.2.0-dev` for a source build).

```sh
fleetrune version
```
