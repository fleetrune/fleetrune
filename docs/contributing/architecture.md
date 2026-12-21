# Architecture

How the code is organised, how data flows through it, which rules hold it
together and how they are enforced, and how to add a check. For the
reasoning behind the security rules see [Threat model](../security/threat-model.md);
for building and testing see [building and testing](build.md).

## Three programs, one module

This page describes `next`. The [uploader](../guides/upload-to-cloud.md) is
unreleased. FleetRune Cloud is not publicly available yet.

Module `github.com/fleetrune/fleetrune`, Go standard library plus one
dependency (`golang.org/x/sys`, used only by `internal/fsread` and
`internal/outdir` on Unix). The Windows reader uses only the standard library.

| Binary | Package | Role | Network |
| --- | --- | --- | --- |
| `fleetrune` | `cmd/fleetrune` | scan, scan-all, rematch, accept, report, fleet views, validate, schema, help | none: no `net`, `os/exec`, `plugin`, `crypto/tls` in its dependency graph |
| `fleetrune-advisories` | `cmd/fleetrune-advisories` | fetch, convert and inspect advisory datasets | yes; never reads a site |
| `fleetrune-upload` | `cmd/fleetrune-upload` | preview, redact and send inventories to a hosted service | yes, only with `--send`; never reads a site |

They share types (`internal/model`), the dataset reader/writer
(`internal/advisory`), the safe file opener (`internal/safeopen`) and the
version string (`internal/buildinfo`), not a process. The uploader also uses
`internal/report` to check inventories.

The [SSH collector](../guides/collect.md) is in `examples/`. The scripts run SSH and
rsync. Only a local directory passes to the scanner, with the same layout flags as for
a site on disk. Under systemd, `check-sites.sh --copy-only` writes the list of copies
for `nightly.sh` under a separate account. A failed transfer gets `--copy-failed` in
both that list and the single-account cron job.

## Package map

<!-- docs-check: skip (package diagram) -->
```text
cmd/fleetrune ─────────┬─> internal/scanner ─┬─> internal/fsread ──> golang.org/x/sys (Unix)
  (CLI, exit codes,    │                     ├─> internal/wordpress ─┐
   help, fleet CLI)    │                     ├─> internal/composer ──┤ (take an fsread.FS)
                       │                     ├─> internal/advisory   │
                       │                     ├─> internal/accepted ──┤ (marks findings)
                       │                     └─> internal/report     │
                       ├─> internal/accepted ──> internal/report, internal/safeopen, internal/pathid
                       ├─> internal/exploited ──> internal/optionfile, internal/model
                       ├─> internal/fleet ──> internal/report (Decode, Validate)
                       ├─> internal/brief ──> internal/fleet, internal/report
                       ├─> internal/report
                       ├─> internal/outdir (scan-all, rematch, accept, client reports) ──> internal/pathid
                       └─> internal/safeopen, internal/pathid, internal/buildinfo
                                   all ──> internal/model, internal/policy

cmd/fleetrune-advisories ──> internal/feed ──> internal/advisory ──> internal/model, internal/policy
                              (net/http)

cmd/fleetrune-upload ──> internal/upload ──> internal/report ──> internal/model, internal/policy
                          (net/http)
```

| Package | Responsibility |
| --- | --- |
| `internal/policy` | Compile-time limits (8 KiB headers, 10,000 directory entries, 256 MiB dataset, ...) and fixed paths. Nothing at run time can widen them. |
| `internal/model` | Every shared type: `Inventory`, `Plugin`, `Theme`, `Finding`, `Check`, the advisory dataset; status, reason and severity constants; `fields.go` documents every output field (printed by `--list-data-fields`). A change here is a schema change. |
| `internal/fsread` | The **only** code that touches the scan target. `Open(root)` returns a confined, read-only `FS` (`Kind`, `ReadHead`, `ReadAll`, `ReadDir`) with a directory-entry budget and a deadline. Linux: `openat2` with `RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS`; macOS: `O_NOFOLLOW_ANY`; fallback: per-component `O_NOFOLLOW` walk. The [Windows build](build.md#windows) uses `NtCreateFile` relative to each directory and refuses every reparse point. Other builds refuse to scan. `MemFS` is an in-memory `FS` for tests. Design and residual risks: `root_doc.go`. |
| `internal/wordpress` | Layout detection (standard, Bedrock, overrides), core version from `version.php`, plugin, must-use plugin and theme discovery and header parsing with WordPress's `get_file_data()` grammar. Returns the `core`, `plugins` and `themes` checks. |
| `internal/checksums` | Reads one local response or a bounded directory of them. Selects by version and package locale. `internal/wordpress` compares the listed paths through `fsread` under the scan deadline. |
| `internal/composer` | Reads `composer.lock` (name, version, group only). Returns the `composer` check. |
| `internal/advisory` | Streams and validates a dataset (`jsonguard` bounds depth and size), PHP-compatible `CompareVersions`, `Key` and `CompareReleases` for two spellings of one release (`readings` says which of them count for a component type), `Match` (findings, undetermined, `advisories` check, and for each component the version to update to, which it compares with every record about that component: `updates.go`), dataset `Write`. Versions of Composer packages have their own order (`composerversion.go`), and `merge.go` joins two reports of one vulnerability. No network imports. |
| `internal/accepted` | The accepted file (`--accepted`): `Load` checks its place, size and every rule and refuses it as a whole; `Apply` marks the findings of one inventory and changes nothing else; `Warnings` names entries nothing matched. One `File` serves all sites of a `scan-all` run. `Edit.CheckData` checks the CVEs of one decision against the local exploited list. `Edit.Apply` checks the existing list and its replacement with `Parse`. |
| `internal/report` | `Render` (text, JSON, Markdown), `Decode` (strict, bounded), `Validate` (schema rules plus cross-field rules), `Sanitize` (`textfmt`), `--explain` texts. |
| `internal/scanner` | Orchestration: validate options, check each dataset is outside the root, `fsread.Open`, `wordpress.Scan`, optional `composer.Scan`, optional `advisory.Match`, status, marks for accepted findings, final `Validate`. Also `Plan` for `--dry-run` (opens nothing). Maps errors to kinds the CLI turns into exit codes. |
| `internal/fleet` | Loads inventory JSON files (never sites), and builds the `summary`, `updates`, `findings`, `components`, `coverage`, `find` and `diff` views in text, Markdown, CSV and JSON. Client Markdown uses the same inventories and comparison rules. The brief leaves out reasons, so it cannot supply a monthly report. |
| `internal/brief` | The brief for an AI assistant (`fleet brief`) and the check of the answer (`fleet check-answer`). `build.go` copies an allowlist of inventory fields, each through a function in `safe.go`; `answer.go` has the rules; `render.go` the Markdown and the work list. Reads no files. |
| `internal/releases` | Streams and validates the local release file once before scanning, then compares installed versions with public releases. Uses `advisory.CompareReleases`. |
| `internal/exploited` | The list of known exploited vulnerabilities (`--exploited`): reads it strictly and as a whole, decides whether it is stale, and marks findings by CVE number. |
| `internal/wpcli` | Reads a saved list outside every site. Matches exact names to installed plugins and themes. A known state needs inventory 1.3. The list metadata needs 1.4. |
| `internal/optionfile` | What the files for `--accepted` and `--exploited` have in common: resolving the path, refusing one inside a site, and the size limit. |
| `internal/feed` | HTTP client, one converter per source (`wordfence.go`, `osv.go`, `kev.go`, `releases.go`), and the cancellable atomic write. Network code, as in `internal/upload`. |
| `internal/upload` | The HTTP client for the hosted service (one request, no redirects, few retries, bounded answers), the token and its file, the sites file, and `Redact`. `Redact` cuts values out of the original bytes, then decodes the result and compares it with what it should be, so nothing else can change. |
| `internal/safeopen` | Opens the few files read from outside a scan root (dataset, accepted file, inventories, `convert --in`, `--sites-file`) on Unix with `O_NONBLOCK|O_NOFOLLOW` and checks the open handle with `fstat`. On Unix `Resolve` follows at most 8 links for `--advisories`, `--accepted` and `inspect`. On Windows `safeopen` refuses a final reparse point. The scanner registers its handle walk with `safeopen` at startup to check the parents too. The fetcher and uploader rely on you to control the directory. Errors are path-free sentinels. |
| `internal/pathid` | `Inside(path, root)`: is a path inside a directory, by the identity of each parent (`os.SameFile`), so letter case, `..` and symlinks do not fool it. Used for the dataset, the accepted file and `scan-all --out`. |
| `internal/outdir` | The **only** code in the scanner that writes files: creates the `scan-all --out` or `rematch --out-dir` directory (0700), refuses one that other users could write to or rename (checked on handles, up to `/`), and writes each inventory to a temporary file and renames it (0600). `OpenReports` checks a new or empty directory for client Markdown. `EditJSON` locks an existing directory for `accept` and uses the same atomic writer. Writes are relative to the opened directory. Windows refuses `Check` and `Open` before any file access. |
| `internal/buildinfo` | The version string shared by all three programs, set at link time with `-X github.com/fleetrune/fleetrune/internal/buildinfo.Version=...` (default `0.6.0-dev`). |
| `internal/clock` | The current time for dates and ages. Deadlines and elapsed time keep running even when a test fixes the date. |
| `schemas/` | `inventory-v1.json`, `advisories-v1.json`, `accepted-v1.json`, `exploited-v1.json`, `brief-v1.1.json` and `answer-v1.json` (JSON Schema 2020-12), embedded in the binary for `fleetrune schema`. Tests check that real output validates. `inventory-v1.0.json` and `advisories-v1.0.json` are the schemas of 0.1, kept unchanged for the documentation site. `inventory-v1.1.json` is the schema from 0.3.1. `inventory-v1.2.json` is the schema from 0.4.0. `inventory-v1.3.json` is the schema from 0.5.0. `brief-v1.json` stays at 1.0. |
| `skills/fleetrune/` | The [Agent Skill](../guides/ai-assistant.md#1-install-the-skill) for Claude Code and Codex: text only, not in the release archives. `cmd/fleetrune/skill_test.go` checks that every command, flag, field and code it names exists. |

## Data flow of a scan

<!-- docs-check: skip (scan flow diagram) -->
```text
argv ─> cmd/fleetrune: parse flags (strict), build scanner.Options
        │  usage error ─> exit 2
        │  accepted.Load(file, roots) if --accepted: read once, outside every
        │  root, valid as a whole ─> else exit 2
        v
scanner.Run
  1. ValidateOptions (client and label grammar, override grammar, max age)
  2. dataset path must be outside the root ─> else exit 2
  3. fsread.Open(root): resolve the root once; refuse /, $HOME and above ─> exit 4;
     unsupported OS ─> exit 4; missing / not a dir ─> exit 2
  4. wordpress.Scan(fs): detect layout ─> none or two ─> exit 3
       core: ReadHead(version.php, 64 KiB) ─> literal $wp_version and $wp_local_package
       plugins: ReadDir(plugins) ─> ReadHead(entry, 8 KiB) ─> headers
       mu-plugins, themes likewise
       each part ─> a Check {status, reason}
     With --component, wordpress.ScanComponent(fs) reads one header
     from the repository root and skips core and the other type.
     Use the explicit slug, then Text Domain, then the checkout name.
     Keep the source in 1.4. A folder guess makes the selected check
     partial with reason slug_guess or multiple.
  5. composer.Scan(fs) if --include-composer or --component
  6. advisory.Match(datasets, inventory) if --advisories: one dataset after
     the other. Share the comparison budget across files. Stream records,
     look each up in a (type, slug) index of the components, compare
     versions (under the deadline and a comparison budget; either exceeded
     ─> advisories failed, never "none found"), collect findings with the
     lowest fixed version above the installed one, and undetermined
     entries. Join WordPress reports by installation and CVE, then
     join Composer reports. Keep branch reviews for one scan only.
     Compare the last day, if given, with the UTC day of collection
     ─> advisories Check; bad dataset ─> exit 2
     wpcli.File.Apply if --wp-cli, after matching
  7. wordpress.VerifyChecksums if --core-checksums, schema 1.2
     no matching file or version.php differs ─> partial
     compare the remaining eligible files even if version.php differs
     status = partial if any check partial/failed
     exploited.List marks findings if --exploited
  8. accepted.File.Apply(inventory) if --accepted: after everything else is
     settled, so it cannot change it; needs at least schema version 1.1
     advisory.SetUpdates(inventory) if 1.1 or later: update_to, and update_advice with
     schema version 1.2 when update_to cannot say what the table names
     releases.File.Apply if --releases, schema 1.2, independent of findings
  9. report.Validate(inventory) ─> internal error if it ever fails
        v
cmd/fleetrune: report.Render to stdout (8 MiB cap ─> exit 4, nothing written)
        warnings to stderr; exit 0 / 1 (partial) / 5 (--fail-on,
        open findings and, with checksums, core differences)
        / 6 (--fail-on=incomplete, gaps at scan time)
```

`scan` writes nothing except stdout and stderr; a failed stdout write is
exit 4. The deadline (30 s) is checked by `fsread` between system calls and
by `Match` during matching.

`scan-all` runs the same `scanner.Run` once per site, sequentially, each
with its own deadline. Before the first site it checks that `--out` is
outside every root (`pathid.Inside`) and opens it with `outdir.Open`; each
inventory is rendered as JSON and handed to `outdir.Write`. Status lines go
to stdout as each site finishes, then a `fleet summary` of the inventories
just written.

`rematch` validates the saved inventories before writing. It keeps only the
names between passes, then reads and checks one inventory at a time.
The first pass checks that each saved WordPress source has a file.
The matcher checks the headers again and processes the files in the
saved order for each site. With `--replace-advisories` it uses argument
order for all sites.
`scanner.Rematch` keeps the file checks and drops earlier findings and marks.
It shares `matchAdvisories` and `finish` with `scanner.Run`. Dataset age
and acceptance use the comparison time. Collection age uses `collected_at`.
A clock more than 24 hours ahead rules out that input only. `matched_by`
identifies the matcher for version checks. `scanner_version` stays with
the collection. The uploader checks the rematch mark before redaction.
`outdir.OpenEmpty` requires a new or empty destination. Each report must
fit the JSON limit before the command writes it or its array separator.

`--client` supplies a client ID for one site in format 1.3. `fleet.Clients`
partitions saved inventories by that field. With `--sites`, the CLI matches
the current inventories by client ID and label. It passes missing labels
separately so they cannot count as clean scans. Client reports split both
months before comparing site labels. Briefs leave out the client ID and
activation states. The matcher tracks slugs with no record only when asked.
A rematch repeats that comparison. Activation list details stay with
the collection. Briefs keep attribution from each dataset.
The uploader refuses component scans. For sites it combines WordPress
metadata into one summary and drops extra WordPress reports from
`also_reported`. It leaves out coverage, activation list details and the
mark and date of a Composer branch checked by hand. With packages
included, the advisory check becomes partial again.
The uploader removes the client ID and restores `active: null`
for Cloud. The six checks and update advice still need 1.2.

## Rules and how they are enforced

| Rule | Enforcement |
| --- | --- |
| The scanner never imports network, subprocess or plugin code, `internal/feed` or `internal/upload` | `TestNoNetworkImports` (cmd/fleetrune) walks `go list -deps`; `TestNoNetworkImports` (internal/advisory) keeps the shared package clean; `TestA18FetcherSeparation` checks the built binaries with `go tool nm`; `TestNoRawSocketOrExecReachable` (cmd/fleetrune) and `TestScannerLinkGraph` (tests/security) walk the linker's call graph (`-ldflags=-dumpdep`) for raw socket and exec calls; `make guard` checks the package graph for six platforms, symbols on the host and the link graph for Linux and macOS |
| The networked programs contain no code that reads a site or runs a program | `TestA18FetcherSeparation`, `TestUploaderSeparation` (cmd/fleetrune-upload), `make guard` |
| Nothing is sent without `--send` on the command line | `TestPreviewIsTheDefaultAndSendsNothing` |
| A report format the preview cannot describe is not sent | `knownSchemas` in `internal/upload`; `TestRedactRefuses`, `TestRedactUnknownFormat`, `TestRedactNewerFormat`. A new schema version needs a new line in the preview first |
| The scanner writes files only through `internal/outdir` | `TestScannerLinkGraph` fails if any scanner code other than `internal/outdir` can reach a call that creates, renames, removes or changes the mode of a file; `tests/security/strace-test.sh` allows write-type system calls only on paths inside the `scan-all --out` directory |
| Only `internal/fsread` touches the scan target | Parsers take an `fsread.FS`, never a path; `TestPlanOpensNothing`, `TestDryRunReadsNothing`; code review (no automated import check for `os.Open` in other packages) |
| `golang.org/x/sys` only in `internal/fsread` and `internal/outdir` | `go.mod` has one requirement; code review |
| Only `internal/fsread/nt_windows.go` imports `unsafe` in the scanner | `TestNoCgoOrUnsafeInScannerSources` and `TestWindowsBindings` check the DLL and procedure names, structure layout operations and pointer conversions |
| Site files are opened read-only | Windows requests read access and `FILE_OPEN`. On Unix `fsread` panics on any write or create flag (`TestWriteFlagsPanic`); `TestA06NoWrites`; `tests/security/strace-test.sh` |
| Files outside the root refuse final links and use non-blocking opens on Unix | `internal/safeopen` (`TestOpen`); `TestDatasetFIFOSwap` (slow security suite) |
| Every stdout write is checked | each command writes through one helper that turns a failure into exit 4; `TestStdoutWriteFailure*`, tests/security `TestDevFull` (Linux) and `TestClosedPipe` |
| Unknown is `null`, never "safe", "absent" or "inactive" | `report.Validate` and the schema; table tests per parser |
| Output is deterministic | sort functions in each package; golden files in `internal/report/testdata` |
| Only `internal/clock` uses `time.Now`, `time.Since` or `time.Until` in production code | `TestClockImports` checks the Go source for all platforms. [Testing dates](build.md#testing-dates) covers the test clock and the release check |
| Output is schema-valid | `report.Validate` runs on every scan before rendering; `TestGoldenJSONValidatesAgainstSchema`, `TestSchemaPatternsAndLimitsMatchCode` and `TestSchemaRejectsWhatValidateRejects` keep the JSON Schema and the code in step |
| Hostile strings never reach the terminal raw | `textfmt.Sanitize` in every renderer; `FuzzSanitize`, `TestHostileStringsNeverReachOutput` |
| Synthetic fixtures only | review; `testdata/sites/README.md` documents each fixture |
| `gofmt`, `go vet` for every OS | `make fmt-check`, `make vet` (includes `GOOS=windows`) |

## Semantics fixed in the code

- Plugin `slug`: folder name for folder plugins, file name without `.php`
  for single-file and must-use plugins. `entry_id`: path relative to
  `plugins/` or `mu-plugins/`, e.g. `woocommerce/woocommerce.php`,
  `hello.php`.
- Identifier grammar: `[A-Za-z0-9._-]`, 1 to 200 bytes, not starting with
  `.` or `-`. Other names are not opened and give `unsafe_entry`;
  FIFOs, sockets and devices give `special_file`.
- Version grammar: 1 to 64 bytes of `[A-Za-z0-9.+_~-]` with a digit;
  anything else is unknown (`null`).
- More than one distinct problem in one check gives reason `multiple`.
- `status` is `partial` iff any check is `partial` or `failed`.
- Core is type `core`, slug `wordpress` in findings and references.
- Findings include inactive plugins at full severity. Plugins with
  `origin_hint: custom_update_source` get confidence `low`.
- In the advisories check, partial wins over stale (reason `multiple` when
  both apply); each dataset keeps its own `stale` flag. Stale
  means `fetched_at` or `feed_updated_at` older than the source's age limit, or
  more than 24 hours after the scan.
- `fixed_version` of a finding is the lowest of the record's
  `fixed_versions` that is above the installed version (one per maintained
  branch), or `null`. `fixed_version_branch_dependent` is true when there
  are several and the chosen one is inside an affected range.
- JSON and CSV are sorted byte-wise; text and Markdown use natural order
  (`textfmt.NaturalCompare`), applied when rendering. Core path lists use natural order in all formats.
- `internal/report` derives coverage from checks, component versions and
  dataset metadata for both new and saved inventories. The complete count
  uses the scan status. `ComponentNames.Groups` in `internal/report`
  groups one advisory on one installed component of one site. It keeps
  the entry indexes for the details. Work lists use all open findings
  on the component to choose the checked update, even with a filter.
  A missing optional lockfile uses the 1.2 reason
  `optional_not_found`. The nightly job saves the sorted set of coverage
  warnings with the last reported inventories.

- Informational notices are findings with severity `unknown`. They are
  listed last and never counted as vulnerabilities or by `--fail-on`.
- An accepted finding keeps its place and severity; only the marks `accepted` and
  `expired_acceptance` are added. A scan's marks are judged by the UTC day of
  `collected_at`. `fleetrune report` and the fleet views other than `diff` let an acceptance lapse by
  today's date (`report.AsOf`), and never bring one back.
- Must-use plugins in a `mu-plugins/` subfolder are listed when the PHP
  file has a `Plugin Name` header (slug: the folder).

## Version comparison contract

Use [compare-cases.json](../../testdata/versions/compare-cases.json) as the
contract for other implementations. Copy the table and run every pair in
both directions. Add an example here when changing the rules.
`TestCompareCases` checks the key and the advisory ranges.
`FuzzVersionKey` compares the key with both readings.

Keep `a` and `b` as written. For each, derive `advisory.Key(type, version)`.
The key is local to the comparison. Never put it in a report.

- For `composer`, use `CompareComposer` as written, without trimming.
  It pads numbers to four parts, recognises stability names and ignores
  build metadata. A tie means `same_release`. Branches have no order.
- For core, plugins and themes, trim only ASCII space, tab, CR and LF
  at either end. Require 1 to 64 bytes of `[A-Za-z0-9.+_~-]` with an
  ASCII digit. A build name after `+` has no order. Keep the numeric
  separator when only digits and dots follow the first `+`, as in `1.0+2`.
- For every type, if either version has no order, `comparable` and
  `same_release` are false. Ignore `order` (stored as 0).
- Remove one leading `v` or `V` and an optional dot if a digit follows
  immediately. Fold the whole words `dev`, `alpha`, `beta`, `rc`,
  `pl` and `patch` to lower case for both `order` and `same_release`.
  Keep other words as written.
- For `order`, drop one final `-src`. Split as in PHP `version_compare`.
  Compare the leading numeric parts by value, padding with zeroes. Compare
  the remaining parts as suffixes of `0.` with the same PHP rules.
  `-1` means `a` is older, `1` newer and `0` a tie. Dates get no special
  treatment. See `canonicalize` and `specialForms` in `internal/advisory/version.go`.
- For `same_release`, compare the normalised parts as text. Use the same
  separators and numeric values as for order. Keep the words, including
  unknown ones. Never expand aliases. `1.0-PATCH1` and `1.0-patch1` name
  one release. `1.0-p1` and `1.0-pl1` tie with it and each other, but
  all three count separately. The same rule keeps `a` apart from `alpha`
  and `b` apart from `beta`.
  For core, drop `-src` and trailing zero parts of the leading number.
  Keep a zero after a suffix, as in `6.9-RC1.0`. For plugins and themes
  keep the tag too, including `-src` and all numeric parts.

The scanner reads `+` as a separator in WordPress advisory ranges and
core checksum selection. A plugin or theme [range](../reference/matching.md#two-spellings-of-one-release)
counts if either the tag or the release order puts the version in it.
Test both ends in the same reading. Tag order breaks ties when picking fixes.

Inside one inventory, use the
exact string to identify the entry a finding belongs to. Two plugins in
different directories can have the same entry ID.

## How to add a check

Adding a check changes what FleetRune reads and what it outputs, so it is a
data-collection change and a schema change. Expect review to ask why it is
needed and what it could leak. Steps, using a hypothetical "drop-ins"
check (`wp-content/*.php` drop-ins such as `object-cache.php`) as example:

1. **Policy.** Add fixed paths and limits to `internal/policy`. No globs
   that reach deeper than needed; reuse the 8 KiB header limit where it
   fits.
2. **Model.** Add the output type and a `Check` ID constant in
   `internal/model`, plus field documentation in `fields.go`
   (`TestFieldsCoverInventory` fails until you do). Decide the
   schema version change ([compatibility policy](../reference/inventory-schema.md#compatibility-policy)): a new
   array field and a new check ID; the sixth check was added before 1.2 was frozen. A new check ID is a major change under
   the policy, so this needs discussion first.
3. **Parser.** A package (or a file in `internal/wordpress`) that takes an
   `fsread.FS`, never a path, and returns `(data, model.Check)`. Validate
   every value against a grammar; unknown is `nil`. Sort the output.
4. **Scanner.** Call it from `scanner.Run`, add its paths to `Plan` so
   `--dry-run` shows them, and to the `--explain` and `--list-checks` texts.
5. **Schema.** Update `schemas/inventory-v1.json` and `report.Validate`.
6. **Brief.** Decide in `internal/brief/leak_test.go` whether the field may go into
   `fleet brief`. The answer is no, unless an assistant needs it and it cannot hold a name
   or any text of a site.
7. **Renderers.** Text and Markdown in `internal/report`; fleet views if it
   should be aggregated.
8. **Fixtures and tests.** Synthetic fixture files in `testdata/sites`,
   including hostile ones (huge files, symlinks, bad names, control
   characters); table tests; a fuzz target for any new parser; a canary
   file next to it that must never be read.
9. **Docs.** [Data collection](../security/data-collection.md), [Inventory schema](../reference/inventory-schema.md),
   [Command-line reference](../reference/cli/_index.md), CHANGELOG.

What will not be accepted: anything that executes site code, follows
symlinks, reads configuration or credential files, opens the database,
or adds network access to the scanner.

## Adding an advisory source

See [adding a source](adding-a-source.md). It touches only
`internal/feed` and `cmd/fleetrune-advisories`; the scanner does not change.
