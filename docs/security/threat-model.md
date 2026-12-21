---
title: "Threat model"
description: "What FleetRune protects and against whom, the mitigation and test for each threat, and the risks that remain."
weight: 40
---

# Threat model

What FleetRune protects, against whom, how, which tests show it, and what
is left over. FleetRune 0.6 is new and has had **no external
security audit**. An internal adversarial test pass before 0.1.0 found no
critical or high problems, one medium, seven low and six informational, all
since fixed or accepted as described below. Its test
suite is in [tests/security](../../tests/security/README.md) and runs in CI.
Everything here is the project's own analysis; treat it as a starting point
for your own. A one-page summary for reviewers is in
[Security overview](_index.md).

Test names refer to Go tests (`go test ./... -run NAME`); paths are given
where the name alone is ambiguous.

## Assets

| Asset | Where | Why it matters |
| --- | --- | --- |
| Site secrets: `wp-config.php` (DB credentials, salts), `.env`, `auth.json`, keys | the scanned site | compromise of the client's site and data |
| Personal data: uploads, database dumps, logs | the scanned site | GDPR exposure for you and the client |
| Integrity of the site files | the scanned site | a scanner that writes is a scanner that can break production |
| The host running the scan | your laptop, CI runner or server | the scanner inherits its user's access |
| The inventory and report | stdout, then wherever you store it | a map of what is vulnerable where |
| The Wordfence API key | fetcher environment | quota, account abuse |
| The SSH collection key | the machine that makes copies | access to every site that lets that key in |
| The upload token | environment or a private file on the uploading machine | storing false reports for the sites of its collector |
| Correctness of findings | report | false "no known vulnerabilities" leads to inaction |
| Whoever reads the output | terminal, spreadsheet, Markdown renderer, your scripts | escape sequences, formula and link injection |

## Trust boundaries

<!-- docs-check: skip (trust boundaries diagram) -->
```text
            untrusted                         trusted (your choice)
  ┌──────────────────────────┐          ┌──────────────────────────┐
  │ site files (any content) │──read──> │ fleetrune (scanner)      │──stdout──> you / your tools
  └──────────────────────────┘          │ no network, no exec,     │
  ┌──────────────────────────┐          │ inventories or decisions │
  │ advisory dataset file,   │──read──> │ --out, --out-dir, --file │
  │ accepted file            │          │                          │
  └──────────────────────────┘          └──────────────────────────┘
              ^
              │ writes (atomic rename)
  ┌──────────────────────────┐          ┌──────────────────────────┐
  │ fleetrune-advisories     │<──TLS──> │ Wordfence feed (HTTPS)   │
  │ network, API key,        │          └──────────────────────────┘
  │ never sees a site        │
  └──────────────────────────┘

  ┌──────────────────────────┐          ┌──────────────────────────┐
  │ fleetrune-upload         │──TLS──>  │ hosted service (HTTPS)   │
  │ network, token; reads    │<─answer─ │ its answers: untrusted   │
  │ saved inventories only;  │          └──────────────────────────┘
  │ sends only with --send   │
  └──────────────────────────┘

  site server <──SSH── snapshot-rsync.sh ──> local copy ──> scanner
  forced command       collection key         untrusted
```

1. **Site ↔ scanner.** Everything in the site is attacker-controlled: file
   names, file content, symlinks, special files, sizes, the directory shape.
   The scanner treats it as hostile.
2. **Dataset ↔ scanner.** The dataset is untrusted input. A hostile dataset
   may produce wrong findings but must not crash the scanner, make it write,
   or escape its read confinement. The same holds for the accepted file
   (`--accepted`): you write it, but the scanner does not rely on that. A wrong one
   can change what `--fail-on` counts, never what a report lists. And for the list of
   known exploited vulnerabilities (`--exploited`), which can only add marks.
3. **Scanner ↔ fetcher.** Two binaries, no shared process. The fetcher has
   network code and the API key, takes no site path and reads no site. The
   scanner has no network code and never reads the key.
4. **Scanner ↔ output consumer.** Terminal, Markdown renderer, spreadsheet,
   `jq`. The scanner escapes what it emits; consumers must still handle it
   as data.
5. **Your machine ↔ hosted service.** `fleetrune-upload` is a third binary with
   its own credential, the token. Only reports you approved cross, and only with
   `--send`. What comes back is untrusted: it is bounded, cleaned and shown, and
   never decides what is sent or where. The service is not publicly available yet.
6. **Site server ↔ collection machine.** SSH and rsync run outside the scanner.
   The server enforces the key's rights. The scanner treats the copy as hostile like
   a live site. The [systemd example](../guides/collect.md#with-systemd) gives the
   scanner a separate account with no network or access to the collection key.

## Attacker models

**A1. Malicious site content.** Someone who controls files in a site you
scan: a compromised plugin, a hostile client, a malicious developer. Goals:
make the scanner read secrets, read outside the site, write, execute code,
hang or crash, inject into your terminal or report, or hide a vulnerable
plugin.

**A2. Malicious dataset.** Someone who can replace the dataset file you
pass to `--advisories` (shared CI cache, writable directory). Goals: crash
or hang the scanner, inject output, or suppress findings. The same person may be
able to replace the accepted file, to let a pipeline pass.

**A3. Compromised feed.** The feed provider or someone who has taken it
over, or a network attacker who defeats TLS. Same goals as A2, at scale,
plus attacking the fetcher.

**A4. Compromised release or dependency.** A malicious FleetRune binary,
image, Go toolchain or dependency (`golang.org/x/sys`). Goals: everything.

**A5. Hostile output consumer path.** Text from A1 or A2 that reaches a
terminal, a Markdown viewer, a spreadsheet or a script, aiming to run
commands, rewrite the screen, plant links or formulas.

**A6. Hostile or careless AI assistant path.** Text from A1 or A2 that an AI assistant takes for
an instruction, an assistant that reads or passes on more than it was given, and an answer that
is wrong. Only for those who use [a brief](../guides/ai-assistant.md).

**A7. Hostile or wrong upload target.** Someone who answers in place of the
hosted service: a proxy, a network attacker, a mistyped address, or the service
itself after a break-in. Goals: get the token or more reports than you approved,
inject into your terminal, or make you believe that something was stored.

## Security requirements

What the code must hold to. Comments in the code and tests use these IDs.

| ID | Requirement | Proved by |
| --- | --- | --- |
| S-01 | The scanner has no network code: no telemetry, online update check, DNS lookup or outbound request | `TestNoNetworkImports`, `TestScannerLinkGraph`, `scripts/guard.sh`, `strace-test.sh` |
| S-02 | The scanner never runs PHP, WP-CLI, a shell or any other program | `TestA07NoExecution`, `TestNoRawSocketOrExecReachable`, `strace-test.sh` |
| S-03 | No database connection, privileged operation or search for credentials | `TestNeverReadsSecrets`, `TestScannerLinkGraph` |
| S-04 | Files are opened read-only and output goes to stdout and stderr; `scan-all --out` and `rematch --out-dir` save inventories and `accept --file` saves decisions outside sites. Client reports with `--out-dir` save Markdown outside sites | `TestWriteFlagsPanic`, `TestA06NoWrites`, `TestScannerLinkGraph`, `strace-test.sh` |
| S-05 | Every read stays inside the scan directory, also under races; absolute and `..` overrides, symlinks and special files are refused | `TestA08Confinement`, `TestSymlinkMatrix`, `TestWindowsJunction`, `TestWindowsRaceReplacement`, `TestRaceSwap` (slow), `TestFIFOsNeverBlock` |
| S-06 | Fixed limits on file size, file and entry counts, memory, output and time; hitting one fails closed or gives a partial inventory | `TestA10Limits`, `TestReadDirBudget`, `TestMatchingIsBounded` |
| S-07 | File names and metadata are hostile: validated, escaped for the terminal, never quoted raw in errors | `TestHostileNamesEveryView`, `TestHostileStringsNeverReachOutput`, `TestValidationErrorDoesNotEchoValue` |
| S-08 | No plugin system, remote configuration, auto-update, install script or downloaded checks | `TestNoCgoOrUnsafeInScannerSources`, `scripts/guard.sh` |
| S-09 | The scanner takes no credentials or tokens | `TestA12EmptyEnvironment`, `TestNoNetworkImports` |
| S-10 | An isolated run (read-only copy, no network) is documented and tested, whatever the scanner itself does | `make docker-test` ([Isolation](isolation.md)) |
| S-11 | The fetcher is a separate program: it has network access, takes no site path and reads no site | `TestA18FetcherSeparation`, `TestFetcherTakesNoSitePath` |
| S-12 | The advisory dataset is untrusted input: validated, bounded, streamed, never printed unescaped. A hostile one can cause wrong findings, not a crash, a write or an escape | `TestHostileDatasets`, `TestHostileDatasetOutput`, `FuzzDatasetRead` |
| S-13 | The fetcher sends only the feed request, and the API key to Wordfence alone: no inventory, site name or component list | `TestFetchSuccessAndRequestShape`, `TestFetcherTakesNoSitePath` |
| S-14 | The accepted file is untrusted input: bounded, strictly decoded, outside every scanned directory, never printed unescaped. It can mark a finding, never remove one or change a check. A file that cannot be used stops the scan | `TestAcceptedPath`, `TestHostileAcceptedFiles`, `TestHostileReasonOutput`, `TestAcceptedChangesNothingElse`, `FuzzParse` (internal/accepted) |
| S-15 | The list for `--exploited` is untrusted input held to the rules of S-14: bounded, read strictly and as a whole, outside every scanned directory. It can mark a finding, never remove one or change a check. A list that cannot be used stops the scan | `TestExploitedRefused` (cmd/fleetrune), `TestParseRejects`, `TestLoadLocation`, `FuzzParse` (internal/exploited) |
| S-16 | A brief has no client ID, label, file name, path, reason or other free text of an inventory, and names only components with a finding. The coverage line gives counts only, even for components with unknown versions. The one free text is the attribution, which the data licence requires. A new inventory field stays out until somebody has decided about it | `TestBriefCoverageLine`, `TestNoTextReachesTheBrief`, `TestOnlyDecidedFieldsReachTheBrief`, `TestEveryInventoryFieldIsDecided`, `FuzzBrief` (internal/brief), `TestFleetBriefNamesNothing` (cmd/fleetrune) |
| S-17 | The answer of an assistant is untrusted input: bounded, strictly decoded, compared with the brief, never printed unescaped. One that does not match is not shown as a work list | `TestCheckFindsWhatIsWrong`, `TestDecodeAnswerRefuses`, `TestWorkList`, `TestWorkListIsTheOpenPairs`, `FuzzAnswer` (internal/brief), `TestCheckAnswerCommand` (cmd/fleetrune) |
| S-18 | The uploader is a separate program: it reads no site, sends nothing without `--send`, and then only reports mapped to a site id by you, exactly as the preview describes them | `TestUploaderSeparation`, `TestPreviewIsTheDefaultAndSendsNothing`, `TestMappingIsNeverGuessed`, `TestPrintBodyIsWhatIsSent` |
| S-19 | The upload token never appears in output and goes only to the address you gave; the service's answers are untrusted input | `TestToken`, `TestTokenNeverPrints`, `TestRedirectsAreRefused`, `TestHostileDetails`, `TestSlowReplies` |

## Threats, mitigations, tests, residual risk

### Saved WP-CLI lists

The [optional export](../guides/scan-a-snapshot.md#plugin-and-theme-activation)
is untrusted. It must be outside every site. The scanner refuses a final
link and special files. Keep the parent directories under your control.
The same limits on hard links, mounts and concurrent changes as for
datasets apply. Each list has a 2 MiB limit and at most 5,000 rows.
Distinct lists together have a 32 MiB limit and at most 100,000 rows.
One invalid row stops the run before scanning. The parser reads a fixed
shape and rejects duplicate keys. Names never select files to open.
See `TestWPCLIRefusals`, `TestWPCLIOutside` and `TestWPCLIScanAll` in
`cmd/fleetrune`, and `TestRefuseFIFO`, `TestListBudget` and `FuzzParse`
in `internal/wpcli`.

The scan takes the modification time from the open handle. It compares
whole seconds. Even one second ahead shows as after the scan. Copying or
editing the file can change it. Even a recent file can hold old data.
The inventory saves only the basename under the identifier rules, or
`withheld`. The name can identify a client. Up to five unmatched names
can reach stderr. The inventory keeps the count and a fixed warning code.
See `TestSavedActivationList` and `TestInventory14Schema`.

The export can lie about activation. That can mislead someone using a
filter or deciding to delete a plugin. Check first. The list cannot
remove findings or lower severity or a threshold. Uploads and briefs leave out
the states. Running WP-CLI separately can execute
site code. Keep that step away from the scanner and the copy key.

### A1: malicious site content

| Threat | Mitigation | Tests | Residual risk |
| --- | --- | --- | --- |
| Code execution through PHP | PHP is never run. Headers are parsed as bytes with WordPress's header grammar; `version.php` is matched as one literal assignment | `TestA07NoExecution`, `FuzzPluginHeader`, `FuzzThemeHeader`, `FuzzCoreVersion` | parser bugs (Go is memory-safe; a bug gives wrong values, not code execution) |
| Reading secrets | Fixed allowlist of paths ([Data collection](data-collection.md)); only `internal/fsread` touches the target; canaries planted in secrets files | `TestNeverReadsSecrets`, `TestA09NoSecretLeak`, `TestPlanOpensNothing`, `TestDryRunReadsNothing` | a plugin entry file that itself contains a secret has its first 8 KiB read (only headers are output) |
| Escaping the site on Windows | The [Windows reader](../contributing/build.md#windows) starts at a local NTFS volume. It opens the volume root by its device name. Each `NtCreateFile` after that takes one name relative to an open directory. All opens use `FILE_OPEN_REPARSE_POINT`. The scanner checks the attributes on that handle before use, including on the way to the site and input files. It drops `OBJ_DONT_REPARSE` only if the first volume open returns `STATUS_INVALID_PARAMETER` and the retry without it succeeds. It refuses every reparse tag, stream names and devices. For the site and file arguments it gets the long path from the checked handle and walks it again from the same volume handle. Below the site it refuses short aliases | `TestWindowsNonNTFS`, `TestWindowsDontReparseOpen`, `TestWindowsDontReparseFailedRetry`, `TestWindowsTraverse`, `TestWindowsShortArguments`, `TestWindowsNames`, `TestWindowsStream`, `TestWindowsShortName`, `TestWindowsFinalName`, `TestWindowsSymlinks`, `TestWindowsJunction`, `TestWindowsHeldJunction`, `TestWindowsNonSurrogate`, `TestWindowsRaceReplacement`, `TestWindowsRootHandle`, `TestWindowsOutsideInput` | Hard links are ordinary files. A filter driver such as `bindflt` can redirect a mapped folder in a container or sandbox without showing a reparse point. Use an [unmapped local copy](isolation.md#windows) |
| Reading outside the site via symlinks on Unix | No symlink followed below the root, in any component: `openat2` with `RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS` (Linux), `O_NOFOLLOW_ANY` (macOS), per-component `O_NOFOLLOW` walk as fallback; everything relative to a directory handle | `TestA08Confinement`, `TestSymlinks`, `TestSymlinkedRoot`, `TestFastPathRefusesSymlinks`, `TestFastPathO_PATHSymlink`, `TestUnsafeRel`, `FuzzOpenRel`, tests/security `TestSymlinkMatrix` | **hard links** to files elsewhere on the same filesystem are read like regular files (`TestHardLinkResidualRisk`); **nested mounts** below the root are entered |
| Path traversal via flags | `--core-dir`/`--content-dir` must be relative, no `..`, no empty components, not starting with `-` | `TestOverrideValues` (tests/security), `TestUsageErrors` (cmd/fleetrune), scanner tests | none known |
| Swapping files during the scan on Unix (TOCTOU) | Handle-relative opens; type checked by `fstatat` before and `fstat` after opening; `O_NONBLOCK` | `TestRaceReplacement` | concurrent changes give inconsistent results (confinement holds, consistency does not); a device node swapped in during the window is opened before being rejected (creating one needs privilege) |
| Hanging on FIFOs, sockets, devices on Unix | Never opened by type; `O_NONBLOCK` if one is swapped in. Files outside the site (the dataset, `fleet` inputs, `convert --in`, `--sites-file`) are opened with `O_NONBLOCK|O_NOFOLLOW` and checked with `fstat` on the open handle (`internal/safeopen`), so there is no check-then-open window | `TestFIFO`, `TestSocket`, tests/security `TestFIFOsNeverBlock`, `TestDeviceNodesNeverOpened`, `TestDatasetFIFOSwap` (slow), `TestOpen` (internal/safeopen), `TestLoadRefusesFIFOWithoutBlocking` (internal/fleet) | none known |
| Resource exhaustion (huge files, directories, many plugins) | 8 KiB per header, 64 KiB `version.php`, 16 MiB `composer.lock`, 10,000 directory entries, 5,000 components, 8 MiB JSON output, 30 s deadline; limits yield `partial limit_reached`. Advisory matching uses a per-slug index, a cap of 50,000,000 version comparisons and the same deadline; when either is hit the advisories check fails closed (`failed deadline_exceeded`/`limit_reached`), never "no known vulnerabilities". Confirming update targets keeps at most 100,000 affected ranges; past that the report says "at least" | `TestHugeHeaderFile`, `TestReadDirBudget`, `TestDeadline`, `TestOutputLimit`, `TestPerformance`, `TestMatchDeadline`, `TestMatchComparisonBudget`, `TestUpdateRangesBounded` (internal/advisory), tests/security `TestMatchingIsBounded`, `TestLimitSizedDataset` (slow) | the deadline is checked between system calls: one call blocked in the kernel (hung NFS) is not interrupted |
| Writing to the site | Windows uses `FILE_OPEN` with read access only. On Unix write flags panic. The one writer, `internal/outdir`, serves `scan-all --out` (checked against site roots by device and inode) and the separate commands `rematch --out-dir`, client reports with `--out-dir` and `accept --file` (see below). The linker's call graph shows no other route to a file-writing call | `TestWriteFlagsPanic`, `TestA06NoWrites`, `TestTreeUnchanged`, tests/security `TestScannerLinkGraph`, `TestScanAllRefusals` (cmd/fleetrune), `TestScanAllBinary` (tests/integration), `strace-test.sh` | access times may change (no `O_NOATIME` on macOS or for files you do not own) |
| Abusing `scan-all --out` | `--out` is created 0700 (only its last component), checked, then held open. An existing directory that another user owns, or that group or others can write to, is refused, and so is any location where another user could rename it: every directory above it, up to `/`, must belong to you or root and not be writable by others unless it has the sticky bit. These checks use the opened handles, not the path. While it runs, every file is created (0600, exclusive) and renamed relative to that handle, so replacing the path with a symlink into a site during the run does not redirect writes; the inside-a-site check is repeated on the held directory, walking its parents by handle; names reduced to `[A-Za-z0-9._-]`, never from the site; symlinks at the target name are replaced, not followed | `TestOpenRefusals`, `TestWriteReplacesSymlinkWithoutFollowing`, `TestWriteUsesTheCheckedDirectory`, `TestOpenChecksOpenedDirectory`, `TestOpenRefusesSharedDirectory`, `TestOpenRefusesOtherOwner` (root only), `TestCheckWritesNothing` (internal/outdir), `TestScanAllOutPermissions`, `TestFileStem` (cmd/fleetrune) | `--out` is your choice: an existing file of the same name there is replaced. The permission checks read the owner and mode bits only: access given by an ACL is not seen, and root, or the owner of a directory above `--out` after a later `chmod`, can still change it. On Windows `scan-all` stops before reading the list or touching `--out` (`TestWindowsScanAllRefused`, `TestWindowsOutputRefused`). A site subdirectory bind-mounted elsewhere is not recognised as part of the site. An interrupt (Ctrl-C) during a write can leave one hidden `.fleetrune-*.tmp` file in `--out` |
| Hiding a plugin | Symlinked, unreadable, oddly named entries make the check `partial` with a reason and a count (`checks[].skipped`) instead of disappearing silently; must-use plugins one level down (Bedrock's loader) are read | `TestA04HostileFixture`, `TestSymlinks` | a plugin installed under a different folder name, or deeper than the plugin patterns, is reported under that name or not at all; metadata can lie (a vulnerable plugin can claim a fixed version) |
| Hiding a plugin from the copy of a site | The copying scripts in `examples/` list the folders first, compare the copy with that list, and fail when something is missing, cannot be read or has the same name as something else on your disk. What a scan skips is an empty stand-in in the copy, so the scan of the copy says the same as one of the site | tests/integration `TestSnapshotLosesNothing`, `TestSnapshotUnreadable`, `TestSnapshotNamesThatDifferInCase`, `TestSnapshotNamesInCapitals`, `TestSnapshotRandomSites` | the server decides what it lists, and a server that was broken into can lie. `RSYNC_LINKS=drop` leaves links out. Files called `wp-config.php` are left out and named, and so are names with other capital letters, such as `Style.css`. An rsync command of your own has none of these checks |
| Making a finding look resolved, or a plugin look removed | Between two scans, something that is gone counts as resolved or removed only when the newer scan has a complete list, or a version that was compared. Anything else is counted as not checked, and `fleet diff --fail-on` ends with 1 when that is less than before. A plugin and a must-use plugin of one name are compared each with itself | `TestDiffResolvedNeedsProof`, `TestListComplete` (internal/fleet), tests/integration `TestTwoPluginsOfOneNameInFleetViews`, `TestNightlyLostChecks`, `TestNightlyWeekOfCopies` | an inventory has the number of skipped entries, not their names: a skipped link that takes the place of another skipped link is not noticed. Someone who can write to the site can give a plugin header any version |
| Making you scan too much | [Drive and profile checks on Windows](../reference/limits-and-platforms.md#windows). On Unix refuses `/`, `/System/Volumes/Data`, `$HOME`, `/root`, the usual home parents and their ancestors, and your own directory under a home parent; never discovers installations | `TestWindowsProfileIdentity`, `TestUnsafeRoots`, `TestUnsafeRootWithoutHome` (internal/fsread), `TestHomeIsRefused`, `TestRunRootSymlinkAndHome`, tests/security `TestHomeGuardFollowsEnvironment` | a home in an unusual place, with `HOME` unset, is not refused. It is a guard against mistakes, not a boundary |
| Supplying its own advisory data | Dataset path inside the scan directory is refused, by the file identity of each parent directory (`internal/pathid`), so letter case and `..` do not matter. On Unix `--advisories` may be a symbolic link: the chain (at most 8) is resolved first, the check applies to the file it leads to, and that file is opened without following a further link | `TestAdvisoriesPath`, `TestDatasetSymlink`, `TestResolve` (internal/safeopen), `TestAdvisoriesInsideRootCaseFold` (tests/security), `TestDatasetInsideRootByIdentity` (internal/scanner), `TestInside`, `TestInsideOtherCase` (internal/pathid) | a hard link to a file inside the site, placed outside it, is a different path and is accepted. Someone who can change a link on the way to the dataset chooses the dataset. Keep datasets and links to them in a directory no site can write |
| Accepting its own findings | The accepted file is used only when named with `--accepted`, never searched for. Inside the scan directory, or any directory of a `scan-all` run, it is refused by the same identity check as the dataset, before the scan and again by the scanner | tests/security `TestAcceptedPath`, `TestAcceptedScanAll` (cmd/fleetrune), `TestAcceptedFailsClosed` (internal/scanner) | as for the dataset: a hard link placed outside the site is accepted, and whoever can change the file or a link to it decides what is accepted. In CI, a list taken from the checkout of a pull request lets that pull request accept its own findings ([how to avoid it](../guides/ci.md#accept-a-finding-you-have-reviewed)) |
| Exfiltration through output | Allowlisted fields, strict grammars for slugs and versions, no raw content, no absolute path, home directory, user or host name | `TestA09NoSecretLeak`, `TestValidationErrorDoesNotEchoValue`, tests/security `TestNoLocalIdentityInOutput` | a few bytes can still be encoded in folder names and version strings |

A scan error can name the supplied path. The CLI sanitizes it and shows
only the last name for an absolute path. It shortens long arguments
before printing them. A refresh command uses a
supported source name and only a shell-safe relative directory from
the arguments. It never uses a path from the inventory. See
`TestScanPathErrors` and `TestStaleStatus`.

When neither layout matches, the scanner can check types at
[fixed paths](../reference/layouts.md) under the same confined handle.
No listing or file contents are needed for hints. A planted directory
can suggest the wrong options. Check them before use. The inventory
can name an unreadable directory from a fixed list. No name from a
listing or custom path enters `reason_detail`. See `TestLayoutHints`,
`TestDirectoryDetail` and `TestUnreadableDirectory`.

With `--include-composer=if-present`, only a missing file is optional.
The confined reader still refuses a link or special file. A copy can omit
the lockfile or a plugin. Use `--include-composer` where a lockfile is
required. Strict mode counts a plugin or theme found only in that file.
See `TestCoverageOptionalLink` and `TestCoverageMissingSoftware`.

### Component repositories

[Component mode](../reference/cli/scan.md#component-repositories) requires
an explicit flag. An incomplete site cannot select it. It checks for
standard and Bedrock core first, then lists only the root through the
same confined reader. A top-level PHP file can contain secrets. Keep
the copy small. Hidden files and `wp-config.php` in any letter case
are excluded. A refused candidate can make the check partial.
A second header can stop the scan. The slug never selects a path.
A misleading slug or version can hide a match. The scanner accepts a
`Text Domain` only under the slug rules and only from the selected file.
A different folder name gives a note. A guess from that name makes
the scan partial even without a finding (`TestGuessedSlugPartial`).
A pull request can change the header. Pin the installed slug
with `--slug` or `COMPONENT_SLUG` in a trusted workflow. Protect the
`FLEETRUNE_REF` setting, cache, job summary and inventory. See `TestComponentReads`,
`TestComponentRefusals`, `TestComponentSlug` and `TestCITemplates`.

A [branch checked by hand](../guides/check-composer-packages.md#check-a-branch-by-hand)
can make a scan complete. Anyone who controls the arguments or site
list can assert that review. Keep both outside the site's control.
The scanner cannot tell that the commit or an advisory has changed.
Check the scanner clock. A wrong date can keep a review in force.
The last day can be at most 12 months ahead in UTC.
An undated review can repeat forever. A review on the command line
of `scan-all` can affect every site. Use a last day and a separate
entry for each site. A warning can name a private package on stderr.
The scanner keeps the records. A rematch drops the mark and date.
See `TestManualBranchCheck`, `TestComposerReviewExpiry` and `TestComposerReviewScanAll`.

### Editing a decision

[`accept`](../reference/cli/accept.md) writes only the file you name.
Neither a label nor any other field in an inventory can choose the path.
A matching exploitation mark blocks an addition without `--accept-exploited`.
Without a report, the editor checks CVEs against the local list. It
streams only the datasets named on the command line. The same file
limits and validation apply as for a scan. Bad input stops the edit.
Missing data can leave the decision unchecked. A note allows the edit
to proceed. A valid but old or altered list can miss a match. Use a
current scan and exploited list. See `TestAcceptExploited`,
`TestExploitedOtherReport`, `TestAcceptExploitedWithoutReport`,
`TestAcceptOtherCVE` and `TestAcceptPluginAlias`.
An inventory is unsigned. Check the component and label before relying
on them. Review the list again after the edit. A reason or reviewer
name can appear in shell history, process arguments and client reports.

On Linux and macOS the command checks directory ownership and modes as
for `scan-all`. It refuses symbolic links in the destination and checks
for [standard and Bedrock directories](data-collection.md#what-is-opened).
This catches mistakes. It cannot identify every custom layout or mount.
Keep the directory outside all sites. The same limits on ACLs, trusted
owners and interrupted writes as for `scan-all` apply.

The command locks the directory against another edit, reads at most
1 MiB plus one byte to detect overflow, validates both lists and checks
the original file again before the atomic replacement. Other editors
can ignore the lock. A simultaneous change can still be lost. See
`TestEditJSONRefusals`, `TestEditJSONConcurrent`, `TestAcceptCommand`
and `TestAcceptRefusals`.

### Saved inventories

[`rematch`](../reference/cli/rematch.md) accepts up to 5,000 inventories,
each at most 8 MiB. It checks the format, component identities and dates.
It never opens an entry ID, checksum path or other path in a report.
A saved source can select only a dataset supplied by the operator.
The matcher checks the source again when reading the records. An edited
inventory can change which sources apply. Protect the original files.
See `TestRematchSiteSources` and `TestRematchSourceChanged`. A
label can supply a file name only after the same checks as in `scan-all`.
It skips a collection more than 24 hours ahead and reports the file.
The output limit applies before each write. See `TestRematchRefusals`,
`TestRematchOutput`, `TestRematchClockSkew` and `TestRematchOutputLimit`
in `cmd/fleetrune`.

With `--sites`, fleet views and client reports use the same bounded
list reader as `scan-all`. The list can add a missing label to a client
report. It cannot change the client ID of a saved scan. Keep both inputs
private and check that they belong to the same run. With `--out-dir`,
the writer also checks the destination against listed site roots.
See `TestExpectedClients` and `TestExpectedReportOutsideSites`.

Client Markdown escapes names and reasons. It omits source labels and
puts links with source IDs in the attribution section. Check the titles, reasons
and required notices before sharing (`TestClientDatasetSources`). `--client-name` gives a
display name. The file for `--client-names` can put the wrong display
name on a report. Neither changes which sites it contains. `--client`
selects the exact client ID before comparing labels in two months.
An unsigned inventory can name the wrong client. Check the sites in
each report before sharing. Keep untagged sites in separate directories.

Client reports with `--out-dir` use the same private, held directory
and atomic writes as `rematch`. They also refuse symbolic links in the
destination and check for site directories as `accept` does. Client IDs
have a bounded ASCII grammar. Each file has a number before the ID so
two IDs that differ only in case cannot replace one another. Keep the
whole directory private. See `TestNamedClientReports`,
`TestClientReportRefusals` and `TestClientReportParentLink`.

Protect the earlier directory for `fleet updates --since`. A changed
inventory can hide a new update or make an old one look new. The
dataset for `rematch --composer-advisories` has the same risks as the
[scan datasets](#a2-and-a3-malicious-dataset-or-compromised-feed).

Inventories are unsigned. Someone able to edit one can change a version,
a label or the collection date. Protect the originals and the input data.
A valid report can still be out of date. When both reports use the same
collection, `fleet diff` cannot establish a fix. It lists findings missing
from the new data separately (`TestRematchDiffMissingAdvisories`). This
also holds when a fresh scan checks unchanged versions with different data
(`TestRescanNarrowerDataset`). The source, dates and record count can
all be copied. No digest of the records is stored.

Readers of 1.2 and later check the age of a numbered writer and refuse a scan
with an advisory fetch more than 24 hours after collection
(`TestInventoryWriter`, `TestInventoryFetchTime`). This can catch a removed
rematch mark. It cannot prove the site was read. A writer can change the
dates or use an unnumbered build name. Confirm the result on a fresh copy.

`--out-dir` uses the same held directory and permission checks as `--out`.
It must be new or empty. The command has no site roots to check against.
Keep that directory outside all sites and [leave sites unmounted](isolation.md).
Windows refuses `--out-dir`.

[`nightly.sh`](../guides/schedule.md#when-a-copy-fails) takes
failed copies from the scan list. A server message in the log cannot
select a site to rematch. Keep the job directory private and outside
every site. Use each label for only one site. A reused label can match
a previous site's inventory. The mail gives the collection date and
still counts the copy as failed. Under the job lock the script removes
old `rematch.XXXXXXXX` folders by modification time. It skips symbolic
links and leaves folders with unexpected contents alone. Someone with
write access to the job directory can replace a file or change its date.
See `TestNightlyRematchFailed`, `TestNightlyRematchAge`,
`TestNightlyRematchCleanup` and `TestUploadNightlyRematch` in `tests/integration`.

### Core checksums

The [optional comparison](../guides/core-checksums.md) treats the site and the
file as hostile. A file outside every site can select only the compiled core
paths. Names and MD5 sums are validated even for excluded content. The limit
is 2 MiB and 10,000 entries per file, 256 files and 32 MiB per run and
1,024 directory entries per listing. Only `checksums-*.json` files in a
directory are read. A list without an eligible path stops the run.
For comparison only, the exact SimplePie Cache directories and
`wp-includes/sodium_compat/LICENSE` are eligible. The [path rules](data-collection.md#what-is-opened)
still exclude nested caches and credential names. The same link resolution and identity checks as for
advisories apply to the directory and files. Keep them outside the site's
control. In the site, only the compiled read rules apply. Credential names
are protected in every case. On a case-insensitive disk a listed name can
open the same file under another spelling. Each site
has a 128 MiB budget and the usual deadline. Reads use `fsread.ReadAll`,
up to 16 MiB each (64 KiB for the version file). Only bytes actually read count.
An oversized file refused from its size alone costs no bytes. If a file
within its own limit would exceed the site budget, the comparison stops
there. That file and the rest count as unread. Refusals and limits leave a partial
comparison. See `TestChecksumHostileSite` and `TestChecksumRefusals` in
`cmd/fleetrune`, `TestChecksumBudget` in `internal/wordpress` and `FuzzParse`
in `internal/checksums`.

A false version, an incomplete list or a file given the wrong name can hide
or invent differences. MD5 does not authenticate a release. A list can test
whether an allowed file exists or matches a guess. Review the source of the
list. The package locale and version in `version.php` can lie. A different
`version.php` makes the scan partial and trips `--fail-on=checksums`.
The rest is still compared. A list without that path has no such protection.
A requested comparison that cannot run makes the scan partial too.

Inventories name exception paths from the supplied list, up to 10,000.
Text and Markdown show up to 20 per kind.
One digest of the eligible path list lets `fleet diff` recognise the same
list. Anyone can test a guess at that list. No file contents or file checksums
are saved. A file that still differs can change again without a new alert.
Hard links,
mounts and concurrent changes have the same risks as above.

### Release data

Only `fleetrune-advisories fetch --source=releases` contacts WordPress.org
for releases. It gets core offers without site parameters and pages through
the public plugin and theme directories. No slug query, installed list, site
name or key leaves the machine. The service sees the fetcher's address and
version. See `TestReleaseFetch` and the [network limits](../reference/cli/fleetrune-advisories.md#release-data).
A failed download leaves the previous file in place. Directories can
change during paging. A second pass checks up to ten plugin pages and
the first theme page under the same byte and time limits. It can miss changes
without a usable time or beyond those pages. Duplicate slugs keep the
higher version. See `TestReleaseRefresh`. More than
10% invalid rows on a page or less than 99% of either directory stops
the fetch. The scanner checks the saved counts and coverage. It cannot
verify the publisher's total or detect one slug replacing another.
Reports show coverage. A missing slug gives `not_listed` even if the
fetch missed it. Progress on stderr uses only the directory name and
checked page counts. For skipped rows the fetcher saves up to five fixed
descriptions per directory. The reader rejects other text. Rejected
values never appear in the file or in `inspect`. See `TestReleaseRows`,
`TestReleaseCoverage`, `TestReleaseInvalidReasons` and
`TestIncompleteReleaseDirectory`.

The scanner streams the local file through the same safe opener and location
checks as other datasets. Limits are 32 MiB and 150,000 directory entries.
See `TestReleaseFile`, `TestReleaseIdentity` and `TestReleaseBounds`.
The format check in `inspect` and the hint for a misplaced release file
use the same bounded JSON reader. A generation time before 2003-01-01 UTC
or more than 24 hours ahead is refused. An older file within these limits
can still hide an update. The scan warns when it exceeds the allowed age.
A hostile file or a misleading header can invent or hide updates.
The [identity checks](../guides/find-updates.md#check-the-source) exclude
some ambiguous entries. With no unique main file, several entries can
give updates for one plugin. The report marks them. A main plugin file can still use a public folder
name for different software. The directory snapshot has no plugin names.
The result never determines an advisory fix or changes a threshold. Check
the publisher before installing anything. The release file name appears
in the inventory and in the full upload preview. A brief leaves it out.

### A2 and A3: malicious dataset or compromised feed

Advisories to check by hand come from the same untrusted dataset.
The matcher limits them to 20,000 records and 100,000 ranges,
individual versions and fixes together, including copies for different
entries. The WordPress files share these limits. The Composer dataset
has its own limits. Exceeding either limit fails the check. The
inventory reader checks these bounds and version syntax again.
The 8 MiB inventory limit still applies.

Only use sources you trust. A file can claim another record's CVE and
change the severity or fix shown for that installation. Check the source
and advisory ID of each report in `also_reported` before accepting a finding.

A file can claim the source of a dataset with a longer age limit.
Keep `--advisory-age` settings and files under your control. Check the
dates even when there is no warning (`TestAdvisoryAgeBySource`).

A file date can change during copying. `convert --fetched-at` takes
the operator's word for the download time. Neither time proves freshness.

| Threat | Mitigation | Tests | Residual risk |
| --- | --- | --- | --- |
| Crash or hang on malformed JSON | Strict streaming decoder, unknown fields rejected, depth and size bounds, 256 MiB / 500,000 records, per-field length limits, at most 4,096 bytes of whitespace between tokens | `TestReadHostile`, `TestReadLimits`, `FuzzDatasetRead`, `TestReadFileFIFO`, `TestHostileDatasetNeverBreaksValidate`, `TestMaxSpace` (jsonguard), tests/security `TestHostileDatasets` (37 hostile datasets), `TestWhitespaceDatasetMemory` | a legitimate limit-sized dataset still needs memory in proportion to its records |
| Pathological version ranges | Version comparison is a port of PHP `version_compare` with bounded input lengths; findings capped at 20,000; comparisons capped and under the deadline | `FuzzCompareVersions`, `TestCompareVersionsPHPTable`, `TestMatchRangeBoundaries`, `TestMatchFindingCap`, `TestMatchComparisonBudget` | none known |
| Injecting into output via titles, references, attribution | All dataset text is sanitized before display (control characters, bidi, zero-width removed; Markdown escaped, autolinks neutralised) | `TestMatchHostileTitleSanitized`, `TestHostileStringsNeverReachOutput`, tests/security `TestHostileDatasetOutput` | see A5 |
| Suppressing or inventing findings | Dataset metadata (source, fetch time, feed update time, record count) shown in the ordinary site report. Client reports give dates and required attribution; a dataset without records is refused; stale-data warning when the dataset was fetched, or the feed last updated, more than the selected age limit ago (default 7 days), or when either date is more than 24 hours in the future | `TestMatchStale`, `TestMatchStaleRule`, `TestStalenessFuture`, tests/security `TestDatasetSuppressionIsResidualRisk` | **a valid but doctored dataset is believed**: it can suppress or invent findings. There is no signature on the dataset. Protect the file like code: write it from a trusted fetch, store it read-only, do not share CI caches with untrusted jobs |
| Hiding a finding through the accepted file | Entries name one advisory and one component: no wildcards, no rules by severity. Reason and expiry date are required, at most 12 months ahead. Accepted findings stay in every format, counted apart, worst first, and the line about `--fail-on` says how many were not counted. Expired entries have no effect. Two entries that could both apply, an unknown or repeated field, or anything else in doubt refuses the whole file | `TestAcceptedGate`, `TestAcceptedRefused`, `TestAcceptedUnusedEntries` (cmd/fleetrune), tests/security `TestHostileAcceptedFiles`, tests/integration `TestA20AcceptedFindings` | **whoever can edit the file can let a pipeline pass**: an entry with a false reason is believed. It stays visible in the report. Review changes to the file like code |
| Injecting into output through a reason | One line of at most 500 characters; control, bidi and invisible characters are refused; Markdown, HTML, links, mentions and spreadsheet formulas are defused like dataset text | tests/security `TestHostileReasonOutput`, `FuzzParse`, `FuzzFleetDecode` | see A5 |
| Attacking the fetcher with a hostile feed | 1 GiB download cap after decompression, whitespace between tokens bounded, strict conversion, unknown fields ignored but bounded, normalized output re-validated before writing; Ctrl-C or SIGTERM cancels the download and the write and removes the temporary file | `TestFetchContentErrors`, `FuzzConvertWordfence`, `TestConvertHostile`, `TestConvertWhitespaceBound`, `TestWriteInterrupted` (internal/feed), `TestInterruptedWriteWritesNothing` (cmd/fleetrune-advisories), tests/security `TestFetchResponseBombs` | SIGKILL or a power cut during the write can still leave a hidden `.fleetrune-advisories-*.tmp` file; the previous dataset is never damaged |
| Attacking the fetcher with a hostile ZIP file | The OSV export is read in memory, never unpacked to disk, and names inside it are never used as paths. Limits: 64 MiB compressed, 512 MiB unpacked in total, 100,000 entries, 4 MiB per entry, each counted while unpacking and not taken from the ZIP header | `TestOSVHostile`, `TestOSVUnpackedTotal`, `FuzzConvertOSV` (internal/feed) | the publisher of the data is trusted for its content |
| A list of exploited vulnerabilities with a hole in it, so that a finding lacks its mark | The converter refuses the whole catalogue when one entry is wrong, a number is listed twice or the count does not fit. `scan` refuses a list that is missing, cut off or invalid, and warns when it is old. No output says "not exploited" | `TestKEVRefused`, `FuzzConvertKEV` (internal/feed), `TestParseRejects`, `TestStaleness` (internal/exploited), `TestExploitedRefused` (cmd/fleetrune) | an entry that its publisher has not added, or has removed, cannot be noticed |
| Network attacker | HTTPS only (TLS 1.2+, system roots), fixed endpoint, redirects refused unless same host (max 3), timeouts | `TestFetchRedirects`, `TestEndpointAndKeyValidation`, tests/security `TestFetchUsesSystemRootsOnly`, `TestFetcherBinaryKeyHandling` | the fetcher trusts its environment: `HTTPS_PROXY`/`HTTP_PROXY`/`NO_PROXY` and, on Linux, `SSL_CERT_FILE`/`SSL_CERT_DIR` decide where it connects and which CAs it trusts. Run it with a clean environment |
| Fetcher sending site data | It takes no site path. Only Wordfence gets the key. Release requests ask for core offers and pages of public directories | `TestReleaseFetch`, `TestFetchSuccessAndRequestShape`, `TestA18FetcherSeparation`, tests/security `TestFetcherTakesNoSitePath` | none known |
| API key leaking | Key only from the environment, `--key` flag rejected, never in errors, logs or the dataset | `TestKeyFlagRejected`, `TestKeyNeverLeaks`, tests/security `TestFetchErrorsNeverLeakKey` | the key is in the fetcher's environment (visible to the same user via `/proc`) and in your shell history if you type it into the command; use `read -rs` as in [how to fetch](../guides/vulnerability-data.md#fetch-the-data) |

### A4: compromised release or dependency

An incorrect system clock can hide stale data or keep an acceptance
in force. The [test clock](../contributing/build.md#testing-dates)
can change these decisions in a test build. `make guard` checks that
the release builds leave it out.

| Threat | Mitigation | Tests | Residual risk |
| --- | --- | --- | --- |
| A new call by DLL name on Windows | The reader uses `syscall`. Only `internal/fsread/nt_windows.go` uses `unsafe` for layouts and system call arguments. Tests check the two DLLs and four procedure names. Both Windows builds must include the reader and pass the import guard | `TestWindowsBindings`, `TestNoCgoOrUnsafeInScannerSources`, `scripts/guard.sh` | Calls by name do not show up as such in the link graph. Review the arguments and access flags when changing the bindings |
| Network code smuggled into the scanner | Import rules enforced by test; `make guard` checks the package graph for six platforms, the linked symbols (including raw `socket`/`connect`/`exec` wrappers in `syscall` and `golang.org/x/sys/unix`), and the linker's reachability graph for socket, exec and file-writing calls, each with the fetcher as positive control | `TestNoNetworkImports`, `TestNoRawSocketOrExecReachable` (cmd/fleetrune), `TestA18FetcherSeparation`, `scripts/guard.sh`, tests/security `TestScannerLinkGraph` | a raw `syscall.Syscall(SYS_SOCKET, ...)` with a constant number is not a named symbol; review changes to `internal/fsread` and `internal/outdir`, the only packages allowed to use `golang.org/x/sys`. Applies to source you build; a tampered binary is not covered |
| Malicious dependency | One dependency (`golang.org/x/sys`, used only by `internal/fsread` and `internal/outdir`), pinned in `go.sum` | `TestNoNetworkImports` (internal/advisory), review | Go toolchain and standard library are trusted |
| Tampered binary | Reproducible builds (two builds from different paths and caches give identical SHA-256; see [reproducible builds](../contributing/build.md#reproducible-builds)); signed checksums and images, and build provenance, for every release ([verify a release](verify-a-release.md)) | `make repro`; each release is verified as a user would ([checklist](../contributing/releasing.md)) | whoever can approve a release in the GitHub repository can publish one; the macOS binaries are not notarized by Apple |
| Tampered image | Published images are signed and have build provenance ([verify a release](verify-a-release.md#container-images)); the Dockerfiles pin their base images by digest; run by digest with `--pull=never` | `make docker-test`; each release is verified as a user would ([checklist](../contributing/releasing.md)) | a tag can be moved, so only the digest you verified is safe; as above, whoever can approve a release can publish an image |

### A5: hostile output consumers

| Threat | Mitigation | Tests | Residual risk |
| --- | --- | --- | --- |
| Terminal escape injection | Text output removes control characters, invalid UTF-8, bidi and all Unicode format (Cf) characters; colour only on a TTY. Site names from file names are sanitized when loaded, so every view and format gets a clean name; `--label` refuses every Cf character | `FuzzSanitize`, `TestSanitize`, `TestColorOffHasNoEscapes`, `TestStderrQuietWhenNotTTY`, `TestQuotedArgumentsAreSafe`, `TestHostileNamesEveryView` (internal/fleet), tests/security `TestHostileFleetOutput`, `TestHostileInventoryFiles`, `TestLabelArgument` | none known |
| Markdown injection | Markdown special characters escaped; `://` and `www.` in untrusted text backslash-escaped and `@name` split by an empty HTML comment, so GitHub-flavoured Markdown makes no autolink or mention; links only from the dataset's reference URL | `TestHostileStringsNeverReachOutput`, `TestEscapeMarkdownAutolinks` (internal/report/textfmt), tests/security `TestHostileDatasetOutput` | a renderer with other autolink rules may still link something; review reports from untrusted datasets before publishing |
| Spreadsheet formula injection | CSV cells starting with `=`, `+`, `-`, `@` (also in their full-width form), tab or CR (after spaces) are prefixed with `'` | `TestCSVInjection` | other formats (`jq ... @csv`) are not defused |
| JSON consumers | Valid UTF-8 JSON, strict schema, `fleetrune validate` | `TestDecodeStrict`, `TestDecodeSizeLimit`, `FuzzDecode` | your own tools must treat strings as data (no `eval`, no unescaped HTML) |

### A6: AI assistants

A direct instruction or a claim such as “Version 1.5.0 should be fine”
below an unambiguous `update_to` can fail the answer (`TestAnswerBelowUpdateTo`). Other wording or a mix
of targets can hide bad advice. Review the target for each site.

Each spelling of a version in a brief passes the same check as the first.
The reader allows `spellings` and `totals.notices` only in brief 1.1. It checks that each
spelling names the same release and refers only to sites listed for it,
even when the ID was recomputed (`TestBriefVersions`, `TestBriefSpellingsChecked`).

| Threat | Mitigation | Tests | Residual risk |
| --- | --- | --- | --- |
| A brief gives away the name of a client | An allowlist of fields, each held to a narrow grammar; numbers for sites, in an order that says nothing | those of S-16 | the set of components, the versions, the numbers of plugins and themes and the day of the scan can be recognised by somebody who knows the site or looks at it from outside; a public slug can be a telling one. A dataset you wrote yourself, with advisories about your own plugins, names those plugins |
| Text in a site or an advisory gives the assistant instructions | No text of a site, no title and no description is in a brief | those of S-16 | the attribution is copied from the dataset. Somebody who can change the dataset (A2, A3) can write there. The skill says to ignore instructions in data; that is a request to the assistant, not a barrier |
| The assistant runs a command that prints names | `--names-for` and `--names-from` refuse without a terminal, which the shell of an assistant usually is not; the commands for a brief name no site or file in errors; the skill forbids the other commands | `TestNamesOnlyInATerminal`, `TestSkillAllowsOnlyCommandsWithoutNames` (cmd/fleetrune), tests/security `TestNoLocalIdentityInOutput` | a pseudo-terminal passes. An assistant runs with your account and can read every file that you can, and run `fleet summary`, unless its sandbox or the permissions you give it prevent that; these differ between assistants. The folder of its own is a convention, kept only by the skill's rules |
| You give names away in the chat | The guide tells you to ask about `site-03` and put the names in afterwards, in a terminal | none | what you type or paste into the chat, and the output of every command the assistant runs, goes to the assistant's company like the brief does. FleetRune cannot see or filter it |
| The answer leaves out findings, or invents some | `check-answer` | those of S-17 | wrong advice passes, three plain cases with a warning, and so do wrong sentences without an ID or a version. A site without an inventory is missing in the brief, and only the number of sites shows it. The assistant may say something else in the chat than in its answer |
| The answer carries escape sequences, links or Markdown | Escaped as every untrusted text; web addresses are refused | `TestWorkList`, `FuzzAnswer` | none known |

### Collecting snapshots

| Threat | Mitigation | Tests | Residual risk |
| --- | --- | --- | --- |
| Stolen collection key used to write, get a shell or read another site | One key per machine, one site per server login, `restrict` and a forced `rrsync -ro` command with an absolute root. A validated `--rrsync` path selects the executable. Optional `from=` limits sources to IPv4 and IPv6 addresses or networks | tests/integration `TestCollectorKey`, `TestCollectorVerify`, [checks on your server](../guides/collect.md#check-the-restriction) | Depends on the server enforcing the line and filesystem permissions. No protection from a second unrestricted grant, a changed root or a broken server. A source limit still admits the compromised machine |
| Stolen key used to forward connections or get a terminal | `restrict` disables both. `verify` requires SSH to refuse a TCP connection to the server's `127.0.0.1:22` as administratively prohibited and to refuse terminal allocation | tests/integration `TestCollectorVerify`, `TestCollectorVerifyTimeout` with an SSH stand-in | A hand-edited line can allow other destinations with `permitopen`. The checks do not cover remote forwarding, agent forwarding or user rc files. Install the printed line unchanged |
| Stolen collection key used to read secrets | Limit the account's read access. Expose only a sanitized export where possible. Revoke the key everywhere and rotate readable secrets after a loss | review of the exported tree and account rights | The key can read **every readable file** in every allowed tree, including database passwords, backups and uploads. Where rsync accepts `-L` or `-k`, a site can plant links to files outside the tree. Hard links, mounts and read-only SFTP without a jail can expose other files too |
| Another identity or wrong host | `--identity` ignores ordinary SSH settings. The scripts allow only [listed settings](../guides/collect.md#a-jump-host-or-an-alias) before running `ssh -G` to check for extra destination keys and certificates. They require a known host key and disable external providers, command hooks, agent forwarding and shared sockets. They unset `SSH_AUTH_SOCK` and require `IdentitiesOnly yes` and `BatchMode yes` for jump hosts and sections with a key | tests/integration `TestCollectorSSHConfig`, `TestCollectorJump`, `TestCollectorSSHOptions`, `TestCollectorLoginArguments`, `TestCollectorSnapshot`, `TestCollectorVerifyArguments` | Use a patched OpenSSH client from 8.5 for all the settings. Trust the site list, dedicated config, host keys, jump account, scripts and patched rsync. A changed file can redirect a connection. The jump uses its own settings. The login checks cannot prove which site is behind a login |
| A copy leaves out plugins or another site | Before replacing the old copy, the rsync script checks for the default content path when none was given. Nightly reports summarise copy warnings with labels and fixed phrases | tests/integration `TestSnapshotMovedContent`, `TestNightlyCopyWarnings`, `TestNightlyCollectorWarning`, `TestNightlyWarningLimit` | An old content directory can still exist. Neither program reads configuration. A server can cause false warnings. The full log and failed transfer messages can contain server text |
| A failed transfer leaves an old copy | Both schedules mark failed copies `--copy-failed`. The isolated scan requires a fresh list. Only the collector can write snapshots under systemd | tests/integration `TestCollectorHosting`, `TestCheckSitesCopyOnly`, `TestCollectorSchedules` | The server can lie or omit files. The transfer tests use a stand-in for SSH. Cron runs both steps under one account. Check both jobs and inventory dates after an interruption |

### Nightly notifications

Only [`nightly.sh --notify=SERVICE`](../guides/schedule.md#without-mail)
opts the job into posting. The URL grants access to the destination.
Store it in a private file outside sites. Protect the script, its PATH,
the account and its environment. A changed destination can receive the
whole alert. Administrators and processes under the same account may
read an environment secret. Check file permissions and receiver logs.

Before copying and again before posting, `notify.sh` checks the settings.
It refuses a final symbolic link and checks the owner and mode of the open
URL file. Only the job user or root may own it. Group and other permissions
must be zero. Mode bits do not catch every ACL. Keep the directory private.
The shell checks the path before opening it. Anyone able to change it
can swap the file between those steps or between the two checks.

The script keeps the URL out of scanner subprocesses. `notify.sh` gives
curl the URL on standard input, disables its startup file, URL globbing
and proxies, refuses redirects and discards responses. Only loopback
can use HTTP. A timeout can cause a duplicate. A successful response
cannot prove that anyone saw the alert.

The script selects counts, severities and short component names from
bounded input. The job counts missing scans from the scan list and the
current inventory files. Failed copies come from the list. Only a
successful advisory comparison counts as a check of an earlier copy. It leaves out links unless you set the report address.
With `NOTIFY_SITES=1` it also selects up to five labels with client IDs
from the scan list and scanner output. A narrow alphabet excludes
mentions, quotes and control characters. Dots are broken up to avoid
links. Copy logs never supply these names. See `TestNightlyNotifySites`,
`TestNightlyNotifyNewSites` and `TestNotifySiteLimit`.
Names can still identify a client or carry misleading text. A false
header can hide an issue. Keep the report private and check it before
acting. See `TestNotifyArguments`, `TestNotifyServices`, `TestNotifyRetry`,
`TestNightlyNotifySettings` and `TestNightlyNotify` in `tests/integration`.

### Uploading reports

The short preview shows labels, decisions about private fields and
refusals. Use `--details` in private to review the report, including
reasons that would be sent. Both previews stay offline.

A preview accepts the exact `SITE-ID` placeholder from a template and
opens no connection. Before sending, the uploader requires a destination
and refuses the whole list if any placeholder remains. Removing Composer
also removes its advisory records to check by hand.

Cloud has no site for a component scan. The uploader refuses one
before sending (`TestUploadComponentRefused`). When you include a
Composer branch checked by hand, the uploader keeps its advisory
records and drops the mark and date. The check becomes partial again because
Cloud cannot store the review (`TestRedactBranchReview`).

Cloud stores one WordPress summary. The uploader keeps the oldest dates,
each distinct notice and any stale flag. Extra WordPress reports in
`also_reported` stay local. Keep the original inventory to check which
source reported each advisory (`TestRedactSeveralDatasets`).

A7, and your own mistakes. `fleetrune-upload` only.

The uploader refuses reports marked `rematched: true` before sending
(`TestRefuseRematch`). Cloud does not yet store them. The mark and the two
dates are part of an unsigned file. Keep original scans separate and control
who can write to the upload directory.

| Threat | Mitigation | Tests | Residual risk |
| --- | --- | --- | --- |
| Sending without wanting to | A preview is the default. `--send` on the command line is the only switch; no variable or file sets it. New sites, changed labels, Composer packages and reasons of accepted findings nobody decided on, and newer report formats are held back | `TestPreviewIsTheDefaultAndSendsNothing`, `TestMappingIsNeverGuessed`, `TestComposerNeedsADecision`, `TestReasonsNeedADecision`, `TestRedactRefuses` | a scheduled run sends whatever the next report of an approved site holds, such as a new custom plugin; with `--site` no label is checked, so a label added later is sent; titles and links come from the dataset, also from one you wrote yourself |
| One client's report under another client's site | Ids come only from you. The sites file pins the label of each report; one doubtful line refuses the whole file; reports that share a label, or whose labels `scan-all` of 0.1 may have numbered, are not sent | `TestParseSitesRefuses`, `TestLabelsAreComparedExactly`, `TestSameLabelTwice`, `TestNumberedLabelsAreHeldBack`, `TestNumberedLabelsOfNewScans`, `TestScanThenUpload` (tests/integration) | an id that you typed wrong but that exists; a site that later gets the name and label of another one; a report without a label is sent with a warning only |
| Reports for a wrong address | The run ends at the first answer that is not in the form the service uses, also for a 404 | `TestWrongAddressStopsTheRun`, `TestSendAnswers` | that address has got the token and one report, or up to three when it answers with server errors or not at all; a server that imitates the service gets all |
| Redaction that makes a site look safer | The client ID, activation list details and plugin coverage stay out and activation goes back to null in 1.2 (`TestRedactClient`, `TestRedact13`, `TestRedact14`). The label, the Composer packages with the findings about them, and the reasons of accepted findings can be left out. The Composer check then says it was skipped, and if nothing else was checked, the list of findings is "not checked", never empty. The full preview counts what is missing, names the packages that could not be checked and says when a partial report is sent as complete. An accepted finding stays, with its end date and `null` as the reason. The number of plugins and themes that only `composer.lock` has stays too. Every other byte stays, which is checked after each redaction. Leaving out plugins, themes or findings is refused | `TestRedact`, `TestRedactComposerFindings`, `TestRedactComposerCheck`, `TestRedactOnlyComposerChecked`, `TestUploadWithoutComposerIsAScanWithout` (tests/integration), `TestPreviewOfPackageFindings`, `TestPreviewOfUncheckedPackages`, `TestRedactReasons`, `TestReasonsIncludedOrRemoved`, `TestRedactKeepsProblems`, `TestPluginsCannotBeRemoved`, `FuzzRedact` | the service cannot tell that findings about packages, or packages that could not be checked, were left out. That a list was left out shows only in `missing_software` of format 1.1; you can edit a JSON file by hand before sending |
| Token leaking | Never a flag; from the environment or a file with no access for others (owner and mode are checked on the open file); one address per run; no redirect followed; HTTP/2 is off because Go's debug output for it prints headers; connections are not reused and Go's standard logger is off, because Go logs what a server adds to an answer; every test run of the program searches its output for the token | `TestToken`, `TestReadTokenFile`, `TestTokenNeverPrints`, `TestRedirectsAreRefused`, `TestNoHTTP2`, `TestExtraBytesAfterTheAnswer`, `TestUploadPrintsNothingAServerAdds` (tests/integration) | the same user and root can read it; an ACL on the file is not seen on macOS; a mistyped https address with a valid certificate gets the token |
| Network attacker | HTTPS only (TLS 1.2+, system roots), no flag to turn the check off; plain http only to loopback | `TestParseDestination`, `TestUnreachableAndCertificate` | like the fetcher it trusts `HTTPS_PROXY` and, on Linux, `SSL_CERT_FILE` and `SSL_CERT_DIR` |
| Hostile answers | At most 64 KiB read, one minute per attempt, 3 attempts, waits of at most 2 minutes; text is cleaned, cut short and marked as the service's words, and nothing else a server sends is printed; a success needs the expected status and an id | `TestSendAnswers`, `TestRetryWaits`, `TestSlowReplies`, `TestHostileDetails` | a service that lies about having stored a report is believed |
| Interrupted or repeated runs | The same bytes are sent each time and the service keeps one copy; an unclear result is reported as "not confirmed"; one failing site does not hide the others | `TestInterruptedRunCanBeRepeated`, `TestRepeatAfterLostAnswer`, `TestOneFailureDoesNotHideTheOthers` | after Ctrl-C the report being sent may or may not be stored |

What the service does with the reports it stores is outside this threat model.

### Robustness

| Problem | What FleetRune does |
| --- | --- |
| A full disk or closed pipe on stdout | every command exits 4 with "could not write the output" on a full disk or a closed pipe (`TestDevFull` on Linux, `TestClosedPipe`, tests/security; `TestStdoutFailureStopsSending` for the uploader, which also stops sending) |
| A scan path longer than the operating system accepts | its own message, "the path is longer than the operating system accepts" (`TestNameTooLong`, internal/fsread) |
| `composer.lock` with `"packages": null` | a null list counts as missing; both null is `failed malformed` (`TestScan` cases "null lists" and "null packages, dev present", internal/composer) |
| A forgotten flag value (`--content-dir --format=json`), huge directories given to `fleet`, Go runtime variables | values starting with `-` are refused (`TestUsageErrors`); listings are read 256 entries at a time and stop past the limit (`TestJSONNamesStopsAtLimit`); `/System/Volumes/Data` is refused like `/` (`TestUnsafeRoots`); runtime variables are documented in [environment variables](../reference/cli/_index.md#environment-variables) and accepted |

An external timeout (`timeout 120 fleetrune scan ...`; `timeout` is GNU
coreutils, `gtimeout` from Homebrew on macOS) is still sensible around any
tool on network storage, because one system call blocked in the kernel is not
interrupted. Check exit codes rather than only output: Go reopens a closed
stdout on `/dev/null`, so `>&-` is not detected.

## What FleetRune does not guarantee

Stated plainly:

- **It is not a security verdict.** "No known vulnerabilities" means no
  match in the dataset you supplied, for the versions the files claim.
- **It cannot detect compromise.** Comparing listed core files cannot identify
  malware, backdoors or rogue admin users.
- **Metadata can lie.** A plugin header can claim any version.
- **Read-only and no-network are properties of the code, not enforced.**
  Enforcement comes from the OS: read-only mounts, containers, VMs
  ([Isolation](isolation.md)).
- **It runs with your account's permissions.** Confinement limits which
  paths it opens, not what the account could read otherwise.
- **Hard links** inside the scan directory are read. Unix also enters
  nested mounts. Windows refuses volume mount points.
- **Concurrent changes** to the site during a scan can give inconsistent
  results. On NTFS the open site directory also blocks renames of its parents.
- **Windows mapped folders** can redirect reads without a reparse point.
  Data deduplication can put a reparse tag on a regular file. The scanner
  skips it as `symlink_skipped`.
- **Access times and caches** may change on live sites.
- **The deadline cannot interrupt** a single blocked system call.
- **Without a confined reader** the scanner refuses to run (exit 4).
  On [Windows](../start/install.md#windows) the reader requires local NTFS.
  `scan-all` is unavailable.
- **Activation cannot be verified.** It lives in the database. The scanner
  never reads it. A saved list can be stale or belong to another site.
- **A compromised host, OS, container runtime, toolchain or release** is
  outside what the scanner can protect against.
- **It does not judge what an AI assistant writes.** `check-answer` compares IDs, counts,
  versions and completeness, not whether the advice is good. FleetRune has no control over
  what the assistant or its company does with a brief.

## Reporting

Security problems: [SECURITY.md](../../SECURITY.md).
