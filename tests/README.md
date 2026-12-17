# Tests

Where each kind of test lives, and the acceptance criteria the comments in
them refer to.

| Directory | What |
| --- | --- |
| next to the code (`internal/*`, `cmd/*`) | unit, golden-file and fuzz tests |
| [`tests/integration`](integration) | acceptance tests: the built binaries as black boxes, against the fixtures in `testdata/` |
| [`tests/security`](security/README.md) | adversarial tests of the security requirements, S-01 to S-19 in the [threat model](../docs/security/threat-model.md#security-requirements) |
| [`tests/realworld`](realworld/README.md) | comparison with real plugins, themes and WordPress's own code (downloads packages; not part of `go test`) |

## Acceptance criteria

| ID | Criterion | Shown by |
| --- | --- | --- |
| A-01 | Standard layout: correct core, plugin and theme records; every expected check complete | `TestA01StandardFixture` |
| A-02 | Bedrock layout and explicit overrides give correct data; an ambiguous tree needs an explicit choice | `TestA02LayoutDetection` |
| A-03 | Single-file plugins, plugin folders, several entry points and must-use plugins are told apart | `TestA03PluginVariants` |
| A-04 | Malformed metadata gives unknown values and a partial status, never evaluation, a crash or raw data | `TestA04HostileFixture` |
| A-05 | The Composer lockfile is read only when asked, and only the selected package fields | `TestA05ComposerOptIn` |
| A-06 | Nothing is written to the site; a read-only mount works | `TestA06NoWrites`, `tests/security/strace-test.sh`, `make docker-test` |
| A-07 | Hostile PHP never runs; no network or subprocess is attempted | `TestA07NoExecution`, `tests/security/strace-test.sh`, `make docker-test` |
| A-08 | Traversal, symlinks, FIFOs, devices and files swapped during the scan do not escape the scan directory | `TestA08Confinement`, `TestSymlinkMatrix`, `TestRaceSwap` (slow) |
| A-09 | Planted secrets in excluded files are neither read nor output, in errors either | `TestA09NoSecretLeak`, `TestNeverReadsSecrets` |
| A-10 | Oversized files, huge directories, malformed JSON and slow access end in a bounded failure or a partial result | `TestA10Limits`, `tests/security/resource_test.go` |
| A-11 | Only schema-valid JSON on stdout; documented exit codes, stable order, sanitized stderr | `TestA11JSONOutput` |
| A-12 | A fresh, offline installation scans a fixture without an account or a key | `TestA12EmptyEnvironment` |
| A-13 | Release hashes, signatures and provenance verify; two independent builds are identical | `scripts/verify-release.sh`, `scripts/repro.sh` |
| A-14 | Parser and path-policy fuzz targets run in CI without a crash | `.github/workflows/fuzz.yml` |
| A-15 | An unsupported layout gives a clear error, no guess and no wider search | `TestA15UnsupportedLayouts` |
| A-16 | Matching is right at range boundaries, for prereleases and for core, plugins and themes; versions that cannot be compared are `undetermined` | `TestA16DatasetFindings`, `TestMatchRangeBoundaries` |
| A-17 | No dataset: check skipped and findings null. Stale dataset: warning and `stale`. Invalid, oversized or hostile dataset: exit 2, no crash | `TestA17DatasetStates`, `TestHostileDatasets` |
| A-18 | The scanner binary has no network or subprocess code; the fetcher takes no site path and never outputs the key | `TestA18FetcherSeparation`, `scripts/guard.sh` |
| A-19 | `--fail-on` gives exit 5 at the right threshold; attribution and dataset details are in every report with findings | `TestA19FindingOutput` |
| A-20 | `--accepted`: an accepted finding stays in every report with its reason and date, does not count for `--fail-on`, and counts again from the day after its expiry date (UTC). An unusable file, or one inside a site, gives exit 2 | `TestA20AcceptedFindings`, `TestAcceptedGate`, `TestAcceptedPath`, `TestHostileAcceptedFiles`, `TestHostileReasonOutput` |
| A-21 | Composer packages are matched at the exact boundaries of each separate range; a branch is `undetermined`, never safe; a vulnerability that both datasets report is one finding | `TestMatchSeparateRanges`, `TestMergeBounded`, `TestFleetGateOneDataset` |
| A-22 | `--exploited` marks findings by CVE number and never hides or adds one; an acceptance does not cover a marked finding unless it says so; an unusable list gives exit 2 | `TestScanExploited`, `TestExploitedRefused`, `TestExploitedNeverHidden`, `TestAcceptExploited` |
| A-23 | The sources without a key are converted strictly: hostile ZIP files and catalogues with a wrong entry are refused, and one failing source leaves the others alone | `TestOSVHostile`, `TestOSVUnpackedTotal`, `TestKEVRefused`, `TestFetchWithoutAKey` |
| A-24 | `fleet brief` gives no name of a site, path, reason or component without a finding; `fleet check-answer` refuses an answer that leaves out or invents something; the names come back only in a terminal | `TestA24BriefWorkflow`, `TestNoTextReachesTheBrief`, `TestEveryInventoryFieldIsDecided`, `TestCheckFindsWhatIsWrong`, `TestNamesOnlyInATerminal` |
