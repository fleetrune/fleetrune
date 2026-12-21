# Building and testing

The release examples were run for 0.1.0 on macOS 27 (Apple silicon) with Go
1.27.5, and the Linux parts in a `golang:1.27` container. The Windows
development build was checked by cross-compiling.

- [Requirements](#requirements)
- [Build](#build)
- [Tests](#tests)
- [Fuzzing](#fuzzing)
- [Cross-compiling](#cross-compiling)
- [Windows](#windows)
- [Reproducible builds](#reproducible-builds)
- [Toolchain pinning](#toolchain-pinning)
- [Container images](#container-images)
- [Schema validation, system-call trace and release rehearsal](#schema-validation-system-call-trace-and-release-rehearsal)
- [Checking the documentation](#checking-the-documentation)
- [Building the documentation site](#building-the-documentation-site)

## Requirements

- Go 1.27.5, the version CI and the Dockerfiles pin. The minimum is the `go`
  line in `go.mod`; CI builds that version too and runs all tests with it.
- `make` and `bash` for the Makefile targets (optional; every target is a
  plain `go` command underneath).
- No C compiler: all builds use `CGO_ENABLED=0`.
- `make docs-check` also needs `git`, Python 3 and `jq`.
- `make docs-build` and `make docs-serve` need Hugo 0.172.3 or newer;
  Pagefind is optional ([below](#building-the-documentation-site)).
- Network only for the first `go mod download` (one dependency,
  `golang.org/x/sys v0.51.0`), `make lint` and `make vuln`.

## Build

These instructions use `next`. The third program, [`fleetrune-upload`](../guides/upload-to-cloud.md),
is unreleased. FleetRune Cloud is not publicly available yet.

<!-- docs-check: skip (builds into the repository) -->
```sh
make build
```

builds the three binaries into `bin/`, static, `-trimpath`, stripped (`-s -w`),
with the version from `git describe`, or `0.6.0-dev` outside a Git clone. Without make:

```sh
CGO_ENABLED=0 go build -trimpath -o bin/ ./cmd/...
```

The programs take their version from one variable,
`internal/buildinfo.Version`. To embed a version:
`-ldflags "-X github.com/fleetrune/fleetrune/internal/buildinfo.Version=0.1.0"`.
Without it, `fleetrune --version` prints `fleetrune 0.6.0-dev (go1.27.5 darwin/arm64)`
and `fleetrune-advisories --version` prints `fleetrune-advisories 0.6.0-dev`.

`make help` lists every target:

<!-- docs-check: skip (make help from an earlier checkout) -->
```text
FleetRune make targets (VERSION=0.6.0-dev):
  help              Show this list of targets
  build             Build the binaries into ./bin (static, -trimpath, stripped)
  test              Run all tests (unit and integration) once, without the race detector
  test-race         Run all tests with the race detector
  test-integration  Run the black-box tests in tests/integration (builds the binaries)
  fuzz              Smoke-run every Fuzz* target for FUZZTIME each (default 5s)
  vet               go vet for the host and for every release OS plus windows
  fmt-check         Fail if any Go file is not gofmt-formatted
  lint              staticcheck for linux and darwin (pinned; downloads on first run)
  vuln              govulncheck (pinned; needs network for the vulnerability database)
  guard             Fail if the scanner links net, os/exec, plugin, internal/feed, internal/upload or raw socket/exec calls, or writes outside internal/outdir
  cross             Build the binaries for every release platform into ./bin/cross
  docker            Build the scanner and fetcher images locally (fleetrune:dev, fleetrune-advisories:dev)
  docker-test       Run the isolated container scan and assert its results
  strace            Trace every syscall of the scanner on Linux, in Docker (needs ptrace; not part of `check`)
  schema-check      Validate real output against schemas/ with an independent validator (needs Python 3.11+; not part of `check`)
  docs-check        Run every command in the Markdown files in a sandbox; check links and anchors (needs python3, jq; not part of `check`)
  docs-gen          Fill the generated help and schema blocks in docs/; commit the result
  docs-gen-check    Fail if a generated block in docs/ is stale or missing (not part of `check`)
  site-check        Check the site built by docs-build: links, anchors, other hosts, inline code, titles, schemas (needs python3)
  docs-serve        Preview docs.fleetrune.com at http://localhost:1313 while editing (needs hugo)
  docs-build        Build docs.fleetrune.com into site/public; warnings are errors (needs hugo; DOCS_SEARCH=1 also pagefind)
  release-check     Rehearse a release without publishing (needs goreleaser and syft; not part of `check`)
  repro             Build twice (different source path, empty cache) and compare SHA-256
  check             Everything a pull request must pass
  clean             Remove build output (bin/, dist/)
Variables: VERSION, GO, FUZZTIME (default 5s), IMAGE, ADVISORIES_IMAGE
```

## Tests

| Command | What it runs |
| --- | --- |
| `go test ./...` | all unit tests, `tests/integration` (acceptance tests A-01 to A-23, builds the binaries), `tests/security` |
| `go test -race ./...` | the same with the race detector (`make test-race`) |
| `go test ./tests/integration/...` | only the black-box acceptance tests |
| `make test-dates` | the suite twice, with the clock set to 2008 and 2040 |
| `go test ./internal/fsread/ -run TestSymlinks -v` | one test |
| `make guard` | dependency graph, linked-symbol and link-graph checks (no network, exec or raw socket code in the scanner; file writes only through `internal/outdir`), and the modules and versions in `NOTICE` |
| `make docker-test` | the isolated container run of [Isolation](../security/isolation.md) |
| `make strace` | syscall trace of 21 scans and one `scan-all` run in a Linux container (needs Docker and `ptrace`; see [isolation](../security/isolation.md#linux-strace)) |
| `make schema-check` | real output against `schemas/` with an independent validator (needs Python 3.11 or newer, and network the first time) |
| `make docs-check` | the commands in every Markdown file, and their links ([below](#checking-the-documentation)) |
| `make check` | the main gates; CI also runs `make test-dates`, `make strace`, `make schema-check` and `make docs-check` |

Results for 0.1.0:

- `go test -race ./...` on macOS: all packages pass, including the
  adversarial suite in `tests/security` (Unix only), in which no test is
  marked as a known defect.
- `go test ./...` in a linux/arm64 container: all pass as root; `fsread`
  and the integration tests also pass as a non-root user (some
  permission tests are skipped as root).
- `TestA18FetcherSeparation` runs `go tool nm`; if the Go build cache is
  cleaned while it runs it fails with `go tool nm: exit status 1`. Rerun it.
- `TestPerformance` in tests/integration limits the CPU time of a scan of a
  generated large site, as a guard against regressions; a busy machine does
  not affect it. Measured times are in
  [Performance](../reference/performance.md).

Fixtures live in `testdata/`: `testdata/sites/` (synthetic sites, each
described in `testdata/sites/README.md`), `testdata/advisories/` (sample
datasets, a sample list of exploited vulnerabilities and a sample of each feed), `testdata/inventories/` (inventory files
for the fleet views). All synthetic; never add real customer data.

### Testing dates

Use `clock.Now()` from `internal/clock` for timestamps, ages and
expiry dates. Pass the time to code that needs it. In unit tests,
pass `clocktest.Now()` from `internal/clock/clocktest`. It returns
`2026-12-15T10:00:00Z`, when the sample datasets are current.
To test stale data or an expired decision, move the time in that test.
Leave the sample dates and the default age limits alone.

The integration and security tests build their own programs with
`-tags=fleetrune_testclock`. Only these builds read `FLEETRUNE_TEST_NOW`
at startup. An empty environment gives the sample date. The integration
tests set the same date for the programs and for `date` on the scripts'
`PATH`. Use `t.Setenv` with an RFC 3339 time in UTC to change it for a test.
Never ship a tagged build. `make guard` checks the [binaries](../security/isolation.md#the-binary-has-no-network-or-subprocess-code).

`make test-dates` runs the suite twice without the test cache. It sets
the default clock in the Go test processes to dates far apart. A test
that forgets to pass the sample time can then see a future or stale
dataset. The integration tests must still give their programs the
sample time on both runs. `TestClockImports` catches direct calls to
`time.Now`, `time.Since` and `time.Until` outside `internal/clock` in
production code.

For elapsed time use `clock.Start` and `clock.Since`. For time limits
use `clock.Deadline`, `clock.Expired` and `clock.Until`. These keep
running with the test date fixed. Tests of file age with `find -mmin`
also use the system clock.

## Fuzzing

`make fuzz` runs every `Fuzz*` target for `FUZZTIME` each (default 5s; a
smoke run, not a campaign). A run with `FUZZTIME=3s`:

<!-- docs-check: skip (excerpt from a timed fuzz run) -->
```text
fuzz: ./internal/accepted FuzzParse (3s)
fuzz: ./internal/advisory FuzzCompareComposer (3s)
fuzz: ./internal/advisory FuzzDatasetRead (3s)
fuzz: ./internal/advisory FuzzCompareVersions (3s)
fuzz: ./internal/brief FuzzAnswer (3s)
fuzz: ./internal/brief FuzzBrief (3s)
fuzz: ./internal/composer FuzzComposerLock (3s)
fuzz: ./internal/exploited FuzzParse (3s)
fuzz: ./internal/feed FuzzConvertWordfence (3s)
fuzz: ./internal/feed FuzzConvertOSV (3s)
fuzz: ./internal/feed FuzzConvertKEV (3s)
fuzz: ./internal/fleet FuzzCompareDisplay (3s)
fuzz: ./internal/fsread FuzzOpenRel (3s)
fuzz: ./internal/report FuzzSanitize (3s)
fuzz: ./internal/report FuzzDecode (3s)
fuzz: ./internal/upload FuzzRedact (3s)
fuzz: ./internal/wordpress FuzzCoreVersion (3s)
fuzz: ./internal/wordpress FuzzPluginHeader (3s)
fuzz: ./internal/wordpress FuzzThemeHeader (3s)
fuzz: ./tests/security FuzzPipeline (3s)
fuzz: ./tests/security FuzzFleetDecode (3s)
fuzz: all 20 targets passed (3s each)
```

One target by hand, for longer:

<!-- docs-check: skip (long-running) -->
```sh
go test ./internal/wordpress -run '^$' -fuzz '^FuzzPluginHeader$' -fuzztime 10m
```

A failing input is saved under `<package>/testdata/fuzz/<FuzzName>/`;
commit it as a regression case with the fix. `.github/workflows/fuzz.yml`
runs longer fuzzing on a schedule in CI (not run for this document).

## How snapshots were tested

[examples/snapshot-rsync.sh](../../examples/snapshot-rsync.sh) ([guide](../guides/scan-a-snapshot.md))
was run on local copies of every fixture, with macOS's bundled
`openrsync` (protocol 29). It was also run once over SSH against a live
WordPress 7.2 site on Linux: the versions in the report matched the files on
the server.
The scan JSON of each snapshot was compared with the scan JSON of the original,
without `collected_at` (`jq -S 'del(.collected_at)'`, then `cmp`). Results for
0.1.0:

<!-- docs-check: skip (snapshot measurements from an earlier run) -->
```text
standard: IDENTICAL (exit live=0 snapshot=0; files live=31 snapshot=18; snapshot files with secret canary: 0)
bedrock: IDENTICAL (exit live=0 snapshot=0; files live=25 snapshot=11; snapshot files with secret canary: 0)
hostile: IDENTICAL (exit live=1 snapshot=1; files live=18 snapshot=15; snapshot files with secret canary: 1)
subdir: IDENTICAL (exit live=0 snapshot=0; files live=9 snapshot=4; snapshot files with secret canary: 0)
ambiguous: IDENTICAL (exit live=0 snapshot=0; files live=12 snapshot=3; snapshot files with secret canary: 0)
withlinks: IDENTICAL (exit live=1 snapshot=1; files live=31 snapshot=18; snapshot files with secret canary: 0)
plugins check, live:     {"id":"plugins","reason":"symlink_skipped","skipped":[{"count":1,"reason":"symlink_skipped"}],"status":"partial"}
plugins check, snapshot: {"id":"plugins","reason":"symlink_skipped","skipped":[{"count":1,"reason":"symlink_skipped"}],"status":"partial"}
plugins check, snapshot with RSYNC_LINKS=drop: {"id":"plugins","reason":null,"skipped":[],"status":"ok"}
```

(`bedrock` with `--composer` / `--include-composer`; `subdir` with
`--core-dir=wp --content-dir=content`; `ambiguous` scanned with
`--core-dir=web/wp`; `withlinks` is the standard fixture plus a symlinked
plugin folder and theme.) The fixtures plant a canary string in
`wp-config.php`, `.env`, `auth.json`, `vendor/`, uploads and `debug.log`;
none of those reached a snapshot. The one hit in `hostile` is a plugin entry
file whose `Update URI` header contains the canary: entry files are copied
whole because the scanner reads their headers.

Since 0.2 the test suite does this comparison for both copying scripts, with links, pipes, refused
names, unreadable folders and randomly made sites (`tests/integration/snapshots_test.go`), and runs
`nightly.sh` with copies for a simulated week.

## Cross-compiling

<!-- docs-check: skip (builds into the repository) -->
```sh
make cross
```

builds the binaries for linux/amd64, linux/arm64, darwin/amd64 and
darwin/arm64 into `bin/cross/<os>_<arch>/`. Any `GOOS`/`GOARCH` works with
plain `go build`:

<!-- docs-check: skip (writes outside the repository) -->
```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o "$HOME/fleetrune-linux-amd64" ./cmd/fleetrune
```

## Windows

The [Windows build](../start/install.md#windows) includes the confined reader.
[Try it on one site](../start/install.md#windows) on local NTFS.
`scan-all` is disabled. Windows stays source-only until native CI passes
and release verification covers archives containing `.exe` files.

The reader uses the Go standard library. `internal/fsread/nt_windows.go`
binds four calls from `ntdll.dll` and `kernel32.dll` and checks the sizes
and field offsets of the NT structures at compile time. `make guard`
checks that both Windows builds include the reader and exclude network code.
The tests use `x/sys/windows` to set up drive letters and access rules.

For the site and file arguments the reader checks each handle on the
way down. It gets the long path from the last handle with
`GetFinalPathNameByHandleW`, without listing the parents. The path starts
at the volume root and must have the same number of names. The reader
checks each name and walks the path again from the same volume handle.
This second walk refuses short aliases, as does every open below the site.

On the first volume open the reader tries `OBJ_DONT_REPARSE`. Windows 10
build 10240 returns `STATUS_INVALID_PARAMETER`. The reader retries once
without the flag. Only a successful retry turns it off for later opens.
On build 20348 and later a test checks that `OBJ_DONT_REPARSE` stays
on after opening a site directory. The reader always uses
`FILE_OPEN_REPARSE_POINT` and checks the handle.

To cross-compile from Linux or macOS, use `amd64` or `arm64`.

<!-- docs-check: skip (cross-compilation) -->
```sh
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o bin/ ./cmd/...
GOOS=windows GOARCH=amd64 go vet ./...
GOOS=windows GOARCH=amd64 go test -c -o /dev/null ./internal/fsread
```

On Windows run `go test -v ./internal/fsread ./internal/safeopen ./tests/security`.
The Windows CI job also runs the scanner on a fixture, checks the CLI and
output refusals and runs the import and link checks. Symlink tests need
Developer Mode or the symlink privilege. The junction tests need neither.
The name check runs even on volumes without 8.3 names. Tests that need
a short alias, a spare drive letter or permission to set an attribute or
ACL say why they skip.

CI uses DiskPart to mount a temporary FAT32 virtual disk. It passes the
drive root in `FLEETRUNE_TEST_FAT32` to `TestWindowsNonNTFS`, then detaches
the disk. Without that variable the test looks for a local fixed volume
other than NTFS and skips if it finds none. The tests were cross-compiled on macOS.
The first native run is still to be checked.

## Reproducible builds

Same source, same Go version, same flags, same version string give
byte-identical binaries, whatever the source directory or build cache:
`-trimpath` removes paths, `CGO_ENABLED=0` removes the C toolchain, and Go
embeds no timestamps.

`make repro` builds the binaries twice: once from the working tree with
the normal cache, once from a copy in another directory with an empty
`GOCACHE`. Output for 0.1.0, which had two programs (macOS host, version string `repro`):

<!-- docs-check: skip (historical build hashes) -->
```text
repro: identical  35f1f1ba7431d6f19e930f67af482ea3e7fcd8815c3639dfc19adac289920b82  darwin_arm64/fleetrune
repro: identical  bb1587e026b3e69d1cef9fa30f1cd8223833ee2981ca6c12ff0bace95fb4b8fc  darwin_arm64/fleetrune-advisories
repro: identical  6983785e7a87a21929bfdc74d4548518167baff8896f0afc0439160515b7feb0  linux_amd64/fleetrune
repro: identical  c1991933087751f809a7e978fb7100111fbf34b17a04168d1b97a4931a67eb8b  linux_amd64/fleetrune-advisories
repro: all builds reproducible
```

Separately, by hand, with
`CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X github.com/fleetrune/fleetrune/internal/buildinfo.Version=0.1.0" ./cmd/fleetrune`:

| Target | Build 1 | Build 2 (cleaned cache / separate fresh `GOCACHE`) |
| --- | --- | --- |
| darwin/arm64 | `bbc48fc33062aa77b5e38c4674ddd9a4f2f557787e31cf3d72114ab15d52301a` | identical |
| linux/amd64 | `b743789957d845803096aea9058a976700150e80eb6615c111988edf6c13561b` | identical |

These hashes are for one source tree during 0.1.0 development and will not
match yours unless your tree is byte-identical. What you can check is that **two
builds of your tree agree**. Two caveats:

- Inside a Git checkout Go embeds the VCS revision and a "modified" flag
  (`go version -m` shows `vcs.revision`, `vcs.modified`). Uncommitted
  changes change the binary. `make repro` copies `.git` so both builds see
  the same state.
- macOS binaries are ad-hoc code-signed by the Go linker; the signature is
  deterministic, but a later `codesign` changes the hash.

## Toolchain pinning

- CI (`.github/workflows/*.yml`) pins Go 1.27.5 and sets
  `GOTOOLCHAIN=local`, so a newer `go` line in `go.mod` cannot make the
  toolchain download another version silently. GitHub Actions are pinned by
  commit SHA.
- The Dockerfiles pin `golang:1.27.5` by image digest.
- `go.sum` pins the one dependency.
- `make lint` and `make vuln` pin staticcheck and govulncheck versions.

To match CI locally, install Go 1.27.5 and export `GOTOOLCHAIN=local`.

## Container images

`Dockerfile` (scanner) and `Dockerfile.advisories` (fetcher) build from
source on an empty `scratch` base, running as `65534:65534`:

<!-- docs-check: skip (needs Docker) -->
```sh
# fleetrune:dev and fleetrune-advisories:dev
make docker
# The isolated run from docs/security/isolation.md, with assertions
make docker-test
```

The scanner image has no shell and no CA certificates (5.3 MB on
linux/arm64); the fetcher image adds a CA bundle. Both were built and
`make docker-test` passed for 0.1.0.

## Schema validation, system-call trace and release rehearsal

These targets are not part of `make check` because they need more than Go.
CI runs the first two on every pull request, and also `make docs-check`
([below](#checking-the-documentation)).

<!-- docs-check: skip (downloads packages, needs Docker) -->
```sh
# Python 3.11 or later. Downloads hash-pinned wheels the first time
make schema-check
# Docker with ptrace
make strace
# goreleaser and syft, and Docker for the images
make release-check
```

- `make schema-check` runs `scripts/schema-check.sh`. FleetRune's own tests
  check the schemas with a small validator written for them; this one uses
  Python's `jsonschema`, which shares no code with FleetRune. It validates
  the JSON of a scan of every fixture site (without a dataset, with one, with
  accepted findings, with `--include-composer`, and with a Composer dataset and an exploited list), the files `scan-all` writes,
  the saved inventories in `testdata/`, the sample files and a converted one of each source, and
  `examples/accepted.json`, and it checks that 23 deliberately broken documents are
  rejected. The fleet
  views have no published schema and are skipped. The packages are wheels
  pinned by SHA-256 in `scripts/schema-check-requirements.txt`, installed
  into `bin/schema-check-venv`.
- `make strace` runs `tests/security/strace-test.sh` in the container from
  `tests/security/Dockerfile`.
- `make release-check` runs `scripts/release-rehearsal.sh`: two GoReleaser
  snapshot releases, compared byte for byte, with nothing signed or
  published. See [releasing](releasing.md).

## Checking the documentation

<!-- docs-check: skip (running docs-check here would start it again) -->
```text
$ make docs-check
docs-check: building the programs

docs-check: 69 Markdown files
[...]
docs-check: clean
```

`scripts/docs-check.sh` builds the programs, then runs the commands of every
Markdown file in the repository in a throwaway copy, one document after the
other, and checks every relative link and anchor. It finds the files with
`git ls-files`, including new ones you have not added yet, and skips only
fixtures under `testdata/`. Give it file names to check only those:
`scripts/docs-check.sh docs/faq.md`.

- Blocks marked `sh`, `bash` or `console` run; `text`, `json` and other
  blocks do not. Start a `console` block with a command after `$ `.
  In the README and under `docs/`, use `console` for program output.
  Give other plain, `text` and `markdown` blocks a skip marker with the
  reason, including inputs, diagrams and historical output.
- The other lines of a `console` block must be in what the command prints, in that
  order. `[...]` stands for anything. Line breaks, dates, ages and the version of a source build
  are not compared. So quote output in `console` blocks whenever the command can run.
- The check uses the sample files as shipped. Set an explicit age limit for
  fixed dates. Use `jq` to give copies of sample data a relative date when
  testing nightly jobs or expiry. Never change the dates of real data.
- `fleetrune`, `fleetrune-advisories` and `fleetrune-upload` may exit 0 or 1; anything else must
  exit 0. A block that should exit otherwise is preceded by
  `<!-- docs-check: exit N -->`.
- A block that cannot run in a sandbox (needs root, the network, Docker, a
  real site or a key, or takes long) is preceded by
  `<!-- docs-check: skip (reason) -->`. The reason is required. Statements
  with `sudo`, `ssh`, `scp`, `curl`, `wget`, `git clone` or `docker` are
  never run, and fail without that marker.
- Links must point to a file inside the repository with the exact letter
  case, and anchors to an existing heading. Every page under `docs/` must be
  reachable by links from `docs/README.md` or `README.md`.
- Front matter at the top of a page is skipped. Generated blocks
  (`<!-- BEGIN GENERATED: NAME -->` to `<!-- END GENERATED -->`) may be empty or
  filled, but every marker must have its pair. `make docs-gen` fills them with
  the output of the programs, field tables and the SHA-256 checksums of
  the [skill files](../guides/ai-assistant.md#1-install-the-skill).
  Never edit the text between the markers.

For a new error, warning or note, quote the fixed words in the first
column of a `Message` or `Warning` table in
[troubleshooting](../troubleshooting.md). Uploader messages can go in
[the upload guide](../guides/upload-to-cloud.md#if-something-goes-wrong).
Use `...` for a value supplied at run time. `go test ./tools/docsgen`
checks the quotations against the programs and looks for messages
without an entry. If you add a helper that builds messages, include
it in that test.

The header of the script has the complete rules. It needs `git`, Go,
Python 3 and `jq`, writes only below a temporary directory that it removes,
and runs on Linux and macOS. CI runs it on both. In a container, mark the
mounted repository as safe for Git first
(`git config --global --add safe.directory /src`).

## Building the documentation site

The pages of docs.fleetrune.com are the Markdown files in `docs/`, except
`docs/README.md` and `docs/contributing/`. Templates, styles and landing
pages are in `site/`.

<!-- docs-check: skip (needs Hugo) -->
```sh
# Build into site/public. Warnings and broken links are errors
make docs-build
# Check the built pages, needs Python 3
make site-check
# Preview at http://localhost:1313, updated as you edit
make docs-serve
```

This is enough to work on the documentation. The site then has no search.

Search needs an index, which [Pagefind](https://pagefind.app/) makes from the
built pages. CI builds with it. To do the same, download version 1.6.0 and
compare it with the checksum before you unpack it:

<!-- docs-check: skip (downloads from the network) -->
```sh
mkdir -p "$HOME/pagefind"
cd "$HOME/pagefind"
archive=pagefind-v1.6.0-x86_64-unknown-linux-musl.tar.gz
curl --fail --location --proto '=https' --output "$archive" \
  "https://github.com/Pagefind/pagefind/releases/download/v1.6.0/$archive"
echo "004d40c9a644c995dadc42b8031196c6f17e7a6dacf9a6c15c63286dd6ead5f2  $archive" | shasum -a 256 --check
tar -xzf "$archive" pagefind
```

Unpack it only if the check prints `OK`. On a Mac with Apple silicon use
`pagefind-v1.6.0-aarch64-apple-darwin.tar.gz`, SHA-256
`43f17bec7ad55947f06c8f9689a1ac2c5d1ea7c96294bceaa3cc4e7152c1cf55`.
Then, in the repository:

<!-- docs-check: skip (needs Hugo and Pagefind) -->
```sh
make docs-build DOCS_SEARCH=1 PAGEFIND="$HOME/pagefind/pagefind"
make site-check
python3 -m http.server --bind 127.0.0.1 --directory site/public 8000
```

Search works at `http://localhost:8000`, but not in pages opened straight from
the disk, and not under `make docs-serve`, which makes no index. The versions
and checksums of Hugo and Pagefind used by CI are in
[docs.yml](../../.github/workflows/docs.yml).
