# Contributing to FleetRune

Thanks for helping. FleetRune's value is that people can trust it on
their clients' servers, so the rules below are stricter than in most
projects. Please read them before writing code.

- [Development setup](#development-setup)
- [Running the tests](#running-the-tests)
- [Hard rules](#hard-rules)
- [Schema and output changes](#schema-and-output-changes)
- [Commits and pull requests](#commits-and-pull-requests)
- [Developer Certificate of Origin](#developer-certificate-of-origin)
- [Reporting bugs](#reporting-bugs)
- [Security issues](#security-issues)

## Development setup

You need Go 1.27.5 (CI pins it; see [toolchain pinning](docs/contributing/build.md#toolchain-pinning)),
`make` and `bash`. Python 3 and `jq` are needed for `make docs-check`.
Docker is needed only for `make docker` and
`make docker-test`; Linux with `strace` only for
`tests/security/strace-test.sh`.

<!-- docs-check: skip (clones from the network) -->
```sh
git clone --branch next https://github.com/fleetrune/fleetrune.git
cd fleetrune
export GOTOOLCHAIN=local
make build
bin/fleetrune scan testdata/sites/standard
```

`make build` makes `bin/fleetrune`, `bin/fleetrune-advisories` and `bin/fleetrune-upload`.

Architecture, package responsibilities and how to add a check:
[architecture](docs/contributing/architecture.md).

## Running the tests

| Command | When |
| --- | --- |
| `go test ./...` | always |
| `make test-dates` | when changing dates, expiry rules or test fixtures |
| `go test -race ./...` | before every pull request (`make test-race`) |
| `make fmt-check vet` | before every pull request |
| `make guard` | whenever imports change |
| `make fuzz` | when parsing code changes (5 s per target; run the affected target longer by hand) |
| `make lint`, `make vuln` | before a pull request (need network to fetch the pinned tools and the vulnerability database) |
| `make docs-check` | when any Markdown file, command, flag or message changes: runs the documented commands and checks links and anchors (about 15 s) |
| `make docker-test` | when the Dockerfiles, `fsread` or isolation docs change |
| `make check` | everything; what CI runs |

See [tests](docs/contributing/build.md#tests) for what each suite covers.

## Hard rules

These are not style preferences. A pull request that breaks one will not
be merged, however useful the feature.

1. **No network or subprocess code on the scanner side.** `cmd/fleetrune`
   and everything it imports must not import `net`, `net/*`, `crypto/tls`,
   `os/exec`, `plugin`, `internal/feed` or `internal/upload`. Enforced by
   `TestNoNetworkImports`, the link-graph tests and `make guard`. Network code lives only in
   `internal/feed`, `internal/upload` and the programs that use them,
   `cmd/fleetrune-advisories` and `cmd/fleetrune-upload`.
2. **Only `internal/fsread` touches the scan target.** Parsers take an
   `fsread.FS`; no `os.Open`, `os.ReadFile`, `filepath.Walk` or similar on
   site paths anywhere else. Never follow symlinks below the root, never
   open special files, never open for writing. Files outside the root (the
   dataset, inventories, `--sites-file`) are opened with
   `internal/safeopen`. The only scanner code that writes files is
   `internal/outdir`, used by `scan-all --out`, `rematch --out-dir`,
   client reports with `--out-dir` and `accept --file` outside all sites. `TestScannerLinkGraph` (tests/security)
   fails if anything else can reach a file-writing call.
3. **Fixed policy.** Paths and limits are compile-time constants in
   `internal/policy`. No flag, environment variable or config file may add
   a path or raise a limit.
4. **Hostile input everywhere.** File names, file content, datasets and
   inventories are attacker-controlled. Validate against bounded grammars;
   unknown is `nil`/`null`, never "safe", "absent" or "inactive". No raw
   file content, OS error text or absolute paths in output or messages.
5. **No new dependencies without justification.** The standard library is
   preferred. A new module needs a written reason in the pull request
   (what it does that the standard library cannot, its maintenance state,
   its own dependencies), must be pinned in `go.sum`, and must not be
   imported by the scanner unless that is the point of the change.
   `golang.org/x/sys` is allowed only in `internal/fsread` and
   `internal/outdir`.
6. **Synthetic fixtures only.** Never commit real customer data, real
   inventories, real site archives, real domain names, credentials or API
   keys, not even in tests or issue comments. Build fixtures by hand under
   `testdata/` and document them in `testdata/sites/README.md`. If a
   fixture contains a file the scanner must never read, put the secret
   canary in it so the tests prove it.
7. **Deterministic output.** Sort everything as documented in
   [the inventory schema](docs/reference/inventory-schema.md#sorting).
8. **Tests with the change.** Table-driven unit tests including hostile
   inputs; a fixture for new site structures; a fuzz target for new
   parsers.
9. **Plain documentation.** Update `docs/` in the same pull request; its index
   is [docs/README.md](docs/README.md). Text between `BEGIN GENERATED` and
   `END GENERATED` comes from the programs: change the help text or schema and
   run `make docs-gen`.
   Every command in the docs must run under `make docs-check`, or carry a
   `<!-- docs-check: skip (reason) -->` marker with a real reason
   ([rules](docs/contributing/build.md#checking-the-documentation)); output in `console` blocks is
   compared with what the command prints, and messages quoted in the troubleshooting tables with the
   source. Never write a release number by hand in a command: `make docs-gen` keeps them at
   the one in `site/hugo.toml`. Describe results as "for 0.1.0" rather than by
   date, unless the date is the fact. No marketing tone; state limits as
   plainly as features.

## Schema and output changes

The inventory format is an interface other people's scripts depend on.

- Any change to the types in `internal/model`, to
  `schemas/inventory-v1.json`, `schemas/advisories-v1.json`,
  `schemas/accepted-v1.json` or `schemas/exploited-v1.json`, or to the
  meaning of a field needs a **version decision** in the pull request:
  no change, minor (additions only) or major, following the
  [compatibility policy](docs/reference/inventory-schema.md#compatibility-policy).
- Update the schema file, `report.Validate`, `internal/model/fields.go`,
  the golden files in `internal/report/testdata/golden`, and
  the [inventory schema](docs/reference/inventory-schema.md) and
  [data collection](docs/security/data-collection.md).
- A new file read by the scanner is a data-collection change: explain in
  the pull request why it is needed and what it could expose.
- Text and Markdown report wording can change freely between releases;
  JSON cannot.

## Commits and pull requests

- One logical change per pull request. Refactoring and behaviour changes
  in separate commits.
- Commit subject: imperative, at most 72 characters, says what changes
  ("Refuse FIFOs in mu-plugins"); the body says why and what was
  considered.
- Every commit carries a `Signed-off-by` line (see below).
- Fill in the pull request template: what and why, the checklist, and
  notes for review (security implications in particular).
- CI must pass. If a `make check` target could not run locally, say which
  and why.
- Changes to the scanner's read policy, `internal/fsread`, the fetcher's
  network code or the release tooling get an extra-careful review; expect
  questions.

## Developer Certificate of Origin

FleetRune uses the [Developer Certificate of Origin 1.1](https://developercertificate.org/)
instead of a CLA. By signing off a commit you certify that you wrote it or
otherwise have the right to submit it under the project's licence
(Apache-2.0). Sign off with:

<!-- docs-check: skip (git commit) -->
```sh
git commit -s
```

which adds a line with your real name and email:

```text
Signed-off-by: Jane Developer <jane@example.com>
```

Commits without it cannot be merged. To fix the last commit:
`git commit --amend -s --no-edit`.

## Reporting bugs

Open an issue using the bug report template. Issues are public, so:

- **Never post real site data**: no credentials, API keys, `wp-config.php`,
  `.env` or `auth.json` contents, customer archives, real inventories or
  customer domain names.
- **Reproduce with a synthetic site.** Copy a fixture and change the one
  thing that matters, such as a plugin header, before the second command. Then show
  the exact command and output:

  <!-- docs-check: skip (illustration; the edit step is up to you) -->
  ```sh
  cp -R testdata/sites/standard "$HOME/fleetrune-repro"
  fleetrune scan "$HOME/fleetrune-repro" --format=json
  ```

- Include `fleetrune --version`, the OS, the full command, the exit code
  (`echo $?`), and stdout and stderr.
- For wrong vulnerability results, include the advisory ID and the
  installed version, not the whole dataset.

## Security issues

Do not open an issue. Email security@fleetrune.com as described in
[SECURITY.md](SECURITY.md).

By participating you agree to the [code of conduct](CODE_OF_CONDUCT.md).
