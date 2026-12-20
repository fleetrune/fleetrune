---
title: "Security overview"
description: "What FleetRune reads, writes and cannot do, the test behind each claim, the risks that remain, and a 15-minute trial."
weight: 40
---

# Security overview

For the person who decides whether FleetRune may run on client servers.
Every claim links to the code, test or document that backs it.
FleetRune 0.5 is new and has had **no external security audit**;
what follows is the project's own analysis, so there is a
[15-minute trial](#a-15-minute-trial) to check the main claims yourself.

## What it does

`fleetrune` lists the WordPress core version, plugins, must-use plugins and
themes of a site directory by reading a fixed set of files, and compares the
versions with a vulnerability dataset that was downloaded beforehand. It is
one static Go binary. It runs no PHP, starts no other program, opens no
network connection and does not read the database, the site's
`wp-config.php` or `.env`. It runs with the permissions of whoever starts it, and it never needs
root.

## What it reads and never reads

| Reads | Never opens |
| --- | --- |
| `wp-includes/version.php` (first 64 KiB) | the site's `wp-config.php`, `.env`, `auth.json`, `composer.json` |
| plugin and must-use plugin entry files, `plugins/*.php` and `plugins/*/*.php` (first 8 KiB, headers only) | the database, uploads, logs, caches, backups, Git data |
| `themes/*/style.css` (first 8 KiB, headers only) | `vendor/`, `node_modules/`, any other PHP file |
| listed core files with [`--core-checksums`](../guides/core-checksums.md) | paths outside the core rules for this comparison |
| `composer.lock`, only with `--include-composer` | anything outside the scan directory, except the files you pass with the flags in the next row |
| the files given with `--advisories`, `--releases`, `--wp-cli`, `--exploited`, `--accepted` and `--core-checksums` | anything reached through a symbolic link below the scan directory; FIFOs, sockets, devices |

Every PHP file directly in a plugin folder is a candidate, because WordPress
does not fix the name of a plugin's main file. So the first 8 KiB of a
plugin's own `config.php` are read too, and only header values are kept.

The path patterns and limits are compiled in. `--core-dir` and `--content-dir`
choose which directories inside the scan directory the patterns apply to;
`--include-composer`, `--wp-cli`, `--exploited` and `--accepted` add one file each, `--advisories` one or two. `--core-checksums` adds up to 256 local responses (32 MiB in total) and up to 10,000 listed core files per site. Every path rule and every output field is listed in
[Data collection](data-collection.md). `fleetrune scan DIR --dry-run`
prints the paths for one directory without opening anything in it:

```sh
fleetrune scan testdata/sites/standard --dry-run
```

The output is a list of versions and component names. It contains no
secrets or personal data by design, but it says what is vulnerable where, so
treat it as confidential. See [Privacy](../privacy.md) for what the
programs send and what this site records.

## Trust boundary

Two programs, on purpose:

| | `fleetrune` (scanner) | `fleetrune-advisories` (fetcher) |
| --- | --- | --- |
| Where it runs | on or near the sites | on one machine of yours |
| Reads sites | yes, read-only | never; it takes no site path |
| Network code | none in the binary | HTTPS to `www.wordfence.com` and, for the three sources without a key, to `storage.googleapis.com`, `www.cisa.gov` (or its copy on `raw.githubusercontent.com`) and `api.wordpress.org` |
| Secrets | none; it ignores `WORDFENCE_API_KEY` | the Wordfence API key, from the environment |
| Writes | see below | the dataset file you name with `--out`, or one per source in `--out-dir` |

For [releases](../guides/find-updates.md), the fetcher asks `api.wordpress.org`
for core offers and pages of the public plugin and theme directories.
It sends no site name, installed versions or list of components.

An unreleased program on `next`, `fleetrune-upload`, is needed only for FleetRune Cloud, a hosted
service that is not publicly available yet. It takes inventories, not sites, shows
what it would send, and sends nothing without `--send`
([threat model](threat-model.md#uploading-reports)).

[Collecting snapshots](../guides/collect.md) uses separate scripts and SSH. Only the
server can restrict the key. It may read files the scan never opens.
See [what each script reads, writes and sends](data-collection.md#example-scripts).

Copy the dataset file to the machines that scan. The API key never goes on a
client's server; Wordfence's terms forbid sharing it
([licence and attribution](../guides/vulnerability-data.md#licence-and-attribution)).

## Saved inventories

These commands need no access to the sites. `rematch --composer-advisories`
reads a local Composer dataset. `fleet updates --since` reads a directory
of earlier inventories. For client Markdown, `report`, `fleet updates` and
`fleet diff` can read a file of display names with `--client-names`.

## What it writes

- `fleetrune scan`: nothing. The report goes to stdout, warnings to stderr.
- `fleetrune scan-all`: one JSON file per site, only into the directory you
  name with `--out`, which must be outside every site, belong to you and not
  be writable by others. New files are created with mode 0600.
- [`fleetrune rematch`](../reference/cli/rematch.md) saves one inventory per
  site only with `--out-dir`. Use a new or empty directory outside all sites
  with the same permissions as for `--out`.
- [`fleetrune accept`](../reference/cli/accept.md) edits the named file
  outside every site (0600). Listing writes nothing.
- `fleetrune fleet` and `report` write files only for [client reports](../guides/client-report.md)
  with `--out-dir`. Give a new or empty directory outside all sites.
- `validate` and `schema` write no files.

## How that is enforced and tested

| Property | In the code | Tested by | Enforce it yourself with |
| --- | --- | --- | --- |
| No network access | no `net`, `os/exec` or `crypto/tls` in the scanner's package graph; no raw socket or exec call reachable | `TestNoNetworkImports`, `TestScannerLinkGraph`, [`scripts/guard.sh`](../../scripts/guard.sh), [`strace-test.sh`](../../tests/security/strace-test.sh) | `--network=none`, `PrivateNetwork=yes`, `unshare -rn` |
| Never writes to a site | files opened read-only, any write flag panics; the only file-writing package is `internal/outdir` | `TestWriteFlagsPanic`, `TestA06NoWrites`, `TestScannerLinkGraph`, `strace-test.sh` | a read-only mount |
| Never leaves the scan directory | every open is relative to a directory handle: `openat2` with `RESOLVE_BENEATH` and `RESOLVE_NO_SYMLINKS` on Linux, `O_NOFOLLOW_ANY` on macOS, `NtCreateFile` with `FILE_OPEN_REPARSE_POINT` in the [Windows build](../reference/limits-and-platforms.md#windows) | `TestWindowsRaceReplacement`, `TestA08Confinement`, `TestSymlinkMatrix`, `TestRaceSwap` (slow) | a snapshot of only the files it needs |
| Never reads secrets | fixed allowlist of paths | canaries planted in `wp-config.php`, `.env` and others: `TestNeverReadsSecrets`, `TestA09NoSecretLeak` | the snapshot script leaves them out |
| Runs no site code | PHP is read as bytes | `TestA07NoExecution`, fuzz targets | |
| Survives hostile content | size, count, memory and time limits; output escaped | `TestA10Limits`, [tests/security](../../tests/security/README.md), 13 fuzz targets | `--memory`, `timeout` |

The Windows job checks the reader and scanner fixtures on local NTFS.
The reader was cross-compiled on macOS. A Windows run has yet to be verified.
Windows refuses `scan-all`, `--out-dir` in the scanner and edits with `accept`.

The black-box tests are in [tests/integration](../../tests/integration), the
adversarial ones in [tests/security](../../tests/security/README.md), the rest
next to the code; `go test ./... -run NAME` runs one. CI
([ci.yml](../../.github/workflows/ci.yml)) runs them all with the race detector
on Linux and macOS for every pull request, plus the system-call trace and
the tests marked "slow" on Linux. Those need a build tag:
`go test -tags security ./tests/security -run TestRaceSwap`. The full list of threats, mitigations and tests is in
[Threat model](threat-model.md).

## Residual risks

Read these before approving; details in
[Threat model](threat-model.md#threats-mitigations-tests-residual-risk).

- **It inherits its account.** Confinement limits what the code opens, not
  what the account could read. Use a dedicated read-only user, a snapshot or
  a container ([Permissions](permissions.md)).
- **Read-only and offline are properties of the code.** Only the operating
  system enforces them, through mounts, containers or systemd
  ([Isolation](isolation.md)).
- **You trust the binary you run.** Releases are signed and have build
  provenance, and you can rebuild them byte for byte
  ([verify a release](verify-a-release.md)). That shows which source a program
  was built from, not that the source is free of mistakes.
- **Hard links** inside a site are read like ordinary files. Unix also enters
  nested mounts. Windows refuses volume mount points. A filter driver can
  still redirect [mapped folders](isolation.md#windows) without a reparse point.
- **Changes during a scan** can give inconsistent results.
- **Access times** may change on a live site.
- **A hung network file system** can block a scan past its 30-second
  deadline; run it under `timeout`.
- **The dataset is trusted for its content.** Someone who can replace it can
  hide or invent findings (they cannot make the scanner write or run code).
  Keep it where no site can write. The same goes for the list of known exploited
  vulnerabilities, which decides what is marked.
- **The accepted file decides what `--fail-on` counts.** Someone who can change it
  can let a pipeline pass, but cannot take a finding out of a report.
- **Findings are by version only.** No finding is not proof of security, and
  FleetRune does not detect malware. The optional comparison covers only listed core files.

No external audit has been done. An internal adversarial test pass before
0.1.0 found one medium and seven low-severity problems, all fixed; its tests
are in [tests/security](../../tests/security/README.md). Report problems as
described in [SECURITY.md](../../SECURITY.md).

## A 15-minute trial

Do this on your own machine, not on a client's server. The commands run from
a clone of the repository.

**1. Build from source and check what is linked in** (2 minutes). The first
check must print the message. On Linux and macOS `go version -m` lists
one dependency, `golang.org/x/sys`. On Windows the scanner uses only the
standard library.

```sh
CGO_ENABLED=0 go build -trimpath -o bin/ ./cmd/...
test -z "$(go list -deps ./cmd/fleetrune | grep -E '^(net|net/http|os/exec|crypto/tls|plugin)$')" && echo "no network, exec or plugin packages"
go version -m bin/fleetrune
```

`make guard` checks imports for six platforms and linked symbols on
the host, with the fetcher and uploader as positive controls.

**2. See what it would read** (1 minute). Take a copy of a real site without
its secrets, or use a fixture. `--dry-run` opens nothing in the directory:

<!-- docs-check: skip (needs a site copy of yours) -->
```sh
examples/snapshot-rsync.sh /path/to/site-copy/ "$HOME/fleetrune-trial/site"
bin/fleetrune scan "$HOME/fleetrune-trial/site" --dry-run
```

**3. Run it with no network and a read-only site** (5 minutes). The
container has no network interface, no shell and no write access:

<!-- docs-check: skip (needs Docker) -->
```sh
docker build -t fleetrune:dev .
# The container runs as nobody
chmod -R a+rX "$HOME/fleetrune-trial/site"
docker run --rm --pull=never --read-only --network=none --cap-drop=ALL \
  --security-opt=no-new-privileges:true --user=65534:65534 --memory=128m \
  --mount type=bind,src="$HOME/fleetrune-trial/site",dst=/site,readonly \
  fleetrune:dev scan /site
```

[isolated run](isolation.md#step-3-the-isolated-run) has the same run with a
dataset and the before/after file hashes; `make docker-test` automates it
against a fixture.

**4. Trace the system calls** (5 minutes, Linux, or a Linux container with
`--cap-add=SYS_PTRACE`):

<!-- docs-check: skip (Linux with strace) -->
```sh
strace -f -o trace.txt -e trace=network,process,%file \
  bin/fleetrune scan "$HOME/fleetrune-trial/site" --format=json > inventory.json
# Expected: 0
grep -cE 'socket|connect|bind|sendto' trace.txt
# Expected: 1, the program itself
grep -c 'execve(' trace.txt
# Expected: nothing
grep -E 'O_WRONLY|O_RDWR|O_CREAT|unlink|rename|mkdir|chmod' trace.txt
grep -vE 'ENOENT' trace.txt | grep -oE 'open[a-z0-9]*\([^,]*, "[^"]*"' | sort -u
```

The last line lists every path opened. A bare name such as `akismet.php` is
relative to a folder that was opened before it, below the site. Besides the
scan directory you should see only the Go runtime reading `/proc/self/cgroup`,
`/proc/self/mountinfo`, `/sys/fs/cgroup/cpu.max` and
`/sys/kernel/mm/transparent_hugepage/hpage_pmd_size` at start-up.
`make strace` runs a stricter version of this over every fixture.

**5. Read the output** (2 minutes). Check `inventory.json` for anything
you would not expect: it should hold versions, folder names and reasons,
never file contents, paths on your disk or site addresses.

Reasons to stop: any network call, any second `execve`, any open outside the
list above, any write, or output that contains something other than
component metadata. If you see one, please report it to
security@fleetrune.com.

For production, the order of preference is: a snapshot scanned in a
container, then a dedicated user that can read the sites and write nothing,
then the site's own user. Never root.

## The pages in this section

- [Data collection](data-collection.md): every file opened and every field
  reported.
- [Permissions](permissions.md): what access the scanner needs, and how to give
  it no more than that.
- [Isolation](isolation.md): run it without network and with a read-only site,
  and check both.
- [Threat model](threat-model.md): threats, mitigations, the test behind each,
  and what is left.
- [Verify a release](verify-a-release.md): check the signature and build
  provenance of a download or image, or build it yourself and compare.
- [Report a vulnerability](report-a-vulnerability.md).
