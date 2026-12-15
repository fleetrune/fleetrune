# Security overview for reviewers

One page for the person who decides whether FleetRune may run on client
servers. Every claim links to the code, test or document that backs it.
FleetRune 0.1.0 is pre-release and has had **no external security audit**;
what follows is the project's own analysis, so the last section shows how to
check the main claims yourself in about 15 minutes.

- [What it does](#what-it-does)
- [What it reads and never reads](#what-it-reads-and-never-reads)
- [Trust boundary](#trust-boundary)
- [What it writes](#what-it-writes)
- [How that is enforced and tested](#how-that-is-enforced-and-tested)
- [Residual risks](#residual-risks)
- [A 15-minute trial](#a-15-minute-trial)

## What it does

`fleetrune` lists the WordPress core version, plugins, must-use plugins and
themes of a site directory by reading a fixed set of files, and compares the
versions with a vulnerability dataset that was downloaded beforehand. It is
one static Go binary. It runs no PHP, starts no other program, opens no
network connection and does not read the database, `wp-config.php` or
`.env`. It runs with the permissions of whoever starts it, and it never needs
root.

## What it reads and never reads

| Reads | Never opens |
| --- | --- |
| `wp-includes/version.php` (first 64 KiB) | `wp-config.php`, `.env`, `auth.json`, any other configuration file |
| plugin and must-use plugin entry files, `plugins/*.php` and `plugins/*/*.php` (first 8 KiB, headers only) | the database, uploads, logs, caches, backups, Git data |
| `themes/*/style.css` (first 8 KiB, headers only) | `vendor/`, `node_modules/`, any other PHP file |
| `composer.lock`, only with `--include-composer` | anything outside the scan directory, except the dataset file you pass |
| the dataset file given with `--advisories` | anything reached through a symbolic link below the scan directory; FIFOs, sockets, devices |

The policy is compiled in: no flag, variable or file can add a path or raise
a limit. Every path and every output field is listed in
[DATA-COLLECTION.md](DATA-COLLECTION.md). `fleetrune scan DIR --dry-run`
prints the paths for one directory without opening anything in it:

```sh
fleetrune scan testdata/sites/standard --dry-run
```

The output is a list of versions and component names. It contains no
secrets or personal data by design, but it says what is vulnerable where, so
treat it as confidential.

## Trust boundary

Two programs, deliberately separate:

| | `fleetrune` (scanner) | `fleetrune-advisories` (fetcher) |
| --- | --- | --- |
| Where it runs | on or near the sites | on one machine of yours |
| Reads sites | yes, read-only | never; it takes no site path |
| Network code | none in the binary | HTTPS to `www.wordfence.com` only |
| Secrets | none; it ignores `WORDFENCE_API_KEY` | the Wordfence API key, from the environment |
| Writes | see below | the dataset file you name with `--out` |

Copy the dataset file to the machines that scan. The API key never goes on a
client's server; Wordfence's terms forbid sharing it
([ADVISORIES.md](ADVISORIES.md#licence-and-attribution)).

## What it writes

- `fleetrune scan`: nothing. The report goes to stdout, warnings to stderr.
- `fleetrune scan-all`: one JSON file per site, only into the directory you
  name with `--out`, which must be outside every site, belong to you and not
  be writable by others. New files are created with mode 0600.
- `fleetrune fleet`, `validate` and `schema`: nothing.

## How that is enforced and tested

| Property | In the code | Tested by | Enforce it yourself with |
| --- | --- | --- | --- |
| No network access | no `net`, `os/exec` or `crypto/tls` in the scanner's package graph; no raw socket or exec call reachable | `TestNoNetworkImports`, `TestScannerLinkGraph`, [`scripts/guard.sh`](../scripts/guard.sh), [`strace-test.sh`](../tests/security/strace-test.sh) | `--network=none`, `PrivateNetwork=yes`, `unshare -rn` |
| Never writes to a site | files opened read-only, any write flag panics; the only file-writing package is `internal/outdir` | `TestWriteFlagsPanic`, `TestA06NoWrites`, `TestScannerLinkGraph`, `strace-test.sh` | a read-only mount |
| Never leaves the scan directory | every open is relative to a directory handle: `openat2` with `RESOLVE_BENEATH` and `RESOLVE_NO_SYMLINKS` on Linux, `O_NOFOLLOW_ANY` on macOS | `TestA08Confinement`, `TestSymlinkMatrix`, `TestRaceSwap` | a snapshot of only the files it needs |
| Never reads secrets | fixed allowlist of paths | canaries planted in `wp-config.php`, `.env` and others: `TestNeverReadsSecrets`, `TestA09NoSecretLeak` | the snapshot script leaves them out |
| Runs no site code | PHP is read as bytes | `TestA07NoExecution`, fuzz targets | |
| Survives hostile content | size, count, memory and time limits; output escaped | `TestA10Limits`, [tests/security](../tests/security/README.md), 13 fuzz targets | `--memory`, `timeout` |

The black-box tests are in [tests/integration](../tests/integration), the
adversarial ones in [tests/security](../tests/security/README.md), the rest
next to the code; `go test ./... -run NAME` runs one. CI
([ci.yml](../.github/workflows/ci.yml)) runs them all with the race detector
on Linux and macOS for every pull request, plus the system-call trace on
Linux. The full list of threats, mitigations and tests is in
[THREAT-MODEL.md](THREAT-MODEL.md).

## Residual risks

Read these before approving; details in
[THREAT-MODEL.md](THREAT-MODEL.md#threats-mitigations-tests-residual-risk).

- **It inherits its account.** Confinement limits what the code opens, not
  what the account could read. Use a dedicated read-only user, a snapshot or
  a container ([PERMISSIONS.md](PERMISSIONS.md)).
- **Read-only and offline are properties of the code.** Only the operating
  system enforces them, through mounts, containers or systemd
  ([ISOLATION.md](ISOLATION.md)).
- **You trust the binary you run.** No signed release exists yet. Build from
  a commit you have reviewed; two builds of the same source are
  byte-identical ([BUILD.md](BUILD.md#reproducible-builds)).
- **Hard links and nested mounts** inside a site are read like ordinary
  files, wherever they lead. Only plugin and theme headers reach the output.
- **Changes during a scan** can give inconsistent results.
- **Access times** may change on a live site.
- **A hung network file system** can block a scan past its 30-second
  deadline; run it under `timeout`.
- **The dataset is trusted for its content.** Someone who can replace it can
  hide or invent findings (they cannot make the scanner write or run code).
  Keep it where no site can write.
- **Findings are by version only.** No finding is not proof of security, and
  FleetRune does not look for malware or modified files.

No external audit has been done. An internal adversarial test pass before
0.1.0 found one medium and seven low-severity problems, all fixed; its tests
are in [tests/security](../tests/security/README.md). Report problems as
described in [SECURITY.md](../SECURITY.md).

## A 15-minute trial

Do this on your own machine, not on a client's server. The commands run from
a clone of the repository.

**1. Build from source and check what is linked in** (2 minutes). The first
line must print the message, and `go version -m` must list one dependency,
`golang.org/x/sys`:

```sh
go build -trimpath -o bin/fleetrune ./cmd/fleetrune
test -z "$(go list -deps ./cmd/fleetrune | grep -E '^(net|net/http|os/exec|crypto/tls|plugin)$')" && echo "no network, exec or plugin packages"
go version -m bin/fleetrune
```

`make guard` repeats this for five platforms and also checks the linked
symbols, with the fetcher as a positive control.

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
chmod -R a+rX "$HOME/fleetrune-trial/site"     # the container runs as nobody
docker run --rm --pull=never --read-only --network=none --cap-drop=ALL \
  --security-opt=no-new-privileges:true --user=65534:65534 --memory=128m \
  --mount type=bind,src="$HOME/fleetrune-trial/site",dst=/site,readonly \
  fleetrune:dev scan /site
```

[ISOLATION.md](ISOLATION.md#step-3-the-isolated-run) has the same run with a
dataset and the before/after file hashes; `make docker-test` automates it
against a fixture.

**4. Trace the system calls** (5 minutes, Linux, or a Linux container with
`--cap-add=SYS_PTRACE`):

<!-- docs-check: skip (Linux with strace) -->
```sh
strace -f -o trace.txt -e trace=network,process,%file \
  bin/fleetrune scan "$HOME/fleetrune-trial/site" --format=json > inventory.json
grep -cE 'socket|connect|bind|sendto' trace.txt                        # 0
grep -c 'execve(' trace.txt                                            # 1: the program itself
grep -E 'O_WRONLY|O_RDWR|O_CREAT|unlink|rename|mkdir|chmod' trace.txt  # nothing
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
