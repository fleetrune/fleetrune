---
title: "Run it in isolation"
description: "Scan a sanitized snapshot in a container without network, and check for yourself that nothing is sent or written."
weight: 30
---

# Run it in isolation

FleetRune runs offline. It reads a fixed set of site files and the inputs you
name. Only `scan-all --out` and `rematch --out-dir` write inventories. This page shows how to make the operating
system enforce those properties, so you do not have to take the code's word
for it, and how to check them yourself.

The container and trace examples were run for 0.1.0 on macOS (Apple silicon) with Docker
29.10.1 and, for the Linux checks, in a `golang:1.27` container
(linux/arm64). Commands that need a Linux host or root are marked.

## The recommended setup

<!-- docs-check: skip (isolation diagram) -->
```text
  machine A (network, no site files)        machine B or container (no network)
  ----------------------------------        ------------------------------------
  fleetrune-advisories fetch  ──dataset──>  fleetrune scan /site (read-only mount)
                                                      │
  server ──snapshot-rsync.sh (sanitized)──>  snapshot ┘──> inventory.json (stdout)
```

1. A sanitized snapshot of the site: only the files the scanner reads, no
   secrets, no symlinks if you can afford it.
2. The scanner in a container with no network, a read-only root filesystem,
   no capabilities, a non-root user, resource limits and read-only mounts of
   the snapshot and each dataset. Mount each file read-only and give
   `--advisories` once per file.
3. Run the fetcher elsewhere. It needs the network and, for Wordfence
   only, the API key. It never needs site files.

A warning about stale data can include a fetch command. Run it on
machine A. Check the directory on that machine and copy the fresh
data back to the scanner. Keep the scanner offline.

For a [theme or plugin repository](../guides/ci.md#theme-and-plugin-repositories),
mount just its top-level header files and any `composer.lock` under
`/site`, read-only. Use `scan --component /site --slug=sample-theme`
with the installed slug. Otherwise the scanner uses `Text Domain` or
guesses `site` from the mount name. A guess makes the scan partial
(exit 1, or 6 with `--fail-on=incomplete` unless a finding gives 5).
Keep secrets and the parent checkout unmounted.
Mount advisory files outside `/site`. Leave the network disabled.

Give [branch reviews](../guides/check-composer-packages.md#check-a-branch-by-hand)
in trusted arguments or a read-only site list outside the copies.
Set a last day at most 12 months ahead and check the scanner clock. No extra mount is needed
for the date. Protect stderr as well as the report. An expired or
undated review can name the package.

For [plugin and theme activation](../guides/scan-a-snapshot.md#plugin-and-theme-activation),
export the list separately on a trusted host. WP-CLI can run PHP. Never
install it or mount database credentials in the scan container. Mount
only the saved file, read-only and outside every snapshot. For a file
mounted at `/list.json`, add `--wp-cli=/list.json`. The scan needs no
network. Use a neutral mount name. The inventory saves that name and
the file modification time. Preserve the time when copying the export.
Protect the list, inventory and warnings. A warning can name unmatched
plugins or themes.

For [release comparisons](../guides/find-updates.md), fetch the public
directories on machine A without a key. Check the counts there with
`fleetrune-advisories inspect releases.json`. Check the generation time
and the clocks on both machines. The scanner refuses a date before
2003-01-01 UTC or more than 24 hours ahead. Review the coverage and
reasons for skipped rows. Even a file that passes the 99% limit can
miss updates. Mount `releases.json` read-only
outside the snapshot on machine B. Add `--releases=/releases.json` when
mounted there. Keep networking disabled. Allow room for the parsed indexes
as well as the site inventory.

For [core checksums](../guides/core-checksums.md), use a sanitized copy with
the listed core files. The script below leaves most out. Mount the JSON file
separately with `--mount type=bind,src="$T/checksums-6.9-en_US.json",dst=/checksums-6.9-en_US.json,readonly`
and add `--core-checksums=/checksums-6.9-en_US.json` to the scan, using your
version and locale. For a fleet, mount a separate directory of responses
read-only at `/checksums` and give `--core-checksums=/checksums`. Only
`checksums-*.json` files there are used. Allow room for up to 32 MiB of
responses and their parsed entries. The copy needs the listed core classes,
including the SimplePie Cache classes, and `wp-includes/sodium_compat/LICENSE`.
Keep secrets and actual cache data out of it. A link
must resolve inside the container and outside all sites. Keep the network off.
A reduced copy gives missing paths. Save the JSON inventory for the full
list. Text and Markdown show up to 20 missing paths.

## Step 1: a sanitized snapshot

Use [examples/snapshot-rsync.sh](../../examples/snapshot-rsync.sh); its rules
and the test showing that a snapshot scans identically to the original are
in [Scan a snapshot](../guides/scan-a-snapshot.md).

<!-- docs-check: skip (writes outside the repository; run in a scratch directory) -->
```sh
T=$(mktemp -d)
examples/snapshot-rsync.sh testdata/sites/standard/ "$T/snapshot"
cp testdata/advisories/sample-advisories.json "$T/advisories.json"
# Readable by UID 65534
chmod -R a+rX "$T/snapshot" && chmod a+r "$T/advisories.json"
```

For the strongest isolation set `RSYNC_LINKS=drop` so the snapshot has no
symlinks at all (the scanner would not follow them anyway, but then nothing
in the mount can point anywhere). The cost: a symlinked plugin vanishes
from the result instead of being reported.

Before and after the scan, record the snapshot's state so you can show it
did not change:

<!-- docs-check: skip (uses $T from the skipped block above) -->
```sh
(cd "$T/snapshot" && find . -type f -exec shasum -a 256 {} + | sort -k2) > "$T/before.sha256"
```

## Step 2: the image

Use the [published image](../start/install.md#container-image) by digest, after
[verifying it](verify-a-release.md#container-images), or build one from source
as here. The repository's `Dockerfile` gives a static binary on an empty `scratch` base, no shell, no CA
certificates, running as `65534:65534` (5.3 MB on linux/arm64).

<!-- docs-check: skip (needs Docker) -->
```sh
docker build -t fleetrune:dev .
```

`make docker` builds both `fleetrune:dev` and the fetcher image
`fleetrune-advisories:dev` (`Dockerfile.advisories`, scratch plus a CA
bundle). With the published image, write `ghcr.io/fleetrune/cli@sha256:DIGEST`
instead of `fleetrune:dev` below.

## Step 3: the isolated run

<!-- docs-check: skip (needs Docker and the snapshot from step 1) -->
```sh
docker run --rm --pull=never \
  --read-only --network=none --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  --user=65534:65534 --memory=128m --cpus=0.25 --pids-limit=32 \
  --mount type=bind,src="$T/snapshot",dst=/site,readonly,bind-recursive=disabled \
  --mount type=bind,src="$T/advisories.json",dst=/advisories.json,readonly \
  fleetrune:dev \
  scan /site --label=standard --advisories=/advisories.json --max-advisory-age=3650d --format=json > "$T/inventory.json"
```

The long age limit is for the fixed sample dates only. The recorded
run below used the default limit while the sample was current.

<!-- docs-check: skip (recorded Docker run and snapshot comparison) -->
```text
fleetrune: warning: standard: advisories check is partial (undetermined): some installed versions could not be compared with the advisory data.
[exit=1]
{"label":"standard","status":"partial","version":"6.7.1","plugins":9,"themes":3,"findings":6,"checks":["core=ok","plugins=ok","themes=ok","composer=skipped","advisories=partial"]}
snapshot unchanged: 18 files, same SHA-256, size, mtime and mode
```

(The last two lines are `jq` over the output and a comparison of the
before/after hash and `stat` lists. Exit 1 is expected: the sample dataset
leaves one plugin's version undetermined.)

| Option | What it enforces |
| --- | --- |
| `--pull=never` | runs only the image you built or verified locally |
| `--read-only` | the container's own filesystem cannot be written |
| `--network=none` | no network interfaces except loopback |
| `--cap-drop=ALL`, `no-new-privileges` | no capabilities, no privilege gain through setuid |
| `--user=65534:65534` | runs as `nobody`, not root; the snapshot must be world-readable |
| `--memory`, `--cpus`, `--pids-limit` | bounds a runaway process; 128 MB is the scanner's design budget |
| `readonly` bind mounts | the snapshot and dataset cannot be written, whatever the process does |
| `bind-recursive=disabled` | mounts below the snapshot are not carried into the container |
| output on stdout | nothing is written inside the container; the redirect happens on the host |

For `scan-all`, which writes one file per site, mount one writable
directory for `--out` and keep everything else read-only:
`--mount type=bind,src="$T/out",dst=/out` plus
`scan-all --out=/out/inventories ...` (the container user must be able to
write `$T/out`). The sites stay `readonly`, so even a scanner that ignored
its own rules could not write to them.

For [accept](../reference/cli/accept.md), leave sites unmounted.
On Linux or macOS give the editor one private, writable directory for
the accepted file. The temporary file and the final one share that
directory. Mount the inventory for `--from-report` read-only. For a
direct addition, mount the files for `--advisories` and `--exploited`
read-only outside the writable directory. Mount the accepted file
read-only for a scan. Keep the network off.

For [client reports](../guides/client-report.md), leave sites unmounted
and mount the inventories read-only. For `--sites`, mount that run's
list read-only too. It can name other clients and give local paths.
One report needs only stdout.
For `--out-dir=/out/reports` on Linux or macOS, give the container
one private writable directory at `/out`. Keep networking disabled.
Mount the display name file for `--client-names` read-only. The client
ID selects sites in a report. Anyone with access to the
mounted directory can still read every client's inventories. Mount
only one client's files when that matters.

For [rematch](../reference/cli/rematch.md), leave all sites unmounted.
Mount the inventories and datasets read-only, including the package
dataset for `--composer-advisories`. Keep networking off.
Supply each saved WordPress source. Use separate runs and mounts
when a private dataset must be unavailable to other sites. Source
selection limits matching. The scanner still reads all supplied files.
Set age limits in trusted arguments such as `--advisory-age=local:30d`.
For individual JSON files, give the container one writable directory as
above and use `--out-dir=/out/after`. Choose a new or empty directory
outside every site. Without the option, stdout and stderr are enough.
On Windows use stdout only. Keep the results separate from the directory
of original scans for upload. The uploader refuses rematched reports.
Mount the originals read-only when comparing or uploading. The checks
on build versions and dates cannot detect every edit to an unsigned file.

For `fleet updates --since` mount both inventory directories read-only.
Leave sites and keys unmounted. A client filter still allows the command
to read all the earlier files.

A layout hint checks file types inside the same read-only site mount.
Keep the parent unmounted. For an unreadable folder such as
`wp-content/themes`, check the container user's access on the copy.

Do not mount the Docker socket, your home directory, SSH keys or anything
else. Older Docker versions do not know `bind-recursive`; drop it there and
make sure the snapshot has no nested mounts.

`make docker-test` (`scripts/docker-isolation-test.sh`) runs the same
command against a copy of the standard fixture and asserts the results. Its
output from this run:

<!-- docs-check: skip (recorded Docker test) -->
```text
docker-test: ok    scan with dataset exited 1 as expected (advisories partial: undetermined)
docker-test: ok    stdout: out.json: valid FleetRune inventory (schema 1.0, partial, scanned 2026-12-15 05:23 UTC)
docker-test: ok    plugins present (8 slugs, incl. akismet contact-form-7 hello woocommerce acme-premium agency-tools); 6 findings; WordPress 6.7.1
docker-test: ok    canary absent from stdout and stderr
docker-test: ok    scan without dataset exited 0 with a valid inventory and no canary
docker-test: ok    site copy unchanged (tree hash 5ac3e34042b71914c368e9a5b4066ad9bd491998472cec3341c9e459599b18c5)
docker-test: ok    no shell: --entrypoint /bin/sh fails (/bin/sh: no such file or directory)
docker-test: ok    network really absent: fetcher under --network=none exits 4 (fleetrune-advisories: error: network error while downloading the feed)
docker-test: ok    image fleetrune:dev size: 5393857 bytes
docker-test: passed.
```

The fetcher line is the positive control: it shows `--network=none` really
removes the network, using a FleetRune program that tries to use it.

## Checking it yourself

### The binary has no network or subprocess code

From source, the package graph:

<!-- docs-check: skip (go toolchain query; output checked below) -->
```sh
go list -deps ./cmd/fleetrune | grep -E '^(net|net/http|os/exec|crypto/tls)$'
```

prints nothing (exit 1), while the same for `./cmd/fleetrune-advisories`
prints `crypto/tls`, `net` and `net/http`. From the linked symbols of an
**unstripped** build (`go build -trimpath -o "$HOME/fleetrune-nm" ./cmd/fleetrune`):

<!-- docs-check: skip (needs the unstripped build above) -->
```sh
go tool nm "$HOME/fleetrune-nm" | grep -c -E 'net/http\.|os/exec\.|net\.Dial'
```

prints `0` among several thousand symbols; the fetcher has hundreds of
matches. Release
builds are stripped (`-s -w`), so `go tool nm` on them shows only about 100
undefined libc symbols and proves nothing; build your own copy for this
check. `make guard` checks the package graph on six platforms and the
linked symbols on the host. The two programs with network access serve
as positive controls.

`make guard` also checks all three programs for the test clock.
It looks for the environment variable name in stripped binaries and
the clock override in the symbol tables of unstripped builds. Both
must be present in a scanner built with the [test tag](../contributing/build.md#testing-dates)
and absent from ordinary builds.

<!-- docs-check: skip (symbol counts depend on the build and toolchain) -->
```text
guard: deps ok for linux/amd64 (144 packages, none forbidden)
guard: deps ok for linux/arm64 (144 packages, none forbidden)
guard: deps ok for darwin/amd64 (142 packages, none forbidden)
guard: deps ok for darwin/arm64 (142 packages, none forbidden)
guard: deps ok for windows/amd64 (145 packages, none forbidden)
guard: deps ok for windows/arm64 (145 packages, none forbidden)
guard: deps ok: fleetrune-advisories and fleetrune-upload have no code that reads a website or runs programs
guard: symbols ok: fleetrune links no net, net/http, os/exec, plugin or crypto/tls (6452 symbols checked)
guard: symbols ok: fleetrune links no raw socket or process-creation function
guard: positive control ok: fleetrune-advisories links net/http and syscall.Socket as expected
guard: positive control ok: fleetrune-upload links net/http and syscall.Socket as expected
guard: call graph ok: no network or exec symbol reachable; filesystem writes reachable only through internal/outdir (linux, darwin)
guard: NOTICE ok: it names the linked modules and their versions
```

A macOS build still contains Go's own `syscall.execve`, which comes with the
`syscall` package. The call graph shows that nothing in the scanner can reach it.

`go version -m` works on stripped binaries too and shows the module, the
dependencies and the build settings. This example is from macOS.

<!-- docs-check: skip (needs a built binary at bin/fleetrune) -->
```sh
go version -m bin/fleetrune
```

<!-- docs-check: skip (trimmed build metadata for macOS) -->
```text
bin/fleetrune: go1.27.5
	path	github.com/fleetrune/fleetrune/cmd/fleetrune
	mod	github.com/fleetrune/fleetrune	(devel)
	dep	golang.org/x/sys	v0.51.0	h1:...
	build	-trimpath=true
	build	CGO_ENABLED=0
	...
```

(trimmed). In the test suite, `TestNoNetworkImports` (cmd/fleetrune) and
`TestA18FetcherSeparation` (tests/integration) enforce the same.

### Linux: strace

Run on Linux (here in a container with `--cap-add SYS_PTRACE --security-opt
seccomp=unconfined` so `strace` works):

<!-- docs-check: skip (Linux with strace) -->
```sh
strace -f -e trace=network,process fleetrune scan /testdata/sites/standard --format=json > /dev/null
```

Result: one `execve` (the program itself), thread creation (`clone` with
`CLONE_THREAD`), `exit_group`. **No `socket`, `connect` or further
`execve` calls.** To see every file opened:

<!-- docs-check: skip (Linux with strace) -->
```sh
strace -f -e trace=openat,openat2 fleetrune scan /testdata/sites/standard --advisories=/advisories.json --format=json > /dev/null
```

Excerpt (kernel 7.0, linux/arm64; options of the long `openat2` lines
shortened):

<!-- docs-check: skip (recorded Linux system calls) -->
```text
openat(AT_FDCWD, "/sys/kernel/mm/transparent_hugepage/hpage_pmd_size", O_RDONLY) = 3
openat(AT_FDCWD, "/proc/self/cgroup", O_RDONLY|O_CLOEXEC) = 3
openat(AT_FDCWD, "/proc/self/mountinfo", O_RDONLY|O_CLOEXEC) = 3
openat(AT_FDCWD, "/sys/fs/cgroup/cpu.max", O_RDONLY|O_CLOEXEC) = 3
openat(AT_FDCWD, "/testdata/sites/standard", O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_DIRECTORY) = 4
openat2(4, "wp-includes", {flags=O_RDONLY|O_CLOEXEC|O_PATH|O_DIRECTORY, resolve=RESOLVE_NO_MAGICLINKS|RESOLVE_NO_SYMLINKS|RESOLVE_BENEATH}, 24) = 5
openat(5, "version.php", O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_NOATIME|O_CLOEXEC) = 6
openat2(4, "wp-content/plugins", {flags=O_RDONLY|O_NONBLOCK|O_NOATIME|O_CLOEXEC|O_DIRECTORY, resolve=...}, 24) = 5
openat2(4, "wp-content/plugins/akismet", {flags=O_RDONLY|O_CLOEXEC|O_PATH|O_DIRECTORY, resolve=...}, 24) = 5
openat(5, "akismet.php", O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_NOATIME|O_CLOEXEC) = 6
[...]
```

The first four are the Go runtime sizing itself at start-up (memory page
size and CPU quota), before any FleetRune code runs. After that, every open
is the scan directory, an `openat2` below it that the kernel confines
(`RESOLVE_BENEATH`, and `RESOLVE_NO_SYMLINKS` fails on any symlink in the
path), a single file name opened with `O_NOFOLLOW` relative to such a
directory handle, or the dataset. All are read-only. (`fleetrune help
security` says the trace "only opens below DIR"; the runtime opens above are
the exception.) Counting calls with `strace -c -e
trace=openat,openat2,socket,connect,execve` over a scan of the standard
fixture: 22 `openat`, 31 `openat2`, 1 `execve`, no `socket`, no `connect`.
On kernels before 5.6, or where seccomp refuses `openat2`, the same opens
happen as a walk of `openat` calls with `O_NOFOLLOW` per path component.

`tests/security/strace-test.sh` automates this: it traces 21 scans of the
fixtures (every format, with and without a dataset and Composer) and one
`scan-all` run over three fixtures. It fails on:

- any network call, extra `execve`, or DNS or time zone file lookup;
- any open of a path that is not in the scan plan. `scan-all` may also open
  the directories above `--out`, as path handles only (`O_PATH`): it checks
  their owner and permissions and can read nothing through them;
- any write-mode open, write to a descriptor other than 1 and 2, or
  filesystem modification (`mkdir`, `rename`, `unlink`, `fchmod`, ...),
  unless every path involved is inside the `scan-all --out` directory.

It is not part of `go test`; CI runs it as its own job. `make strace` runs it
in a throwaway container, which amounts to:

<!-- docs-check: skip (needs Docker) -->
```sh
docker run --rm --cap-add=SYS_PTRACE --security-opt seccomp=unconfined -v "$PWD":/src:ro -w /src golang:1.27 sh tests/security/strace-test.sh
```

Its last lines on this run:

<!-- docs-check: skip (recorded Linux trace test) -->
```text
OK: 23 traced scans, no network, exec, out-of-plan open, or write outside the scan-all --out directory.
atime of hello.php after a scan (was 2001-01-01): 2001-01-01 00:00:00.000000000 +0000
```

The only paths outside the scan plan it saw were the four runtime files
above.

Network enforcement without containers (Linux, unprivileged where user
namespaces are enabled):

<!-- docs-check: skip (Linux only) -->
```sh
unshare -rn fleetrune scan /srv/snapshots/example.com --format=json > example.com.json
```

`-r` maps you to root inside the new namespace so no privileges are needed
where unprivileged user namespaces are allowed. Tested as root with plain
`unshare -n` in the container: the Bedrock fixture scanned with exit 0 as
usual; the `-r` variant was not run.

### macOS

There is no `strace`. Options:

- Run the Linux binary in a container as above (that is how the traces on
  this page were made on a Mac).
- `sandbox-exec` still works on current macOS, though Apple marks it
  deprecated. Deny the network and writes under `/Users`:

  <!-- docs-check: skip (macOS only) -->
  ```sh
  sandbox-exec -p '(version 1)(allow default)(deny network*)(deny file-write* (subpath "/Users"))' \
    fleetrune scan testdata/sites/bedrock --format=json > "$HOME/fleetrune-bedrock.json"
  ```

  This produced a complete inventory. As a positive control, the fetcher
  under `(deny network*)` fails with "network error while downloading the
  feed".
- `sudo fs_usage -w -f filesys fleetrune` shows file activity live (needs
  root; not run for this page).

### Windows

[Build from source](../start/install.md#windows) and use local NTFS.
`make guard` checks the ordinary amd64 and arm64 builds. Windows CI runs
the scanner on a fixture and tests the reader. The tests were cross-compiled
on macOS. A native run has yet to be verified.

| Boundary | What the Windows scanner does |
| --- | --- |
| Site and file options | Starts at the volume root. Opens one name relative to a directory handle and checks that handle for a reparse point before using it. Refuses all tags, including junctions and volume mounts |
| Names | Refuses streams, devices and `..`. For the site and file options it gets the long path from the last handle and checks it again from the same volume root. Below the site it refuses 8.3 aliases |
| Directories | Requests only `FILE_READ_ATTRIBUTES` and `SYNCHRONIZE` on the way to a file. Adds list access only for a listing |
| Writes | Opens for reading only. Shares read, write and delete access. Other processes can change or delete files the scan has finished reading. `scan-all` cannot check the permissions of `--out` on Windows |

NTFS refuses to rename a directory with open files below it. The scanner
holds the site directory open for the scan. Until it closes that handle,
a deployment cannot rename a directory above the site.

Avoid mapped folders in a container or sandbox. A filter driver such as
`bindflt` can redirect an open without showing a reparse point. Use a copy
without data deduplication. Files with a deduplication reparse tag are
skipped as `symlink_skipped`, even when they are ordinary plugin files.

Use a separate VM with networking disabled, a read-only local NTFS copy
and an unprivileged account. Leave out hard links. Save stdout outside
the snapshot. A changing tree can still give a mixed result. For the
Linux controls and trace above, use the Linux image.

### Snapshot unchanged

Compare hashes, sizes, modes and modification times before and after (the
`before.sha256` from step 1, and the same command afterwards). Access times
are not covered: macOS has no `O_NOATIME`, and on Linux it only applies to
files you own. A read-only mount does not prevent atime updates either;
mount with `noatime` if they matter.

## Separate the copy from the scan

The [collection timer](../guides/collect.md#with-systemd) starts two services. Only
`fleetrune-collect` has the SSH key and network access. It can write only in `snapshots`
on persistent storage. It passes a fresh list of copies to `fleetrune-scan`. A failed
transfer gets `--copy-failed`. The list also carries the kinds of copy warning
for each label. The scan service needs no access to the collector's journal.
Failure to make the list stops the scan.

For rsync with `--identity`, the collector unsets `SSH_AUTH_SOCK` before SSH
runs. This also keeps the agent out of the [jump login](../guides/collect.md#a-jump-host-or-an-alias).
The collector account can still read both private key files.

Both services protect kernel settings, modules and control groups. Each uses
the `@system-service` system call filter and limits memory to 512 MiB and tasks
to 64. The collector allows IPv4, IPv6 and Unix sockets for SSH and rsync.

The scan service can read the snapshots and write only in its own `run` directory
on persistent storage. That holds the inventories, comparison state, lock and logs.
The same account writes [rematches after failed copies](../guides/schedule.md#when-a-copy-fails)
to separate `rematch.XXXXXXXX` directories there. It removes them after
seven days by default (`REMATCH_KEEP_DAYS`). It needs no further access
to the snapshots or the network for this step.
With `FAIL_ON_INCOMPLETE=1` the comparison state includes site labels and
names of components with gaps. It can include a fixed directory name
such as `wp-content/themes` from the saved inventory. Keep it as private as the inventories.
The data link points outside it to a read-only directory. The unit hides the key
directory, sets `PrivateNetwork=yes` and limits sockets to `AF_UNIX`. The
[cron example](../../examples/collector.cron) runs both steps as one user without
these barriers. A container run still needs only the finished copy and the data.

## Send an alert separately

Keep `PrivateNetwork=yes` and the socket restrictions on the scan.
Leave the webhook file and environment variable off that machine.
For [chat alerts](../guides/schedule.md#without-mail), pass the current
report and its exit code to a separate account with network access.
Give the sender its own URL file with mode 0600. Run
`notify.sh SERVICE --check` as that user to check the settings offline.
Run `notify.sh SERVICE CODE` there with that report on standard input.
Give the sender no site mount, inventories or collection key.
Leave `NOTIFY_SITES` off. Only the combined nightly job supplies
the separate list of site names and counts of failed copies for chat.
A separate sender can still report findings and warn of missing scans. Use a private
transfer. The report can contain names, paths and untrusted copy errors.
A separate sender needs its own retry queue. The scan has already saved
its comparison. Never poll `last-report.txt` for changes on quiet nights.

## Without Docker

In decreasing strength:

1. A disposable VM with the snapshot copied in, no network adapter.
2. `systemd-run` or a unit with `PrivateNetwork=yes`, `ProtectSystem=strict`,
   `ProtectHome=read-only`, `NoNewPrivileges=yes`, `User=` a dedicated user
   (see [examples/systemd/](../../examples/systemd/), checked with
   `systemd-analyze verify`, not run on a production host).
3. `unshare -rn` (Linux) or `sandbox-exec` (macOS) for the network, plus a
   dedicated user and a read-only bind mount
   ([Permissions](permissions.md)).

## What isolation does not cover

Reports can include the advisory IDs and affected versions to check
by hand. Treat the output as private. Preview an upload outside the
scanner with no token or destination. The preview needs no network
access. Use `--details` in private to review package names and acceptance
reasons. The preview shows the client ID and counts activation states.
The upload sends them, WP-CLI list details, saved coverage and branch
reviews with their dates as the scan wrote them. `--remove-client` leaves
out the client ID. It refuses component scans. With several WordPress
datasets, the upload includes each of them. Check it with `--print-body` in private.
Only `--send` contacts the service.

- **The content of the output.** Isolation stops the scanner from writing or
  sending anything, but the inventory it prints goes wherever you redirect
  it. What it can contain is in [Data collection](data-collection.md).
- **A malicious image or binary.** The container limits what it can do; it
  can still lie in its output. Verify what you run.
- **The snapshot step.** `rsync` over SSH runs with whatever access the SSH
  key has on the server. [Restrict that key](../guides/collect.md). A forced
  `rrsync -ro` command alone cannot confine reads through links. Limit what
  the account can read outside the export too.
- **The fetcher.** It needs the network by definition. Run it on a machine or
  in a container with no site files and only the API key.
- **Kernel or container-runtime escapes.** A VM is the stronger boundary.
