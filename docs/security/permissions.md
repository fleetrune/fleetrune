---
title: "Permissions"
description: "What access a scan needs, what it inherits from the account that starts it, and four ways to give it less."
weight: 20
---

# Permissions

What access `fleetrune scan` needs, how to give it no more than that, and
why "read-only by design" is a weaker statement than "read-only by
enforcement".

## What the scanner needs

On the scan directory and below, for the paths in
[Data collection](data-collection.md#what-is-opened):

| Path | Permission needed |
| --- | --- |
| the scan directory | execute (search) and read; it is opened as a directory handle |
| each directory on the way to a file (`wp-includes`, `wp-content`, `plugins`, each plugin folder, `mu-plugins` and its subfolders, `themes`, each theme folder) | execute (search); read where it is listed |
| `wp-includes/version.php`, plugin entry files, `style.css` files | read |
| listed core files and the checksum files or directory (only with `--core-checksums`) | read |
| `composer.lock` (only with `--include-composer`) | read |
| the dataset files (only with `--advisories`) | read |
| the list of known exploited vulnerabilities (only with `--exploited`) | read |
| the accepted file (only with `--accepted`) | read |

That is all. No write permission anywhere, no network, no database
credentials, no PHP, no shell, no root. It never reads standard input and
`fleetrune scan` writes only to stdout and stderr.

The [Windows scanner](../reference/limits-and-platforms.md#windows)
requests only `FILE_READ_ATTRIBUTES` and `SYNCHRONIZE` on directories it
passes through, starting at the volume root. With the usual Windows
privilege to bypass traverse checking (`SeChangeNotifyPrivilege`), the
account can reach a file even if a parent denies traverse and list access.
The scanner needs list access where it lists a directory and read access
to the files. It shares read, write and delete access.
NTFS still [blocks renaming directories above the site](isolation.md#windows)
during the scan. `scan-all` stops before opening `--out`. The Unix checks
below do not establish who can change a directory under Windows access rules.

On Linux and macOS `fleetrune scan-all` additionally needs read access to its `--sites-file`
and write access to one directory: `--out` (or its parent, if `--out` does
not exist yet; only the last component is created). `--out` must be outside every site; this is checked
by device and inode, so the sites themselves never need to be writable.
`--out` must belong to the user who runs the scan and must not be writable by
group or others, and no other user may be able to rename it or a directory
above it; otherwise `scan-all` stops with exit code 2.

[`rematch`](../reference/cli/rematch.md) needs read access to inventories
and data files only. On Linux and macOS its optional `--out-dir` has the
same permission checks as `--out`. Give a new or empty directory outside
all sites. No site names are available to check it against.

macOS detail: intermediate directories are opened for reading, not just
searched, so a directory with search but no read permission on the way to a
file gives `unreadable` on macOS even though a plain `cat` would succeed.

An unusable checksum file stops the run with exit 2. If some site files are not readable, the scan does not fail: the affected
check becomes `partial` or `failed` with reason `unreadable`, and the rest of
the inventory is still produced (exit code 1). If the scan directory itself
cannot be opened, the scan stops with exit code 4.

The Go runtime additionally reads a few files outside the scan directory at
start-up on Linux (`/proc/self/cgroup`, `/proc/self/mountinfo`,
`/sys/fs/cgroup/cpu.max`, `/sys/kernel/mm/transparent_hugepage/hpage_pmd_size`)
to size itself; that is visible in an `strace` and is not scanner logic
([the trace](isolation.md#linux-strace)).

`fleetrune-advisories` runs on a machine you control, never on a client's
server (the API key is [yours alone](../guides/vulnerability-data.md#licence-and-attribution)).
Allow outbound HTTPS to `www.wordfence.com` for Wordfence. Only this
source needs `WORDFENCE_API_KEY`. The three sources without a key use
the following hosts.

| Source | Host |
| --- | --- |
| `osv-packagist` | `storage.googleapis.com` |
| `cisa-kev` | `www.cisa.gov` and, when that fails, `raw.githubusercontent.com` |
| `releases` | `api.wordpress.org` for core offers and pages of the public plugin and theme directories. No site details go with the requests. |

The fetcher needs write access to the directory of `--out` or to `--out-dir`.
It writes a temporary file there and renames it. It never needs access to a site.

`fleetrune-upload`, if you use it, also runs on a machine you control. It needs
read access to the inventories, the sites file and the token file, and outbound
HTTPS to the address you give. It writes no files and needs no access to any
site.

The [snapshot collector](../guides/collect.md) needs SSH access to the server and write
access to the snapshot directory. Keep the key private to the collector. The server
account needs read and directory search access to the exported site only.

## What the scanner inherits

FleetRune is an ordinary process. It runs with the user ID, groups,
capabilities and mount view of whoever starts it:

- Run as root, it *could* read every file on the machine. Its confinement
  limits which paths it opens (only below the scan directory, no symlinks),
  but that is code you are trusting, not a permission you have removed.
- Run as your developer account, it inherits access to your SSH keys,
  browser profiles and every client checkout you have. The same is true of
  every other tool you run.
- It inherits your environment. It reads only `HOME`, `COLUMNS`, `TERM` and
  `NO_COLOR`; it ignores everything else, including `WORDFENCE_API_KEY`,
  which it never needs. The Go runtime also honours its own variables
  (`GODEBUG`, `GOMAXPROCS`, `GOGC`, `GOMEMLIMIT`, `GOTRACEBACK`), which
  change performance and diagnostics only
  ([environment variables](../reference/cli/_index.md#environment-variables)).

So the question to ask is not "does FleetRune write?" (by design it never
writes to a site, and writes files at all only in `scan-all --out`, `rematch --out-dir` and `accept --file`) but "what
could this process do if FleetRune, its build or one of its dependencies were
malicious or buggy?" The answer is: whatever the account
it runs as can do. The sections below reduce that.

## Least privilege, from easiest to strongest

### 1. The site's own user (on the server)

Run it as the account that owns the site files, never root:

<!-- docs-check: skip (real server) -->
```sh
sudo -u www-data /usr/local/bin/fleetrune scan /var/www/example.com --format=json > "$HOME/example.com.json"
```

The account can already read the site (PHP runs as it), so FleetRune gains
nothing. But that account can usually also *write* the site, so this
reduces nothing either; it only avoids root. Put the output outside the site
directory.

### 2. A dedicated read-only user

Create a user that can read the sites and write nowhere that matters:

<!-- docs-check: skip (system administration on a Linux server) -->
```sh
sudo useradd --system --home-dir /var/lib/fleetrune --create-home --shell /usr/sbin/nologin fleetrune
# Assumes sites are group-readable by www-data
sudo usermod -aG www-data fleetrune
```

Check what it can write before trusting it:

<!-- docs-check: skip (system administration on a Linux server) -->
```sh
# Expected: nothing
sudo -u fleetrune find /var/www -writable -print -quit
```

If your sites are group-writable, a group membership gives write access
too; use ACLs (`setfacl -R -m u:fleetrune:rX /var/www/example.com`) instead
of the group. The systemd units in [examples/systemd/](../../examples/systemd/)
run as such a user.

### 3. A read-only view (bind mount or snapshot)

Make the files read-only for the process regardless of permissions:

- **Read-only bind mount** (Linux, root to set up):
  `mount --bind -o ro /var/www/example.com /mnt/fleetrune/example.com`
  (older kernels need a separate `mount -o remount,bind,ro`). Then scan
  `/mnt/fleetrune/example.com`. Writes fail at the kernel.
- **systemd sandboxing**: `ProtectSystem=strict` with `ReadWritePaths=` only
  for the output directory, plus `PrivateNetwork=yes`, as in
  `examples/systemd/fleetrune-scan.service`.
- **A snapshot**: copy only the files the scanner reads to another machine
  with [examples/snapshot-rsync.sh](../../examples/snapshot-rsync.sh). The live
  site is read over SSH. The copy leaves out the site's `wp-config.php` but includes
  whole plugin files, which can contain secrets.

### 4. A container or VM

A container started with `--read-only --network=none --cap-drop=ALL
--user=65534:65534` and a read-only bind mount of a snapshot gives you an
enforced read-only, no-network run with no access to anything else on the
host. [Isolation](isolation.md) has the exact command, tested. A
disposable VM is stronger still (separate kernel).

## Read-only by intent versus read-only by enforcement

FleetRune is **read-only by intent**:

- its file layer opens files with `O_RDONLY` only, and panics if any write
  or create flag is ever requested (`TestWriteFlagsPanic`, internal/fsread);
- `fleetrune scan` contains no code that writes files (stdout and stderr
  only); the one writer, `internal/outdir`, serves `scan-all --out`,
  `rematch --out-dir` and `accept --file`, and a link-graph test (`TestScannerLinkGraph`,
  tests/security) fails if any other code in the binary can reach a call
  that creates, renames, removes or changes the mode of a file;
- `TestA06NoWrites` (tests/integration) scans copies of the fixtures in
  every format and checks that no file's content, size, mode or modification
  time changed, and that a scan of a tree made read-only with `chmod`
  succeeds.

That is evidence about this code, built by this toolchain, from this source.
It is not a guarantee about the binary you run:

- a modified or compromised binary would not honour any of it;
- a bug in a dependency or the Go runtime is outside these tests;
- "no changed files" does not cover access times (`atime` can change where
  `O_NOATIME` is unavailable, including all of macOS) or caches.

**Read-only by enforcement** means the operating system refuses writes
whatever the process does: a read-only mount, a container with `--read-only`
and a `readonly` bind mount, systemd's `ProtectSystem=strict`, or a snapshot
on a machine that is not the server. Use enforcement when the site matters
more than the convenience; [Isolation](isolation.md) shows how to check
it yourself.

The same applies to the network: the scanner binary contains no network
code, and no raw socket or exec system call can be reached in it (checked by
`go list -deps`, `go tool nm`, the linker's call graph and tests), which is
intent;
`--network=none`, `PrivateNetwork=yes` or `unshare -n` is enforcement.

## Things FleetRune refuses, regardless of permissions

- On Windows, drive roots, `Users` and its direct children, the account
  profile, `USERPROFILE` and their parents. The scanner compares the opened
  site with the profiles and their parents by volume serial number and file
  index. This guards against mistakes even with two letters for one volume.
- On Unix, scanning `/`, your home directory or any directory above it (exit 4).
  This guards against accidentally pointing it at everything you own.
  Compared by device and inode: `$HOME` and everything above it, `/root`,
  the usual home parents (`/home`, `/Users`, `/var/home`, `/usr/home`) and
  everything above them, and any directory directly below one of them that
  you own (your home, whatever `HOME` says). It is still a usability guard,
  not a security boundary: another user's home directory, or a home in an
  unusual place with `HOME` unset, can be scanned (and only the allowlisted
  paths are read).
- On macOS, `/System/Volumes/Data` (the data volume that holds every user's
  files) is refused like `/`.
- Following symbolic links below the scan directory.
- Opening FIFOs, sockets and devices.
- A `--core-dir` or `--content-dir` that is absolute, contains `..`, or
  starts with `-` (a forgotten value, as in `--content-dir --format=json`).
- A dataset inside the scan directory (a site must not be able to supply
  its own advisory data). Compared by file identity along the resolved
  path, so another letter case on a case-insensitive disk, `..` tricks or a
  symlink do not get round it.
- A list of known exploited vulnerabilities inside the scan directory, checked the same way.
- An accepted file inside the scan directory, checked the same way: a site must not
  be able to accept its own findings.
- A `scan-all --out` directory inside any site, checked the same way.
