---
title: "Limits and platforms"
description: "Fixed limits of the scanner, the operating systems it runs on, and which systems and WordPress versions were tested."
weight: 50
---

# Limits and platforms

Check here whether FleetRune runs on your system and whether a very large site
or fleet fits.

## Limits

Fixed when the program is built; no flag or environment variable raises them.

| Limit | Value |
| --- | --- |
| Plugin and theme header read | first 8 KiB per file |
| `wp-includes/version.php` read | first 64 KiB |
| `composer.lock` | 16 MiB (larger files are refused, not truncated) |
| [WP-CLI list](cli/scan.md#wp-cli-lists) | 2 MiB and 5,000 entries per file, 32 MiB and 100,000 entries per run |
| [Core checksums](../guides/core-checksums.md) | 2 MiB and 10,000 entries per file including excluded paths, 256 files and 32 MiB per run, 1,024 directory entries per listing |
| Listed core files | 16 MiB each (64 KiB for `version.php`), 128 MiB per site, paths up to 200 bytes |
| Core paths in a report | up to 10,000 exception paths in natural order in the JSON inventory, first 20 per kind in text and Markdown, first 20 per change in fleet views |
| Directory entries listed per scan | 10,000 |
| Plugins + themes + Composer packages | 5,000 |
| Advisory dataset | 256 MiB, 500,000 records each; at most one for WordPress and one for Composer packages |
| [Release file](../guides/find-updates.md) | 32 MiB and 150,000 plugin and theme entries together |
| List of known exploited vulnerabilities | 8 MiB, 50,000 entries |
| Accepted vulnerabilities file | 1 MiB, 5,000 entries; reason up to 500 characters; expiry date at most 12 months ahead |
| Version comparisons per scan | 50,000,000 |
| Findings per inventory | 20,000 |
| JSON output | 8 MiB |
| Scan deadline | 30 seconds (checked between reads) |
| `--label` | 100 characters |
| Inventories per `fleet` or `rematch` command | 5,000 files |
| `scan-all --sites-file` | 1 MiB, 5,000 lines |
| [`--client-names`](cli/fleet.md#client-markdown) | 1 MiB, 5,000 lines, 100 characters per display name |

The fetcher has its own: 1 GiB after decompression for Wordfence; 64 MiB, and 512 MiB
unpacked, for OSV; 32 MiB for CISA. [Release requests](cli/fleetrune-advisories.md#release-data) allow 4 MiB per page and 512 MiB in total.
Each directory is limited to 1,000 pages of up to 250 rows. The fetcher
reads up to ten of those pages again, within the same byte limit. At most 10% of
a page may be invalid. Each directory must reach at least 99% coverage.
The timeout defaults to 30 minutes for releases and 5 minutes for each
other source. The maximum is one hour per source.

When a limit is hit the affected check becomes `partial` with reason
`limit_reached`, or the run stops with an error; results are never silently cut
([reason codes](output.md#partial-results-and-reason-codes)).

Site files do not give activation. The optional WP-CLI list can be
incomplete, out of date or from another site. Only a known state counts
for [activation filters](cli/fleet.md#activation). An inactive vulnerable
plugin still counts for `--fail-on`.

## Supported platforms

| Platform | Status |
| --- | --- |
| Linux amd64, arm64 | Supported. Confinement uses `openat2(RESOLVE_BENEATH\|RESOLVE_NO_SYMLINKS)`, with an `O_NOFOLLOW` walk on kernels before 5.6. |
| macOS amd64, arm64 | Supported. Confinement uses `O_NOFOLLOW_ANY`. Developed and tested on macOS arm64; the amd64 build has not been run. |
| Windows amd64, arm64 | [Build from source](../start/install.md#windows). One site on local NTFS. No `scan-all` or Windows download. |

## Windows

The minimum on amd64 is Windows 10 build 10240. On that build the kernel
refuses `OBJ_DONT_REPARSE`. The [reader](../contributing/build.md#windows)
tries the flag on the first volume open. If the kernel reports an invalid
parameter, the reader retries once without the flag. It drops the flag
only if the retry succeeds. It checks every handle for reparse points on
all builds.

- Use a drive letter such as `D:\sites\example.com` or a relative path
  such as `.\site`. Use `/` in `--core-dir` and `--content-dir`.
  The scanner accepts short names in the site path and file options, for
  example when `%TEMP%` contains an 8.3 name. It gets the long path from
  the handle without listing the parents. Use long names below the
  site, including in the two directory overrides.
  The scanner refuses `..`, drive-relative paths such as `D:site`, UNC,
  network and substituted drives and device paths.
- No reparse point is followed. This includes symbolic links, junctions
  and volume mounts, even above the site. Give the actual directory.
  Inside it a skipped link can make a check partial. A link in the path
  to a required file can prevent layout detection.
- The scanner refuses 8.3 aliases below the site. Everywhere it refuses
  alternate data streams (`:`), device names such as `NUL.php` and `COM1`
  and names ending in a dot or space.
  It requests case-insensitive lookup for fixed names. Directory listings
  keep the spelling on disk. As on Unix, the plugin suffix must be `.php`
  in lower case. Use ordinary case-insensitive directories.
- Long paths work one component at a time, up to 255 UTF-16 code units per
  name and 4,096 bytes per site-relative path. The same scan limits apply.
  Drive roots, `Users` and its direct children, the account profile,
  `USERPROFILE` and their parents are refused.
- Use an [unmapped local copy](../security/isolation.md#windows). A filter
  driver can redirect opens without a reparse point. Data deduplication
  tags on plugin files give `symlink_skipped`.
- `scan-all` cannot check the owner and access rights of `--out` and
  its parents. It exits 4, also with `--dry-run` and `--missing`.
  Run `scan` once per site. Save any output outside the site.

## Tested platforms

| Platform | What was run | Where |
| --- | --- | --- |
| Linux amd64, Ubuntu 26.04 | all tests with the race detector, the system-call trace, the container run, schema and documentation checks | GitHub Actions, every push to `main` and every pull request |
| Linux arm64, Debian 13 containers, kernel 7.0 | all tests as root, the system-call trace, the container run, the [performance measurements](performance.md) | Docker Desktop on the development machine |
| macOS 26.7 arm64 | all tests with the race detector, documentation checks | the same |
| macOS 27.0 arm64 | everything in `make check`, the real-software test below | development machine |
| macOS amd64 | built, not run | |
| Windows amd64 and arm64 | cross-built and vetted on macOS. No native run here. CI has a `windows-latest` job for the reader and scanner tests | development machine |

On Linux kernels before 5.6, which lack `openat2`, FleetRune uses a slower
fallback. The tests run that fallback on newer kernels; it has not been run
on an old kernel.

Go versions: 1.27.5 (development, CI, container images; the version to build
with) and the minimum in `go.mod`, 1.26.0 (CI builds it and runs all tests).

## WordPress versions tested

FleetRune reads the version and the component headers, so it does not depend
on a WordPress release. These were scanned and compared with an independent
reading of the same files:

| WordPress | Where |
| --- | --- |
| 7.2, 5.8 and 4.7.1, with about 50 plugins and 12 themes from WordPress.org | [tests/realworld](../../tests/realworld/README.md), run by hand, not in CI |
| Bedrock 1.32.0 with WordPress 7.2 | the same |
| 6.7.1 (standard layout), 6.6.2 (Bedrock), 6.5.5 (subdirectory) | synthetic fixtures in `testdata/sites`, in CI |

The fixtures hold only the files the scanner reads. The expected results and
how to repeat the comparison are in
[tests/realworld/README.md](../../tests/realworld/README.md).
