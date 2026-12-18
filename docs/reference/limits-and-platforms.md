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
| [Core checksums](../guides/core-checksums.md) | 2 MiB and 10,000 entries per file including excluded paths, 256 files and 32 MiB per run, 1,024 directory entries per listing |
| Listed core files | 16 MiB each (64 KiB for `version.php`), 128 MiB per site, paths up to 200 bytes |
| Core paths in a report | up to 10,000 exception paths in natural order in the JSON inventory, first 20 per kind in text and Markdown, first 20 per change in fleet views |
| Directory entries listed per scan | 10,000 |
| Plugins + themes + Composer packages | 5,000 |
| Advisory dataset | 256 MiB, 500,000 records each; at most one for WordPress and one for Composer packages |
| List of known exploited vulnerabilities | 8 MiB, 50,000 entries |
| Accepted vulnerabilities file | 1 MiB, 5,000 entries; reason up to 500 characters; expiry date at most 12 months ahead |
| Version comparisons per scan | 50,000,000 |
| Findings per inventory | 20,000 |
| JSON output | 8 MiB |
| Scan deadline | 30 seconds (checked between reads) |
| `--label` | 100 characters |
| Inventories per `fleet` command | 5,000 files |
| `scan-all --sites-file` | 1 MiB, 5,000 lines |

The fetcher has its own: 1 GiB after decompression for Wordfence; 64 MiB, and 512 MiB
unpacked, for OSV; 32 MiB for CISA.

When a limit is hit the affected check becomes `partial` with reason
`limit_reached`, or the run stops with an error; results are never silently cut
([reason codes](output.md#partial-results-and-reason-codes)).

## Supported platforms

| Platform | Status |
| --- | --- |
| Linux amd64, arm64 | Supported. Confinement uses `openat2(RESOLVE_BENEATH\|RESOLVE_NO_SYMLINKS)`, with an `O_NOFOLLOW` walk on kernels before 5.6. |
| macOS amd64, arm64 | Supported. Confinement uses `O_NOFOLLOW_ANY`. Developed and tested on macOS arm64; the amd64 build has not been run. |
| Windows | Not supported and not tested. `scan` refuses to run (exit code 4) because equivalent confinement is not implemented; use WSL or a Linux container. There is no Windows download. The programs build there, so [`go install`](../start/install.md#with-go) is the way to get `fleet`, `validate`, `schema` and the fetcher, but nobody has run them on Windows. |

## Tested platforms

| Platform | What was run | Where |
| --- | --- | --- |
| Linux amd64, Ubuntu 26.04 | all tests with the race detector, the system-call trace, the container run, schema and documentation checks | GitHub Actions, every push to `main` and every pull request |
| Linux arm64, Debian 13 containers, kernel 7.0 | all tests as root, the system-call trace, the container run, the [performance measurements](performance.md) | Docker Desktop on the development machine |
| macOS 26.7 arm64 | all tests with the race detector, documentation checks | the same |
| macOS 27.0 arm64 | everything in `make check`, the real-software test below | development machine |
| macOS amd64 | built, not run | |
| Windows | checked with `go vet`, not run; no release is built for it | GitHub Actions |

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
