# Performance and tested platforms

In short: with the full Wordfence dataset a scan takes about 0.3 seconds and
15 MiB of memory, whether the site has 10 plugins or 1,000. Memory grows with
the number of findings: about 50 MiB for 5,000 and 95 MiB for 10,000. Almost all of that time is reading the
dataset; without one, a scan of a normal site takes less than 0.01 seconds.

- [Measurements](#measurements)
- [What they mean](#what-they-mean)
- [What was not measured](#what-was-not-measured)
- [Tested platforms](#tested-platforms)
- [WordPress versions tested](#wordpress-versions-tested)

## Measurements

Measured on 15 December 2026 with FleetRune 0.1.0-dev built with Go 1.27.5
(`CGO_ENABLED=0`, `-trimpath`, `-ldflags "-s -w"`).

- **Machine:** Apple M4 Pro (12 cores, 64 GB), internal SSD, macOS 27.0.1.
- **Linux:** a `golang:1.27` container (linux/arm64, kernel 7.0.14, 12 CPUs,
  8 GB) under Docker Desktop on the same machine, with the files on the
  container's own disk.
- **Datasets:** the 15-record sample in `testdata/advisories/`, and the
  Wordfence dataset fetched that day: 49,954 records, 24 MB.
- **Sites:** the fixtures in `testdata/sites/`, and generated sites. Each
  generated plugin is one folder with one plugin file, named after a plugin
  in the dataset, starting with the ones that have the most advisories;
  themes likewise. Their version is 99.0.0, above nearly every affected
  range, or 1.0.0 in the rows marked "all outdated". WordPress is 6.7.1.
- **Method:** `/usr/bin/time -l` on macOS and `/usr/bin/time -v` (GNU time)
  on Linux, output to `/dev/null` (JSON for `scan` unless the row says
  otherwise), one warm-up run, then the median of 7 runs. The 3,000-plugin
  outdated site, the mixed-version site, `scan-all` and the `fleet` rows are the median of 3 runs.
  The mixed-version site uses versions picked at random from the advisories' own range limits.
  The 1,000 inventories are copies of the 100 that `scan-all` wrote. Times are wall-clock from process
  start to exit; memory is the maximum resident set size. Both tools show
  hundredths of a second, so "< 0.01 s" is the finest result. The files were
  in the operating system's cache.

| Case | macOS time | macOS memory | Linux time | Linux memory |
| --- | --- | --- | --- | --- |
| Standard fixture (9 plugins, 3 themes), no dataset | < 0.01 s | 7 MiB | < 0.01 s | 10 MiB |
| the same, sample dataset | < 0.01 s | 7 MiB | < 0.01 s | 10 MiB |
| the same, real dataset | 0.28 s | 14 MiB | 0.29 s | 15 MiB |
| 100 plugins, 10 themes, no dataset | < 0.01 s | 9 MiB | < 0.01 s | 11 MiB |
| the same, sample dataset | < 0.01 s | 9 MiB | < 0.01 s | 12 MiB |
| the same, real dataset | 0.28 s | 14 MiB | 0.29 s | 15 MiB |
| 1,000 plugins, 100 themes, no dataset | 0.06 s | 14 MiB | 0.01 s | 15 MiB |
| the same, sample dataset | 0.06 s | 14 MiB | 0.02 s | 15 MiB |
| the same, real dataset | 0.34 s | 17 MiB | 0.31 s | 17 MiB |
| 3,000 plugins, 500 themes, no dataset | 0.18 s | 20 MiB | 0.05 s | 19 MiB |
| the same, sample dataset | 0.19 s | 21 MiB | 0.06 s | 21 MiB |
| the same, real dataset | 0.48 s | 22 MiB | 0.36 s | 22 MiB |
| 100 plugins, all outdated, real dataset (5,478 findings) | 0.34 s | 47 MiB | 0.36 s | 51 MiB |
| 3,000 plugins, all outdated, real dataset, text output (20,000 findings, the limit) | 0.94 s | 69 MiB | 0.84 s | 72 MiB |
| 3,000 plugins, 500 themes, mixed versions, real dataset, JSON output (10,304 findings) | 0.60 s | 92 MiB | not measured | not measured |
| `fleetrune-advisories inspect` of the real dataset | 0.27 s | 18 MiB | 0.28 s | 14 MiB |
| `scan-all` of 100 sites with 30 plugins each, real dataset | 29.5 s | 22 MiB | 29.5 s | 22 MiB |
| `fleet summary` of 1,000 inventories | 0.72 s | 83 MiB | 0.70 s | 85 MiB |
| `fleet findings --min-severity=high` of 1,000 inventories | 0.71 s | 87 MiB | 0.70 s | 93 MiB |

Build with Go 1.27. The same Linux measurements of a binary built with Go
1.25.14 were the same without a dataset, but every scan with the real
dataset took about twice as long (0.58 s instead of 0.29 s for the fixture,
61 s instead of 30 s for the 100 sites), and so did `fleet summary` (1.3 s
instead of 0.7 s).

## What they mean

- **A site costs about 0.3 seconds** with the real dataset. `scan-all` reads
  the dataset again for each site, so 300 sites should take about a minute and a
  half (calculated from the 100, not measured). It scans one site at a time, on purpose.
- **Memory stays small.** Every measured case, including the one with 10,304
  findings, fits in the 128 MB limit of the
  [isolated container run](ISOLATION.md#step-3-the-isolated-run).
- **A very neglected site can hit a limit.** With 1,000 or more plugins that
  are all years out of date, the JSON would be larger than 8 MiB, so the scan
  stops with exit code 4 and writes nothing; the text report of the
  3,000-plugin case stopped at 20,000 findings and said it was partial
  (`limit_reached`). Real sites are far below both; if one is not, the first
  step is to delete plugins.

## What was not measured

- Cold caches, hard disks, network file systems (NFS, SMB) and shared
  hosting. Each adds to the time of reading the site's files: one directory
  listing and at least one small read per plugin. A scan stops after 30 seconds with
  a partial result rather than run on.
- Older or smaller machines.
- The download. `fetch` takes as long as the feed (expected to be over
  100 MB uncompressed) takes to arrive.

## Tested platforms

| Platform | What was run | Where |
| --- | --- | --- |
| Linux amd64, Ubuntu 26.04 | all tests with the race detector, the system-call trace, the container run, schema and documentation checks | GitHub Actions, every push to `main` and every pull request |
| Linux arm64, Debian 13 containers, kernel 7.0 | all tests as root, the system-call trace, the container run, these measurements | Docker Desktop on the development machine |
| macOS 26.7 arm64 | all tests with the race detector, documentation checks | the same |
| macOS 27.0 arm64 | everything in `make check`, the real-software test below | development machine |
| macOS amd64 | built, not run | |
| Windows | built and checked with `go vet`, not run; `scan` refuses to run there | |

On Linux kernels before 5.6, which lack `openat2`, FleetRune uses a slower
fallback. The tests run that fallback on newer kernels; it has not been run
on an old kernel.

Go versions: 1.27.5 (development, CI, container images; the version to build
with) and the minimum in `go.mod`, 1.25.0 (CI builds it and runs all tests).
Go 1.26 has not been tried.

## WordPress versions tested

FleetRune reads the version and the component headers, so it does not depend
on a WordPress release. These were scanned and compared with an independent
reading of the same files:

| WordPress | Where |
| --- | --- |
| 7.2, 5.8 and 4.7.1, with about 50 plugins and 12 themes from WordPress.org | [tests/realworld](../tests/realworld/README.md), run by hand, not in CI |
| Bedrock 1.32.0 with WordPress 7.2 | the same |
| 6.7.1 (standard layout), 6.6.2 (Bedrock), 6.5.5 (subdirectory) | synthetic fixtures in `testdata/sites`, in CI |

The fixtures hold only the files the scanner reads. The expected results and
how to repeat the comparison are in
[tests/realworld/README.md](../tests/realworld/README.md).
