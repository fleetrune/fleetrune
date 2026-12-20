# tests/security

Adversarial tests for the two FleetRune binaries. They build `fleetrune` and
`fleetrune-advisories` from this repository (TestMain), run them against
hostile sites, datasets, inventories and local stand-in servers on
127.0.0.1, and check the security requirements S-01 to S-19 of the
[threat model](../../docs/security/threat-model.md#security-requirements) and
the acceptance criteria A-06 to A-10, A-14, A-17 and A-18 of
[tests/README.md](../README.md).

Nothing here touches a network host other than 127.0.0.1. Temporary files go
to `t.TempDir()` (or `$TMPDIR`). Only `TestWindowsBindings` also runs on
Windows. It checks the calls by DLL name and the use of `unsafe` in the
reader. The other tests rely on Unix FIFOs, device nodes, signals and
process groups.

## Known defects and strict mode

A test that reproduces an open defect can mark it with
`track(t, "short name")`: it then logs `KNOWN DEFECT short name: ...` and passes, so the
suite stays green while the defect is open, and logs "known defect short
name did not reproduce" once it stops reproducing.

**No test is marked now**: every check fails on its own. The mechanism stays
for defects found later.

    FLEETRUNE_SECURITY_STRICT=1 go test ./tests/security

turns every `KNOWN DEFECT` line into a failure (use it to check a fix).

Tests do not judge speed by the wall clock: a busy machine would fail them.
Limits are checked through what the program reports (`limit_reached`,
`deadline_exceeded`), memory through the peak RSS. The only time limit is
`hangGuard` (5 minutes), after which a program counts as hung.

## Commands and run times

Measured for 0.1.0 on an Apple M4 Pro with macOS 27 and Go 1.27, and in a
`golang:1.27` linux/arm64 container under Docker Desktop.

| Command | What | macOS | Linux container |
| --- | --- | --- | --- |
| `go test ./tests/security` | fast suite (all files without a build tag) | ~25 s | ~25 s |
| `go test -tags security ./tests/security -run 'TestRaceSwap\|TestDatasetFIFOSwap\|TestManyEntries\|TestSIGINT\|TestLimitSized' -timeout 60m` | slow suite; race loops run `FLEETRUNE_RACE_SECONDS` (default 30) per target | ~4.5 min | ~6.5 min |
| `go test ./tests/security -run '^$' -fuzz '^FuzzPipeline$' -fuzztime 60s` | whole-pipeline fuzzer (MemFS site -> wordpress/composer -> report -> decode -> every fleet view and format) | 60 s | - |
| `go test ./tests/security -run '^$' -fuzz '^FuzzFleetDecode$' -fuzztime 60s` | inventory decoder -> fleet views | 60 s | - |
| `sh tests/security/strace-test.sh` | syscall trace of 21 scans and one `scan-all` run (Linux only, needs ptrace; `make strace` runs it in Docker) | - | under 1 min |
| `STRACE_SELFTEST=1 sh tests/security/strace-test.sh` | proves the trace checker fails on a wrapper that reads `wp-config.php`, writes a file and opens a socket | - | ~1 min |

`go test ./tests/security -short` skips the two link-graph builds.

## Linux container

The image adds strace, GNU time, python3 and `script` to `golang:1.27`:

    docker build -t fleetrune-sectest:local - < tests/security/Dockerfile
    mkdir -p "$SCRATCH"
    docker run --rm --cap-add=SYS_PTRACE --cap-add=SYS_ADMIN \
      -v "$PWD":/src:ro -v "$SCRATCH":/scratch -w /src \
      -e FLEETRUNE_SLOW=1 fleetrune-sectest:local sh tests/security/run-linux.sh

`run-linux.sh` runs the fast suite, the slow suite (with `FLEETRUNE_SLOW=1`)
and `strace-test.sh`, writes full logs to `/scratch/linux-*.log` and exits
non-zero if any of them fails. The repository is mounted read-only.

Running as root in the container enables the tests that need it:
`TestDeviceNodesNeverOpened` (mknod of `/dev/null`, `/dev/zero`,
`/dev/urandom` device nodes at plugin, theme and `composer.lock` paths),
`TestNestedBindMount` (needs `CAP_SYS_ADMIN`; documents the nested-mount
residual risk) and `TestDevFull` (`/dev/full`, Linux only). `TestScanRoots`
also tries `/proc/self/root` and `/proc/self/cwd` on Linux. `TestDevFull`
runs every command that prints to stdout (15, including `fleet` and
`scan-all`) against `/dev/full` and expects exit 4 with "could not write the
output"; `TestClosedPipe` does the same through a pipe whose reader has
exited, on every Unix.

## What each file covers

| File | Area |
| --- | --- |
| `confine_test.go` | symlinks at every path position (19 shapes x 4 option sets), composer.lock symlink, hard links (documented residual risk), hostile `--core-dir`/`--content-dir`, scan roots (`/`, `$HOME`, parents, `.`, `..`, file, symlink to `/`, `/proc/self/*`), `$HOME` guard, `--advisories` path variants incl. FIFO, devices, symlinks and case-folded paths |
| `special_test.go`, `mknod_*_test.go` | FIFOs at every read path, FIFO/socket-only directories, device nodes |
| `output_test.go` | hostile dataset text (ESC, CSI, OSC 8/52, DCS, raw and UTF-8 C1, bidi, zero-width, tag characters, Markdown/HTML/link/footnote, CSV formula triggers, invalid UTF-8) and hostile inventories through `scan` and every `fleet` view in text (pipe and pty with colour), Markdown, JSON and CSV |
| `dataset_test.go` | 37 malformed/hostile datasets (exit 2, empty stdout, RSS bound), suppression residual risk, version-compare stress, the comparison budget and deadline of matching |
| `accepted_test.go` | the `--accepted` file: location (inside the site directly, through links, `..` and case-folded paths, for `scan` and `scan-all`), FIFO and devices, about 40 malformed or hostile files (exit 2, empty stdout, nothing of the file in a message), and printable Markdown, HTML, link and formula tricks in a reason through every format of `scan` and `fleet` |
| `resource_test.go` | 4 TiB sparse files, growing file, > PATH_MAX root, deep trees, 100-plugin RSS, whitespace-padded dataset RSS |
| `fetcher_test.go` | `internal/feed` against httptest servers on 127.0.0.1: key never in errors, cross-host/scheme redirects refused before the key is sent, endpoint policy, system roots only, gzip bomb, endless body, huge string, deep nesting, drip feed; the real binary through a hostile local proxy; `--out` and `--in` attacks; no site path accepted |
| `leak_test.go` | about 160 runs of every command, format and kind of error: no home directory, user name, host name or absolute path in any output |
| `cli_test.go` | garbage, control-character and 100 kB arguments, `--`, help, closed stdout/stderr, `/dev/full` and a closed pipe for every command, SIGPIPE, over-long paths, environment variables |
| `fleet_test.go` | malformed, oversized and deeply nested inventories, directory contents (symlink, FIFO `a.json`, subdirectory, hidden), devices as arguments, 5,001 files, colliding and path-like labels |
| `linkdeps_test.go` | linker reachability (`-ldflags=-dumpdep`) for linux and darwin: no net, os/exec, plugin, crypto/tls or raw socket/connect/exec/fork reachable from the scanner; write-type calls (create, rename, remove, mkdir, chmod, ...) reachable only through `internal/outdir`; the two networked programs as positive control; no cgo, plugin or `go:linkname` in the scanner. Only the Windows bindings may import `unsafe` |
| `bindings_test.go` | `unsafe` only for structure layouts and system call arguments in `internal/fsread/nt_windows.go`. Checks the two DLLs and four procedure names |
| `pipeline_fuzz_test.go` | `FuzzPipeline`, `FuzzFleetDecode` |
| `slow_test.go` (`-tags security`) | rename-swap races (plugins dir, plugin dir, entry file, version.php, wp-content, style.css) for `FLEETRUNE_RACE_SECONDS` each, dataset FIFO swap, 200,000-entry directory, SIGINT during a scan, limit-sized dataset (500,000 records, ~251 MiB) |
| `strace-test.sh` | Linux syscall trace: no network, exec or out-of-plan opens, no writes except into the `scan-all --out` directory; tree unchanged; atime unchanged |
