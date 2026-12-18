---
title: "Install"
description: "Install FleetRune with Homebrew, a signed download, Go, a container image or from source, and put it where you need it."
weight: 10
---

# Install

You get two programs: `fleetrune`, which scans and reports and has no network
code, and `fleetrune-advisories`, which downloads vulnerability data. Each is
one static binary with no installer, no configuration file and no background
process.

| You have | Use |
| --- | --- |
| a Mac with Homebrew | [Homebrew](#homebrew-macos) |
| Linux, or a Mac without Homebrew | [a download](#download) |
| Windows with Go and local NTFS | [Build from source](#windows) for one site |
| Go 1.26 or newer on Linux or macOS | [`go install`](#with-go) |
| Docker | [a container image](#container-image) |
| a need to review the code first | [source](#build-from-source) |

Releases are published only on the
[releases page](https://github.com/fleetrune/fleetrune/releases), as
`ghcr.io/fleetrune/cli` and `ghcr.io/fleetrune/advisories`, and in the
Homebrew tap `fleetrune/tap`. A copy from anywhere else is not from this
project.

## Homebrew (macOS)

<!-- docs-check: skip (installs software) -->
```sh
brew install fleetrune/tap/fleetrune
```

The programs are not signed with an Apple Developer ID. The cask therefore
removes the quarantine mark from them after Homebrew has checked
the archive's SHA-256, and macOS Gatekeeper does not check them. If you do not
want that, download and verify the archive by hand, or build from source. The
reasons are in
[Homebrew and macOS quarantine](../contributing/releasing.md#homebrew-and-macos-quarantine).

## Download

Set the version and your platform: `linux_amd64`, `linux_arm64`,
`darwin_amd64` (Intel Mac) or `darwin_arm64` (Apple silicon).

<!-- docs-check: skip (downloads a release) -->
```sh
VERSION=0.3.1
PLATFORM=linux_amd64
URL="https://github.com/fleetrune/fleetrune/releases/download/v$VERSION"
curl -fL --remote-name-all "$URL/fleetrune_${VERSION}_$PLATFORM.tar.gz" "$URL/checksums.txt" "$URL/checksums.txt.sigstore.json"
# macOS: shasum -a 256 --ignore-missing -c checksums.txt
sha256sum --ignore-missing -c checksums.txt
```

The checksum finds a damaged download. To check that the files come from this
project, [verify the signature](../security/verify-a-release.md) before you go
on. Then unpack the two programs and install them:

<!-- docs-check: skip (installs into system directories) -->
```sh
tar -xzf "fleetrune_${VERSION}_$PLATFORM.tar.gz" fleetrune fleetrune-advisories
sudo install -m 0755 fleetrune fleetrune-advisories /usr/local/bin/
fleetrune --version
```

On a Mac, a file downloaded with a browser instead of `curl` is blocked by
Gatekeeper: [what to do](../security/verify-a-release.md#macos-gatekeeper).

## With Go

<!-- docs-check: skip (downloads modules) -->
```sh
go install github.com/fleetrune/fleetrune/cmd/fleetrune@v0.3.1
go install github.com/fleetrune/fleetrune/cmd/fleetrune-advisories@v0.3.1
```

This builds both programs from source into `$(go env GOPATH)/bin`. Go checks
the source against its public checksum database, so a version always gives the
same code.

## Container image

Use an image by digest, not by tag: a tag can be moved. The digests of a
release are in its `digests.txt`; this prints them in the form Docker uses:

<!-- docs-check: skip (downloads a release) -->
```sh
curl -fsSL https://github.com/fleetrune/fleetrune/releases/download/v0.3.1/digests.txt |
  sed -n 's/^\([0-9a-f]*\)  \(.*\):[^:]*$/\2@sha256:\1/p' | sort -u
```

[Verify](../security/verify-a-release.md#container-images) and `docker pull`
the one you need. [Isolation](../security/isolation.md) has the command to run
it with no network and no write access.

## Build from source

You need Git and Go 1.26 or newer; development and CI use Go 1.27. No C
compiler is needed.

<!-- docs-check: skip (clones from the network) -->
```sh
git clone --branch v0.3.1 https://github.com/fleetrune/fleetrune.git
cd fleetrune
```

```sh
CGO_ENABLED=0 go build -trimpath -o bin/fleetrune ./cmd/fleetrune
CGO_ENABLED=0 go build -trimpath -o bin/fleetrune-advisories ./cmd/fleetrune-advisories
export PATH="$PWD/bin:$PATH"
```

```console
$ fleetrune --version
fleetrune 0.3.1-dev (go1.27.5 darwin/arm64)
$ fleetrune-advisories --version
fleetrune-advisories 0.3.1-dev
```

The clone is of the release that these pages describe. Without `--branch v0.3.1` you get the newest
development state, which can differ from them. Every plain source build says `0.3.1-dev`. `make build` does the same and adds
the version from Git; [building and testing](../contributing/build.md#build) has the details.
To see which commit a binary was built from, run
`go version -m bin/fleetrune`.

On Linux and macOS the first build downloads one dependency, `golang.org/x/sys`. After that,
building and scanning work offline.

## Get the example scripts

Some guides use small scripts that are not in the release archives. A clone of the
repository has them in `examples/`. Without a clone, download them once:

<!-- docs-check: skip (downloads from GitHub) -->
```sh
mkdir -p -m 700 "$HOME/fleetrune" "$HOME/fleetrune/scripts"
cd "$HOME/fleetrune/scripts"
curl -fL --remote-name-all https://raw.githubusercontent.com/fleetrune/fleetrune/v0.3.1/examples/{check-sites,nightly,snapshot-rsync,snapshot-sftp,upload-nightly}.sh
chmod +x ./*.sh
```

| Script | What it does |
| --- | --- |
| [check-sites.sh](../../examples/check-sites.sh) | scans every site on your list, and first copies the ones that are on other servers |
| [nightly.sh](../../examples/nightly.sh) | runs `check-sites.sh` and prints only what is new and serious, or is checked less than before |
| [snapshot-rsync.sh](../../examples/snapshot-rsync.sh) | copies what a scan needs from one site, with `rsync` |
| [snapshot-sftp.sh](../../examples/snapshot-sftp.sh) | the same over SFTP |
| [upload-nightly.sh](../../examples/upload-nightly.sh) | runs `nightly.sh` and sends its results to [FleetRune Cloud](../guides/upload-to-cloud.md#6-run-it-every-night), which is not publicly available yet |

For the new [cron and launchd jobs](../guides/schedule.md) copy
[fetch-data.sh](../../examples/fetch-data.sh) and the other scripts from
`examples/` in the development checkout. The release download lacks the
fetch script and the new options for paths and copy warnings.

For [restricted copies](../guides/collect.md) use the development checkout. The release
download above lacks `setup-collector.sh`, `collector.inc` and the `--identity`, `--port` and `--ssh-config` options.

They are short, so read them before you run them. Use the scripts of the version you
have installed: they use its flags.

## One folder for everything

The guides and scripts keep everything in one folder, `~/fleetrune`. On a server with
a [nightly scan](../guides/schedule.md) it is `/var/lib/fleetrune`, with the same names
in it:

| Name | What it is |
| --- | --- |
| `data/` | the [vulnerability data](../guides/vulnerability-data.md): `wordfence.json`, `osv-packagist.json`, `cisa-kev.json` |
| `sites.txt` | your [list of sites](../guides/scan-many-sites.md#make-a-list) on this machine |
| `hosting.txt` | instead of it, or next to it: [sites on other servers](../guides/scan-many-sites.md#sites-on-many-servers) |
| `accepted.json` | the findings you have [accepted](../guides/accept-findings.md), if any |
| `inventories/DATE/` | the results of each day, one file for each site |
| `reported/` | what [nightly.sh](../guides/schedule.md#what-it-compares-with) compares with the next time |
| `last-report.txt`, `last-run.log` | the last thing `nightly.sh` printed, and the complete output of its last run |
| `upload-list.txt`, `last-upload.txt` | which report goes to which site of [FleetRune Cloud](../guides/upload-to-cloud.md), and what the last upload said |
| `snapshots/` | the copies of the sites in `hosting.txt` |
| `scripts/` | the scripts above, if you downloaded them |

Only you should be able to read it: `mkdir -p -m 700 ~/fleetrune`. It must be outside
every site. The names are a habit, not a rule: `fleetrune` takes every path as an
option and has no default folder.

## Put it where you need it

- **On this machine:** both programs in a directory on your `PATH`, such as
  `/usr/local/bin`. Homebrew does this for you.
- **On a web server:** copy only `fleetrune`, never the Wordfence API key.
  [Run it on a server](../guides/run-on-a-server.md) has the steps.
- **In a container:** the [published image](#container-image), or one built
  from source with `docker build -t fleetrune:dev .`.

## Windows

Windows stays source-only until native CI passes and release verification
covers archives containing `.exe` files. Use WSL or a Linux container for
a release build.

Use a checkout of the development source. The release tag above predates
Windows scanning. Run these commands in PowerShell at the top of the checkout.

```powershell
go build ./cmd/fleetrune
.\fleetrune.exe scan .\testdata\sites\standard --format=json
```

Use a local NTFS directory without links or junctions. The scanner expands
8.3 names in the path to the site. Use long names inside it.
Run `scan` once per site. Windows has no `scan-all`.
[Windows limits](../reference/limits-and-platforms.md#windows) and
[build checks](../contributing/build.md#windows).

## The program for FleetRune Cloud

`fleetrune-upload` sends reports to FleetRune Cloud, a hosted service that is not
publicly available yet. Nothing else needs it. How to get it:
[upload to FleetRune Cloud](../guides/upload-to-cloud.md).

## Next

- [Tutorial](tutorial.md): first inventory, vulnerability report and fleet summary,
  in 15 minutes.
- [Upgrade and uninstall](upgrade.md): replacing an older build, and removing
  FleetRune.
