---
title: "Install"
description: "Install FleetRune with Homebrew, a signed download, Go, a container image or from source, and put it where you need it."
weight: 10
---

# Install

`fleetrune` scans and reports without network access. `fleetrune-advisories`
downloads vulnerability and release data. Build from `next` for release
comparisons and the optional
[`fleetrune-upload`](#the-program-for-fleetrune-cloud).
Each is one static binary with no background process.

| You have | Use |
| --- | --- |
| a Mac with Homebrew | [Homebrew](#homebrew-macos) |
| Linux, or a Mac without Homebrew | [a download](#download) |
| Windows with Go and local NTFS | [Build from source](#windows) and scan one site at a time |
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
on. Then unpack and install the scanner and fetcher:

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
git clone --branch next https://github.com/fleetrune/fleetrune.git
cd fleetrune
```

```sh
CGO_ENABLED=0 go build -trimpath -o bin/ ./cmd/...
export PATH="$PWD/bin:$PATH"
```

```console
$ fleetrune --version
fleetrune 0.3.1-dev (go1.27.5 darwin/arm64)
$ fleetrune-advisories --version
fleetrune-advisories 0.3.1-dev
$ fleetrune-upload --version
fleetrune-upload 0.3.1-dev
```

The build puts all three programs in `bin/`. Keep the trailing slash.
Use the scripts from the same commit. For the release use `--branch v0.3.1`
in place of `--branch next`. That tag builds only the scanner and fetcher.
See [what changed since 0.3](upgrade.md#from-03-to-the-next-release). A plain source build says
`0.3.1-dev`. `make build` adds the version from Git.
See [building and testing](../contributing/build.md#build).
To see which commit a binary was built from, run
`go version -m bin/fleetrune`.

On Linux and macOS the first build downloads one dependency, `golang.org/x/sys`. After that,
building and scanning work offline.

## Get the example scripts

The scripts are in `examples/` in a clone, outside the release archives.
Use the same revision as the programs. Without a clone, download these
four scripts for the release.

<!-- docs-check: skip (downloads from GitHub) -->
```sh
mkdir -p -m 700 "$HOME/fleetrune" "$HOME/fleetrune/scripts"
cd "$HOME/fleetrune/scripts"
curl -fL --remote-name-all https://raw.githubusercontent.com/fleetrune/fleetrune/v0.3.1/examples/{check-sites,nightly,snapshot-rsync,snapshot-sftp}.sh
chmod +x ./*.sh
```

For [scheduled scans](../guides/schedule.md), [restricted copies](../guides/collect.md)
and uploads as described here, build from `next`. The tag `v0.3.1` lacks
the fetch, collector and upload scripts. Copy the files from `examples/`
or download them by commit ID. Run this from the clone you built.

<!-- docs-check: skip (downloads from GitHub) -->
```sh
ref=$(git rev-parse HEAD)
mkdir -p -m 700 "$HOME/fleetrune" "$HOME/fleetrune/scripts"
cd "$HOME/fleetrune/scripts"
url="https://raw.githubusercontent.com/fleetrune/fleetrune/$ref/examples"
curl -fL --remote-name-all "$url"/{check-sites,nightly,snapshot-rsync,snapshot-sftp,upload-nightly,fetch-data,setup-collector}.sh "$url/collector.inc"
chmod +x ./*.sh
```

Read them before you run them. Keep `collector.inc` beside the scripts.

| Script | What it does |
| --- | --- |
| [check-sites.sh](../../examples/check-sites.sh) | scans every site on your list, and first copies the ones that are on other servers |
| [nightly.sh](../../examples/nightly.sh) | runs `check-sites.sh` and prints only what is new and serious, or is checked less than before |
| [snapshot-rsync.sh](../../examples/snapshot-rsync.sh) | copies what a scan needs from one site, with `rsync` |
| [snapshot-sftp.sh](../../examples/snapshot-sftp.sh) | the same over SFTP |
| [upload-nightly.sh](../../examples/upload-nightly.sh) | runs `nightly.sh` and sends its results to [FleetRune Cloud](../guides/upload-to-cloud.md#6-run-it-every-night), which is not publicly available yet |
| [fetch-data.sh](../../examples/fetch-data.sh) | fetches vulnerability data and public releases before the scan |
| [setup-collector.sh](../../examples/setup-collector.sh) | prepares and checks a restricted SSH login |
| [collector.inc](../../examples/collector.inc) | shared checks for the scripts that use the restricted login |

## One folder for everything

The guides and scripts keep everything in one folder, `~/fleetrune`. On a server with
a [nightly scan](../guides/schedule.md) it is `/var/lib/fleetrune`, with the same names
in it:

| Name | What it is |
| --- | --- |
| `data/` | the [vulnerability data](../guides/vulnerability-data.md): `wordfence.json`, `osv-packagist.json`, `cisa-kev.json` |
| `data/releases.json` | the [public release file](../guides/find-updates.md), fetched separately with `--source=releases` |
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
every site. The scanner takes paths as options.
The scripts expect [these names under the folder you give them](first-night.md#what-goes-in-dir).

## Put it where you need it

- **On this machine:** the scanner and fetcher in a directory on your `PATH`, such as
  `/usr/local/bin`. Homebrew does this for you.
- **On a web server:** copy only `fleetrune`, never the Wordfence API key.
  [Run it on a server](../guides/run-on-a-server.md) has the steps.
- **In a container:** the [published image](#container-image), or one built
  from source with `docker build -t fleetrune:dev .`.

## Windows

There is no Windows download. Use Git and Go on local NTFS.
The release tag above predates Windows scanning. In PowerShell, clone
`next` and build the programs.

```powershell
git clone --branch next https://github.com/fleetrune/fleetrune.git
Set-Location fleetrune
$env:CGO_ENABLED = "0"
go build -trimpath -o bin/ ./cmd/...
.\bin\fleetrune.exe scan .\testdata\sites\standard --advisories=.\testdata\advisories\sample-advisories.json --format=json
```

Use `scan` once per site. The scanner expands 8.3 names on the way to
the site. Use long names inside it and avoid links and junctions.
`report`, `validate`, `schema`, `fleet`, `help` and `version` work too.
Use `rematch` with stdout. Windows cannot check the permissions needed
for `rematch --out-dir` or `scan-all`, including `--missing` and `--dry-run`.

The separate fetcher runs on Windows too. Windows CI checks the code
with `go vet` but does not fetch live data. On a machine you control with
network access, open PowerShell 7.4 or newer in the clone. Enter your
[API key](../guides/vulnerability-data.md#get-a-key) at the prompt.
The key is hidden and the command clears it even if the fetch fails.

```powershell
$data = Join-Path $HOME 'fleetrune\data'
New-Item -ItemType Directory -Force -Path $data | Out-Null
try {
    $env:WORDFENCE_API_KEY = Read-Host 'Wordfence API key' -MaskInput
    .\bin\fleetrune-advisories.exe fetch --source=all --out-dir="$data"
} finally {
    $env:WORDFENCE_API_KEY = $null
}
```

For an offline machine, [fetch elsewhere](../guides/vulnerability-data.md#fetch-the-data)
and copy the three JSON files to a private folder outside every site.
Keep the key on the fetch machine. For core, plugins and themes, replace
the sample option in the scan above with `--advisories="$HOME\fleetrune\data\wordfence.json"`.

For several sites, use PowerShell 7.4 or newer so `>` keeps the JSON
bytes as written. Run this from the same clone. Pick a private output
folder outside every site. A new folder for each run keeps old results
out of the summary.

```powershell
$ErrorActionPreference = 'Stop'
$out = Join-Path $HOME ("fleetrune-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $out | Out-Null
$data = '.\testdata\advisories\sample-advisories.json'
foreach ($name in 'standard', 'bedrock') {
    .\bin\fleetrune.exe scan ".\testdata\sites\$name" --label=$name --advisories=$data --format=json > "$out\$name.json"
    if ($LASTEXITCODE -notin 0, 1) { throw "Scan failed for $name (exit $LASTEXITCODE)" }
}
.\bin\fleetrune.exe fleet summary $out
```

A partial scan (1) still gives an inventory. For a scheduled run, save
the loop and summary as a `.ps1` file. In Task Scheduler choose a daily
trigger, run `pwsh.exe -NoProfile -File C:\jobs\scan.ps1` and set **Start in**
to the clone. Use your own paths and a fresh dataset. For
[`nightly.sh`](../guides/schedule.md), use a Linux build and cron in WSL.

[Windows limits](../reference/limits-and-platforms.md#windows) and
[build checks](../contributing/build.md#windows).

## The program for FleetRune Cloud

Build `fleetrune-upload` from the same `next` checkout as the scanner.
It sends reports to FleetRune Cloud, a hosted service that is not
publicly available yet. Nothing else needs it. How to get it:
[upload to FleetRune Cloud](../guides/upload-to-cloud.md).

## Next

- [Tutorial](tutorial.md): first inventory, vulnerability report and fleet summary,
  in 15 minutes.
- [First night](first-night.md) with local site folders.
- [Upgrade and uninstall](upgrade.md): replacing an older build, and removing
  FleetRune.
