---
title: "Install"
description: "Build FleetRune from source today, put it on your PATH, and what will change with the first release."
weight: 10
---

# Install

You get two programs: `fleetrune`, which scans and reports and has no network
code, and `fleetrune-advisories`, which downloads vulnerability data. Each is
one static binary with no installer, no configuration file and no background
process.

> [!IMPORTANT]
> **Nothing has been released yet.** FleetRune 0.1.0 is pre-release software,
> and building from source is the only way to get it. Any download, container
> image or Homebrew package that claims to be FleetRune is not from this
> project.

## Build from source

You need Git and Go 1.26 or newer; development and CI use Go 1.27. No C
compiler is needed.

<!-- docs-check: skip (clones from the network) -->
```sh
git clone https://github.com/fleetrune/fleetrune.git
cd fleetrune
```

```sh
CGO_ENABLED=0 go build -trimpath -o bin/fleetrune ./cmd/fleetrune
CGO_ENABLED=0 go build -trimpath -o bin/fleetrune-advisories ./cmd/fleetrune-advisories
export PATH="$PWD/bin:$PATH"
```

```console
$ fleetrune --version
fleetrune 0.1.0-dev (go1.27.5 darwin/arm64)
$ fleetrune-advisories --version
fleetrune-advisories 0.1.0-dev
```

Every plain source build says `0.1.0-dev`. `make build` does the same and adds
the version from Git; [building and testing](../contributing/build.md#build) has the details.
To see which commit a binary was built from, run
`go version -m bin/fleetrune`.

The first build downloads one dependency, `golang.org/x/sys`. After that,
building and scanning work offline.

## Put it where you need it

- **On this machine:** copy both files from `bin/` to a directory on your
  `PATH`, such as `/usr/local/bin`.
- **On a web server:** copy only `fleetrune`, never the Wordfence API key.
  [Run it on a server](../guides/run-on-a-server.md) shows how to build for Linux on
  another machine.
- **In a container:** `docker build -t fleetrune:dev .` builds an image from
  the same source. [Isolation](../security/isolation.md) has the command to run it with no network
  and no write access.

Linux and macOS are supported. On Windows `scan` refuses to run; use WSL or a
Linux container ([platforms](../reference/limits-and-platforms.md#supported-platforms)).

## What the first release is planned to add

None of this exists yet:

- archives for Linux and macOS (amd64 and arm64) on GitHub Releases, with
  checksums, signatures and build provenance
  ([how they will be checked](../security/verify-a-release.md));
- container images on GHCR;
- a Homebrew cask. The macOS binaries will not be signed with an Apple
  Developer ID, so the cask will remove the quarantine mark from the two
  binaries after Homebrew has checked the archive's SHA-256. macOS Gatekeeper
  then does not check them. If you do not want that, verify and install the
  archive by hand, or build from source. The reasons are in
  [Homebrew and macOS quarantine](../contributing/releasing.md#homebrew-and-macos-quarantine).

## Next

- [Tutorial](tutorial.md): first inventory, vulnerability report and fleet summary,
  in 15 minutes.
- [Upgrade and uninstall](upgrade.md): replacing an older build, and removing
  FleetRune.
