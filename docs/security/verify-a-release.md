---
title: "Verify a release"
description: "Check that a download or container image was built from this repository by its release workflow, before you run it."
weight: 50
---

# Verify a release

Every release is built and signed by the
[release workflow](https://github.com/fleetrune/fleetrune/blob/main/.github/workflows/release.yml)
on GitHub, not on someone's computer. There is no signing key that could be
stolen: the signature names the repository, the workflow and the tag, and is
recorded in a public log. What you can check:

| Check | Shows |
| --- | --- |
| signature (cosign) | `checksums.txt` was signed by this project's release workflow for exactly this tag |
| SHA-256 | the archive is the one that was signed |
| build provenance (GitHub) | the archive was built by that workflow from this tag |
| [your own build](#build-it-yourself-and-compare) | the program matches the source code |

There is no Windows release archive or attested `.exe`. The [Windows
scanner](../contributing/build.md#windows) is built locally.

A signature shows where a file was built, not that it is safe. FleetRune has
had no external security audit ([security overview](_index.md)).

## With the script

`scripts/verify-release.sh` does the first three checks, in that order, and
unpacks or runs nothing before they pass. It needs
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) and the
[GitHub CLI](https://cli.github.com/), logged in with `gh auth login`. Run it
from a clone of the repository, with the folder that holds the archive,
`checksums.txt` and `checksums.txt.sigstore.json`
([download](../start/install.md#download)):

<!-- docs-check: skip (needs a downloaded release, cosign and gh) -->
```sh
scripts/verify-release.sh v0.7.0 ~/Downloads/fleetrune
```

The last line starts with `VERIFIED`, and the exit code is 0. Do not use the
file if anything else comes out: a changed file and another version's tag
both make the script fail.

Release 0.1.0 is rejected too: its files are signed, but the build provenance
is missing. Use 0.1.1 or later.

## By hand

The same checks without the script, in the folder with the downloads:

<!-- docs-check: skip (needs a downloaded release, cosign and gh) -->
```sh
VERSION=0.7.0
PLATFORM=linux_amd64
cosign verify-blob \
  --certificate-identity "https://github.com/fleetrune/fleetrune/.github/workflows/release.yml@refs/tags/v$VERSION" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --bundle checksums.txt.sigstore.json checksums.txt
# macOS: shasum -a 256 --ignore-missing -c checksums.txt
sha256sum --ignore-missing -c checksums.txt
gh attestation verify "fleetrune_${VERSION}_$PLATFORM.tar.gz" --repo fleetrune/fleetrune
```

Each archive also has a list of its contents in SPDX format, the file that
ends in `.sbom.json`.

## Container images

Take the digest from `digests.txt` of the release
([how](../start/install.md#container-image)) and write it after `sha256:`:

<!-- docs-check: skip (needs a published image, cosign and gh) -->
```sh
scripts/verify-release.sh v0.7.0 --image ghcr.io/fleetrune/cli@sha256:DIGEST
docker pull ghcr.io/fleetrune/cli@sha256:DIGEST
```

`ghcr.io/fleetrune/advisories` works the same way. Always run the digest you
verified, not a tag.

## Build it yourself and compare

Two builds of the same source with the same Go version are byte-identical. You
can confirm that the published program is the one in the source code, here for
Linux on amd64:

<!-- docs-check: skip (needs a downloaded release) -->
```sh
git clone --branch v0.7.0 https://github.com/fleetrune/fleetrune.git fleetrune-0.7.0
cd fleetrune-0.7.0
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOTOOLCHAIN=go1.27.5 go build -trimpath \
  -ldflags "-s -w -X github.com/fleetrune/fleetrune/internal/buildinfo.Version=0.7.0" \
  -o fleetrune-own ./cmd/fleetrune
# macOS: shasum -a 256 instead of sha256sum
sha256sum fleetrune-own ~/Downloads/fleetrune/fleetrune
```

The release is built with Go 1.27.5; `go version -m` on a program shows the
Go version and the one dependency. `make repro` checks in a clone that two
builds are identical:

<!-- docs-check: skip (builds everything twice; CI runs it) -->
```sh
make repro
```

How it works: [reproducible builds](../contributing/build.md#reproducible-builds).

## macOS Gatekeeper

The macOS programs are not signed with an Apple Developer ID or notarized.
A copy downloaded with a browser gets a quarantine mark, unpacking keeps it,
and macOS refuses to run the programs. After you have verified the archive,
remove the mark:

<!-- docs-check: skip (needs a downloaded release on macOS) -->
```sh
xattr -d com.apple.quarantine fleetrune fleetrune-advisories fleetrune-upload
```

Files downloaded with `curl` or `gh` have no mark. The Homebrew cask removes
it for you, after Homebrew has checked the archive's SHA-256; the reasons are
in [Homebrew and macOS quarantine](../contributing/releasing.md#homebrew-and-macos-quarantine).
