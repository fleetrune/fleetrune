---
title: "Verify a release"
description: "No release exists yet: build from source and check that the build is reproducible. Plus the planned signature checks."
weight: 50
---

# Verify a release

**No release has been published**, so there is nothing to download and verify
yet. Any file that claims to be a FleetRune release is not from this project.
Until the first release, build from source and compare two builds.

## Now: build it and compare

Build from a commit you have reviewed ([install](../start/install.md)). Two
builds of the same source with the same Go version are byte-identical, so a
second person, or a second machine, can confirm what you run:

<!-- docs-check: skip (builds everything twice; CI runs it) -->
```sh
make repro
```

How it works and what it covers: [reproducible builds](../contributing/build.md#reproducible-builds).
The dependency list is one line, and `go version -m` shows it for any binary:

```sh
go version -m "$(command -v fleetrune)"
```

## Planned: signed releases

> [!NOTE]
> The steps in this section are written but **not tested**: the signature and
> provenance checks cannot be run until the first release exists.

The release tooling in the repository
(`.goreleaser.yaml`, `.github/workflows/release.yml`) is designed to
publish, per tag:

- archives for linux and macOS (amd64, arm64) and `checksums.txt`;
- a keyless cosign signature of `checksums.txt` (GitHub Actions OIDC
  identity), SPDX SBOMs, and GitHub build-provenance attestations;
- images `ghcr.io/fleetrune/cli` and `ghcr.io/fleetrune/advisories`,
  signed and attested, to be used by digest.

`scripts/verify-release.sh TAG [DIR]` (and `--image REF@sha256:...`) is
written to check, in order and before anything from the archive runs: the
cosign signature on `checksums.txt` for exactly that tag, the SHA-256 of
each archive, the provenance attestation, and then the embedded build info
(`go version -m`). It needs `cosign`, `gh` and `sha256sum` or `shasum`.
The signature and provenance steps cannot be run until the first release
exists; the rest is rehearsed on unsigned snapshots with
`scripts/verify-release.sh --snapshot`, which never vouches for a download.

## Planned: macOS

macOS release binaries will not be Developer ID signed or notarized, so
Gatekeeper will block them when downloaded with a browser. The planned
Homebrew cask removes the quarantine attribute from the two binaries after
Homebrew has checked the archive's SHA-256 (see the comment in
`.goreleaser.yaml`), so Gatekeeper does not check them. If you prefer not to rely on that, verify and install
the archive by hand, or build from source. Maintainers: the alternative,
Developer ID signing and notarization, is described in
[Homebrew and macOS quarantine](../contributing/releasing.md#homebrew-and-macos-quarantine).
