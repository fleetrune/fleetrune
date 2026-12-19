# Releasing

For maintainers. The first part is a rehearsal that publishes nothing; the
second is the checklist, written for the first release. For a later one, put
its version in place of `0.1.0`.

- [Rehearsal](#rehearsal)
- [What only a real release exercises](#what-only-a-real-release-exercises)
- [First-release checklist](#first-release-checklist)
- [If a release goes wrong](#if-a-release-goes-wrong)
- [Homebrew and macOS quarantine](#homebrew-and-macos-quarantine)

The rehearsal on `next` includes `fleetrune-upload`. No release includes
it yet. FleetRune Cloud is not publicly available yet. For 0.4.0, check
only the scanner and fetcher in the archives and Homebrew cask.

## Rehearsal

<!-- docs-check: skip (needs goreleaser, syft and Docker) -->
```sh
make release-check
```

It needs GoReleaser 2, syft, Go, Python 3 and a Git checkout with a commit;
with Docker running it covers the images too. It writes only to `dist/` and
`bin/` (both git-ignored), uses no credentials, and removes its image tags.
It checks that:

- `.goreleaser.yaml` is valid and a snapshot release builds: four archives
  (linux and macOS, amd64 and arm64), an SPDX SBOM for each,
  `checksums.txt`, the Homebrew cask and the images;
- every file matches `checksums.txt`;
- each archive holds exactly `LICENSE`, `NOTICE`, `README.md`, `fleetrune`,
  `fleetrune-advisories` and `fleetrune-upload`;
- the binaries for this machine run and print the version in the archive
  name, and so do both images, without network and read-only;
- a second build from a copy of the source, elsewhere and with an empty
  build cache, gives byte-identical archives and binaries. SBOMs and images
  contain creation times and are not compared;
- the cask lists the SHA-256 of each archive;
- a full release and a release candidate can be published. GoReleaser sends
  them to a stand-in for GitHub on this machine (`scripts/fake-github.py`)
  with made-up tokens: the release writes the cask to the tap, the candidate
  does not.

The rehearsal does not install the cask. After a change to `homebrew_casks` in
`.goreleaser.yaml`, install the generated one from a local tap on a Mac
(`brew tap-new --no-git you/test`). Candidates never reach the tap, so
0.1.0 failed there after two good candidates.

The middle part is `scripts/verify-release.sh --snapshot dist`. Snapshots are
unsigned, and the script says so: that mode never shows where files came
from and must not be used on a download.

## What only a real release exercises

| Step | Needs |
| --- | --- |
| cosign signature of `checksums.txt` (keyless) | the GitHub Actions identity of `release.yml` on a tag |
| cosign signatures of both images | the same, and the pushed images |
| GitHub build-provenance attestations for archives, SBOMs, binaries and images | `attestations: write` in the release job |
| Push of the multi-arch images to `ghcr.io/fleetrune/cli` and `ghcr.io/fleetrune/advisories`, and their digests | `packages: write`; package visibility set to public |
| GitHub release with notes and assets | `contents: write` |
| Cask pushed to `fleetrune/homebrew-tap` | the secret `HOMEBREW_TAP_GITHUB_TOKEN`; the release job checks that it can write before it publishes anything |
| `scripts/verify-release.sh TAG` in full | all of the above, `cosign` and `gh` |
| `fleetrune-advisories fetch` against the live Wordfence API | a person with a key; never in CI |

## First-release checklist

Do these in order. Use a release candidate first: GoReleaser marks
`v0.1.0-rc.1` as a prerelease, gives its images no `latest` tag and does not
update the Homebrew tap.

**1. Repository settings (once)**

- [ ] The repository `fleetrune/fleetrune` is public and private
      vulnerability reporting is on (`SECURITY.md` relies on it).
- [ ] `main` is protected and requires the CI jobs; a tag rule lets only
      maintainers create `v*` tags.
- [ ] The environment `release` exists (the release job uses it), with
      required reviewers and limited to `v*` tags.
- [ ] The repository `fleetrune/homebrew-tap` exists and has a first commit. A fine-grained token
      with contents read and write on that repository only is stored as
      `HOMEBREW_TAP_GITHUB_TOKEN` in the `release` environment.

**2. Live feed smoke test (by hand)**

The fetcher was run against the live feed once, on 15 December 2026
([what was checked](../reference/advisory-dataset.md#tested-against-the-live-feed)). Repeat it
before the first release and after any change to the fetcher: CI only uses a
stand-in server, and the sites of that test were assembled from releases, not
taken from real use. Use your own key, on your own machine, and do not commit
or attach any output: it contains real site data.

<!-- docs-check: skip (needs a real Wordfence API key, network and real sites) -->
```sh
make build
mkdir -p -m 700 "$HOME/fleetrune" "$HOME/fleetrune/data"
# Paste your key and press Enter. It is not shown and not in the history
read -rs WORDFENCE_API_KEY && export WORDFENCE_API_KEY
bin/fleetrune-advisories fetch --source=all --out-dir="$HOME/fleetrune/data" --timeout=15m
unset WORDFENCE_API_KEY
bin/fleetrune-advisories inspect "$HOME/fleetrune/data/wordfence.json"
bin/fleetrune scan /path/to/site1 --label=site1 --advisories="$HOME/fleetrune/data/wordfence.json"
```

- [ ] `fetch` exits 0. The number of skipped software entries is small
      compared with the records, and you have looked at why.
- [ ] `inspect` says `Status: current` and `Valid: yes`, has tens of
      thousands of records, a feed time of the last days, and an attribution
      that names both Defiant and MITRE, complete.
- [ ] Scan two or three real sites of different kinds (one standard, one
      Bedrock if you have one, one with premium plugins). For each, compare
      with wp-admin: the WordPress version, every row of Plugins (also the
      inactive, must-use and drop-in tabs) and of Appearance > Themes. Each
      difference is explained by the known
      [false negatives](../reference/matching.md#false-positives-and-false-negatives)
      or a reason code, or it is a bug.
- [ ] For at least three findings per site, open the linked Wordfence record
      and check slug, affected range and fixed version. Check also one
      plugin you know is fixed: it has no finding.
- [ ] `fetch` printed no warning about fixed versions that were left out.
- [ ] The date, record count, size and duration of the fetch are noted;
      update [what was checked](../reference/advisory-dataset.md#tested-against-the-live-feed), the
      FAQ, the tutorial and the known issues in `CHANGELOG.md`.
- [ ] Re-read the
      [Wordfence Intelligence terms](https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/)
      and update the date and summary in
      [licence and attribution](../guides/vulnerability-data.md#licence-and-attribution) if they changed.

**3. Prepare**

- [ ] Remove development markers from the README and docs. Describe the
      checkout without tagging individual features “in development” or
      “(next release)”. Keep version limits where a command needs a particular
      build. Replace instructions to use `next` with the release tag for
      features that ship. Rename the upgrade section and check its links.
- [ ] For a new inventory format, save the previous release's schema unchanged
      under its numbered name in `schemas/`. Move the current mount in
      `site/hugo.toml` and update both cases in the site check's self-test.
- [ ] `make docs-build` and `make site-check` pass on the commit to be tagged.
- [ ] `make check`, `make strace`, `make schema-check` and
      `make release-check` pass on the commit to be tagged, and CI is green.
- [ ] `CHANGELOG.md`: move Unreleased to `0.1.0` with the date.
- [ ] Change the version that the documentation names: the line `release` in
      `site/hugo.toml`, then `make docs-gen`. That changes every page, the CI examples, the
      links to the example scripts and the badge of the site. `make docs-gen-check` fails when a page
      names another release. Prepare this change and merge it once the release is verified.
- [ ] Check that `make docs-gen` bumped `FLEETRUNE_REF` in both CI templates
      in the release commit. Update the settings table in the CI guide too.
      Once the pin supports `inspect --fail-if-stale`, remove the 0.3.1
      fallback in both templates and the guide. Test current and stale data
      with the pinned binaries.
- [ ] `docs/contributing/roadmap.md`: the new version and what it contains.
- [ ] First release with the Agent Skill only, after the tag is pushed: run the `git clone` command of
      `docs/guides/ai-assistant.md` with the released program, compare the checksums on that page, and take this
      item out of the list.

**4. Release candidate**

<!-- docs-check: skip (publishes a release) -->
```sh
git tag -a v0.1.0-rc.1 -m "v0.1.0-rc.1"
git push origin v0.1.0-rc.1
```

- [ ] Approve the `release` environment. The gates job and the release job
      are green.
- [ ] The GitHub release is marked as a prerelease and has four archives,
      four SBOMs, `checksums.txt`, `checksums.txt.sigstore.json` and
      `digests.txt`.
- [ ] Make both GHCR packages public (new packages start private).

**5. Verify it as a user would**, on another machine:

<!-- docs-check: skip (needs a published release) -->
```sh
gh release download v0.1.0-rc.1 --repo fleetrune/fleetrune --dir rc
scripts/verify-release.sh v0.1.0-rc.1 rc
scripts/verify-release.sh v0.1.0-rc.1 --image ghcr.io/fleetrune/cli@sha256:DIGEST
scripts/verify-release.sh v0.1.0-rc.1 --image ghcr.io/fleetrune/advisories@sha256:DIGEST
```

- [ ] All three end in `VERIFIED`. `digests.txt` lists 64 hex digits per image;
      write `sha256:` in front of them.
- [ ] Negative test: change one byte of an archive; the script fails. Give
      another tag; the script fails.
- [ ] Build the tag yourself with Go 1.27.5 and the flags of
      `.goreleaser.yaml`, from a clean checkout: the binaries are identical
      to those in the archives.
- [ ] The macOS archive downloaded with a browser is blocked by Gatekeeper,
      as documented, and runs after the manual steps.

**6. Release**

- [ ] Tag `v0.1.0` on the verified commit and repeat steps 4 and 5. Then:
      `latest` and `0.1` image tags exist, and the cask was pushed to the tap.
- [ ] On a Mac without FleetRune: `brew install fleetrune/tap/fleetrune`,
      then `fleetrune --version` and `fleetrune-advisories --version`.
      Check `fleetrune-upload --version` once the cask includes it.
- [ ] `go install github.com/fleetrune/fleetrune/cmd/fleetrune@v0.1.0` works,
      and the CI examples run with `FLEETRUNE_REF: v0.1.0`.
- [ ] Merge the documentation change of step 3.

## If a release goes wrong

Do not move or reuse a tag: the Go module proxy and checksum database keep
the first version they saw. Mark the GitHub release as a prerelease or delete
its assets, revert the cask in the tap, say what happened in the release
notes, and publish a new patch version. If a token may have leaked, revoke it
first.

## Homebrew and macOS quarantine

**The cask contains a workaround, and users should know it.** Homebrew marks
what a cask downloads with `com.apple.quarantine`. macOS Gatekeeper then
refuses to run programs that are not signed with an Apple Developer ID and
notarized, and ours are neither. So the cask runs `xattr -dr
com.apple.quarantine` on the two installed binaries. What this means:

- It happens after Homebrew has checked the archive against the SHA-256 in
  the cask. That detects a changed download, not a malicious cask: whoever
  can write to the tap decides both.
- Gatekeeper and Apple's notarization scan do not apply to these two files.
  Nothing else on the system is changed.
- Users who prefer not to rely on it can verify the archive's signature and
  install it by hand ([Verify a release](../security/verify-a-release.md)), or
  build from source.

**The alternative is Developer ID signing and notarization.** The
configuration is in `.goreleaser.yaml`, commented out. To enable it:

1. Join the Apple Developer Program (paid, yearly), as an organisation if the
   signature should name one.
2. Create a *Developer ID Application* certificate and export it with its
   private key as a password-protected `.p12`.
3. In App Store Connect, under Users and Access > Integrations, create an API
   key that may notarize. Download the `.p8` file (offered once).
4. Add these secrets to the `release` environment:

   | Secret | Content |
   | --- | --- |
   | `MACOS_SIGN_P12` | the `.p12`, base64-encoded |
   | `MACOS_SIGN_PASSWORD` | its password |
   | `MACOS_NOTARY_ISSUER_ID` | the API issuer UUID |
   | `MACOS_NOTARY_KEY_ID` | the API key ID |
   | `MACOS_NOTARY_KEY` | the `.p8`, base64-encoded |

5. Pass all five as `env` to the GoReleaser step in
   `.github/workflows/release.yml`.
6. Uncomment `notarize:` in `.goreleaser.yaml` and delete the cask's `hooks:`
   block.
7. Publish a release candidate. Check on a Mac, with a copy downloaded by a
   browser, that `codesign --verify --strict --verbose=2 fleetrune` and
   `spctl --assess --type install --verbose fleetrune` accept it and that it
   runs without a warning.
8. Update this page, the README, `docs/contributing/build.md` and
   `docs/security/verify-a-release.md`. The signature contains a timestamp, so
   the macOS binaries will no longer be byte-reproducible; the Linux ones stay
   so.
