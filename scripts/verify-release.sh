#!/usr/bin/env bash
# Verify a downloaded FleetRune release before using it (A-13 in tests/README.md).
#
# Usage:
#   scripts/verify-release.sh TAG [DIR]
#   scripts/verify-release.sh TAG --image ghcr.io/fleetrune/cli@sha256:<digest>
#   scripts/verify-release.sh --snapshot [DIR]
#
#   TAG  the release tag you downloaded, e.g. v0.1.0
#   DIR  directory holding checksums.txt, checksums.txt.sigstore.json and the
#        archive(s) you downloaded (default: current directory)
#
# Steps for files:
#   1. cosign: checksums.txt was signed by this repository's release workflow
#      for exactly this tag (keyless, GitHub Actions OIDC identity);
#   2. SHA-256 of every downloaded archive matches checksums.txt;
#   3. gh: each archive has a GitHub build-provenance attestation from the
#      release workflow of fleetrune/fleetrune, built from this tag;
#   4. each archive holds exactly LICENSE, NOTICE, README.md and the
#      programs;
#   5. prints the embedded build info of the binaries (go version -m when Go
#      is installed) and runs `--version` when the archive matches this
#      machine. Nothing from an archive is unpacked or run before steps 1-3
#      pass.
# With --image, steps 1 and 3 are done for a container image by digest.
#
# --snapshot is for maintainers rehearsing a release (make release-check): DIR
# is GoReleaser's unsigned snapshot output (default: dist). It does steps 2, 4
# and 5 and checks that every archive has an SPDX SBOM. It does NOT check any
# signature or provenance, so it says nothing about where the files came from.
# Never use it on a download.
#
# Needs: cosign (https://docs.sigstore.dev/cosign/system_config/installation/),
# gh (https://cli.github.com/, `gh auth login` for attestation lookups),
# sha256sum or shasum, tar. With --snapshot: no cosign or gh, but python3.
# Exit 0 only if every step verified.
set -euo pipefail

REPO=fleetrune/fleetrune
WORKFLOW=.github/workflows/release.yml
ISSUER=https://token.actions.githubusercontent.com

usage() {
	sed -n '2,/^set -euo/p' "$0" | sed -e '$d' -e 's/^# \{0,1\}//'
	exit 2
}
say() { printf '%s\n' "$*"; }
ok() { printf 'OK    %s\n' "$*"; }
bad() {
	printf 'FAIL  %s\n' "$*" >&2
	failures=$((failures + 1))
}
need() { # need <tool> <install hint>
	if ! command -v "$1" >/dev/null 2>&1; then
		bad "$1 is not installed: $2"
		return 1
	fi
}

[[ $# -ge 1 ]] || usage
case "$1" in -h | --help) usage ;; esac
snapshot=0
TAG=$1
shift
if [[ "$TAG" == "--snapshot" ]]; then
	snapshot=1
	[[ $# -le 1 ]] || usage
	set -- "${1:-dist}"
fi
((snapshot)) || [[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || {
	say "TAG must look like v0.1.0 (got: $TAG)" >&2
	exit 2
}
IDENTITY="https://github.com/$REPO/$WORKFLOW@refs/tags/$TAG"
failures=0

cosign_hint="see https://docs.sigstore.dev/cosign/system_config/installation/ (macOS: brew install cosign)"
gh_hint="see https://cli.github.com/ (macOS: brew install gh), then run gh auth login"

if ((snapshot)); then
	say "FleetRune SNAPSHOT check: signatures and provenance are NOT checked."
	say "For rehearsing a release only; it does not verify a download."
else
	say "FleetRune release verification for $TAG"
	say "Expected signer: $IDENTITY"
	say "Expected issuer: $ISSUER"
fi
say ""

# ---- container image mode -------------------------------------------------
if [[ "${1:-}" == "--image" ]]; then
	image=${2:-}
	[[ "$image" =~ ^ghcr\.io/fleetrune/(cli|advisories)@sha256:[0-9a-f]{64}$ ]] || {
		say "--image needs ghcr.io/fleetrune/cli@sha256:<64 hex> or ghcr.io/fleetrune/advisories@sha256:<64 hex>; verify by digest, never by tag" >&2
		exit 2
	}
	if need cosign "$cosign_hint"; then
		if cosign verify --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" "$image" >/dev/null; then
			ok "cosign: $image is signed by the $TAG release workflow"
		else
			bad "cosign: signature on $image does not verify for $IDENTITY"
		fi
	fi
	if need gh "$gh_hint"; then
		if gh attestation verify "oci://$image" --repo "$REPO" --signer-workflow "github.com/$REPO/$WORKFLOW" \
			--source-ref "refs/tags/$TAG" --deny-self-hosted-runners >/dev/null; then
			ok "gh: build provenance for $image verified"
		else
			bad "gh: no valid build-provenance attestation for $image from $REPO $TAG"
		fi
	fi
	if ((failures > 0)); then
		say "" && say "NOT VERIFIED: $failures check(s) failed or could not run. Do not use this image." >&2
		exit 1
	fi
	say "" && say "VERIFIED: run it as $image (by digest)."
	exit 0
fi

# ---- release files mode ----------------------------------------------------
DIR=${1:-.}
[[ -d "$DIR" ]] || {
	say "not a directory: $DIR" >&2
	exit 2
}
cd "$DIR"
needed=(checksums.txt)
((snapshot)) || needed+=(checksums.txt.sigstore.json)
for f in "${needed[@]}"; do
	[[ -f "$f" ]] || {
		if ((snapshot)); then
			say "missing $DIR/$f: run make release-check" >&2
		else
			say "missing $DIR/$f: download it from the $TAG release page" >&2
		fi
		exit 2
	}
done

# 1. Signature on checksums.txt.
if ((snapshot)); then
	say "SKIP  cosign: snapshot artifacts are not signed"
elif need cosign "$cosign_hint"; then
	if cosign verify-blob --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" \
		--bundle checksums.txt.sigstore.json checksums.txt >/dev/null 2>&1; then
		ok "cosign: checksums.txt is signed by the $TAG release workflow"
	else
		bad "cosign: checksums.txt signature does not verify for $IDENTITY"
	fi
fi

# 2. Archive hashes. Only names listed in checksums.txt are considered.
if command -v sha256sum >/dev/null 2>&1; then
	sha() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
	sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
else
	bad "neither sha256sum nor shasum is installed"
	sha() { return 1; }
fi
archives=()
while read -r want name; do
	if ((snapshot)); then
		# Everything listed must be there; nothing was downloaded piecemeal.
		[[ -f "$name" ]] || {
			bad "$name is listed in checksums.txt but missing"
			continue
		}
		[[ "$name" != *.tar.gz ]] || archives+=("$name")
	else
		[[ "$name" == *.tar.gz && -f "$name" ]] || continue
		archives+=("$name")
	fi
	if got=$(sha "$name") && [[ "$got" == "$want" ]]; then
		ok "sha256: $name"
	else
		bad "sha256: $name does not match checksums.txt"
	fi
done <checksums.txt
if ((${#archives[@]} == 0)); then
	bad "no archive listed in checksums.txt was found in $DIR"
fi

if ((snapshot)); then
	for a in ${archives[@]+"${archives[@]}"}; do
		if python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(not (d["spdxVersion"].startswith("SPDX-") and any("golang.org/x/sys" in p["name"] for p in d["packages"])))' "$a.sbom.json" 2>/dev/null; then
			ok "sbom: $a.sbom.json is SPDX and lists golang.org/x/sys"
		else
			bad "sbom: $a.sbom.json is missing, not SPDX, or lists no dependency"
		fi
	done
fi

# 3. Build provenance.
if ((snapshot)); then
	say "SKIP  gh: snapshot artifacts have no build-provenance attestation"
elif ((${#archives[@]} > 0)) && need gh "$gh_hint"; then
	for a in "${archives[@]}"; do
		if gh attestation verify "$a" --repo "$REPO" --signer-workflow "github.com/$REPO/$WORKFLOW" \
			--source-ref "refs/tags/$TAG" --deny-self-hosted-runners >/dev/null; then
			ok "gh: build provenance for $a verified"
		else
			bad "gh: no valid build-provenance attestation for $a from $REPO $TAG"
		fi
	done
fi

if ((failures > 0)); then
	say "" && say "NOT VERIFIED: $failures check(s) failed or could not run. Do not use these files." >&2
	exit 1
fi

# 4. Archive contents, only after everything above verified. Releases up to
# 0.1.2 have no fleetrune-upload.
for a in "${archives[@]}"; do
	case "$(tar -tzf "$a" | LC_ALL=C sort | tr '\n' ' ')" in
	"LICENSE NOTICE README.md fleetrune fleetrune-advisories fleetrune-upload ") ok "contents: $a" ;;
	"LICENSE NOTICE README.md fleetrune fleetrune-advisories ")
		if ((snapshot)); then bad "contents: $a lacks fleetrune-upload"; else ok "contents: $a"; fi
		;;
	*) bad "contents: $a does not hold exactly LICENSE, NOTICE, README.md and the FleetRune programs" ;;
	esac
done
if ((failures > 0)); then
	say "" && say "NOT VERIFIED: $failures check(s) failed. Do not use these files." >&2
	exit 1
fi

# 5. Build info.
say ""
host_os=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$(uname -m)" in x86_64 | amd64) host_arch=amd64 ;; arm64 | aarch64) host_arch=arm64 ;; *) host_arch=unknown ;; esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
ran=0
for a in "${archives[@]}"; do
	mkdir -p "$tmp/$a"
	programs=(fleetrune fleetrune-advisories)
	if [[ "$(tar -tzf "$a")" == *fleetrune-upload* ]]; then programs+=(fleetrune-upload); fi
	tar -xzf "$a" -C "$tmp/$a" "${programs[@]}"
	for b in "${programs[@]}"; do
		say "== $a: $b"
		if command -v go >/dev/null 2>&1; then
			go version -m "$tmp/$a/$b" | sed "s|^$tmp/||" | grep -E '^[^[:space:]]|^[[:space:]]+(path|mod|build[[:space:]]+(-trimpath|-ldflags|CGO_ENABLED|GOOS|GOARCH|vcs\.revision|vcs\.time|vcs\.modified))'
		fi
		if [[ "$a" == *"_${host_os}_${host_arch}.tar.gz" ]]; then
			v=$("$tmp/$a/$b" --version)
			say "$v"
			ran=$((ran + 1))
			want=${a#fleetrune_}
			want=${want%_"${host_os}"_"${host_arch}".tar.gz}
			case "$v" in
			"$b $want" | "$b $want "*) ;;
			*)
				say "FAIL  $b prints another version than its archive name ($want)" >&2
				exit 1
				;;
			esac
		elif ! command -v go >/dev/null 2>&1; then
			say "(install Go to read the build info of a ${a%.tar.gz} binary without running it)"
		fi
	done
done
say ""
if ((snapshot)); then
	if ((ran != 3)); then
		say "FAIL  no archive for this machine ($host_os/$host_arch), so no binary was run" >&2
		exit 1
	fi
	say "SNAPSHOT OK: ${#archives[@]} archives. UNSIGNED: no signature or provenance was checked."
else
	say "VERIFIED: ${archives[*]} from $REPO $TAG."
fi
