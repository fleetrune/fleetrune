#!/usr/bin/env bash
# Rehearse a release on this machine without publishing anything.
#
#   1. goreleaser check, then `goreleaser release --snapshot` twice: from this
#      directory, and from a copy of the source elsewhere with an empty Go
#      build cache;
#   2. scripts/verify-release.sh --snapshot on the first (checksums, archive
#      contents, SBOMs, `--version` of the binaries for this machine);
#   3. the archives and binaries of both must be byte-identical (SBOMs and
#      images carry creation times and are not compared);
#   4. with Docker: both images of this machine's architecture run and print
#      the version; the local image tags are removed again;
#   5. the generated Homebrew cask carries the SHA-256 of each archive.
#
# Not exercised, because it needs the GitHub workflow: cosign signatures,
# attestations, the push to ghcr.io, the GitHub release and the Homebrew tap.
# See docs/contributing/releasing.md.
#
# Needs goreleaser v2, syft, Go, python3 and a git checkout. Docker is used
# when it is running; SKIP_DOCKER=1 leaves it out. Writes dist/ and
# bin/release-rehearsal/ (both git-ignored). Exit 0 only if every step passed.
set -euo pipefail

cd "$(dirname "$0")/.."
root=$(pwd)
GO=${GO:-go}
for t in goreleaser syft git python3 "$GO"; do
	command -v "$t" >/dev/null 2>&1 || {
		echo "release-rehearsal: $t is not installed" >&2
		exit 2
	}
done
git rev-parse HEAD >/dev/null 2>&1 || {
	echo "release-rehearsal: needs a git checkout with at least one commit" >&2
	exit 2
}
skip=sign
docker=0
if [[ -z "${SKIP_DOCKER:-}" ]] && docker info >/dev/null 2>&1; then
	docker=1
else
	skip=sign,docker
	echo "release-rehearsal: without Docker; the images are not rehearsed"
fi
# No credential is needed, and none is passed on.
unset GITHUB_TOKEN GH_TOKEN HOMEBREW_TAP_GITHUB_TOKEN

out="$root/bin/release-rehearsal"
rm -rf "$out"
mkdir -p "$out"
work=$(mktemp -d)
trap 'chmod -R u+w "$work" 2>/dev/null; rm -rf "$work"' EXIT

snapshot() { # snapshot <dir> <skip> <log>
	(cd "$1" && goreleaser release --snapshot --clean --skip="$2") >"$3" 2>&1 || {
		tail -30 "$3" >&2
		echo "release-rehearsal: goreleaser failed in $1" >&2
		exit 1
	}
}

echo "== goreleaser check"
goreleaser check >"$out/check.log" 2>&1 || {
	cat "$out/check.log" >&2
	exit 1
}
echo "== snapshot A (this directory)"
snapshot "$root" "$skip" "$out/a.log"
echo "== snapshot B (a copy elsewhere, empty build cache)"
mkdir "$work/src"
tar -C "$root" --exclude=./bin --exclude=./dist -cf - . | tar -C "$work/src" -xf -
GOCACHE="$work/gocache" snapshot "$work/src" sign,docker,sbom "$out/b.log"

echo "== verify-release.sh --snapshot"
scripts/verify-release.sh --snapshot dist

echo
echo "== reproducible: A against B"
hashes() {
	(cd "$1" && find . -type f \( -name '*.tar.gz' -o -path './fleetrune*/fleetrune' -o -path './fleetrune*/fleetrune-advisories' \) -print |
		LC_ALL=C sort | while IFS= read -r f; do
		python3 -I -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest(), sys.argv[1])' "$f"
	done)
}
hashes dist >"$out/a.sha256"
hashes "$work/src/dist" >"$out/b.sha256"
cat "$out/a.sha256"
[[ "$(wc -l <"$out/a.sha256")" -eq 12 ]] || {
	echo "release-rehearsal: expected 4 archives and 8 binaries" >&2
	exit 1
}
diff "$out/a.sha256" "$out/b.sha256" || {
	echo "release-rehearsal: the two builds differ" >&2
	exit 1
}
echo "identical: 4 archives and 8 binaries"

echo
echo "== Homebrew cask"
cask=dist/homebrew/Casks/fleetrune.rb
while read -r sum name; do
	[[ "$name" == *.tar.gz ]] || continue
	grep -q "$sum" "$cask" || {
		echo "release-rehearsal: the cask lacks the SHA-256 of $name" >&2
		exit 1
	}
done <dist/checksums.txt
echo "the generated cask lists the SHA-256 of all 4 archives"

if ((docker)); then
	echo
	echo "== images"
	version=$(python3 -I -c 'import json; print(json.load(open("dist/metadata.json"))["version"])')
	arch=$("$GO" env GOARCH)
	for img in cli advisories; do
		docker run --rm --network=none --read-only --cap-drop=ALL "ghcr.io/fleetrune/$img:$version-$arch" --version
	done
	# The snapshot tags look like published images; do not leave them behind.
	docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^ghcr\.io/fleetrune/(cli|advisories):.*-(amd64|arm64)$' |
		while IFS= read -r ref; do docker rmi "$ref" >/dev/null; done
fi

echo
echo "release-rehearsal: OK. Nothing was signed, attested or published."
