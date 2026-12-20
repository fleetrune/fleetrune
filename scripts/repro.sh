#!/usr/bin/env bash
# Reproducible-build check (A-13 in tests/README.md).
#
# Builds the binaries twice and fails if any SHA-256 differs:
#   build A: from the working tree, with the normal build cache;
#   build B: from a copy of the source in a different directory, with an empty
#            build cache, so neither the source path (-trimpath) nor cached
#            objects can mask a difference.
# Each run covers the host platform and linux/amd64 unless REPRO_PLATFORMS is
# set. VERSION is fixed so both builds embed the same string.
set -euo pipefail

cd "$(dirname "$0")/.."
root=$(pwd)
GO=${GO:-go}
VERSION=${VERSION:-repro}
host="$("$GO" env GOOS)/$("$GO" env GOARCH)"
PLATFORMS=${REPRO_PLATFORMS:-"$host linux/amd64"}
LDFLAGS="-s -w -X github.com/fleetrune/fleetrune/internal/buildinfo.Version=$VERSION"

out="$root/bin/repro"
rm -rf "$out"
mkdir -p "$out/a" "$out/b"
work=$(mktemp -d)
trap 'chmod -R u+w "$work" 2>/dev/null; rm -rf "$work"' EXIT

# Copy the module to a different path for build B. .git is copied too, so
# that the VCS stamp (vcs.revision, vcs.modified) Go embeds is the same in
# both builds; bin/ and dist/ are git-ignored build output.
mkdir -p "$work/src"
tar -C "$root" --exclude=./bin --exclude=./dist -cf - . | tar -C "$work/src" -xf -

sha() {
	if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}

build() { # build <src dir> <out dir> <gocache>
	local src=$1 dst=$2 cache=$3 p goos goarch
	for p in $PLATFORMS; do
		goos=${p%/*} goarch=${p#*/}
		for cmd in fleetrune fleetrune-advisories fleetrune-upload; do
			(cd "$src" && GOCACHE=$cache GOFLAGS='' CGO_ENABLED=0 GOOS=$goos GOARCH=$goarch \
				"$GO" build -trimpath -ldflags "$LDFLAGS" -o "$dst/${goos}_${goarch}/$cmd" "./cmd/$cmd")
		done
	done
}

echo "repro: build A in $root"
build "$root" "$out/a" "$("$GO" env GOCACHE)"
echo "repro: build B in a copy of the source with an empty GOCACHE"
build "$work/src" "$out/b" "$work/gocache"

status=0
for f in $(cd "$out/a" && find . -type f | LC_ALL=C sort); do
	a=$(sha "$out/a/$f" | cut -d' ' -f1)
	b=$(sha "$out/b/$f" | cut -d' ' -f1)
	if [[ "$a" == "$b" ]]; then
		echo "repro: identical  $a  ${f#./}"
	else
		echo "repro: DIFFERENT  ${f#./}: $a vs $b" >&2
		status=1
	fi
done
if ((status == 0)); then echo "repro: all builds reproducible"; fi
exit "$status"
