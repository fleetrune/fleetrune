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
#   5. the generated Homebrew cask carries the SHA-256 of each archive;
#   6. a full release and a release candidate are published to a stand-in for
#      GitHub on this machine (scripts/fake-github.py, made-up tokens): the
#      release reaches the tap with the tap's token, the candidate does not.
#
# Not exercised, because it needs the GitHub workflow: cosign signatures,
# attestations, the push to ghcr.io, and GitHub's own answers.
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
	# --parallelism=1 as in release.yml: it fixes the order in the archives.
	(cd "$1" && goreleaser release --snapshot --clean --parallelism=1 --skip="$2") >"$3" 2>&1 || {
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
	(cd "$1" && find . -type f \( -name '*.tar.gz' -o -path './fleetrune*/fleetrune' -o -path './fleetrune*/fleetrune-advisories' -o -path './fleetrune*/fleetrune-upload' \) -print |
		LC_ALL=C sort | while IFS= read -r f; do
		python3 -I -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest(), sys.argv[1])' "$f"
	done)
}
hashes dist >"$out/a.sha256"
hashes "$work/src/dist" >"$out/b.sha256"
cat "$out/a.sha256"
[[ "$(wc -l <"$out/a.sha256")" -eq 16 ]] || {
	echo "release-rehearsal: expected 4 archives and 12 binaries" >&2
	exit 1
}
diff "$out/a.sha256" "$out/b.sha256" || {
	echo "release-rehearsal: the two builds differ" >&2
	exit 1
}
echo "identical: 4 archives and 12 binaries"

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

echo
echo "== publishing to a stand-in for GitHub"
publish() { # publish <tag> <tap token>
	local dir="$work/publish-$1" port pid i
	git clone -q "$root" "$dir"
	cp "$root/.goreleaser.yaml" "$dir/.goreleaser.yaml"
	git -C "$dir" remote set-url origin https://github.com/fleetrune/fleetrune.git
	python3 -I "$root/scripts/fake-github.py" "$dir.port" "$out/publish-$1.log" &
	pid=$!
	for ((i = 0; i < 50; i++)); do
		[[ -s "$dir.port" ]] && break
		sleep 0.1
	done
	port=$(cat "$dir.port")
	# The images are not built here, so digests.txt does not exist: attach
	# another file in its place.
	python3 -I - "$dir/.goreleaser.yaml" "http://127.0.0.1:$port/" <<'EOF'
import sys
path, url = sys.argv[1:3]
text = open(path).read()
assert text.count("./dist/digests.txt") == 1
text = text.replace("./dist/digests.txt", "./NOTICE")
text += "\ngithub_urls:\n  api: %s\n  upload: %s\n  download: %s\n" % (url, url, url)
open(path, "w").write(text)
EOF
	git -C "$dir" -c user.name=rehearsal -c user.email=rehearsal@example.com -c commit.gpgsign=false \
		commit -q -am "rehearsal"
	git -C "$dir" -c tag.gpgsign=false tag "$1"
	if ! (cd "$dir" && GITHUB_TOKEN=made-up-main HOMEBREW_TAP_GITHUB_TOKEN="$2" \
		goreleaser release --clean --parallelism=1 --skip=docker,sign,sbom) >"$out/publish-$1.out" 2>&1; then
		kill "$pid"
		tail -15 "$out/publish-$1.out" >&2
		echo "release-rehearsal: publishing $1 failed" >&2
		exit 1
	fi
	kill "$pid"
	wait "$pid" 2>/dev/null || true
}
rm -f "$out"/publish-*
publish v999.0.0 made-up-tap
publish v999.0.0-rc.1 ""
python3 -I - "$out/publish-v999.0.0.log" "$out/publish-v999.0.0-rc.1.log" <<'EOF'
import json, sys
full, candidate = ([json.loads(line) for line in open(p)] for p in sys.argv[1:3])
def puts(log): return [e for e in log if e["method"] == "PUT"]
def uploads(log): return [e for e in log if e["method"] == "POST" and e["path"].split("?")[0].endswith("/assets")]
assert len(uploads(full)) == len(uploads(candidate)) == 6, "expected 4 archives, checksums.txt and one extra file"
assert len(puts(full)) == 1, "a full release must write one file to the tap"
cask = puts(full)[0]
assert cask["path"].endswith("/repos/fleetrune/homebrew-tap/contents/Casks/fleetrune.rb"), cask["path"]
assert cask["token"] == "made-up-tap", "the cask was not written with the tap's token"
assert 'version "999.0.0"' in cask["file"] and cask["file"].count("sha256 ") == 4
for program in "fleetrune", "fleetrune-advisories", "fleetrune-upload":
    assert '"{{staged_path}}/%s"' % program in cask["file"], "Homebrew could not find " + program
assert "#{staged_path}" not in cask["file"], "Homebrew refuses #{staged_path} in an install step"
assert all(e["token"] == "made-up-main" for e in uploads(full) + uploads(candidate))
assert not puts(candidate), "a release candidate must not reach the tap"
EOF
echo "a full release writes the cask to the tap with the tap's token; a candidate does not"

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
