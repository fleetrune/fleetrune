#!/usr/bin/env bash
# Isolated container run (S-10 in docs/security/threat-model.md; A-06, A-07 and
# A-09 in tests/README.md).
#
# Runs the scanner image exactly as docs/security/isolation.md recommends, against a copy
# of testdata/sites/standard, with the sample advisory dataset as a second
# read-only mount, and asserts:
#   - the exit code is the expected one (1: the sample dataset leaves some
#     versions undetermined, so the advisories check is partial; 0 without it);
#   - stdout is one valid FleetRune inventory (`fleetrune validate`, built
#     locally) that lists the expected plugins and has findings (python3);
#   - the secret canary never appears in stdout or stderr;
#   - the site copy is byte-for-byte unchanged (content, names, modes);
#   - the image has no shell (`--entrypoint /bin/sh` fails);
#   - with --network=none the fetcher image cannot reach anything (positive
#     control showing the network is really absent), if that image exists.
#
# Usage: scripts/docker-isolation-test.sh  (make docker-test builds the images
# and bin/fleetrune first). Environment: IMAGE (default fleetrune:dev),
# ADVISORIES_IMAGE (default fleetrune-advisories:dev), FLEETRUNE (path to a
# host build of the scanner, default bin/fleetrune).
set -euo pipefail

cd "$(dirname "$0")/.."
root=$(pwd)
IMAGE=${IMAGE:-fleetrune:dev}
ADVISORIES_IMAGE=${ADVISORIES_IMAGE:-fleetrune-advisories:dev}
FLEETRUNE=${FLEETRUNE:-bin/fleetrune}
CANARY=FLEETRUNE_CANARY_SECRET_DO_NOT_LEAK
EXPECTED_PLUGINS=(akismet contact-form-7 hello woocommerce acme-premium agency-tools)

pass() { printf 'docker-test: ok    %s\n' "$*"; }
fail() {
	printf 'docker-test: FAIL  %s\n' "$*" >&2
	exit 1
}

command -v docker >/dev/null || fail "docker is not installed"
command -v python3 >/dev/null || fail "python3 is required for the JSON checks"
[[ -x "$FLEETRUNE" ]] || fail "$FLEETRUNE not found; run 'make build' first"
docker image inspect "$IMAGE" >/dev/null 2>&1 || fail "image $IMAGE not found; run 'make docker' first"

work=$(mktemp -d "${TMPDIR:-/tmp}/fleetrune-docker-test.XXXXXX")
trap 'chmod -R u+w "$work" 2>/dev/null; rm -rf "$work"' EXIT
site="$work/site"
cp -R "$root/testdata/sites/standard" "$site"
cp "$root/testdata/advisories/sample-advisories.json" "$work/advisories.json"
# World-readable so UID 65534 can read the snapshot; nothing is writable by it.
chmod -R a+rX,go-w "$site"
chmod 0644 "$work/advisories.json"
grep -rqF "$CANARY" "$site" || fail "canary not present in the fixture; the leak check would prove nothing"

sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum; else shasum -a 256; fi; }
snapshot() { # names, types, permissions and contents of every entry, sorted
	(
		cd "$1"
		find . -print | LC_ALL=C sort | while IFS= read -r p; do
			if [[ -L "$p" ]]; then t=l; elif [[ -d "$p" ]]; then t=d; else t=f; fi
			# shellcheck disable=SC2012 # only the mode column is used; names are not parsed
			m=$(ls -ld "$p" | cut -c1-10)
			if [[ $t == f ]]; then h=$(sha <"$p" | cut -d' ' -f1); else h=-; fi
			printf '%s %s %s %s\n' "$t" "$m" "$h" "$p"
		done
	) | sha | cut -d' ' -f1
}
before=$(snapshot "$site")

# Use bind-recursive=disabled (docs/security/isolation.md) when this Docker accepts it.
recursive=",bind-recursive=disabled"
if ! docker run --rm --pull=never --network=none \
	--mount "type=bind,src=$site,dst=/site,readonly$recursive" \
	"$IMAGE" --version >/dev/null 2>"$work/probe.err"; then
	echo "docker-test: note  bind-recursive=disabled not accepted: $(head -1 "$work/probe.err")"
	recursive=""
else
	pass "this Docker ($(docker version --format '{{.Server.Version}}')) accepts bind-recursive=disabled"
fi

isolated() { # isolated <extra docker args...> -- <scanner args...>
	local extra=()
	while [[ $1 != -- ]]; do
		extra+=("$1")
		shift
	done
	shift
	docker run --rm --pull=never \
		--read-only --network=none --cap-drop=ALL \
		--security-opt=no-new-privileges:true \
		--user=65534:65534 --memory=128m --cpus=0.25 --pids-limit=32 \
		--mount "type=bind,src=$site,dst=/site,readonly$recursive" \
		${extra[@]+"${extra[@]}"} "$IMAGE" "$@"
}

# 1. Inventory plus vulnerability check, offline. A large --max-advisory-age
#    keeps the assertion independent of the sample dataset's fetch date.
set +e
isolated --mount "type=bind,src=$work/advisories.json,dst=/advisories.json,readonly$recursive" -- \
	scan /site --format=json --advisories=/advisories.json --max-advisory-age=3650d \
	>"$work/out.json" 2>"$work/err.txt"
code=$?
set -e
[[ $code -eq 1 ]] || {
	cat "$work/err.txt" >&2
	fail "scan with dataset: exit code $code, expected 1 (partial: undetermined versions)"
}
pass "scan with dataset exited 1 as expected (advisories partial: undetermined)"
"$FLEETRUNE" validate "$work/out.json" >"$work/validate.txt" ||
	fail "stdout is not a valid inventory: $(cat "$work/validate.txt")"
pass "stdout: $(cat "$work/validate.txt")"
# Structured checks on the validated document (python3 -I: isolated mode).
python3 -I - "$work/out.json" "${EXPECTED_PLUGINS[@]}" <<'PY' || fail "inventory content check failed"
import json, sys
doc = json.load(open(sys.argv[1]))
slugs = {p["slug"] for p in doc["plugins"]}
missing = [s for s in sys.argv[2:] if s not in slugs]
if missing:
    sys.exit(f"plugins missing: {missing}")
if not doc.get("findings"):
    sys.exit("no findings with the sample dataset")
print(f"docker-test: ok    plugins present ({len(slugs)} slugs, incl. {' '.join(sys.argv[2:])}); "
      f"{len(doc['findings'])} findings; WordPress {doc['wordpress']['version']}")
PY
if grep -qF "$CANARY" "$work/out.json" "$work/err.txt"; then fail "canary $CANARY leaked"; fi
pass "canary absent from stdout and stderr"

# 2. Inventory only (no dataset mount): exit 0.
set +e
isolated -- scan /site --format=json >"$work/out2.json" 2>"$work/err2.txt"
code=$?
set -e
[[ $code -eq 0 ]] || {
	cat "$work/err2.txt" >&2
	fail "scan without dataset: exit code $code, expected 0"
}
"$FLEETRUNE" validate "$work/out2.json" >/dev/null || fail "inventory-only stdout is not a valid inventory"
if grep -qF "$CANARY" "$work/out2.json" "$work/err2.txt"; then fail "canary $CANARY leaked (no dataset)"; fi
pass "scan without dataset exited 0 with a valid inventory and no canary"

after=$(snapshot "$site")
[[ "$before" == "$after" ]] || fail "site copy changed during the scan ($before -> $after)"
pass "site copy unchanged (tree hash $before)"

# 3. No shell in the image.
if docker run --rm --pull=never --network=none --entrypoint /bin/sh "$IMAGE" -c true >/dev/null 2>"$work/sh.err"; then
	fail "/bin/sh ran inside $IMAGE"
fi
grep -qiE 'no such file|not found' "$work/sh.err" || fail "--entrypoint /bin/sh failed for another reason: $(head -1 "$work/sh.err")"
pass "no shell: --entrypoint /bin/sh fails (/bin/sh: no such file or directory)"

# 4. Positive control for --network=none: the fetcher (the only binary with
#    network code) must fail to reach the feed. A dummy key; nothing leaves.
if docker image inspect "$ADVISORIES_IMAGE" >/dev/null 2>&1; then
	set +e
	WORDFENCE_API_KEY=dummy-not-a-key docker run --rm --pull=never --read-only --network=none \
		--cap-drop=ALL --security-opt=no-new-privileges:true --user=65534:65534 \
		-e WORDFENCE_API_KEY --tmpfs /out:uid=65534,gid=65534,mode=0700 \
		"$ADVISORIES_IMAGE" fetch --source=wordfence --out=/out/advisories.json --timeout=30s \
		>"$work/fetch.out" 2>"$work/fetch.err"
	code=$?
	set -e
	[[ $code -ne 0 ]] || fail "fetcher succeeded under --network=none"
	if grep -qF dummy-not-a-key "$work/fetch.out" "$work/fetch.err"; then fail "fetcher printed the API key"; fi
	grep -qi 'network error' "$work/fetch.err" || fail "fetcher failed for another reason: $(cat "$work/fetch.err")"
	pass "network really absent: fetcher under --network=none exits $code ($(grep -i 'network error' "$work/fetch.err" | head -1))"
else
	echo "docker-test: note  $ADVISORIES_IMAGE not built; skipped the --network=none positive control"
fi

size=$(docker image inspect -f '{{.Size}}' "$IMAGE")
pass "image $IMAGE size: $size bytes"
echo "docker-test: passed. Command:"
echo "  docker run --rm --pull=never --read-only --network=none --cap-drop=ALL \\"
echo "    --security-opt=no-new-privileges:true --user=65534:65534 --memory=128m --cpus=0.25 --pids-limit=32 \\"
echo "    --mount type=bind,src=<site copy>,dst=/site,readonly$recursive \\"
echo "    --mount type=bind,src=<advisories.json>,dst=/advisories.json,readonly$recursive \\"
echo "    $IMAGE scan /site --format=json --advisories=/advisories.json --max-advisory-age=3650d"
