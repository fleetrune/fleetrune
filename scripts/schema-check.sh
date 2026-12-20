#!/usr/bin/env bash
# Validate real FleetRune output against schemas/*.json with an independent
# JSON Schema implementation (Python's jsonschema), not FleetRune's own code.
#
# Checked: the scan JSON of every fixture site in testdata/sites (without and
# with the sample advisory dataset, with accepted findings, with
# --include-composer, and with both datasets and the list of known exploited
# vulnerabilities), the files scan-all writes, examples/accepted.json, the saved
# inventories in testdata/inventories, the sample datasets and list, what
# `fleetrune-advisories convert` writes for every source, and a brief of these
# inventories with an answer to it.
# The other fleet views have no published schema and are skipped.
# Format 1.2 after a rematch, with update advice, with core checksums, with both, with
# --no-composer-dev, and with --no-composer-dev and core checksums together,
# and what fleetrune-upload sends of them. Format 1.3 with a client,
# 1.4 with coverage, activation, a component or a Composer branch checked
# by hand, and the 1.2 reports sent to Cloud.
#
# Negative controls: changed documents must be rejected.
#
# Needs: go, python3 (3.11 or newer, with venv), and network access to
# pypi.org the first time. The packages are wheels pinned by SHA-256 in
# scripts/schema-check-requirements.txt, installed into
# bin/schema-check-venv and nowhere else.
#
# Usage: scripts/schema-check.sh      (or: make schema-check)
# Exit 0: everything valid. 1: a document or a control failed. 2: setup.
set -euo pipefail

cd "$(dirname "$0")/.."
GO=${GO:-go}
PYTHON=${PYTHON:-python3}
REQ=scripts/schema-check-requirements.txt
VENV=bin/schema-check-venv

"$PYTHON" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null || {
	echo "schema-check: needs Python 3.11 or newer (set PYTHON=...)" >&2
	exit 2
}

# (Re)create the venv when the pins or the Python version changed.
stamp="$("$PYTHON" -c 'import sys; print(sys.version)') $(cat "$REQ")"
if [[ ! -f "$VENV/stamp" || "$(cat "$VENV/stamp")" != "$stamp" ]]; then
	rm -rf "$VENV"
	mkdir -p bin
	"$PYTHON" -m venv "$VENV" || exit 2
	"$VENV/bin/python" -m pip install --quiet --disable-pip-version-check \
		--require-hashes --only-binary :all: -r "$REQ" || exit 2
	printf '%s\n' "$stamp" >"$VENV/stamp"
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# scan-all refuses an output directory that others could rename, so keep it
# inside the mode 0700 directory mktemp made.
mkdir "$work/docs" "$work/data" "$work/accepted" "$work/exploited" "$work/brief" "$work/answer"
CGO_ENABLED=0 "$GO" build -trimpath -o "$work/fleetrune" ./cmd/fleetrune
CGO_ENABLED=0 "$GO" build -trimpath -o "$work/fleetrune-advisories" ./cmd/fleetrune-advisories
CGO_ENABLED=0 "$GO" build -trimpath -o "$work/fleetrune-upload" ./cmd/fleetrune-upload
ds=testdata/advisories/sample-advisories.json
packages=testdata/advisories/sample-composer-advisories.json
list=testdata/advisories/sample-exploited.json
# One entry that is current for the next 30 days and one that has expired.
"$PYTHON" -c '
import datetime, json
soon = datetime.datetime.now(datetime.timezone.utc).date() + datetime.timedelta(days=30)
entry = lambda n, typ, slug, expires, **more: dict(advisory_id="00000000-0000-4000-8000-0000000000%02d" % n,
    component_type=typ, slug=slug, reason="Reviewed for the schema check.", expires=str(expires), **more)
print(json.dumps({"format": "fleetrune-accepted", "version": "1.0", "accepted": [
    entry(11, "plugin", "acme-premium", soon), entry(9, "core", "wordpress", "2026-01-01"),
    entry(1, "plugin", "not-installed", soon, labels=["acme"]),
    dict(entry(0, "composer", "vlucas/phpdotenv", soon, accept_exploited=True), advisory_id="GHSA-0000-0000-0001")]}))' >"$work/accepted/scan.json"
cp examples/accepted.json "$work/accepted/example.json"

# scan NAME EXPECTED-CODES ARGS...
scan() {
	local name=$1 want=$2 code=0
	shift 2
	"$work/fleetrune" scan "$@" --format=json >"$work/docs/$name.json" 2>"$work/err" || code=$?
	case ",$want," in
	*",$code,"*) ;;
	*)
		echo "schema-check: scan $name: exit $code, expected $want" >&2
		cat "$work/err" >&2
		exit 1
		;;
	esac
}

for dir in testdata/sites/*/; do
	site=$(basename "$dir")
	[[ "$site" != expected ]] || continue
	flags=()
	case "$site" in
	ambiguous) flags=(--core-dir=.) ;;
	subdir) flags=(--core-dir=wp --content-dir=content) ;;
	not-wordpress)
		echo "skip  scan of $site: not WordPress, so there is no JSON output (exit 3)"
		continue
		;;
	esac
	scan "$site" 0,1 "$dir" ${flags[@]+"${flags[@]}"}
	scan "$site-advisories" 0,1 "$dir" ${flags[@]+"${flags[@]}"} --advisories="$ds" --max-advisory-age=3650d
	scan "$site-accepted" 0,1 "$dir" ${flags[@]+"${flags[@]}"} --advisories="$ds" --max-advisory-age=3650d --accepted="$work/accepted/scan.json"
	scan "$site-composer" 0,1 "$dir" ${flags[@]+"${flags[@]}"} --include-composer --label="Schema check: $site"
	scan "$site-packages" 0,1 "$dir" ${flags[@]+"${flags[@]}"} --include-composer --advisories="$packages" --max-advisory-age=3650d
	scan "$site-exploited" 0,1 "$dir" ${flags[@]+"${flags[@]}"} --include-composer --advisories="$ds" --advisories="$packages" \
		--exploited="$list" --accepted="$work/accepted/scan.json" --max-advisory-age=3650d
done

# Keep a real 1.1 inventory for the controls. Avoid the advisory for
# the must-use plugin whose version is unknown.
sed 's/cache-control/unused-plugin/g' "$ds" >"$work/known.json"
scan accepted-11 0,1 testdata/sites/standard --advisories="$work/known.json" --accepted="$work/accepted/scan.json"

scan theme 0 --component testdata/components/acme-theme --advisories="$ds" --advisories="$packages" --max-advisory-age=3650d
scan plugin 0 --component testdata/components/forms --slug=acme-forms
scan reviewed 0 testdata/sites/bedrock --include-composer --advisories="$ds" --advisories="$packages" --max-advisory-age=3650d --composer-unversioned=acme/private-toolkit
review_until=$("$PYTHON" -c 'import json, sys; print(json.load(sys.stdin)["accepted"][0]["expires"])' <"$work/accepted/scan.json")
scan combined 0 testdata/sites/bedrock --include-composer --advisories="$ds" --advisories="$packages" --max-advisory-age=3650d \
	--advisories=testdata/advisories/sample-local.json \
	--composer-unversioned=acme/private-toolkit@"$review_until" --client=north --plugin-coverage --wp-cli=testdata/wp-cli.json
scan component-coverage 1 --component testdata/components/forms --plugin-coverage --advisories="$ds" --max-advisory-age=3650d
scan activation 0 testdata/sites/standard --wp-cli=testdata/wp-cli.json
scan several 1 testdata/sites/standard --advisories="$ds" --advisories=testdata/advisories/sample-local.json --max-advisory-age=3650d
scan coverage 1 testdata/sites/standard --plugin-coverage --advisories="$ds" --max-advisory-age=3650d
scan grouped 1 testdata/sites/standard --plugin-coverage --releases=testdata/advisories/sample-releases.json --client=North_2 --wp-cli=testdata/wp-cli.json --advisories="$ds" --max-advisory-age=3650d
"$work/fleetrune" rematch "$work/docs/grouped.json" --advisories="$ds" --format=json >"$work/docs/grouped-rematch.json" || [[ $? == 1 ]]
scan releases 0,1 testdata/sites/standard --releases=testdata/advisories/sample-releases.json --include-composer
sed 's/"branches":{/"branches":{"6.7":"6.7.13",/' testdata/advisories/sample-releases.json >"$work/branches.json"
scan branches 0,1 testdata/sites/standard --releases="$work/branches.json" --include-composer
cp -R testdata/sites/standard "$work/multiple"
mv "$work/multiple/wp-content/plugins/agency-tools/agency-tools.php" "$work/multiple/wp-content/plugins/agency-tools/start.php"
scan multiple 0,1 "$work/multiple" --releases=testdata/advisories/sample-releases.json
scan releases-packages 0,1 testdata/sites/bedrock --releases=testdata/advisories/sample-releases.json --include-composer

# Format 1.2: the highest fix of woocommerce in this dataset is vulnerable itself,
# so the scan names a later version in update_advice. The list of exploited ones
# makes it 1.1 first.
advice=testdata/advisories/sample-update-advice.json
sums=testdata/checksums/checksums-6.7.1-en_US.json
scan client 0 testdata/sites/bedrock --client=North_2
scan optional 0 testdata/sites/standard --include-composer=if-present
scan checksums 0 testdata/sites/standard --core-checksums="$sums"
"$work/fleetrune" rematch "$work/docs/checksums.json" --advisories="$ds" --format=json >"$work/docs/rematched.json" || [[ $? == 1 ]]
# A rematch keeps the release comparison of the collection.
scan releases-advisories 0,1 testdata/sites/standard --releases=testdata/advisories/sample-releases.json --advisories="$ds" --max-advisory-age=3650d
"$work/fleetrune" rematch "$work/docs/releases-advisories.json" --advisories="$ds" --max-advisory-age=3650d --format=json >"$work/docs/releases-rematched.json" || [[ $? == 1 ]]
printf '%s\n' '{"checksums":{"wp-includes/version.php":"d41d8cd98f00b204e9800998ecf8427e"}}' >"$work/checksums-6.7.1.json"
scan release-mismatch 5 testdata/sites/standard --core-checksums="$work/checksums-6.7.1.json" --fail-on=checksums
mkdir -p "$work/large/wp-includes" "$work/large/wp-content/plugins" "$work/large/wp-content/themes"
cp testdata/sites/standard/wp-includes/version.php "$work/large/wp-includes/"
"$PYTHON" -c 'import sys; open(sys.argv[1], "wb").truncate(17 << 20)' "$work/large/index.php"
printf '%s\n' '{"checksums":{"index.php":"d41d8cd98f00b204e9800998ecf8427e"}}' >"$work/checksums-6.7.1.json"
scan too-large 1 "$work/large" --core-checksums="$work/checksums-6.7.1.json"
# Leave one byte of the site budget. The next file needs two. Even the
# last file, which would fit, must be left unread.
"$PYTHON" -c '
import json, pathlib, sys
root = pathlib.Path(sys.argv[1]) / "wp-admin"
root.mkdir()
paths = {}
for i, size in enumerate([16 << 20] * 7 + [(16 << 20) - 1, 2, 1]):
    name = str(i) + ".php"
    with (root / name).open("wb") as f:
        f.truncate(size)
    paths["wp-admin/" + name] = "d41d8cd98f00b204e9800998ecf8427e"
print(json.dumps({"checksums": paths}))' "$work/large" >"$work/checksums-6.7.1.json"
scan byte-limit 1 "$work/large" --core-checksums="$work/checksums-6.7.1.json"
scan core-differences 5 testdata/sites/standard --core-checksums=testdata/checksums/release --fail-on=checksums
scan no-checksums 1 testdata/sites/bedrock --core-checksums=testdata/checksums/release
scan wrong-release 1 testdata/sites/bedrock --core-checksums="$sums"
cp "$sums" "$work/checksums-6.7.1-de_DE.json"
scan wrong-locale 1 testdata/sites/standard --core-checksums="$work/checksums-6.7.1-de_DE.json" --fail-on=checksums
scan both-checks 0,1 testdata/sites/standard --advisories="$advice" --core-checksums="$sums"
scan advised 0,1 testdata/sites/standard --advisories="$advice" --exploited="$list" --max-advisory-age=3650d
grep -q '"schema_version": "1.2"' "$work/docs/advised.json" || {
	echo "schema-check: the scan of format 1.2 wrote another format" >&2
	exit 1
}

# Format 1.2 without the other options: --no-composer-dev leaves the
# development packages of composer.lock out, and says so.
scan nodev 0,1 testdata/sites/bedrock --include-composer --no-composer-dev
grep -q '"composer_development_left_out": true' "$work/docs/nodev.json" || {
	echo "schema-check: the scan with --no-composer-dev does not say so" >&2
	exit 1
}
# Both 1.2 options at once, on the core of bedrock (web/wp).
"$PYTHON" -c '
import hashlib, json, sys
md5 = hashlib.md5(open(sys.argv[1], "rb").read()).hexdigest()
print(json.dumps({"checksums": {"wp-includes/version.php": md5}}))' testdata/sites/bedrock/web/wp/wp-includes/version.php >"$work/checksums-6.6.2.json"
scan nodev-checksums 0,1 testdata/sites/bedrock --include-composer --no-composer-dev --core-checksums="$work/checksums-6.6.2.json"

code=0
"$work/fleetrune" scan-all --out="$work/all" --accepted="$work/accepted/scan.json" --advisories="$ds" --max-advisory-age=3650d \
	testdata/sites/standard testdata/sites/bedrock >/dev/null 2>"$work/err" || code=$?
if ((code > 1)); then
	echo "schema-check: scan-all: exit $code" >&2
	cat "$work/err" >&2
	exit 1
fi
for f in "$work"/all/*.json; do cp "$f" "$work/docs/scan-all-$(basename "$f")"; done
# What fleetrune-upload would send after leaving things out.
"$work/fleetrune-upload" "$work/docs/standard-accepted.json" --remove-label --remove-reasons --print-body >"$work/docs/upload-without-reasons.json"
grep -q '"reason": null' "$work/docs/upload-without-reasons.json" || {
	echo "schema-check: fleetrune-upload --remove-reasons left no reason out" >&2
	exit 1
}
"$work/fleetrune-upload" "$work/docs/bedrock-composer.json" --remove-label --remove-composer --print-body >"$work/docs/upload-without-composer.json"
# Format 1.2 goes as it is, with every option.
"$work/fleetrune-upload" "$work/docs/advised.json" --remove-label --remove-composer --remove-reasons --print-body >"$work/docs/upload-advised.json"
grep -q '"schema_version": "1.2"' "$work/docs/upload-advised.json" && grep -q '"update_advice": {' "$work/docs/upload-advised.json" || {
	echo "schema-check: fleetrune-upload did not send the report of format 1.2 as it is" >&2
	exit 1
}
# The core comparison and --no-composer-dev go as they are. Without the
# packages the report reads like a scan without --include-composer.
"$work/fleetrune-upload" "$work/docs/combined.json" --include-composer --print-body >"$work/docs/upload-combined.json"
for name in activation client coverage grouped several; do
	"$work/fleetrune-upload" "$work/docs/$name.json" --print-body >"$work/docs/upload-$name.json"
done
for name in core-differences wrong-release nodev branches; do
	"$work/fleetrune-upload" "$work/docs/$name.json" --include-composer --print-body >"$work/docs/upload-$name.json"
	cmp -s "$work/docs/$name.json" "$work/docs/upload-$name.json" || {
		echo "schema-check: fleetrune-upload changed $name without a removal" >&2
		exit 1
	}
done
"$work/fleetrune-upload" "$work/docs/nodev-checksums.json" --remove-label --remove-composer --print-body >"$work/docs/upload-nodev-checksums.json"
grep -q '"composer_development_left_out": false' "$work/docs/upload-nodev-checksums.json" && grep -q '"compared": 1,' "$work/docs/upload-nodev-checksums.json" || {
	echo "schema-check: fleetrune-upload --remove-composer of a 1.2 scan with --no-composer-dev" >&2
	exit 1
}
for f in testdata/inventories/*.json; do cp "$f" "$work/docs/testdata-$(basename "$f")"; done
cp "$ds" "$packages" "$advice" testdata/advisories/sample-local.json "$work/data/"
cp "$list" "$work/exploited/"
"$work/fleetrune-advisories" convert --source=wordfence \
	--in=testdata/advisories/wordfence-sample-feed.json --out="$work/data/converted.json" >/dev/null
"$PYTHON" -I -m zipfile -c "$work/all.zip" testdata/advisories/osv-sample/*.json
"$work/fleetrune-advisories" convert --source=osv-packagist --in="$work/all.zip" --out="$work/data/converted-packages.json" >/dev/null
"$work/fleetrune-advisories" convert --source=cisa-kev \
	--in=testdata/advisories/cisa-kev-sample.json --out="$work/exploited/converted.json" >/dev/null
"$work/fleetrune" fleet brief "$work/docs/grouped.json" >"$work/brief/grouped.json" 2>/dev/null
"$work/fleetrune" fleet brief testdata/inventories >"$work/brief/testdata.json" 2>/dev/null
"$work/fleetrune" fleet brief testdata/inventories --min-severity=low >"$work/brief/rated.json" 2>/dev/null
"$work/fleetrune" fleet brief "$work/all" >"$work/brief/scan-all.json" 2>/dev/null
"$PYTHON" -I -c '
import json, sys
b = json.load(open(sys.argv[1], encoding="utf-8"))
rows = lambda f: {s for r in f["installed"] if "accepted_until" not in r for s in r["sites"]}
print(json.dumps({"format": "fleetrune-answer", "version": "1.0", "brief_id": b["brief_id"],
    "totals": {k: b["totals"][k] for k in ("sites", "findings", "open", "accepted", "known_exploited")},
    "summary": "Look at each.", "batches": [{"title": f["id"], "action": "investigate", "findings": [f["id"]],
        "site_count": len(rows(f)), "text": "Look at it."} for f in b["findings"] if rows(f)],
    "coverage": [{"id": w["id"], "count": w["count"]} for w in b["coverage"]["warnings"]]}))' "$work/brief/testdata.json" >"$work/answer/testdata.json"
"$work/fleetrune" fleet check-answer "$work/brief/testdata.json" "$work/answer/testdata.json" >/dev/null
echo "skip  fleet views (summary, findings, components, find, diff): no published schema"

"$VENV/bin/python" -I - schemas/inventory-v1.json "$work/docs" schemas/advisories-v1.json "$work/data" \
	schemas/accepted-v1.json "$work/accepted" schemas/exploited-v1.json "$work/exploited" \
	schemas/brief-v1.1.json "$work/brief" schemas/answer-v1.json "$work/answer" <<'PY'
import copy, json, pathlib, sys
from importlib.metadata import version
from jsonschema import Draft202012Validator, FormatChecker

checker = FormatChecker()
if "date-time" not in checker.checkers:
    sys.exit("schema-check: the date-time format is not being checked")
print("validator: jsonschema", version("jsonschema"), "draft 2020-12, formats checked")
bad = docs = 0

def load(p):
    return json.loads(pathlib.Path(p).read_text(encoding="utf-8"))

def errors(v, doc):
    return sorted(v.iter_errors(doc), key=lambda e: list(map(str, e.absolute_path)))

def control(v, name, doc, change):
    global bad
    doc = copy.deepcopy(doc)
    change(doc)
    if errors(v, doc):
        print(f"ok    control: {name} is rejected")
    else:
        bad += 1
        print(f"FAIL  control: {name} was accepted")

validators = {}
for schema_path, directory in (sys.argv[1:3], sys.argv[3:5], sys.argv[5:7], sys.argv[7:9], sys.argv[9:11], sys.argv[11:13]):
    schema = load(schema_path)
    Draft202012Validator.check_schema(schema)
    v = validators[schema_path] = Draft202012Validator(schema, format_checker=checker)
    for p in sorted(pathlib.Path(directory).glob("*.json")):
        docs += 1
        errs = errors(v, load(p))
        print(f"{'FAIL ' if errs else 'ok   '} {pathlib.Path(schema_path).name}: {p.name}")
        for e in errs[:5]:
            print(f"      {e.json_path}: {e.message[:200]}")
        bad += bool(errs)

inv, adv, acc, kev = (validators[sys.argv[i]] for i in (1, 3, 5, 7))
for name in ("theme", "plugin", "reviewed"):
    result = load(pathlib.Path(sys.argv[2]) / (name + ".json"))
    if result["schema_version"] != "1.4" or result["status"] != "complete":
        sys.exit("schema-check: expected a complete 1.4 scan")
    control(inv, name + " in 1.3", result, lambda d: d.update(schema_version="1.3"))
    if name == "reviewed":
        control(inv, "false review", result, lambda d: d["composer_advisories"]["undetermined"][0].update(checked_by_hand=False))
        control(inv, "review of a release", result, lambda d: d["composer_advisories"]["undetermined"][0].update(installed_version="2.0"))
    else:
        if result["wordpress"]["slug_source"] != ("flag" if name == "plugin" else "header"):
            sys.exit("schema-check: unexpected slug source")
        control(inv, "invalid slug source", result, lambda d: d["wordpress"].update(slug_source="other"))
        control(inv, "missing slug source", result, lambda d: d["wordpress"].pop("slug_source"))
        control(inv, "component with core", result, lambda d: d["wordpress"].update(version="6.0"))
        control(inv, "component without a header", result, lambda d: d.update(plugins=None, themes=None))
combined = load(pathlib.Path(sys.argv[2]) / "combined.json")
control(inv, "slug source on a site", combined, lambda d: d["wordpress"].update(slug_source="folder"))
sent = load(pathlib.Path(sys.argv[2]) / "upload-combined.json")
cloud = Draft202012Validator(load("schemas/inventory-v1.2.json"), format_checker=checker)
cloud.validate(sent)
extra, = combined["additional_advisories"]
if (combined["schema_version"] != "1.4" or extra["source"] != "local" or "additional_advisories" in sent
        or sent["advisories"]["source"] != "combined" or sent["advisories"]["fetched_at"] != extra["fetched_at"]
        or sent["advisories"]["records"] != combined["advisories"]["records"] + extra["records"]
        or extra["attribution"] not in sent["advisories"]["attribution"]):
    sys.exit("schema-check: expected both WordPress datasets in the upload")
branch = combined["composer_advisories"]["undetermined"][0]
if not branch["checked_by_hand"] or not combined["plugin_coverage"] or not combined["wp_cli"] or combined["client"] != "north":
    sys.exit("schema-check: expected saved coverage, a list, a client ID and a branch checked by hand")
control(inv, "invalid review date", combined, lambda d: d["composer_advisories"]["undetermined"][0].update(until="2099-02-29"))
control(inv, "date without review", combined, lambda d: d["composer_advisories"]["undetermined"][0].pop("checked_by_hand"))
if branch.pop("until") != load(pathlib.Path(sys.argv[6]) / "scan.json")["accepted"][0]["expires"]:
    sys.exit("schema-check: expected the last day of the review")
branch.pop("checked_by_hand")
if (sent["schema_version"] != "1.2" or sent["status"] != "partial" or sent["checks"][4]["reason"] != "undetermined"
        or sent["composer_advisories"] != combined["composer_advisories"] or {"client", "wp_cli", "plugin_coverage"}.intersection(sent)):
    sys.exit("schema-check: unexpected change in upload of a branch checked by hand")
component = load(pathlib.Path(sys.argv[2]) / "component-coverage.json")
if component["wordpress"]["slug_source"] != "folder" or not component["wordpress"]["component"] or component["plugin_coverage"]["themes"] is not None:
    sys.exit("schema-check: expected plugin coverage for one component")
if component["checks"][1]["reason"] != "slug_guess":
    sys.exit("schema-check: expected a guessed slug")
control(inv, "complete guess", component, lambda d: d.update(status="complete"))
control(inv, "guess with explicit slug", component, lambda d: d["wordpress"].update(slug_source="flag"))
control(inv, "activation list on a component", component, lambda d: d.update(wp_cli=combined["wp_cli"]))
several = load(pathlib.Path(sys.argv[2]) / "several.json")
control(inv, "extra data in 1.3", several, lambda d: d.update(schema_version="1.3"))
control(inv, "missing primary dataset", several, lambda d: d.update(advisories=None))
control(inv, "empty list of extra data", several, lambda d: d.update(additional_advisories=[]))
control(inv, "invalid extra data", several, lambda d: d["additional_advisories"][0].update(records=-1))
control(inv, "WordPress report without additional data", several, lambda d: d.pop("additional_advisories"))
control(inv, "package group on a core report", several, lambda d: d["findings"][0]["also_reported"][0].update(composer_group="runtime"))
sent = load(pathlib.Path(sys.argv[2]) / "upload-several.json")
cloud.validate(sent)
if sent["schema_version"] != "1.2" or "additional_advisories" in sent or len(sent["findings"]) != len(several["findings"]):
    sys.exit("schema-check: bad upload of several datasets")

unchecked = load(pathlib.Path(sys.argv[2]) / "standard-advisories.json")
def detail(d):
    return d["advisories"]["undetermined"][0]["details"][0]
if unchecked["schema_version"] != "1.2" or detail(unchecked)["fixed_versions"] != ["2.4.1"]:
    sys.exit("schema-check: expected the cache-control advisory")
control(inv, "bad unchecked severity", unchecked, lambda d: detail(d).update(severity="urgent"))
control(inv, "bad affected range", unchecked, lambda d: detail(d)["affected"][0].update(to="secret"))
control(inv, "bad listed fix", unchecked, lambda d: detail(d).update(fixed_versions=["secret"]))
control(inv, "unchecked without id", unchecked, lambda d: detail(d).pop("advisory_id"))
doc = load(pathlib.Path(sys.argv[2]) / "bedrock-advisories.json")
if not doc["findings"]:
    sys.exit("schema-check: the control document has no findings")
control(inv, "inventory with an unknown field", doc, lambda d: d.update(extra=1))
control(inv, "inventory with a bad timestamp", doc, lambda d: d.update(collected_at="2026-13-45T99:00:00Z"))
control(inv, "finding without fixed_version_branch_dependent", doc,
        lambda d: d["findings"][0].pop("fixed_version_branch_dependent"))
client = load(pathlib.Path(sys.argv[2]) / "client.json")
if client["schema_version"] != "1.3" or client["client"] != "North_2":
    sys.exit("schema-check: expected a client in 1.3")
for value in (None, "", "../x", "x\n", "x" * 101):
    control(inv, f"invalid client {value!r}", client, lambda d: d.update(client=value))
control(inv, "client in 1.0", load(pathlib.Path(sys.argv[2]) / "bedrock.json"), lambda d: d.update(client="north"))
optional = load(pathlib.Path(sys.argv[2]) / "optional.json")
if optional["schema_version"] != "1.2" or optional["checks"][3]["reason"] != "optional_not_found":
    sys.exit("schema-check: expected a missing optional composer.lock")
control(inv, "optional lock before 1.2", doc, lambda d: d["checks"][3].update(reason="optional_not_found"))
control(inv, "optional lock on core", optional, lambda d: d["checks"][0].update(status="skipped", reason="optional_not_found"))
control(inv, "directory before 1.2", doc, lambda d: d["checks"][2].update(status="failed", reason="unreadable", reason_detail="web/app/themes"))
unreadable = copy.deepcopy(optional)
unreadable.update(status="partial", themes=None)
unreadable["checks"][2].update(status="failed", reason="unreadable", reason_detail="wp-content/themes")
if errors(inv, unreadable):
    sys.exit("schema-check: expected a valid unreadable themes directory")
control(inv, "directory on successful check", optional, lambda d: d["checks"][2].update(reason_detail="wp-content/themes"))
for directory in ("../themes", "web/app/themes", "wp-content/plugins", "themes", ""):
    control(inv, "wrong directory " + directory, unreadable,
            lambda d: d["checks"][2].update(status="failed", reason="unreadable", reason_detail=directory))
control(inv, "failed optional lock", optional, lambda d: d["checks"][3].update(status="failed"))
control(inv, "optional lock with packages", optional, lambda d: d.update(composer=[], missing_software=0))
control(inv, "unknown reason code", doc, lambda d: d["checks"][0].update(reason="made_up"))
ds = load(pathlib.Path(sys.argv[4]) / "sample-advisories.json")
control(adv, "dataset with an unknown severity", ds, lambda d: d["records"][0].update(severity="huge"))
control(adv, "dataset record without affected ranges", ds, lambda d: d["records"][0].update(affected=[]))

marked = load(pathlib.Path(sys.argv[2]) / "accepted-11.json")
activation = load(pathlib.Path(sys.argv[2]) / "activation.json")
if (activation["schema_version"] != "1.4" or
        not any(p["active"] is False for p in activation["plugins"]) or
        not any(t["active"] is True for t in activation["themes"])):
    sys.exit("schema-check: expected activation in 1.4")
plain = load(pathlib.Path(sys.argv[2]) / "standard.json")
for key in ("plugins", "themes"):
    for earlier in (plain, marked, unchecked):
        control(inv, key + " active in " + earlier["schema_version"], earlier,
                lambda d: d[key][0].update(active=True))
    control(inv, key + " string active", activation, lambda d: d[key][0].update(active="false"))
    control(inv, key + " missing active", activation, lambda d: d[key][0].pop("active"))
control(inv, "inactive must-use plugin", activation,
        lambda d: next(p for p in d["plugins"] if p["kind"] == "must_use").update(active=False))
if marked["schema_version"] != "1.1":
    sys.exit("schema-check: expected a 1.1 inventory without items to check by hand")
control(inv, "client in 1.2", unchecked, lambda d: d.update(client="north"))
coverage = load(pathlib.Path(sys.argv[2]) / "coverage.json")
if coverage["schema_version"] != "1.4" or not coverage["plugin_coverage"]["plugins"] or "not_listed" in coverage["plugin_coverage"]:
    sys.exit("schema-check: expected saved plugin coverage alone")
if activation["wp_cli"]["file"] != "wp-cli.json" or activation["wp_cli"]["unmatched"] != 0:
    sys.exit("schema-check: expected activation list details")
control(inv, "coverage in 1.3", coverage, lambda d: d.update(schema_version="1.3"))
control(inv, "list in 1.3", activation, lambda d: d.update(schema_version="1.3"))
control(inv, "coverage without data", coverage, lambda d: d.update(advisories=None))
control(inv, "repeated slug", coverage, lambda d: d["plugin_coverage"]["plugins"].append(d["plugin_coverage"]["plugins"][0]))
control(inv, "bad slug", coverage, lambda d: d["plugin_coverage"]["themes"].append("../x"))
control(inv, "no releases", coverage, lambda d: d["plugin_coverage"].update(not_listed=dict(plugins=[], themes=[])))
for key, value in (("file", "../list.json"), ("exported_at", "today"), ("unmatched", -1), ("warning", "unmatched"), ("stale", 1)):
    control(inv, "invalid list " + key, activation, lambda d: d["wp_cli"].update({key: value}))
control(inv, "free text warning", activation, lambda d: d["wp_cli"].update(unmatched=1, warning="extra"))
released = Draft202012Validator(load("schemas/inventory-v1.2.json"), format_checker=checker)
released13 = Draft202012Validator(load("schemas/inventory-v1.3.json"), format_checker=checker)
old = copy.deepcopy(activation)
old.pop("wp_cli")
old["schema_version"] = "1.3"
released13.validate(old)
inv.validate(old)
for path in pathlib.Path(sys.argv[2]).glob("*.json"):
    report = load(path)
    if report["schema_version"] != "1.4":
        released13.validate(report)
        if report["schema_version"] != "1.3":
            released.validate(report)
for name in ("activation", "client", "coverage", "grouped"):
    original = load(pathlib.Path(sys.argv[2]) / (name + ".json"))
    sent = load(pathlib.Path(sys.argv[2]) / ("upload-" + name + ".json"))
    original.pop("client", None)
    original.pop("wp_cli", None)
    original.pop("plugin_coverage", None)
    original["schema_version"] = "1.2"
    for entry in original["plugins"] + original["themes"]:
        entry["active"] = None
    if sent != original:
        sys.exit("schema-check: unexpected change in upload of " + name)
for name in ("grouped", "grouped-rematch"):
    report = load(pathlib.Path(sys.argv[2]) / (name + ".json"))
    if "not_listed" not in report["plugin_coverage"] or report["wp_cli"] != activation["wp_cli"]:
        sys.exit("schema-check: missing coverage or changed list in " + name)
    if report["schema_version"] != "1.4" or report["client"] != "North_2" or not any(p["active"] is False for p in report["plugins"]):
        sys.exit("schema-check: missing client or activation in " + name)
control(inv, "client in 1.1", marked, lambda d: d.update(client="north"))
control(inv, "details before 1.2", marked,
        lambda d: d["advisories"].update(undetermined=unchecked["advisories"]["undetermined"]))
index = {k: next((i for i, f in enumerate(marked["findings"]) if f[k]), None) for k in ("accepted", "expired_acceptance")}
if None in index.values():
    sys.exit("schema-check: the accepted control document lacks a mark: %s" % index)
first = index["accepted"]
control(inv, "1.0 inventory with accepted findings", marked, lambda d: d.update(schema_version="1.0"))
control(inv, "1.1 finding without accepted", marked, lambda d: d["findings"][0].pop("accepted"))
control(inv, "accepted finding without a reason", marked, lambda d: d["findings"][first]["accepted"].pop("reason"))
control(inv, "accepted finding with an empty reason", marked, lambda d: d["findings"][first]["accepted"].update(reason=""))
control(inv, "accepted finding without accept_exploited", marked, lambda d: d["findings"][first]["accepted"].pop("accept_exploited"))
control(inv, "1.1 finding without update_to", marked, lambda d: d["findings"][0].pop("update_to"))
control(inv, "1.1 finding without severity_source", marked, lambda d: d["findings"][0].pop("severity_source"))
control(inv, "1.1 inventory without missing_software", marked, lambda d: d.pop("missing_software"))
control(inv, "1.1 finding with update_advice", marked, lambda d: d["findings"][0].update(update_advice=None))

rematched = load(pathlib.Path(sys.argv[2]) / "rematched.json")
if rematched.get("rematched") is not True or not rematched.get("matched_at") or not rematched.get("matched_by"):
    sys.exit("schema-check: expected a rematched inventory")
control(inv, "old matcher in 1.2", rematched, lambda d: d.update(matched_by="0.2.0"))
if errors(inv, dict(rematched, scanner_version="0.1.0")):
    sys.exit("schema-check: a rematch may keep an older collector")
control(inv, "missing matcher version", rematched, lambda d: d.pop("matched_by"))
control(inv, "invalid matcher version", rematched, lambda d: d.update(matched_by="bad build"))
control(inv, "matcher without rematch", rematched, lambda d: (d.pop("matched_at"), d.pop("rematched")))
control(inv, "missing comparison time", rematched, lambda d: d.pop("matched_at"))
control(inv, "missing rematch mark", rematched, lambda d: d.pop("rematched"))
control(inv, "false rematch mark", rematched, lambda d: d.update(rematched=False))
control(inv, "invalid comparison time", rematched, lambda d: d.update(matched_at="today"))
control(inv, "rematch in 1.1", marked, lambda d: d.update(rematched=True, matched_at=d["collected_at"], matched_by=d["scanner_version"]))
control(inv, "stale collection in 1.0", doc, lambda d: d.update(collection_stale=True))

releases = load(pathlib.Path(sys.argv[2]) / "releases.json")
if releases["schema_version"] != "1.2" or releases["wordpress"]["release"]["state"] != "update_available":
    sys.exit("schema-check: expected a core update")
branches = load(pathlib.Path(sys.argv[2]) / "branches.json")
if branches["wordpress"]["release"].get("branch_latest") != "6.7.13":
    sys.exit("schema-check: expected the newest release on the installed branch")
extra = next(i for i, p in enumerate(releases["plugins"]) if p["entry_id"].endswith("-cli.php"))
if releases["plugins"][extra]["release"].get("reason") != "identity uncertain: extra plugin entry":
    sys.exit("schema-check: expected an extra plugin entry")
multiple = load(pathlib.Path(sys.argv[2]) / "multiple.json")
note = "main file unknown: several plugin entries in this folder"
if sum(p["release"].get("note") == note for p in multiple["plugins"]) != 2:
    sys.exit("schema-check: expected two entries without a main file")
control(inv, "unknown release note", multiple, lambda d: d["plugins"][extra]["release"].update(note="unknown"))
control(inv, "note on extra entry", releases, lambda d: d["plugins"][extra]["release"].update(note=note))
control(inv, "note on theme", releases, lambda d: d["themes"][0]["release"].update(note=note))
control(inv, "bad branch release", branches, lambda d: d["wordpress"]["release"].update(branch_latest="6.7-RC"))
control(inv, "branch on plugin", releases, lambda d: d["plugins"][extra]["release"].update(branch_latest="6.7.13"))
control(inv, "missing source reason", releases, lambda d: d["plugins"][extra]["release"].pop("reason"))
control(inv, "unknown source reason", releases, lambda d: d["plugins"][extra]["release"].update(reason="unknown"))
control(inv, "theme reason on plugin", releases, lambda d: d["plugins"][extra]["release"].update(reason="identity uncertain: child theme"))
control(inv, "early release date", releases, lambda d: d["release_data"].update(generated_at="0001-01-01T00:00:00Z"))
control(inv, "release date too far ahead", releases, lambda d: d["release_data"].update(age=-86401))
control(inv, "missing release data", releases, lambda d: d.pop("release_data"))
control(inv, "release path", releases, lambda d: d["release_data"].update(file="../secret"))
control(inv, "missing plugin counts", releases, lambda d: d["release_data"].pop("plugins"))
control(inv, "missing theme total", releases, lambda d: d["release_data"]["themes"].pop("results"))
control(inv, "empty plugin directory", releases, lambda d: d["release_data"]["plugins"].update(records=0))
control(inv, "theme directory too large", releases, lambda d: d["release_data"]["themes"].update(results=150001))
control(inv, "missing plugin release", releases, lambda d: d["plugins"][0].pop("release"))
control(inv, "custom source", releases, lambda d: d["plugins"][0].update(release=d["wordpress"]["release"]))
control(inv, "release state", releases, lambda d: d["wordpress"]["release"].update(state="wrong"))
control(inv, "release in 1.0", doc, lambda d: d["wordpress"].update(release=releases["wordpress"]["release"]))
control(inv, "release data in 1.1", marked, lambda d: d.update(release_data=releases["release_data"]))
collected = load(pathlib.Path(sys.argv[2]) / "releases-advisories.json")
again = load(pathlib.Path(sys.argv[2]) / "releases-rematched.json")
release_parts = lambda d: (d["release_data"], d["wordpress"]["release"], [p["release"] for p in d["plugins"]], [t["release"] for t in d["themes"]])
if again.get("rematched") is not True or release_parts(again) != release_parts(collected):
    sys.exit("schema-check: a rematch changed the release comparison")
control(inv, "release data from an old collector", again, lambda d: d.update(scanner_version="0.2.0"))
control(inv, "rematched release data in 1.2 by an old matcher", again, lambda d: d.update(matched_by="0.3.0"))
advised = load(pathlib.Path(sys.argv[2]) / "advised.json")
if advised["schema_version"] != "1.2" or not any(f["update_advice"] for f in advised["findings"]):
    sys.exit("schema-check: the control document of format 1.2 has no advice")
sums = load(pathlib.Path(sys.argv[2]) / "checksums.json")
if sums["schema_version"] != "1.2" or sums["core_checksums"]["compared"] != 1 or sums["checks"][-1]["id"] != "core_checksums":
    sys.exit("schema-check: expected a core comparison of one file")
large = load(pathlib.Path(sys.argv[2]) / "too-large.json")
mismatch = load(pathlib.Path(sys.argv[2]) / "release-mismatch.json")
if large["core_checksums"]["too_large_paths"] != ["index.php"] or mismatch["core_checksums"]["reason"] != "release_mismatch":
    sys.exit("schema-check: expected an oversized file and a release mismatch")
limited = load(pathlib.Path(sys.argv[2]) / "byte-limit.json")
core = limited["core_checksums"]
if core["compared"] != 8 or core["too_large"] or core["not_read_paths"] != ["wp-admin/8.php", "wp-admin/9.php"]:
    sys.exit("schema-check: expected two unread files at the site byte limit")
control(inv, "unread but fully examined", limited, lambda d: d["core_checksums"].update(all_examined=True))
control(inv, "excluded core path", sums, lambda d: d["core_checksums"].update(not_compared_paths=["index.php"]))
control(inv, "compared vendor file", sums, lambda d: d["core_checksums"].update(different_paths=["wp-admin/vendor/file.php"]))
control(inv, "checksum reason on core", doc, lambda d: d["checks"][0].update(status="failed", reason="locale_mismatch"))
control(inv, "ok without a result", sums, lambda d: d.update(core_checksums=None))
control(inv, "skipped with a result", sums, lambda d: d["checks"][-1].update(status="skipped", reason="version_mismatch"))
control(inv, "unknown comparison outcome", sums, lambda d: d["core_checksums"].update(reason="unknown"))
control(inv, "release mismatch without version.php", sums, lambda d: d["core_checksums"].update(reason="release_mismatch"))
if not sums["core_checksums"]["all_examined"] or large["core_checksums"]["all_examined"]:
    sys.exit("schema-check: expected only the first list to be fully examined")
for name in ("wrong-locale", "wrong-release", "no-checksums", "release-mismatch"):
    partial = load(pathlib.Path(sys.argv[2]) / (name + ".json"))
    if partial["status"] != "partial" or partial["checks"][-1]["status"] != "partial":
        sys.exit("schema-check: expected partial for " + name)
    control(inv, name + " skipped", partial, lambda d: d["checks"][-1].update(status="skipped"))
control(inv, "old path results", sums, lambda d: d["core_checksums"].update(path_results=[]))
control(inv, "invalid path set", sums, lambda d: d["core_checksums"].update(path_set="bad"))
control(inv, "unexpected content path", sums, lambda d: d["core_checksums"].update(not_compared_paths=["wp-content/a.php"]))
control(inv, "unsafe unread path", sums, lambda d: d["core_checksums"].update(not_read_paths=["../x"]))
control(inv, "oversized but fully examined", large, lambda d: d["core_checksums"].update(all_examined=True))
control(inv, "secret in excluded paths", sums, lambda d: d["core_checksums"].update(not_compared_paths=["wp-config.php"]))
control(inv, "unsafe oversized path", sums, lambda d: d["core_checksums"].update(too_large_paths=["../x"]))
for field in ("not_compared", "too_large", "not_compared_paths", "too_large_paths", "not_read", "not_read_paths", "all_examined", "path_set", "reason"):
    control(inv, "missing " + field, sums, lambda d: d["core_checksums"].pop(field))
control(inv, "missing comparison field", sums, lambda d: d.pop("core_checksums"))
control(inv, "missing sixth check", sums, lambda d: d["checks"].pop())
control(inv, "comparison in 1.1", sums, lambda d: d.update(schema_version="1.1"))
control(inv, "comparison in 1.0", doc, lambda d: d.update(core_checksums=None))
control(inv, "sixth check in 1.0", doc, lambda d: d["checks"].append(sums["checks"][-1]))
control(inv, "too many comparisons", sums, lambda d: d["core_checksums"].update(compared=10001))
control(inv, "too many paths", sums, lambda d: d["core_checksums"].update(missing_paths=["index.php"] * 10001))
control(inv, "non-core path", sums, lambda d: d["core_checksums"].update(different_paths=["wp-config.php"]))
control(inv, "old scanner in 1.2", advised, lambda d: d.update(scanner_version="0.3.0"))
control(inv, "1.2 finding without update_advice", advised, lambda d: d["findings"][0].pop("update_advice"))
control(inv, "1.2 inventory that says 1.1", advised, lambda d: d.update(schema_version="1.1"))
control(inv, "update_advice with an unknown state", advised, lambda d: d["findings"][0]["update_advice"].update(state="safe"))
control(inv, "update_advice with another field", advised, lambda d: d["findings"][0]["update_advice"].update(note="x"))
control(inv, "update_advice without instead_of", advised, lambda d: d["findings"][0]["update_advice"].pop("instead_of"))
control(inv, "update_advice with an empty version", advised, lambda d: d["findings"][0]["update_advice"].update(version=""))
if advised["findings"][0]["update_advice"]["instead_of"] is None:
    sys.exit("schema-check: the control document of format 1.2 has no instead_of")
control(inv, "update_advice none_known with instead_of", advised, lambda d: d["findings"][0]["update_advice"].update(state="none_known"))
nodev = load(pathlib.Path(sys.argv[2]) / "nodev.json")
if nodev["core_checksums"] is not None or nodev["checks"][-1] != {"id": "core_checksums", "status": "skipped", "reason": "not_enabled", "skipped": []}:
    sys.exit("schema-check: expected a skipped comparison in the scan with --no-composer-dev")
if advised["composer_development_left_out"] or sums["composer_development_left_out"]:
    sys.exit("schema-check: expected composer_development_left_out false without --no-composer-dev")
together = load(pathlib.Path(sys.argv[2]) / "nodev-checksums.json")
if not together["composer_development_left_out"] or (together["core_checksums"] or {}).get("compared") != 1 or together["checks"][-1]["status"] != "ok":
    sys.exit("schema-check: expected --no-composer-dev and a core comparison of one file together")
control(inv, "1.2 inventory without composer_development_left_out", nodev, lambda d: d.pop("composer_development_left_out"))
control(inv, "composer_development_left_out as a string", nodev, lambda d: d.update(composer_development_left_out="yes"))
control(inv, "1.1 inventory with composer_development_left_out", marked, lambda d: d.update(composer_development_left_out=False))
control(inv, "--no-composer-dev without the sixth check", nodev, lambda d: d["checks"].pop())
control(inv, "both options without core_checksums", together, lambda d: d.pop("core_checksums"))
entries = load(pathlib.Path(sys.argv[6]) / "scan.json")
control(acc, "accepted entry without a reason", entries, lambda d: d["accepted"][0].pop("reason"))
control(acc, "accepted entry without an expiry date", entries, lambda d: d["accepted"][0].pop("expires"))
control(acc, "accepted entry with a date that does not exist", entries, lambda d: d["accepted"][0].update(expires="2026-02-30"))
control(acc, "accepted entry with a wildcard", entries, lambda d: d["accepted"][0].update(slug="*"))
control(acc, "accepted entry with a severity", entries, lambda d: d["accepted"][0].update(severity="medium"))
control(acc, "accepted entry with an empty label list", entries, lambda d: d["accepted"][0].update(labels=[]))
control(acc, "accepted entry that accepts exploitation with a word", entries, lambda d: d["accepted"][0].update(accept_exploited="yes"))

both = load(pathlib.Path(sys.argv[2]) / "bedrock-exploited.json")
marked = next((i for i, f in enumerate(both["findings"]) if f["known_exploited"]), None)
if marked is None or not both["composer_advisories"]:
    sys.exit("schema-check: the control document has no known exploited finding or no Composer dataset")
control(inv, "1.0 inventory with a Composer dataset", both, lambda d: d.update(schema_version="1.0"))
control(inv, "known exploited finding without a CVE number", both, lambda d: d["findings"][marked]["known_exploited"].pop("cve"))
control(inv, "known exploited finding with a due date", both, lambda d: d["findings"][marked]["known_exploited"].update(due_date="2026-12-31"))
packages = load(pathlib.Path(sys.argv[4]) / "sample-composer-advisories.json")
control(adv, "1.1 dataset that does not say what it covers", packages, lambda d: d.pop("covers"))
control(adv, "1.0 dataset that says what it covers", ds, lambda d: d.update(covers="composer"))
kl = load(pathlib.Path(sys.argv[8]) / "sample-exploited.json")
control(kev, "exploited list with a bad CVE number", kl, lambda d: d["entries"][0].update(cve="CVE-1"))
control(kev, "exploited list without a release date", kl, lambda d: d.pop("released_at"))

br, an = validators[sys.argv[9]], validators[sys.argv[11]]
made = load(pathlib.Path(sys.argv[10]) / "testdata.json")
control(br, "brief with a label", made, lambda d: d["sites"][0].update(label="acme"))
control(br, "brief with another site ID", made, lambda d: d["sites"][0].update(id="acme"))
old = Draft202012Validator(load("schemas/brief-v1.json"), format_checker=checker)
if made["version"] != "1.1" or made["totals"].get("notices") != 1 or errors(br, made):
    sys.exit("schema-check: expected a brief with one notice")
control(br, "1.0 brief with notices", made, lambda d: d.update(version="1.0"))
control(br, "zero notices", made, lambda d: d["totals"].update(notices=0))
made = load(pathlib.Path(sys.argv[10]) / "rated.json")
if made["version"] != "1.0" or errors(old, made):
    sys.exit("schema-check: expected a brief that the released schema accepts")
split = copy.deepcopy(made)
row = split["findings"][0]["installed"][0]
row["spellings"] = [dict(version=v, sites=row["sites"]) for v in ("1.0", "v1.0")]
split["version"] = "1.1"
if errors(br, split):
    sys.exit("schema-check: 1.1 brief with spellings rejected")
control(br, "1.0 brief with spellings", split, lambda d: d.update(version="1.0"))
control(old, "spellings under the released schema", split, lambda d: d.update(version="1.0"))
control(old, "1.1 brief without spellings", made, lambda d: d.update(version="1.1"))
later = copy.deepcopy(made)
later["findings"][-1]["installed"].append(row)
later["version"] = "1.1"
if errors(br, later):
    sys.exit("schema-check: 1.1 brief with spellings in a later row rejected")
control(br, "1.0 brief with spellings in a later row", later, lambda d: d.update(version="1.0"))
control(br, "brief with an empty spelling list", split, lambda d: d["findings"][0]["installed"][0].update(spellings=[]))
control(br, "brief with a site name in a spelling", split, lambda d: d["findings"][0]["installed"][0].update(
    spellings=[dict(version="1.0", sites=["site-01"]), dict(version="v1.0", sites=["example"])]))
said = load(pathlib.Path(sys.argv[12]) / "testdata.json")
control(an, "answer with an unknown action", said, lambda d: d["batches"][0].update(action="ignore"))
control(an, "answer without coverage", said, lambda d: d.pop("coverage"))

print(f"schema-check: {docs} documents checked, {bad} failure(s)")
sys.exit(1 if bad else 0)
PY
