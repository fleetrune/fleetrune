#!/usr/bin/env python3
"""Vulnerability matching on the real site trees with a hand-made feed.

1. Converts wordfence-realworld-feed.json with `fleetrune-advisories convert`
   (and a second, medium/low-only subset for --fail-on levels).
2. For each site, computes the expected findings independently: ground
   truth inventory (groundtruth.py) x feed records, version ranges decided
   by real PHP version_compare() (vercmp.php), slug and type equality.
3. Compares with `fleetrune scan --advisories --format=json`: wrong matches,
   misses, undetermined components, and a "fixed in" sanity check (the
   fixed version should be above the installed version).
4. Runs --fail-on at every level and checks the exit code.

Usage: vulns.py --fleetrune BIN --advisories-bin BIN --work DIR SITE...
"""

import argparse
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True  # keep the repository free of __pycache__
sys.path.insert(0, HERE)
import groundtruth  # noqa: E402

LEVELS = ["low", "medium", "high", "critical"]
RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4, "unknown": 0}


def php_compare(pairs):
    if not pairs:
        return []
    p = subprocess.run([os.environ.get("PHP", "php"), "-n", os.path.join(HERE, "vercmp.php")], input=json.dumps(pairs).encode(),
                       stdout=subprocess.PIPE, check=True)
    return json.loads(p.stdout)


def convert(adv_bin, feed_obj, work, name):
    feed = os.path.join(work, name + "-feed.json")
    out = os.path.join(work, name + ".json")
    with open(feed, "w") as f:
        json.dump(feed_obj, f)
    if os.path.exists(out):
        os.remove(out)
    subprocess.run([adv_bin, "convert", "--source=wordfence", "--in=" + feed, "--out=" + out],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return out


def components(gt):
    out = [("core", "wordpress", None, gt["core_version"])]
    for p in (gt["plugins"] or []) + gt["mu_plugins"] + gt["mu_loader_plugins"]:
        out.append(("plugin", p["slug"], p["entry_id"], p["version"]))
    for t in gt["themes"] or []:
        if "theme_no_stylesheet" not in t["errors"]:
            out.append(("theme", t["slug"], None, t["version"]))
    return out


def advisory_slugs(c):
    """Slugs a component is known by. WordPress bundles Hello Dolly as the
    single file plugins/hello.php; the feeds call it hello-dolly."""
    if c[0] == "plugin" and c[2] == "hello.php":
        return (c[1], "hello-dolly")
    return (c[1],)


def expected(gt, dataset):
    """Expected findings and undetermined components, decided with PHP."""
    recs = dataset["advisories"] if "advisories" in dataset else dataset["records"]
    comps = components(gt)
    checks, pairs = [], []
    for c in comps:
        for r in recs:
            if r["type"] != c[0] or r["slug"] not in advisory_slugs(c) or c[3] is None:
                continue
            for rg in r["affected"]:
                i = len(pairs)
                pairs.append([c[3], rg["from"] or "0"])
                pairs.append([c[3], rg["to"] or "0"])
                checks.append((c, r, rg, i))
    res = php_compare(pairs)
    found = set()
    for c, r, rg, i in checks:
        lo, hi = res[i], res[i + 1]
        ok_lo = (not rg["from"]) or (lo > 0 or (lo == 0 and rg["from_inclusive"]))
        ok_hi = (not rg["to"]) or (hi < 0 or (hi == 0 and rg["to_inclusive"]))
        if ok_lo and ok_hi:
            found.add((c[0], c[1], c[2], r["id"]))
    undet = set()
    for c in comps:
        if c[3] is None and (c[0] == "core" or any(r["type"] == c[0] and r["slug"] in advisory_slugs(c) for r in recs)):
            undet.add((c[0], c[1], c[2]))
    return found, undet


def scan(fleetrune, site, args):
    p = subprocess.run([fleetrune, "scan", site, "--format=json"] + args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return p.returncode, (json.loads(p.stdout) if p.stdout.strip() else None), p.stderr.decode()


def check_site(fleetrune, site, ds_path, extra_args, gt_kwargs=None):
    with open(ds_path) as f:
        ds = json.load(f)
    gt = groundtruth.groundtruth(site, **(gt_kwargs or {}))
    want, want_undet = expected(gt, ds)
    code, doc, err = scan(fleetrune, site, ["--advisories=" + ds_path] + extra_args)
    got = {(x["component_type"], x["slug"], x["entry_id"], x["advisory_id"]) for x in doc["findings"]}
    got_undet = {(x["component_type"], x["slug"], x["entry_id"]) for x in doc["advisories"]["undetermined"]}
    res = {"site": os.path.basename(site), "exit_code": code, "status": doc["status"],
           "findings": sorted("%s %s %s %s" % (x["severity"], x["slug"], x["installed_version"], x["advisory_id"][-2:])
                              for x in doc["findings"]),
           "wrong_match": sorted(map(str, got - want)), "missed": sorted(map(str, want - got)),
           "undetermined_unexpected": sorted(map(str, got_undet - want_undet)),
           "undetermined_missing": sorted(map(str, want_undet - got_undet)),
           "fixed_below_installed": [], "problems": [],
           "core_fixed_in": {}}
    for x in doc["findings"]:
        if x["component_type"] == "core" and x["cve"]:
            res["core_fixed_in"].setdefault(x["cve"], []).append(x["fixed_version"])
    pairs = [[x["fixed_version"], x["installed_version"]] for x in doc["findings"] if x["fixed_version"]]
    cmp = php_compare(pairs)
    for (fv, iv), c in zip(pairs, cmp):
        if c <= 0:
            f = next(x for x in doc["findings"] if x["fixed_version"] == fv and x["installed_version"] == iv)
            res["fixed_below_installed"].append("%s %s installed %s, report says fixed in %s" % (f["component_type"], f["slug"], iv, fv))
    # --fail-on at every level.
    base = code
    for lvl in LEVELS:
        c2, d2, _ = scan(fleetrune, site, ["--advisories=" + ds_path, "--fail-on=" + lvl] + extra_args)
        hit = any(RANK[x["severity"]] >= RANK[lvl] for x in doc["findings"])
        exp = 5 if hit else base
        res.setdefault("fail_on", {})[lvl] = c2
        if c2 != exp:
            res["problems"].append("--fail-on=%s: exit %d, expected %d" % (lvl, c2, exp))
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fleetrune", required=True)
    ap.add_argument("--advisories-bin", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--composer", action="append", default=[], help="site that needs --include-composer")
    ap.add_argument("sites", nargs="+")
    a = ap.parse_args()
    with open(os.path.join(HERE, "wordfence-realworld-feed.json")) as f:
        feed = json.load(f)
    os.makedirs(a.work, exist_ok=True)
    full = convert(a.advisories_bin, feed, a.work, "advisories-full")
    subset = {k: v for k, v in feed.items() if (v["cvss"] or {}).get("rating") in ("Medium", "Low")}
    sub = convert(a.advisories_bin, subset, a.work, "advisories-medium-low")
    out = []
    for s in a.sites:
        extra = ["--include-composer"] if os.path.basename(s) in a.composer else []
        for name, ds in (("full", full), ("medium-low", sub)):
            r = check_site(a.fleetrune, s, ds, extra)
            r["dataset"] = name
            out.append(r)
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
