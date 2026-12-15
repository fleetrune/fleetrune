#!/usr/bin/env python3
"""Compare `fleetrune scan --format=json` with groundtruth.py for one site.

Usage:
  compare.py --fleetrune BIN SITE [--include-composer] [--lock-truth FILE]
             [--scan-arg=...]... [--json]

Reports components found by both, missing from the scanner (false
negatives), extra in the scanner (false positives), field mismatches
(version, requires_php, requires_wordpress, parent, origin_hint, core
version, composer name/version/group), recall and precision.

What counts as an eligible component (the denominator of recall):
  * every plugin WordPress's get_plugins() lists,
  * every must-use plugin get_mu_plugins() lists (WordPress lists a
    mu-plugins/*.php file even when it has no Plugin Name header),
  * every must-use plugin in a mu-plugins subfolder that Bedrock's
    autoloader loads (mu-plugins/<dir>/<file>.php with a Plugin Name),
  * every theme folder search_theme_directories() finds that has a
    style.css, including broken ones (missing parent, ...): WordPress
    shows those under "Broken Themes", and their files are on disk.
FleetRune lists those subfolder plugins too (`fleetrune scan --explain`,
2); loaders that go deeper than one subfolder are out of scope.
"""

import argparse
import json
import os
import subprocess
import sys
import urllib.parse

sys.dont_write_bytecode = True  # keep the repository free of __pycache__
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import groundtruth  # noqa: E402

WPORG_HOSTS = {"wordpress.org", "w.org", "www.wordpress.org"}


def origin_hint(update_uri):
    if not update_uri:
        return "unknown"
    u = update_uri if "://" in update_uri else "http://" + update_uri
    host = (urllib.parse.urlsplit(u).hostname or "").lower()
    return "unknown" if host in WPORG_HOSTS else "custom_update_source"


def run_scan(fleetrune, site, args):
    p = subprocess.run([fleetrune, "scan", site, "--format=json"] + args,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        doc = json.loads(p.stdout)
    except ValueError:
        doc = None
    return p.returncode, doc, p.stderr.decode("utf-8", "replace")


def compare(fleetrune, site, scan_args=(), lock_truth=None, gt_kwargs=None):
    gt = groundtruth.groundtruth(site, **(gt_kwargs or {}))
    code, doc, err = run_scan(fleetrune, site, list(scan_args))
    res = {"site": os.path.basename(site), "exit_code": code, "stderr": err.strip(),
           "status": doc and doc.get("status"), "checks": doc and doc.get("checks"),
           "both": [], "missing": [], "extra": [], "mismatch": [], "unknown_versions": [],
           "notes": []}
    if doc is None:
        res["notes"].append("scanner produced no JSON")
        return res

    # Core.
    sv = (doc.get("wordpress") or {}).get("version")
    if sv == gt["core_version"]:
        res["both"].append("core")
    else:
        res["mismatch"].append({"component": "core", "field": "version",
                                "scanner": sv, "truth": gt["core_version"]})
    if doc["wordpress"]["layout"] != gt["layout"]:
        res["mismatch"].append({"component": "core", "field": "layout",
                                "scanner": doc["wordpress"]["layout"], "truth": gt["layout"]})

    # Plugins and must-use plugins.
    truth = {}
    for r in (gt["plugins"] or []) + gt["mu_plugins"] + gt["mu_loader_plugins"]:
        truth[(r["kind"], r["entry_id"])] = r
    got = {(p["kind"], p["entry_id"]): p for p in (doc.get("plugins") or [])}
    for k in sorted(set(truth) | set(got)):
        name = "%s plugin %s" % ("mu" if k[0] == "must_use" else "std", k[1])
        if k not in got:
            res["missing"].append(name)
            continue
        if k not in truth:
            res["extra"].append(name)
            continue
        res["both"].append(name)
        t, g = truth[k], got[k]
        if g["slug"] != t["slug"]:
            res["mismatch"].append({"component": name, "field": "slug", "scanner": g["slug"], "truth": t["slug"]})
        for f in ("version", "requires_php", "requires_wordpress"):
            if g[f] != t[f]:
                res["mismatch"].append({"component": name, "field": f, "scanner": g[f], "truth": t[f]})
                if f == "version" and g[f] is None:
                    res["unknown_versions"].append({"component": name, "raw": t[f]})
        oh = origin_hint(t["update_uri"])
        if g["origin_hint"] != oh:
            res["mismatch"].append({"component": name, "field": "origin_hint", "scanner": g["origin_hint"],
                                    "truth": oh, "update_uri": t["update_uri"]})

    # Themes.
    lay, core, content = groundtruth.layout_dirs(site, **(gt_kwargs or {}))
    tt = {t["slug"]: t for t in (gt["themes"] or []) if "theme_no_stylesheet" not in t["errors"]}
    broken = {t["slug"]: t["errors"] for t in (gt["themes"] or []) if t["errors"]}
    if broken:
        res["notes"].append("themes WordPress reports as broken: %s" % json.dumps(broken, sort_keys=True))
    gth = {t["slug"]: t for t in (doc.get("themes") or [])}
    for k in sorted(set(tt) | set(gth)):
        name = "theme " + k
        if k not in gth:
            res["missing"].append(name)
            continue
        if k not in tt:
            res["extra"].append(name)
            continue
        res["both"].append(name)
        t, g = tt[k], gth[k]
        for f in ("version", "requires_php", "requires_wordpress", "parent"):
            if g[f] != t[f]:
                res["mismatch"].append({"component": name, "field": f, "scanner": g[f], "truth": t[f]})
                if f == "version" and g[f] is None:
                    res["unknown_versions"].append({"component": name, "raw": t[f]})

    # Composer.
    if lock_truth:
        with open(lock_truth) as f:
            lock = json.load(f)
        want = {(p["name"], "runtime"): p["version"] for p in lock.get("packages", [])}
        want.update({(p["name"], "development"): p["version"] for p in lock.get("packages-dev", [])})
        have = {(c["name"], c["group"]): c["version"] for c in (doc.get("composer") or [])}
        for k in sorted(set(want) | set(have)):
            name = "composer %s (%s)" % k
            if k not in have:
                res["missing"].append(name)
            elif k not in want:
                res["extra"].append(name)
            else:
                res["both"].append(name)
                if have[k] != want[k]:
                    res["mismatch"].append({"component": name, "field": "version", "scanner": have[k], "truth": want[k]})

    reported = len(res["both"]) + len(res["extra"])
    eligible = len(res["both"]) + len(res["missing"])
    res["recall"] = len(res["both"]) / eligible if eligible else None
    res["precision"] = len(res["both"]) / reported if reported else None
    res["counts"] = {"both": len(res["both"]), "missing": len(res["missing"]), "extra": len(res["extra"]),
                     "mismatch": len(res["mismatch"]), "eligible": eligible, "reported": reported,
                     "mu_loader": len(gt["mu_loader_plugins"])}
    return res


def render(res):
    c = res["counts"] if "counts" in res else {}
    lines = ["== %s: exit %s, status %s" % (res["site"], res["exit_code"], res["status"])]
    if res.get("recall") is not None:
        lines.append("   found by both %d, missing %d, extra %d, field mismatches %d" %
                     (c["both"], c["missing"], c["extra"], c["mismatch"]))
        lines.append("   recall %.4f  precision %.4f  (%d of the eligible are must-use plugins in subfolders)" %
                     (res["recall"], res["precision"], c["mu_loader"]))
    for k in ("missing", "extra"):
        for x in res[k]:
            lines.append("   %-8s %s" % (k.upper(), x))
    for m in res["mismatch"]:
        lines.append("   MISMATCH %s %s: scanner=%r truth=%r" % (m["component"], m["field"], m["scanner"], m["truth"]))
    for n in res["notes"]:
        lines.append("   NOTE     %s" % n)
    if res["stderr"]:
        lines.append("   stderr: %s" % res["stderr"].replace("\n", " | ")[:400])
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fleetrune", required=True)
    ap.add_argument("site")
    ap.add_argument("--include-composer", action="store_true")
    ap.add_argument("--lock-truth")
    ap.add_argument("--core-dir")
    ap.add_argument("--content-dir")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    args, gk = [], {}
    if a.include_composer:
        args.append("--include-composer")
    if a.core_dir:
        args.append("--core-dir=" + a.core_dir)
        gk["core_dir"] = a.core_dir
    if a.content_dir:
        args.append("--content-dir=" + a.content_dir)
        gk["content_dir"] = a.content_dir
    res = compare(a.fleetrune, a.site, args, a.lock_truth, gk)
    print(json.dumps(res, indent=2) if a.json else render(res))


if __name__ == "__main__":
    main()
