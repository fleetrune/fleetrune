#!/usr/bin/env python3
"""Version comparison spot-check on real version strings.

Collects every distinct version string from the downloaded plugins and
themes: Version / Requires PHP / Requires at least headers of every
header candidate file, readme.txt "Stable tag" values, and changelog
headings ("= 1.2.3 =", "#### 1.2.3", "= 1.2.3 - 2020-01-01 =") in
readme.txt / changelog.txt / CHANGELOG.md. Samples pairs (fixed seed),
asks real PHP version_compare() (vercmp.php) for the expected result and
runs versioncompare_test.go against FleetRune's CompareVersions and
ValidVersion.

Usage: versions.py --work DIR --repo REPO [--pairs 200]
"""

import argparse
import glob
import json
import os
import random
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True  # keep the repository free of __pycache__
sys.path.insert(0, HERE)
import groundtruth  # noqa: E402
import vulns  # noqa: E402

HEADING = re.compile(r"^\s*(?:=+|#{1,6}|\*\*)\s*(?:version\s+|v(?=\d))?(\d[^\s=*#()]*)(?:\s.*)?$", re.I)


def collect(work):
    header, changelog, stable = set(), set(), set()
    ext = os.path.join(work, "extract")
    for top in glob.glob(os.path.join(ext, "*", "*")):
        if not os.path.isdir(top):
            continue
        files = glob.glob(os.path.join(top, "*.php")) + glob.glob(os.path.join(top, "style.css"))
        files += glob.glob(os.path.join(top, "wp-content", "themes", "*", "style.css"))
        files += glob.glob(os.path.join(top, "wp-content", "plugins", "*.php"))
        files += glob.glob(os.path.join(top, "wp-content", "plugins", "*", "*.php"))
        for f in files:
            h = groundtruth.get_file_data(f, {"v": "Version", "p": "Requires PHP", "w": "Requires at least"})
            for v in h.values():
                if v:
                    header.add(v.decode("utf-8", "replace"))
        for name in ("readme.txt", "README.txt", "changelog.txt", "CHANGELOG.md", "changelog.md"):
            p = os.path.join(top, name)
            if not os.path.isfile(p):
                continue
            with open(p, "rb") as fh:
                text = fh.read().decode("utf-8", "replace")
            m = re.search(r"^\s*Stable tag:\s*(\S+)", text, re.M | re.I)
            if m:
                stable.add(m.group(1))
            in_log = name != "readme.txt" and name != "README.txt"
            for line in text.splitlines():
                if re.match(r"^\s*==\s*Changelog\s*==", line, re.I):
                    in_log = True
                    continue
                if in_log:
                    m = HEADING.match(line)
                    if m and re.search(r"\d\.\d|\d{2,}", m.group(1)):
                        changelog.add(m.group(1).rstrip(".:,"))
    return {"header": sorted(header), "stable_tag": sorted(stable), "changelog": sorted(changelog)}


def make_pairs(strings, n, seed=20261215):
    rnd = random.Random(seed)
    tricky = [s for s in strings if re.search(r"[^0-9.]", s)]
    pairs = set()
    while len(pairs) < n:
        pairs.add(tuple(rnd.sample(strings, 2)))
    k = 0
    while k < n // 2 and len(tricky) >= 2:  # extra pairs with letters, -, _, +
        a = rnd.choice(tricky)
        b = rnd.choice(strings if rnd.random() < 0.5 else tricky)
        if a != b and (a, b) not in pairs:
            pairs.add((a, b))
            k += 1
    # Near-misses: each tricky string against its numeric prefix.
    for s in tricky:
        m = re.match(r"^[0-9.]*[0-9]", s)
        if m and m.group(0) != s:
            pairs.add((s, m.group(0)))
    return sorted(pairs)


# Supplementary (not from the downloads): forms PHP's version_compare treats
# specially (dev < alpha = a < beta = b < RC = rc < # < pl = p), separators
# it canonicalises (- _ + and letter/digit boundaries), and Composer-style
# strings. Every pair among them is checked against PHP as well.
SUPPLEMENTARY = [
    "1.0", "1.0.0", "1.0-dev", "1.0alpha", "1.0a", "1.0-beta", "1.0b1", "1.0RC1", "1.0rc1",
    "1.0-rc.1", "1.0#1", "1.0pl1", "1.0p1", "1.0.0.0", "1.0+build.5", "1.0_1", "1.0-1",
    "1.0.1", "1.0~1", "v1.0", "1.0-patch", "1.0.0-alpha.1", "1.0..1", "1.0.", "01.0", "1.00",
    "4.9.8-RC1", "5.0-beta3", "6.9-alpha-60000", "3.6.4-p2",
]


def run(work, repo, n):
    work = os.path.abspath(work)
    corpus = collect(work)
    strings = sorted(set(corpus["header"]) | set(corpus["stable_tag"]) | set(corpus["changelog"]))
    pairs = make_pairs(strings, n)
    supp = [(a, b) for a in SUPPLEMENTARY for b in SUPPLEMENTARY if a != b]
    pairs = sorted(set(pairs) | set(supp))
    php = vulns.php_compare([list(p) for p in pairs])
    data = {"pairs": [[a, b, r] for (a, b), r in zip(pairs, php)], "strings": strings}
    vin = os.path.join(work, "versions-corpus.json")
    vout = os.path.join(work, "versions-result.json")
    with open(vin, "w") as f:
        json.dump(data, f, indent=1)
    if os.path.exists(vout):
        os.remove(vout)
    env = dict(os.environ, FLEETRUNE_REALWORLD_VERSIONS=vin, FLEETRUNE_REALWORLD_VERSIONS_OUT=vout)
    p = subprocess.run(["go", "test", "-count=1", "-run", "TestRealWorldVersionCompare", "-v", "./tests/realworld/"],
                       cwd=repo, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if not os.path.exists(vout):
        raise RuntimeError("go test wrote no result:\n" + p.stdout.decode("utf-8", "replace"))
    with open(vout) as f:
        res = json.load(f)
    res["go_test_exit"] = p.returncode
    res["counts"] = {k: len(v) for k, v in corpus.items()}
    res["distinct_strings"] = len(strings)
    res["pairs"] = len(pairs)
    res["supplementary_pairs"] = len(supp)
    res["refused_header_values"] = [s for s in res["refused"] if s in corpus["header"]]
    res["refused_stable_tags"] = [s for s in res["refused"] if s in corpus["stable_tag"]]
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--pairs", type=int, default=200)
    a = ap.parse_args()
    print(json.dumps(run(a.work, a.repo, a.pairs), indent=2))


if __name__ == "__main__":
    main()
