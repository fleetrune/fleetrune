#!/usr/bin/env python3
"""Run the whole FleetRune real-world test.

  python3 tests/realworld/run.py --work /path/to/scratch/dir

Steps: build both binaries into WORK/bin; download the archives pinned in
manifest.json into WORK/dl (sha256-checked; cached between runs); extract
each into its own folder and assemble the site trees under WORK/sites;
cross-check groundtruth.py's header parser against real PHP; compare scan
results with the ground truth; behaviour checks; vulnerability matching
with the hand-made feed; version comparison against PHP. Prints a summary
and writes WORK/report.json.

Nothing downloaded is executed. Downloaded files are only read (by the
scanner, groundtruth.py and headers_check.php, which reads them as text).

Options:
  --resolve     re-resolve "latest" downloads to today's versions and rewrite
                manifest.json first (the test is then no longer the pinned one)
  --php PATH    PHP binary for the cross-checks (default: php on PATH). The
                trailing-dot canonicalisation of version_compare changed
                between PHP 8.4.14 and 8.4.28; FleetRune follows the newer one.

Exit code 0 when every result matches the expectations recorded in
EXPECTED below (including known, reported defects), 1 otherwise.
"""

import argparse
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.dont_write_bytecode = True  # keep the repository free of __pycache__
sys.path.insert(0, HERE)

import behaviour  # noqa: E402
import build  # noqa: E402
import compare  # noqa: E402
import fetch  # noqa: E402
import headers_crosscheck  # noqa: E402
import versions  # noqa: E402
import vulns  # noqa: E402
from sites import SITES  # noqa: E402

MANIFEST = os.path.join(HERE, "manifest.json")

# Results this test expects on the pinned manifest. Anything else fails.
EXPECTED = {
    # FleetRune deliberately skips names outside [A-Za-z0-9._-] and symlinks
    # (docs/security/data-collection.md "Entry rules"); WordPress loads them.
    "missing": {
        "d-messy": {
            "std plugin akismet copy/akismet.php",
            "std plugin contact-form-7 (1)/wp-contact-form-7.php",
            "std plugin query-monitor/query-monitor.php",
            "std plugin sääpalvelu/sääpalvelu.php",
        },
    },
    "status": {"d-messy": "partial"},
    # The core advisory patched on two branches (5.8.3 and 4.7.22): sites on
    # WordPress 5.8 must be told 5.8.3, the lowest patched version above the
    # installed one (fixed_versions in the dataset).
    "core_fixed_in": {"b-legacy58": "5.8.3", "d-messy": "5.8.3", "b-legacy47": "4.7.22"},
}


def scan_args(name, site):
    args, gk, lock = [], {}, None
    if site["layout"] == "bedrock":
        args.append("--include-composer")
        lock = "composer.lock"
    if site["layout"] == "custom":
        args += ["--core-dir=" + site["core_dir"], "--content-dir=" + site["content_dir"]]
        gk = {"core_dir": site["core_dir"], "content_dir": site["content_dir"]}
    return args, gk, lock


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", required=True)
    ap.add_argument("--resolve", action="store_true")
    ap.add_argument("--php")
    a = ap.parse_args()
    work = os.path.abspath(a.work)
    if work == REPO or work.startswith(REPO + os.sep):
        sys.exit("--work must be outside the repository")
    if a.php:
        os.environ["PHP"] = a.php
    os.makedirs(work, exist_ok=True)
    t0 = time.time()
    failures, report = [], {"sites": {}}

    print("* building binaries", file=sys.stderr)
    binp = os.path.join(work, "bin")
    os.makedirs(binp, exist_ok=True)
    fr, fra = os.path.join(binp, "fleetrune"), os.path.join(binp, "fleetrune-advisories")
    subprocess.run(["go", "build", "-o", fr, "./cmd/fleetrune"], cwd=REPO, check=True)
    subprocess.run(["go", "build", "-o", fra, "./cmd/fleetrune-advisories"], cwd=REPO, check=True)

    if a.resolve:
        print("* resolving latest versions", file=sys.stderr)
        fetch.resolve(SITES, MANIFEST)
    print("* downloading (cached in WORK/dl)", file=sys.stderr)
    man = fetch.fetch(MANIFEST, work)
    print("* building site trees", file=sys.stderr)
    report["build_notes"] = build.build(man, work)
    sites_dir = os.path.join(work, "sites")
    paths = {n: os.path.join(sites_dir, n) for n in SITES}

    print("* header cross-check against PHP", file=sys.stderr)
    n, bad = headers_crosscheck.crosscheck(list(paths.values()))
    report["header_crosscheck"] = {"files": n, "mismatches": bad}
    if n and bad:
        failures.append("groundtruth header parser differs from PHP on %d values" % len(bad))

    print("* inventory comparison and behaviour", file=sys.stderr)
    for name, site in SITES.items():
        args, gk, lock = scan_args(name, site)
        lock_path = os.path.join(paths[name], lock) if lock else None
        c = compare.compare(fr, paths[name], args, lock_path, gk)
        b = behaviour.check(fr, paths[name], args)
        report["sites"][name] = {"compare": c, "behaviour": b}
        print(compare.render(c))
        print("   time best %.3fs worst %.3fs; validate %s; %d entries hashed before/after" %
              (b["time_best_s"], b["time_worst_s"], b["validate"][0], b["entries_hashed"]))
        for p in b["problems"]:
            print("   BEHAVIOUR %s" % p)
            failures.append("%s: %s" % (name, p))
        want_missing = EXPECTED["missing"].get(name, set())
        if set(c["missing"]) != want_missing:
            failures.append("%s: missing %r, expected %r" % (name, c["missing"], sorted(want_missing)))
        if c["extra"] or c["mismatch"]:
            failures.append("%s: %d extra, %d field mismatches" % (name, len(c["extra"]), len(c["mismatch"])))
        if c["status"] != EXPECTED["status"].get(name, "complete"):
            failures.append("%s: status %s" % (name, c["status"]))
        if site["layout"] == "custom":
            code, _, _ = compare.run_scan(fr, paths[name], [])
            report["sites"][name]["exit_without_overrides"] = code
            if code != 3:
                failures.append("%s: scan without --core-dir/--content-dir exited %d, expected 3" % (name, code))

    print("* vulnerability matching", file=sys.stderr)
    vdir = os.path.join(work, "vulns")
    os.makedirs(vdir, exist_ok=True)
    with open(os.path.join(HERE, "wordfence-realworld-feed.json")) as f:
        feed = json.load(f)
    full = vulns.convert(fra, feed, vdir, "advisories-full")
    subset = {k: v for k, v in feed.items() if (v["cvss"] or {}).get("rating") in ("Medium", "Low")}
    sub = vulns.convert(fra, subset, vdir, "advisories-medium-low")
    report["vulns"] = []
    for name, site in SITES.items():
        args, gk, _ = scan_args(name, site)
        for dsname, ds in (("full", full), ("medium-low", sub)):
            r = vulns.check_site(fr, paths[name], ds, args, gk)
            r["dataset"] = dsname
            report["vulns"].append(r)
            print("== %s [%s]: %d findings; fail-on %s" % (name, dsname, len(r["findings"]), r["fail_on"]))
            for f in r["findings"]:
                print("   finding %s" % f)
            for k in ("wrong_match", "missed", "undetermined_unexpected", "undetermined_missing", "problems"):
                for x in r[k]:
                    print("   %s %s" % (k.upper(), x))
                    failures.append("%s [%s] %s: %s" % (name, dsname, k, x))
            for x in r["fixed_below_installed"]:
                print("   FIXED-IN NOT ABOVE INSTALLED %s" % x)
                failures.append("%s [%s] fixed-in not above the installed version: %s" % (name, dsname, x))
            want_fix = EXPECTED["core_fixed_in"].get(name)
            if dsname == "full" and want_fix:
                got_fix = sorted(x for x in r["core_fixed_in"].get("CVE-2022-21661", []))
                print("   core CVE-2022-21661 fixed in %s (expected %s)" % (", ".join(got_fix) or "-", want_fix))
                if got_fix != [want_fix]:
                    failures.append("%s: core CVE-2022-21661 fixed in %r, expected %s" % (name, got_fix, want_fix))

    print("* version comparison against PHP", file=sys.stderr)
    v = versions.run(work, REPO, 200)
    report["versions"] = v
    print("== versions: %d distinct strings, %d pairs (%d supplementary), %d compared, %d mismatches, refused: %r" %
          (v["distinct_strings"], v["pairs"], v["supplementary_pairs"], v["compared"], len(v["mismatches"]), v["refused"]))
    phpv = subprocess.run([os.environ.get("PHP", "php"), "-r", "echo PHP_VERSION;"], stdout=subprocess.PIPE).stdout.decode()
    old_php = tuple(int(x) for x in phpv.split(".")[:3]) < (8, 4, 28)
    for m in v["mismatches"]:
        if old_php and (m[0].endswith(".") or m[1].endswith(".")):
            # PHP before 8.4.28 does not drop a trailing "." (FleetRune follows the newer php-src).
            print("   PHP %s-dependent: version_compare(%r, %r): PHP %s, FleetRune %s" % ((phpv,) + tuple(m)))
            continue
        print("   MISMATCH version_compare(%r, %r): PHP %s, FleetRune %s" % tuple(m))
        failures.append("version mismatch %r" % (m,))

    report["failures"] = failures
    report["seconds"] = round(time.time() - t0, 1)
    with open(os.path.join(work, "report.json"), "w") as f:
        json.dump(report, f, indent=2, default=list)
    print("\n%s in %.0fs; report: %s" % ("FAILED (%d)" % len(failures) if failures else "OK", report["seconds"],
                                         os.path.join(work, "report.json")))
    for x in failures:
        print("  - " + x)
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
