#!/usr/bin/env python3
"""Cross-check groundtruth.py's header parser against real PHP.

Runs headers_check.php (WordPress's get_file_data regex copied into a
script that only reads files) with the local `php` binary over every
header candidate file of the given site trees, and compares the result
with groundtruth.get_file_data(). No downloaded file is executed: php runs
headers_check.php, which reads the candidates with file_get_contents.

Usage: headers_crosscheck.py SITE... (prints mismatches; exit 1 if any)
"""

import glob
import json
import os
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True  # keep the repository free of __pycache__
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import groundtruth  # noqa: E402

HEADERS = ["Plugin Name", "Theme Name", "Version", "Requires at least", "Requires PHP", "Template", "Update URI"]


def candidates(site):
    out = []
    for content in (os.path.join(site, "wp-content"), os.path.join(site, "web", "app")):
        for pat in ("plugins/*.php", "plugins/*/*.php", "mu-plugins/*.php", "mu-plugins/*/*.php",
                    "themes/*/style.css", "themes/*/*/style.css"):
            out += [p for p in glob.glob(os.path.join(content, pat)) if os.path.isfile(p)]
    return sorted(set(out))


def crosscheck(sites):
    php = shutil.which(os.environ.get("PHP", "php"))
    if not php:
        return None, ["php not installed; cross-check skipped"]
    files = []
    for s in sites:
        files += candidates(s)
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "headers_check.php")
    p = subprocess.run([php, "-n", script], input="\n".join(files).encode(), stdout=subprocess.PIPE, check=True)
    php_out = json.loads(p.stdout)
    bad = []
    for f in files:
        py = groundtruth.get_file_data(f, {h: h for h in HEADERS})
        for h in HEADERS:
            a = py[h].decode("utf-8", "replace")
            b = php_out[f][h]
            if a != b:
                bad.append("%s [%s]: python=%r php=%r" % (f, h, a, b))
    return len(files), bad


def main():
    n, bad = crosscheck(sys.argv[1:])
    for b in bad:
        print(b)
    print("header cross-check: %s files, %d mismatches" % (n, len(bad) if n is not None else 0))
    sys.exit(1 if (n and bad) else 0)


if __name__ == "__main__":
    main()
