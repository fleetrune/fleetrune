#!/usr/bin/env python3
"""Behaviour checks of `fleetrune scan` on a real site tree.

For one site: exit code and status; wall-clock scan time (best and worst
of several runs); text and markdown output free of control characters and
with aligned tables; `fleetrune validate` accepts the JSON; two JSON runs
byte-identical apart from collected_at; the tree unchanged (content hash,
mode, size, mtime, ctime of every entry, compared before and after all
scans).

Usage: behaviour.py --fleetrune BIN SITE [scan flags...]
"""

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata

RUNS = 5


def snapshot(root):
    """Per-entry metadata and content hash (symlinks not followed). atime is
    kept apart: reading a file may legitimately update it."""
    snap, atimes = {}, {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in sorted(dirnames + filenames) + ([""] if dirpath == root else []):
            p = os.path.join(dirpath, name) if name else dirpath
            st = os.lstat(p)
            rec = (stat.S_IFMT(st.st_mode), stat.S_IMODE(st.st_mode), st.st_size, st.st_mtime_ns,
                   st.st_ctime_ns, st.st_ino, st.st_nlink, st.st_uid, st.st_gid)
            if stat.S_ISREG(st.st_mode):
                h = hashlib.sha256()
                with open(p, "rb") as f:
                    for b in iter(lambda: f.read(1 << 20), b""):
                        h.update(b)
                rec += (h.hexdigest(),)
            elif stat.S_ISLNK(st.st_mode):
                rec += (os.readlink(p),)
            snap[os.path.relpath(p, root)] = rec
            atimes[os.path.relpath(p, root)] = st.st_atime_ns
    return snap, atimes


def run(cmd):
    t0 = time.perf_counter()
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return p.returncode, p.stdout, p.stderr, time.perf_counter() - t0


CTRL = re.compile(rb"[\x00-\x08\x0b-\x1f\x7f]")


def width(s):
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 0 if unicodedata.combining(c) else 1 for c in s)


def text_alignment(text):
    """Table blocks: a header line "  WORD  WORD ..." in capitals followed by
    rows up to the next blank line. Every row must have its cells start at
    the header's column positions (display width, so wide characters count
    as two)."""
    problems = []
    lines = text.split("\n")
    hdr_rx = re.compile(r"^  [A-Z][A-Z]*(?:  +[A-Z][A-Z ]*[A-Z])+$")
    i = 0
    while i < len(lines):
        if not hdr_rx.match(lines[i]):
            i += 1
            continue
        hdr = lines[i]
        starts = [m.start() for m in re.finditer(r"(?<=  )[A-Z]", hdr)]
        j = i + 1
        while j < len(lines) and lines[j].startswith("  ") and lines[j].strip():
            row = lines[j]
            # Map display columns to characters.
            col, cells = 0, {}
            for ch in row:
                cells[col] = ch
                col += width(ch)
            for c in starts[1:]:
                before = cells.get(c - 1, " ")
                if before != " ":
                    problems.append("misaligned row %r under header %r (column %d)" % (row, hdr.strip(), c))
                    break
            j += 1
        i = j
    return problems


def markdown_tables(md):
    problems = []
    rows = []
    for line in md.split("\n") + [""]:
        if line.startswith("|"):
            rows.append(line)
            continue
        if rows:
            n = [len(re.findall(r"(?<!\\)\|", r)) for r in rows]
            if len(set(n)) != 1:
                problems.append("markdown table with differing column counts: %r" % rows[:3])
            rows = []
    return problems


def check(fleetrune, site, args):
    res = {"site": os.path.basename(site), "problems": []}
    before, at_before = snapshot(site)
    times, outs, codes = [], [], []
    for _ in range(RUNS):
        code, out, err, dt = run([fleetrune, "scan", site, "--format=json"] + args)
        times.append(dt)
        outs.append(out)
        codes.append(code)
    res["exit_code"] = codes[0]
    res["time_best_s"] = round(min(times), 4)
    res["time_worst_s"] = round(max(times), 4)
    if len(set(codes)) != 1:
        res["problems"].append("exit codes differ between runs: %r" % codes)
    if max(times) >= 5:
        res["problems"].append("scan took %.2fs (target far under 5s)" % max(times))
    try:
        docs = [json.loads(o) for o in outs]
    except ValueError as e:
        res["problems"].append("JSON did not parse: %s" % e)
        return res
    res["status"] = docs[0]["status"]
    norm = [re.sub(rb'"collected_at": *"[^"]*"', b'"collected_at":""', o) for o in outs]
    if len(set(norm)) != 1:
        res["problems"].append("JSON output differs between runs beyond collected_at")
    with tempfile.NamedTemporaryFile("wb", suffix=".json", delete=False) as f:
        f.write(outs[0])
        jpath = f.name
    code, out, err, _ = run([fleetrune, "validate", jpath])
    os.unlink(jpath)
    res["validate"] = (code, (out + err).decode().strip())
    if code != 0:
        res["problems"].append("validate rejected the scan JSON: %s" % res["validate"][1])
    for fmt in ("text", "markdown"):
        code, out, err, _ = run([fleetrune, "scan", site, "--format=" + fmt] + args)
        if code != codes[0]:
            res["problems"].append("%s run exit %d differs from json run %d" % (fmt, code, codes[0]))
        if CTRL.search(out):
            res["problems"].append("%s output contains control characters: %r" % (fmt, CTRL.findall(out)[:5]))
        try:
            txt = out.decode("utf-8")
        except UnicodeDecodeError:
            res["problems"].append("%s output is not UTF-8" % fmt)
            continue
        if CTRL.search(err):
            res["problems"].append("%s stderr contains control characters" % fmt)
        res["problems"] += text_alignment(txt) if fmt == "text" else markdown_tables(txt)
        long_lines = [l for l in txt.split("\n") if width(l) > 120 and not re.match(r"^\s*https://\S+$", l)]
        if fmt == "text" and long_lines:
            res["problems"].append("text output has %d lines wider than 120 columns, e.g. %r" % (len(long_lines), long_lines[0][:140]))
        res[fmt + "_bytes"] = len(out)
    after, at_after = snapshot(site)
    changed = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
    if changed:
        res["problems"].append("tree changed: %r" % changed[:10])
    res["entries_hashed"] = len(before)
    res["atime_changed"] = sum(1 for k in at_before if at_before[k] != at_after.get(k))
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fleetrune", required=True)
    ap.add_argument("site")
    a, rest = ap.parse_known_args()
    print(json.dumps(check(a.fleetrune, a.site, rest), indent=2))


if __name__ == "__main__":
    main()
