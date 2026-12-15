"""Resolve, download and extract the real WordPress software used by the test.

Only https downloads from wordpress.org, downloads.wordpress.org and
github.com (whose archive links redirect to codeload.github.com) are
allowed. Archives are extracted with zipfile after checking every member
path; symlinks are refused. Nothing that is downloaded is executed.
"""

import hashlib
import json
import os
import re
import shutil
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request
import zipfile

ALLOWED_HOSTS = {
    "wordpress.org",
    "downloads.wordpress.org",
    "github.com",
    "codeload.github.com",
}
UA = "fleetrune-realworld-test/1"


def _check_url(url):
    u = urllib.parse.urlsplit(url)
    if u.scheme != "https" or u.hostname not in ALLOWED_HOSTS:
        raise RuntimeError("refusing URL outside the allowlist: %s" % url)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _head(url):
    """HEAD without following redirects. Returns (status, headers)."""
    _check_url(url)
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": UA})
    try:
        with opener.open(req, timeout=60) as r:
            return r.status, r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.headers


def key_of(d):
    kind, slug, version = d[0], d[1], d[2]
    return "%s:%s:%s" % (kind, slug, version)


def resolve_one(d):
    """Return a manifest entry {kind, slug, version, url} or None (404)."""
    kind, slug, version = d[0], d[1], d[2]
    if kind == "core":
        if version == "latest":
            st, h = _head("https://wordpress.org/latest.zip")
            m = re.search(r"wordpress-([0-9][0-9A-Za-z.\-]*)\.zip", h.get("Content-Disposition", ""))
            if st != 200 or not m:
                raise RuntimeError("cannot resolve latest WordPress")
            version = m.group(1)
        url = "https://wordpress.org/wordpress-%s.zip" % version
    elif kind in ("plugin", "theme"):
        if version == "latest":
            st, h = _head("https://downloads.wordpress.org/%s/%s.latest-stable.zip" % (kind, slug))
            if st == 404:
                return None
            loc = h.get("Location", "")
            m = re.fullmatch(r"https://downloads\.wordpress\.org/%s/%s\.(.+)\.zip" % (kind, re.escape(slug)), loc)
            if st in (301, 302) and m:
                version = m.group(1)
            else:
                raise RuntimeError("cannot resolve %s %s (HTTP %s, %r)" % (kind, slug, st, loc))
        url = "https://downloads.wordpress.org/%s/%s.%s.zip" % (kind, slug, version)
    elif kind == "github":
        url = "https://github.com/%s/archive/refs/tags/%s.zip" % (slug, version)
    else:
        raise ValueError(kind)
    st, _ = _head(url)
    if st == 404:
        return None
    return {"kind": kind, "slug": slug, "version": version, "url": url}


def all_downloads(sites):
    out = []
    for site in sites.values():
        for k in ("core", "skeleton", "autoloader"):
            if k in site:
                out.append(site[k])
        for k in ("plugins", "themes", "mu_dirs"):
            out.extend(site.get(k, []))
    seen, uniq = set(), []
    for d in out:
        if key_of(d) not in seen:
            seen.add(key_of(d))
            uniq.append(d)
    return uniq


def resolve(sites, manifest_path):
    """Write manifest.json with every download pinned to a concrete version."""
    entries, skipped = {}, []
    for d in all_downloads(sites):
        e = resolve_one(d)
        if e is None:
            skipped.append(key_of(d))
            print("  404, skipped: %s" % key_of(d), file=sys.stderr)
            continue
        entries[key_of(d)] = e
        print("  %-55s -> %s" % (key_of(d), e["url"]), file=sys.stderr)
    old = {}
    if os.path.exists(manifest_path):
        with open(manifest_path) as f:
            old = json.load(f).get("downloads", {})
    for k, e in entries.items():  # keep known hashes for unchanged URLs
        if k in old and old[k].get("url") == e["url"] and "sha256" in old[k]:
            e["sha256"] = old[k]["sha256"]
    with open(manifest_path, "w") as f:
        json.dump({"downloads": entries, "skipped_404": skipped}, f, indent=2, sort_keys=True)
        f.write("\n")


def _download(url, dest):
    _check_url(url)
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    tmp = dest + ".part"
    with urllib.request.urlopen(req, timeout=300) as r:
        _check_url(r.geturl())  # after redirects
        with open(tmp, "wb") as f:
            shutil.copyfileobj(r, f, 1 << 20)
    os.replace(tmp, dest)


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def fetch(manifest_path, work, update_hashes=True):
    """Download every manifest entry into WORK/dl and verify sha256."""
    with open(manifest_path) as f:
        man = json.load(f)
    dl = os.path.join(work, "dl")
    os.makedirs(dl, exist_ok=True)
    changed = False
    for key, e in sorted(man["downloads"].items()):
        name = re.sub(r"[^A-Za-z0-9._-]", "_", key) + ".zip"
        dest = os.path.join(dl, name)
        if not os.path.exists(dest):
            print("  downloading %s" % e["url"], file=sys.stderr)
            _download(e["url"], dest)
        digest = sha256_file(dest)
        if "sha256" in e:
            if e["sha256"] != digest:
                raise RuntimeError("sha256 mismatch for %s: manifest %s, file %s" % (key, e["sha256"], digest))
        elif update_hashes:
            e["sha256"] = digest
            changed = True
        e["_file"] = dest
    if changed:
        clean = {k: {kk: vv for kk, vv in v.items() if not kk.startswith("_")} for k, v in man["downloads"].items()}
        with open(manifest_path, "w") as f:
            json.dump({"downloads": clean, "skipped_404": man.get("skipped_404", [])}, f, indent=2, sort_keys=True)
            f.write("\n")
    return man


def safe_extract(zpath, dest):
    """Extract zpath into the new directory dest. Refuses absolute paths,
    '..', symlinks and special files."""
    if os.path.exists(dest):
        shutil.rmtree(dest)
    os.makedirs(dest)
    root = os.path.realpath(dest)
    with zipfile.ZipFile(zpath) as z:
        for info in z.infolist():
            name = info.filename
            if name.startswith("/") or "\\" in name or any(p == ".." for p in name.split("/")):
                raise RuntimeError("unsafe member %r in %s" % (name, zpath))
            mode = (info.external_attr >> 16) & 0o170000
            if mode and mode not in (stat.S_IFREG, stat.S_IFDIR):
                raise RuntimeError("non-regular member %r in %s" % (name, zpath))
            target = os.path.realpath(os.path.join(dest, name))
            if not (target == root or target.startswith(root + os.sep)):
                raise RuntimeError("member escapes: %r" % name)
            if name.endswith("/"):
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with z.open(info) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)
            os.chmod(target, 0o644)
    return dest
