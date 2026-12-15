#!/usr/bin/env python3
"""Independent ground truth for a WordPress site tree.

Re-implements, from the WordPress source (not from FleetRune), what
WordPress itself would list:

  * wp-includes/version.php      the literal `$wp_version = '...';`
  * get_plugins()                (wp-admin/includes/plugin.php) plugins/*.php and
                                 plugins/*/*.php, names not starting with '.',
                                 suffix '.php' (case-sensitive), kept only when
                                 the "Plugin Name" header is non-empty
  * get_mu_plugins()             mu-plugins/*.php (no dot-file filter), kept even
                                 without a Plugin Name; index.php of <= 30 bytes
                                 dropped ("Silence is golden")
  * Bedrock's autoloader         (roots/bedrock-autoloader, Autoloader::checkCache())
                                 get_plugins() run over mu-plugins/, keeping the
                                 entries in subfolders (mu-plugins/<dir>/<file>.php
                                 with a Plugin Name; WordPress loads the top-level
                                 files itself)
  * get_file_data()              (wp-includes/functions.php) first 8 KiB, every
                                 "\\r" turned into "\\n", header regex
                                 /^(?:[ \\t]*<\\?(?:php)?)?[ \\t\\/*#@]*NAME:(.*)$/mi,
                                 a match whose capture is "" or "0" counts as absent
                                 (PHP truthiness), value cleaned by
                                 _cleanup_header_comment(): strip
                                 /\\s*(?:\\*\\/|\\?>).*/ then trim()
  * search_theme_directories()   (wp-includes/theme.php) themes/*/style.css, else
                                 themes/*/*/style.css, else the folder itself as a
                                 broken theme; '.'-dirs and 'CVS' skipped
  * WP_Theme::__construct        (wp-includes/class-wp-theme.php) error codes
                                 theme_no_stylesheet, theme_child_invalid,
                                 theme_no_index, theme_no_parent

Standard library only. Reads files; never executes anything from the site.
Usage: groundtruth.py SITE [--core-dir=P --content-dir=P | --layout=bedrock]
"""

import argparse
import json
import os
import re
import sys

KB8 = 8 * 1024
PHP_TRIM = b" \t\n\r\0\x0b"


def read_head(path, n=KB8):
    try:
        with open(path, "rb") as f:
            return f.read(n)
    except (IsADirectoryError, PermissionError, OSError):
        return b""  # file_get_contents() failing gives '' in WordPress


def cleanup_header_comment(v):
    v = re.sub(rb"\s*(?:\*/|\?>).*", b"", v)
    return v.strip(PHP_TRIM)


def get_file_data(path, headers):
    data = read_head(path).replace(b"\r", b"\n")
    out = {}
    for field, name in headers.items():
        rx = rb"^(?:[ \t]*<\?(?:php)?)?[ \t/*#@]*" + re.escape(name.encode()) + rb":(.*)$"
        m = re.search(rx, data, re.M | re.I)
        if m and m.group(1) not in (b"", b"0"):
            out[field] = cleanup_header_comment(m.group(1))
        else:
            out[field] = b""
    return out


PLUGIN_HEADERS = {
    "Name": "Plugin Name", "Version": "Version", "RequiresWP": "Requires at least",
    "RequiresPHP": "Requires PHP", "UpdateURI": "Update URI",
}
THEME_HEADERS = {
    "Name": "Theme Name", "Version": "Version", "Template": "Template",
    "RequiresWP": "Requires at least", "RequiresPHP": "Requires PHP", "UpdateURI": "Update URI",
}


def s(b):
    """Header bytes to str for JSON ('' -> None). Bytes that are not UTF-8
    are kept visible with backslash escapes."""
    if not b:
        return None
    return b.decode("utf-8", "backslashreplace")


def strip_tags(b):
    # WP_Theme::sanitize_header applies strip_tags() to Version/Requires*.
    return re.sub(rb"<[^>]*>?", b"", b)


def plugin_record(root, rel, kind):
    h = get_file_data(os.path.join(root, rel), PLUGIN_HEADERS)
    slug = rel.split("/")[0]
    if "/" not in rel:
        slug = rel[:-4]
    return {
        "entry_id": rel, "slug": slug, "kind": kind,
        "has_name": bool(h["Name"]),
        "version": s(h["Version"]), "requires_php": s(h["RequiresPHP"]),
        "requires_wordpress": s(h["RequiresWP"]), "update_uri": s(h["UpdateURI"]),
    }


def get_plugins(plugin_root):
    if not os.path.isdir(plugin_root):
        return None
    files = []
    for f in os.listdir(plugin_root):
        if f.startswith("."):
            continue
        p = os.path.join(plugin_root, f)
        if os.path.isdir(p):
            try:
                subs = os.listdir(p)
            except OSError:
                continue
            for sf in subs:
                if sf.startswith("."):
                    continue
                if sf.endswith(".php"):
                    files.append(f + "/" + sf)
        elif f.endswith(".php"):
            files.append(f)
    out = []
    for rel in files:
        if not os.access(os.path.join(plugin_root, rel), os.R_OK):
            continue
        r = plugin_record(plugin_root, rel, "standard")
        if r["has_name"]:
            out.append(r)
    return sorted(out, key=lambda r: r["entry_id"])


def get_mu_plugins(mu_root):
    if not os.path.isdir(mu_root):
        return []
    out = []
    for f in os.listdir(mu_root):
        if not f.endswith(".php"):
            continue
        p = os.path.join(mu_root, f)
        if not os.access(p, os.R_OK):
            continue
        r = plugin_record(mu_root, f, "must_use")
        if f == "index.php" and os.path.getsize(p) <= 30:
            continue  # Silence is golden.
        out.append(r)
    return sorted(out, key=lambda r: r["entry_id"])


def get_mu_loader_plugins(mu_root):
    """Must-use plugins in subfolders, as Bedrock's autoloader finds them."""
    found = get_plugins(mu_root) or []
    out = []
    for r in found:
        if "/" in r["entry_id"]:
            r = dict(r, kind="must_use")
            out.append(r)
    return sorted(out, key=lambda r: r["entry_id"])


def is_block_theme(path):
    for d in ("templates", "block-templates"):
        if os.path.isfile(os.path.join(path, d, "index.html")):
            return True
    return False


def search_theme_directories(theme_root):
    if not os.path.isdir(theme_root):
        return None
    found = {}
    for d in sorted(os.listdir(theme_root)):
        p = os.path.join(theme_root, d)
        if not os.path.isdir(p) or d.startswith(".") or d == "CVS":
            continue
        if os.path.exists(os.path.join(p, "style.css")):
            found[d] = d + "/style.css"
            continue
        hit = False
        try:
            subs = sorted(os.listdir(p))
        except OSError:
            continue
        for sd in subs:
            if not os.path.isdir(os.path.join(p, sd)):
                continue
            if not os.path.exists(os.path.join(p, sd, "style.css")):
                continue
            found[d + "/" + sd] = d + "/" + sd + "/style.css"
            hit = True
        if not hit:
            found[d] = d + "/style.css"
    return found


def get_themes(theme_root):
    dirs = search_theme_directories(theme_root)
    if dirs is None:
        return None
    out = []
    for stylesheet, css in dirs.items():
        rec = {"slug": stylesheet, "version": None, "parent": None, "requires_php": None,
               "requires_wordpress": None, "has_name": False, "errors": []}
        cssp = os.path.join(theme_root, css)
        if not os.path.exists(cssp):
            rec["errors"].append("theme_no_stylesheet")
            out.append(rec)
            continue
        h = get_file_data(cssp, THEME_HEADERS)
        rec.update({
            "version": s(strip_tags(h["Version"])), "requires_php": s(strip_tags(h["RequiresPHP"])),
            "requires_wordpress": s(strip_tags(h["RequiresWP"])), "has_name": bool(h["Name"]),
        })
        template = h["Template"].decode("utf-8", "backslashreplace")
        if template and template == stylesheet:
            rec["errors"].append("theme_child_invalid")
            out.append(rec)
            continue
        rec["parent"] = template or None
        tpath = os.path.join(theme_root, stylesheet)
        if not template:
            if not is_block_theme(tpath) and not os.path.exists(os.path.join(tpath, "index.php")):
                rec["errors"].append("theme_no_index")
        elif not os.path.exists(os.path.join(theme_root, template, "index.php")):
            parent_dir = os.path.dirname(stylesheet)
            if parent_dir and os.path.exists(os.path.join(theme_root, parent_dir, template, "index.php")):
                pass
            elif template in dirs:
                pass
            else:
                rec["errors"].append("theme_no_parent")
        out.append(rec)
    return sorted(out, key=lambda r: r["slug"])


VERSION_RX = re.compile(rb"^\s*\$wp_version\s*=\s*'([^'\\]*)'\s*;", re.M)


def core_version(core_dir):
    p = os.path.join(core_dir, "wp-includes", "version.php")
    if not os.path.isfile(p):
        return None
    with open(p, "rb") as f:
        m = VERSION_RX.search(f.read())
    return m.group(1).decode() if m else None


def layout_dirs(site, layout=None, core_dir=None, content_dir=None):
    if core_dir or content_dir:
        core = os.path.join(site, core_dir or ".")
        content = os.path.join(site, content_dir) if content_dir else os.path.join(core, "wp-content")
        return "custom", core, content
    if layout == "bedrock" or (layout is None and os.path.isfile(os.path.join(site, "web/wp/wp-includes/version.php"))):
        return "bedrock", os.path.join(site, "web/wp"), os.path.join(site, "web/app")
    return "standard", site, os.path.join(site, "wp-content")


def groundtruth(site, layout=None, core_dir=None, content_dir=None):
    lay, core, content = layout_dirs(site, layout, core_dir, content_dir)
    plugins = get_plugins(os.path.join(content, "plugins"))
    mu = get_mu_plugins(os.path.join(content, "mu-plugins"))
    mu_loader = get_mu_loader_plugins(os.path.join(content, "mu-plugins"))
    return {
        "layout": lay,
        "core_version": core_version(core),
        "plugins": plugins,
        "mu_plugins": mu,
        "mu_loader_plugins": mu_loader,
        "themes": get_themes(os.path.join(content, "themes")),
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("site")
    ap.add_argument("--layout", choices=["standard", "bedrock"])
    ap.add_argument("--core-dir")
    ap.add_argument("--content-dir")
    a = ap.parse_args()
    json.dump(groundtruth(a.site, a.layout, a.core_dir, a.content_dir), sys.stdout, indent=2, sort_keys=True)
    print()


if __name__ == "__main__":
    main()
