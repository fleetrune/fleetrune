"""Assemble the test site trees from the downloaded archives.

Every archive is first extracted into its own directory under
WORK/extract/<key>/; site trees are then copied together under
WORK/sites/<site>/. Awkward real-world cases are added here (see
sites.py "extras"). Hand-written files are small and marked as such in
their own comments; everything else is a verbatim copy of a download.
"""

import json
import os
import re
import shutil
import sys

import fetch
from sites import SITES


def _extracted(man, work, d):
    key = fetch.key_of(d)
    e = man["downloads"].get(key)
    if e is None:
        return None
    dest = os.path.join(work, "extract", re.sub(r"[^A-Za-z0-9._-]", "_", key))
    if not os.path.isdir(dest):
        fetch.safe_extract(e["_file"], dest)
    tops = [t for t in os.listdir(dest) if not t.startswith("__MACOSX")]
    if len(tops) != 1:
        raise RuntimeError("%s: expected one top-level folder, got %r" % (key, tops))
    return os.path.join(dest, tops[0])


def _copy(src, dst):
    if os.path.exists(dst):
        shutil.rmtree(dst)
    shutil.copytree(src, dst, symlinks=True)


def _write(path, text, mode="w"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, mode) as f:
        f.write(text)


CHILD_TT5 = """/*
Theme Name: Twenty Twenty-Five Child
Template: twentytwentyfive
Version: 1.0.1
Requires at least: 6.7
Requires PHP: 7.2
Text Domain: twentytwentyfive-child
*/
"""

# Format produced by the Astra child theme generator.
CHILD_ASTRA = """/**
Theme Name: Astra Child
Author: Example Agency
Author URI: https://example.com/
Description: Child theme for Astra.
Version: 1.0.0
License: GNU General Public License v2 or later
License URI: http://www.gnu.org/licenses/gpl-2.0.html
Text Domain: astra-child
Template: astra
*/
"""

# A child theme whose parent (a premium theme) is not installed.
ORPHAN_CHILD = """/*
 Theme Name:   Divi Child
 Description:  Child theme of the premium Divi theme
 Template:     Divi
 Version:      2.3
*/
"""

MU_LOADER = """<?php
/**
 * Plugin Name: Site MU Loader
 * Description: Loads plugins kept in sub-folders of mu-plugins (hand-written test file).
 * Version: 1.2.0
 */
require WPMU_PLUGIN_DIR . '/site-core/site-core.php';
"""

MU_SUBDIR = """<?php
/**
 * Plugin Name: Site Core
 * Version: 3.1.4
 */
"""

MU_NO_HEADER = """<?php
// Hand-written test file: a must-use file without any plugin header.
add_filter( 'xmlrpc_enabled', '__return_false' );
"""

SILENCE = "<?php\n// Silence is golden.\n"


def _mu_loader(site_content, extract_of):
    mu = os.path.join(site_content, "mu-plugins")
    os.makedirs(mu, exist_ok=True)
    _write(os.path.join(mu, "000-loader.php"), MU_LOADER)
    _write(os.path.join(mu, "site-core", "site-core.php"), MU_SUBDIR)
    _write(os.path.join(mu, "no-header.php"), MU_NO_HEADER)
    _write(os.path.join(mu, "index.php"), SILENCE)
    # Real file: Health Check ships this mu-plugin and copies it into
    # mu-plugins when Troubleshooting Mode is used.
    hc = extract_of(("plugin", "health-check", "latest"))
    if hc:
        src = os.path.join(hc, "mu-plugin", "health-check-troubleshooting-mode.php")
        if os.path.isfile(src):
            shutil.copy2(src, os.path.join(mu, "health-check-troubleshooting-mode.php"))


def _bom_crlf(themes_dir, notes):
    """Record real style.css files with a BOM or CRLF; add explicit variants
    (copies of a real theme's style.css) so both cases are always present."""
    for t in sorted(os.listdir(themes_dir)):
        p = os.path.join(themes_dir, t, "style.css")
        if os.path.isfile(p):
            with open(p, "rb") as f:
                head = f.read(8192)
            if head.startswith(b"\xef\xbb\xbf"):
                notes.append("real BOM style.css: %s" % t)
            if b"\r\n" in head:
                notes.append("real CRLF style.css: %s" % t)
            elif b"\r" in head:
                notes.append("real CR-only style.css: %s" % t)
    base = os.path.join(themes_dir, "twentytwentyfour")
    with open(os.path.join(base, "style.css"), "rb") as f:
        css = f.read().replace(b"\r\n", b"\n")
    for name, data in (
        ("tt4-crlf", css.replace(b"\n", b"\r\n")),
        ("tt4-cr", css.replace(b"\n", b"\r")),
        ("tt4-bom", b"\xef\xbb\xbf" + css),
    ):
        dst = os.path.join(themes_dir, name)
        _copy(base, dst)
        with open(os.path.join(dst, "style.css"), "wb") as f:
            f.write(data)
        notes.append("variant %s: copy of twentytwentyfour with %s style.css" % (name, name[4:]))


def _multi_header(plugins_dir, notes):
    """Find real plugin folders with more than one .php carrying Plugin Name."""
    rx = re.compile(rb"^(?:[ \t]*<\?(?:php)?)?[ \t/*#@]*Plugin Name:(.*)$", re.M | re.I)
    for d in sorted(os.listdir(plugins_dir)):
        p = os.path.join(plugins_dir, d)
        if not os.path.isdir(p):
            continue
        hits = []
        for f in sorted(os.listdir(p)):
            fp = os.path.join(p, f)
            if f.endswith(".php") and os.path.isfile(fp):
                with open(fp, "rb") as fh:
                    m = rx.search(fh.read(8192).replace(b"\r", b"\n"))
                if m and m.group(1).strip():
                    hits.append(f)
        if len(hits) > 1:
            notes.append("real multi-header plugin folder: %s (%s)" % (d, ", ".join(hits)))


# AppleDouble header (macOS resource fork files "._name" in zips and on
# shared drives); the content is binary and has no plugin header.
APPLEDOUBLE = b"\x00\x05\x16\x07\x00\x02\x00\x00Mac OS X        \x00\x02" + b"\x00" * 64

HELLO_EXTRA = """<?php
/*
Plugin Name: Hello Dolly Extra Lyrics
Description: Second plugin file in the hello-dolly folder (hand-written test file).
Version: 0.9
Requires PHP: 7.0
*/
"""

LOCAL_PLUGIN = """<?php
/**
 * Plugin Name: Sääpalvelu
 * Description: Site-specific weather widget (hand-written test file).
 * Version: 2.0.1
 * Requires at least: 5.0
 */
"""

COMPILED_CSS = "/*! normalize.css v8.0.1 | MIT License */\nhtml{line-height:1.15}\n"


def _messy(root, content, pdir, tdir, extract_of, work):
    # Double-nested upload: the zip was extracted into a folder named after it.
    _copy(extract_of(("plugin", "tablepress", "latest")), os.path.join(pdir, "tablepress.3.5.1", "tablepress"))
    # macOS leftovers.
    with open(os.path.join(pdir, "._hello.php"), "wb") as f:
        f.write(APPLEDOUBLE)
    os.makedirs(os.path.join(pdir, "__MACOSX", "akismet"))
    with open(os.path.join(pdir, "__MACOSX", "._akismet"), "wb") as f:
        f.write(APPLEDOUBLE)
    with open(os.path.join(pdir, "__MACOSX", "akismet", "._akismet.php"), "wb") as f:
        f.write(APPLEDOUBLE)
    # Second plugin header in one folder.
    _write(os.path.join(pdir, "hello-dolly", "hello-extra.php"), HELLO_EXTRA)
    # Non-ASCII folder and file name (UTF-8).
    _write(os.path.join(pdir, "sääpalvelu", "sääpalvelu.php"), LOCAL_PLUGIN)
    # A plugin shared between sites through a symbolic link that points
    # outside the site tree.
    shared = os.path.join(work, "shared", "query-monitor")
    _copy(extract_of(("plugin", "query-monitor", "latest")), shared)
    os.symlink(shared, os.path.join(pdir, "query-monitor"))
    # Theme group folder (themes/<group>/<theme>/style.css).
    _copy(extract_of(("theme", "storefront", "latest")), os.path.join(tdir, "premium", "storefront"))
    # Theme folder without style.css (a backup someone left behind).
    _write(os.path.join(tdir, "twentyseventeen-backup", "index.php"), "<?php\n")
    # style.css without any Theme Name header, but with index.php.
    _write(os.path.join(tdir, "starter-build", "style.css"), COMPILED_CSS)
    _write(os.path.join(tdir, "starter-build", "index.php"), "<?php\n")


def composer_lock(man, site):
    """A composer.lock in the real structure, written by hand for the
    Bedrock site (Composer is never run)."""
    def ver(d):
        return man["downloads"][fetch.key_of(d)]["version"]

    def pkg(name, version, typ="library", dist_url=None):
        p = {
            "name": name,
            "version": version,
            "dist": {"type": "zip", "url": dist_url or "https://example.invalid/%s.zip" % name},
            "require": {"php": ">=8.1"} if typ == "library" else {"composer/installers": "^2.0"},
            "type": typ,
            "license": ["GPL-2.0-or-later"],
            "description": "hand-written test entry",
        }
        if typ == "library":
            p["source"] = {"type": "git", "url": "https://github.com/%s.git" % name, "reference": "0" * 40}
        return p

    wp = ver(site["core"])
    packages = [
        pkg("composer/installers", "v2.3.0", "composer-plugin"),
        pkg("oscarotero/env", "v2.1.1"),
        pkg("roots/bedrock-autoloader", "v1.1.0"),
        pkg("roots/bedrock-disallow-indexing", "2.0.0", "wordpress-muplugin"),
        pkg("roots/wordpress", wp, "metapackage"),
        pkg("roots/wordpress-core-installer", "3.0.0", "composer-plugin"),
        pkg("roots/wordpress-no-content", wp, "wordpress-core",
            "https://downloads.wordpress.org/release/wordpress-%s-no-content.zip" % wp),
        pkg("roots/wp-config", "1.0.0"),
        pkg("vlucas/phpdotenv", "v5.6.2"),
    ]
    for d in site["plugins"] + site.get("mu_dirs", []):
        v = ver(d)
        packages.append(pkg("wpackagist-plugin/" + d[1], v, "wordpress-plugin",
                            "https://downloads.wordpress.org/plugin/%s.%s.zip" % (d[1], v)))
    for d in site["themes"]:
        v = ver(d)
        packages.append(pkg("wpackagist-theme/" + d[1], v, "wordpress-theme",
                            "https://downloads.wordpress.org/theme/%s.%s.zip" % (d[1], v)))
    packages.sort(key=lambda p: p["name"])
    dev = [
        pkg("laravel/pint", "v1.22.1"),
        pkg("roave/security-advisories", "dev-latest"),
        pkg("squizlabs/php_codesniffer", "3.13.0"),
    ]
    return {
        "_readme": [
            "This file locks the dependencies of your project to a known state",
            "Read more about it at https://getcomposer.org/doc/01-basic-usage.md#installing-dependencies",
            "This file is @generated automatically",
        ],
        "content-hash": "0123456789abcdef0123456789abcdef",
        "packages": packages,
        "packages-dev": dev,
        "aliases": [],
        "minimum-stability": "dev",
        "stability-flags": {"roave/security-advisories": 20},
        "prefer-stable": True,
        "prefer-lowest": False,
        "platform": {"php": ">=8.1"},
        "platform-dev": {},
        "plugin-api-version": "2.6.0",
    }


def build(man, work):
    """Build every site under WORK/sites. Returns {site: notes[]}."""
    sites_dir = os.path.join(work, "sites")
    if os.path.exists(sites_dir):
        shutil.rmtree(sites_dir)
    os.makedirs(sites_dir)
    all_notes = {}

    def extract_of(d):
        return _extracted(man, work, d)

    for name, site in SITES.items():
        notes = []
        root = os.path.join(sites_dir, name)
        core_src = extract_of(site["core"])
        if site["layout"] == "standard":
            _copy(core_src, root)
            content = os.path.join(root, "wp-content")
        elif site["layout"] == "custom":
            _copy(core_src, os.path.join(root, site["core_dir"]))
            content = os.path.join(root, site["content_dir"])
            shutil.move(os.path.join(root, site["core_dir"], "wp-content"), content)
        else:
            _copy(extract_of(site["skeleton"]), root)
            os.remove(os.path.join(root, "web/app/plugins/.gitkeep"))
            os.remove(os.path.join(root, "web/app/themes/.gitkeep"))
            _copy(core_src, os.path.join(root, "web/wp"))
            # roots/wordpress installs roots/wordpress-no-content: no wp-content.
            shutil.rmtree(os.path.join(root, "web/wp/wp-content"))
            _copy(extract_of(site["autoloader"]), os.path.join(root, "vendor/roots/bedrock-autoloader"))
            content = os.path.join(root, "web/app")
        pdir, tdir = os.path.join(content, "plugins"), os.path.join(content, "themes")
        os.makedirs(pdir, exist_ok=True)
        os.makedirs(tdir, exist_ok=True)
        for d in site["plugins"]:
            src = extract_of(d)
            if src is None:
                notes.append("skipped (404): %s" % fetch.key_of(d))
                continue
            _copy(src, os.path.join(pdir, d[3] if len(d) > 3 else d[1]))
        for d in site["themes"]:
            src = extract_of(d)
            if src is None:
                notes.append("skipped (404): %s" % fetch.key_of(d))
                continue
            _copy(src, os.path.join(tdir, d[1]))
        for d in site.get("mu_dirs", []):
            _copy(extract_of(d), os.path.join(content, "mu-plugins", d[1]))
        extras = site.get("extras", [])
        if "child-theme" in extras:
            _write(os.path.join(tdir, "twentytwentyfive-child", "style.css"), CHILD_TT5)
            _write(os.path.join(tdir, "twentytwentyfive-child", "functions.php"), "<?php\n")
            _write(os.path.join(tdir, "astra-child", "style.css"), CHILD_ASTRA)
            _write(os.path.join(tdir, "astra-child", "functions.php"), "<?php\n")
            _write(os.path.join(tdir, "divi-child", "style.css"), ORPHAN_CHILD)
            _write(os.path.join(tdir, "divi-child", "functions.php"), "<?php\n")
        if "child-theme-bedrock" in extras:
            _write(os.path.join(tdir, "generatepress-child", "style.css"),
                   "/*\n Theme Name: GeneratePress Child\n Template: generatepress\n Version: 0.1\n*/\n")
        if "mu-loader" in extras:
            _mu_loader(content, extract_of)
        if "bom-crlf-themes" in extras:
            _bom_crlf(tdir, notes)
        if "multi-header-plugin" in extras:
            _multi_header(pdir, notes)
        if "messy" in extras:
            _messy(root, content, pdir, tdir, extract_of, work)
        if "composer-lock" in extras:
            with open(os.path.join(root, "composer.lock"), "w") as f:
                json.dump(composer_lock(man, site), f, indent=4)
                f.write("\n")
        all_notes[name] = notes
    return all_notes
