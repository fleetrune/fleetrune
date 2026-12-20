#!/usr/bin/env bash
# Check a built documentation site before it is published.
#
# Every problem is listed as "site-check: FAIL FILE: ...". A site passes when:
#   links     every internal link, image and sitemap entry leads to a file of
#             the site (same letter case) and every #fragment to an id on the
#             target page; a link to a file in this repository on GitHub leads
#             to a file that exists here
#   hosts     no script, style sheet, font, image, frame, form or connection
#             uses another host. Ordinary <a href> links may. In .js files any
#             absolute http(s) or ws(s) URL to another host counts, also in a
#             comment; XML namespace names on www.w3.org do not. A URL put
#             together at run time cannot be found this way: the server's
#             Content-Security-Policy is the real barrier. One exception:
#             Pagefind's two scripts may hand new URL() the reserved name
#             example.com to parse a path; nothing is loaded from it
#   search    a page with a search dialog has Pagefind's script and index
#   inline    no inline script (JSON-LD included), <style> element, style or
#             on... attribute, javascript: URL, srcdoc or <base>
#   titles    every page has one title and one description, each different
#             from those of all other pages. Redirect pages are exempt
#   schemas   schemas/inventory-v1.json, advisories-v1.json, exploited-v1.json,
#             accepted-v1.json, brief-v1.1.json and answer-v1.json are identical,
#             byte for byte, to `fleetrune schema ...`; a fixed copy such as inventory-v1.0.json
#             to the file of that name in the repository's schemas/ or, when
#             there is none, to the current schema
#   private   no file mentions an unpublished planning or review document,
#             and neither docs/contributing/ nor docs/README.md was published
#
# Needs: bash (3.2 or newer), go (to build fleetrune), python3 (3.9 or newer,
# standard library only). No network. Writes only below a temporary directory,
# which it removes.
#
# Usage: scripts/site-check.sh [SITE_DIR]     default site/public
#        scripts/site-check.sh --self-test    break a small site in every way
#                                             listed above and expect a failure
# SITE_URL (default https://docs.fleetrune.com/) is the address of the site.
# Exit 0: clean. 1: a check failed. 2: setup problem.
set -uo pipefail

usage() {
	echo "Usage: scripts/site-check.sh [SITE_DIR | --self-test]" >&2
	exit 2
}

GO=${GO:-go}
PYTHON=${PYTHON:-python3}
SITE_URL=${SITE_URL:-https://docs.fleetrune.com/}
[ $# -le 1 ] || usage
SITE=${1:-}
case "$SITE" in
--self-test | "") ;;
-*) usage ;;
*)
	SITE=$(cd "$SITE" 2>/dev/null && pwd -P) || {
		echo "site-check: $1: no such directory; build the site first (make docs-build)" >&2
		exit 2
	}
	;;
esac

cd "$(dirname "$0")/.." || exit 2
command -v "$PYTHON" >/dev/null 2>&1 || {
	echo "site-check: needs python3 (set PYTHON=... for another interpreter)" >&2
	exit 2
}
if [ -z "$SITE" ]; then
	SITE=$(pwd -P)/site/public
	[ -d "$SITE" ] || {
		echo "site-check: site/public does not exist; build the site first (make docs-build)" >&2
		exit 2
	}
fi

TMP=$(mktemp -d "${TMPDIR:-/tmp}/fleetrune-site-check.XXXXXX") || exit 2
trap 'rm -rf "$TMP"' EXIT
trap 'exit 130' INT TERM

if [ "$SITE" != --self-test ]; then
	command -v "$GO" >/dev/null 2>&1 || {
		echo "site-check: needs go to build fleetrune (set GO=...)" >&2
		exit 2
	}
	CGO_ENABLED=0 "$GO" build -trimpath -o "$TMP/fleetrune" ./cmd/fleetrune || {
		echo "site-check: go build ./cmd/fleetrune failed" >&2
		exit 2
	}
	for s in inventory advisories exploited accepted brief answer; do
		"$TMP/fleetrune" schema "$s" >"$TMP/$s.json" || {
			echo "site-check: fleetrune schema $s failed" >&2
			exit 2
		}
	done
fi

cat >"$TMP/site_check.py" <<'PY'
import os, re, shutil, sys
from html.parser import HTMLParser
from urllib.parse import unquote, urljoin, urlsplit

REPO_URL = re.compile(r"^https://github\.com/fleetrune/fleetrune/(?:blob|tree|edit|raw)/[^/]+/(.+)$")

# Fetched by the browser, so never from another host. <link> is handled apart.
RESOURCES = {
    "src": None,  # None: on every element
    "srcset": None,
    "imagesrcset": None,
    "poster": None,
    "ping": None,
    "action": ("form",),
    "formaction": None,
    "data": ("object",),
    "background": None,
    "href": ("image", "use", "feimage"),
    "xlink:href": ("image", "use", "feimage"),
}
# <link> relations that only name another page.
PLAIN_RELS = {"canonical", "alternate", "next", "prev", "author", "license", "help", "search", "me"}

PRIVATE = [
    re.compile(r"\bPRD\b"),
    re.compile(r"product requirements document", re.I),
    re.compile(r"\binternal\s+(?:security\s+)?review\b", re.I),
    re.compile(r"\b(?:security[-_ ])?review[-_]internal\b", re.I),
    re.compile(r"\b[\w-]*[-_](?:prd|plan)(?:[-_.]v?[\d.]+)?\.(?:md|docx?|pdf|html)\b", re.I),
]
# Pagefind parses paths with new URL(`https://example.com${path}`).
SEARCH_SCRIPTS = ("pagefind/pagefind.js", "pagefind/pagefind-worker.js")
URL_PARSING = re.compile(r"new URL\(`https://example\.com(?=\$\{)")
TEXT = (".html", ".xml", ".txt", ".json", ".js", ".css", ".svg", ".md", ".webmanifest")


def squash(s):
    return " ".join(s.split())


class Page(HTMLParser):
    """Collects what the checks need from one HTML or SVG file."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.ids, self.links, self.resources, self.inline = set(), [], [], []
        self.titles, self.descriptions, self.refresh = [], [], None
        self.styles = []  # text of style elements and attributes, for url()
        self.svg, self.into = 0, None
        self.bundles = []  # folders of search indexes

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag == "svg":
            self.svg -= 1

    def handle_starttag(self, tag, attrs):
        a = {}
        for k, v in attrs:
            a.setdefault(k, v or "")
        line = self.getpos()[0]
        if tag == "svg":
            self.svg += 1
        if "id" in a:
            self.ids.add(a["id"])
        if tag == "a" and "name" in a:
            self.ids.add(a["name"])
        if tag == "title" and not self.svg:
            self.titles.append("")
            self.into = "title"
        if tag == "style":
            self.inline.append((line, "style", "<style> element"))
            self.into = "style"
        if tag == "script" and "src" not in a:
            self.inline.append((line, "script", "inline <script>"))
        if tag == "base":
            self.inline.append((line, "script", "<base> element"))
        if "srcdoc" in a:
            self.inline.append((line, "script", "srcdoc attribute on <%s>" % tag))
        if "style" in a:
            self.inline.append((line, "style", "style attribute on <%s>: %s" % (tag, a["style"])))
            self.styles.append(a["style"])
        for k in a:
            if re.match(r"on[a-z]+$", k):
                self.inline.append((line, "script", "%s attribute on <%s>" % (k, tag)))
        if tag == "meta":
            if a.get("name", "").lower() == "description":
                self.descriptions.append(squash(a.get("content", "")))
            if a.get("http-equiv", "").lower() == "refresh":
                m = re.search(r"url\s*=\s*['\"]?([^'\"]+)", a.get("content", ""), re.I)
                self.refresh = (line, m.group(1).strip() if m else "")
        if tag == "link" and "href" in a:
            rels = set(a.get("rel", "").lower().split())
            (self.links if rels and rels <= PLAIN_RELS else self.resources).append((line, "<link rel=%s>" % a.get("rel", ""), a["href"]))
        if tag in ("a", "area"):
            for k in ("href", "xlink:href"):
                if k in a:
                    self.links.append((line, "link", a[k]))
        if "data-bundle" in a:
            self.bundles.append((line, a["data-bundle"]))
        for k, tags in RESOURCES.items():
            if k not in a or (tags is not None and tag not in tags):
                continue
            what = "%s of <%s>" % (k, tag)
            if k in ("srcset", "imagesrcset"):
                urls = [c.split()[0] for c in re.split(r",\s+", a[k]) if c.split()]
            elif k == "ping":
                urls = a[k].split()
            else:
                urls = [a[k]]
            self.resources += [(line, what, u) for u in urls]
        # Scripts may read an address from a data attribute.
        for k, v in a.items():
            if k.startswith("data-") and re.match(r"(?:(?:https?|wss?):)?//[\w-]", v.strip(), re.I):
                self.resources.append((line, "%s of <%s>" % (k, tag), v))

    def handle_endtag(self, tag):
        if tag == "svg":
            self.svg -= 1
        if tag == self.into:
            self.into = None

    def handle_data(self, data):
        if self.into == "title":
            self.titles[-1] += data
        elif self.into == "style":
            self.styles.append(data)


def css_urls(text):
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    for m in re.finditer(r"url\(\s*(?:\"([^\"]*)\"|'([^']*)'|([^)\s]*))\s*\)|@import\s+[\"']([^\"']+)", text, re.I):
        yield next((g for g in m.groups() if g is not None), "")


def check(site, base, schemas, repo):
    """Returns (problems, counts). schemas maps a name to the program's bytes."""
    problems, counts = [], {"pages": 0, "links": 0, "resources": 0}
    files, pages, texts = {}, {}, {}

    def bad(name, line, msg):
        problems.append("%s%s: %s" % (name, ":%d" % line if line else "", msg))

    for d, dirs, names in os.walk(site):
        dirs.sort()
        for n in sorted(names):
            p = os.path.join(d, n)
            files[os.path.relpath(p, site).replace(os.sep, "/")] = p
    folders = {f.rsplit("/", i)[0] for f in files for i in range(1, f.count("/") + 1)}
    if "index.html" not in files:
        bad("index.html", 0, "missing; is this the output directory of the site build?")

    for name, p in files.items():
        if not name.endswith(TEXT):
            continue
        with open(p, "rb") as f:
            raw = f.read()
        try:
            texts[name] = raw.decode("utf-8")
        except UnicodeDecodeError as e:
            bad(name, 0, "not UTF-8: %s" % e)
            continue
        if name.endswith((".html", ".svg")):
            pages[name] = Page()
            pages[name].feed(texts[name])
            pages[name].close()

    origin = urlsplit(base)

    def address(name):
        return urljoin(base, re.sub(r"(^|/)index\.html$", r"\1", name))

    def resolve(name, line, what, url, resource):
        url = url.strip()
        try:
            u = urlsplit(urljoin(address(name), url))
            u.port  # raises on a malformed port
        except ValueError as e:
            return bad(name, line, "%s: malformed URL %s (%s)" % (what, url, e))
        scheme = u.scheme.lower()
        if scheme in ("javascript", "vbscript"):
            return bad(name, line, "inline code: %s uses a %s: URL" % (what, scheme))
        if scheme == "data":
            if not (resource and re.match(r"data:(image|font)/", url, re.I)):
                bad(name, line, "inline code: %s uses a data: URL" % what)
            return
        if scheme not in ("http", "https", "ws", "wss"):
            if resource:
                bad(name, line, "other host: %s uses %s" % (what, url))
            return
        if u.netloc.lower() != origin.netloc.lower():
            if resource:
                return bad(name, line, "other host: %s loads from %s: %s" % (what, u.netloc, url))
            m = REPO_URL.match(u._replace(query="", fragment="").geturl())
            if m and repo and not exact(repo, unquote(m.group(1))):
                bad(name, line, "broken link: %s is not a file in this repository" % m.group(1))
            return
        if scheme != origin.scheme:
            return bad(name, line, "%s: use %s for this site: %s" % (what, origin.scheme, url))
        path = unquote(u.path)
        if not path.startswith(origin.path):
            return bad(name, line, "broken link: %s is outside the site" % url)
        path = path[len(origin.path):]
        target = None
        if path in files:
            target = path
        elif path == "" or path.endswith("/") or path in folders:
            target = (path.rstrip("/") + "/index.html").lstrip("/")
        if target not in files:
            return bad(name, line, "broken link: %s (%s)" % (url, what))
        frag = unquote(u.fragment).split(":~:")[0]
        if frag and frag != "top" and (target not in pages or frag not in pages[target].ids):
            bad(name, line, "missing anchor: %s (%s)" % (url, what))

    for name, page in pages.items():
        is_page = name.endswith(".html")
        for line, kind, msg in page.inline:
            if is_page or kind == "script":  # an SVG file may style itself
                bad(name, line, "inline code: " + msg)
        for line, what, url in page.links:
            counts["links"] += 1
            resolve(name, line, what, url, False)
        for line, what, url in page.resources:
            counts["resources"] += 1
            resolve(name, line, what, url, True)
        for line, url in page.bundles:
            for f in ("pagefind.js", "pagefind-entry.json"):
                resolve(name, line, "search", url.rstrip("/") + "/" + f, True)
        for css in page.styles:
            for url in css_urls(css):
                resolve(name, 0, "url() in a style", url, True)
        if page.refresh:
            resolve(name, page.refresh[0], "redirect", page.refresh[1], True)

    for name, text in texts.items():
        if name.endswith(".css"):
            for url in css_urls(text):
                counts["resources"] += 1
                resolve(name, 0, "url() or @import", url, True)
        elif name.endswith(".js"):
            if name in SEARCH_SCRIPTS:
                text = URL_PARSING.sub("new URL(`", text)
            for m in re.finditer(r"(?:(?:https?|wss?)://|(?<=[\"'`])//)([\w.-]+)[^\s\"'`]*", text, re.I):
                if m.group(1).lower() not in (origin.netloc.lower(), "www.w3.org"):
                    bad(name, text.count("\n", 0, m.start()) + 1, "other host: script names %s" % m.group(0))
        elif name.endswith("sitemap.xml"):
            for m in re.finditer(r"<loc>\s*([^<]*?)\s*</loc>", text):
                counts["links"] += 1
                resolve(name, text.count("\n", 0, m.start()) + 1, "sitemap entry", m.group(1), True)

    # Titles and descriptions.
    seen = {"title": {}, "description": {}}
    for name, page in pages.items():
        if not name.endswith(".html"):
            continue
        counts["pages"] += 1
        if page.refresh:
            continue
        for what, values in (("title", page.titles), ("description", page.descriptions)):
            value = squash(values[0]) if values else ""
            if not value:
                bad(name, 0, "no %s" % what)
            elif len(values) > 1:
                bad(name, 0, "%d %ss" % (len(values), what))
            elif value in seen[what]:
                bad(name, 0, "same %s as %s: %s" % (what, seen[what][value], value))
            else:
                seen[what][value] = name

    # Schemas.
    for s in schemas:
        if "schemas/%s-v1.json" % s not in files:
            bad("schemas/%s-v1.json" % s, 0, "schema is not published")
    if "schemas/brief-v1.1.json" not in files:
        bad("schemas/brief-v1.1.json", 0, "schema is not published")
    for name in files:
        if not name.startswith("schemas/") or name.endswith("/index.html"):
            continue
        m = re.match(r"schemas/(([a-z]+)-v1(\.\d+)?\.json)$", name)
        if not m or m.group(2) not in schemas:
            bad(name, 0, "unexpected file in schemas/; scripts/site-check.sh cannot tell what it should contain")
            continue
        want, source = schemas[m.group(2)], "`fleetrune schema %s`" % m.group(2)
        # Both published names for brief 1.0 keep the released file.
        fixed = "schemas/brief-v1.json" if name in ("schemas/brief-v1.json", "schemas/brief-v1.0.json") else name
        if name != "schemas/brief-v1.1.json" and repo and (m.group(3) or m.group(2) == "brief") and exact(repo, fixed):
            source = fixed
            with open(os.path.join(repo, source), "rb") as f:
                want = f.read()
        with open(files[name], "rb") as f:
            if f.read() != want:
                bad(name, 0, "schema differs from " + source)

    # Documents that are not for publication.
    for name, text in texts.items():
        for r in PRIVATE:
            m = r.search(text)
            if m:
                bad(name, text.count("\n", 0, m.start()) + 1, "mentions an unpublished document: %s" % squash(m.group(0)))
    for name in files:
        if re.search(r"(^|/)contributing(/|\.html$)", name, re.I):
            bad(name, 0, "docs/contributing/ must not be published")
        if re.search(r"(^|/)readme(/|\.)", name, re.I):
            bad(name, 0, "docs/README.md must not be published")
    return sorted(set(problems)), counts


def exact(root, rel):
    """True if rel exists below root with this letter case."""
    cur = root
    for part in rel.strip("/").split("/"):
        if part in ("", ".", "..") or not os.path.isdir(cur) or part not in os.listdir(cur):
            return False
        cur = os.path.join(cur, part)
    return True


# --- Self-test ---------------------------------------------------------------

def page(title, body, head=""):
    return ('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>%s</title>'
            '<meta name="description" content="About %s."><link rel="canonical" href="/">'
            '<link rel="stylesheet" href="/css/a.css"><script src="/js/a.js" defer></script>%s</head>\n'
            "<body>%s</body></html>\n" % (title, title, head, body))


SCHEMAS = {"inventory": b'{"a": 1}\n', "advisories": b'{"b": 1}\n', "accepted": b'{"c": 1}\n', "exploited": b'{"d": 1}\n',
           "brief": b'{"e": 1}\n', "answer": b'{"f": 1}\n'}
GOOD = {
    "index.html": page("Home", '<h1 id="home">Home</h1><a href="guides/ci/#r%C3%A9sum%C3%A9">CI</a> <a href="#">up</a> <a href="#home">x</a>'
                       '<a href="https://example.com/x#y">elsewhere</a> <a href="mailto:a@example.com">mail</a>'
                       '<img src="/i.svg" alt=""><svg><title>Icon</title><use href="/i.svg#icon"/></svg>'
                       '<a href="https://github.com/fleetrune/fleetrune/blob/main/LICENSE">licence</a>'
                       '<dialog data-bundle="/pagefind/"></dialog>'),
    "guides/ci/index.html": page("CI", '<h2 id="résumé">R</h2><a href="../../">home</a> <a href="https://docs.fleetrune.com/schemas/inventory-v1.json">s</a>'
                                 '<img src="data:image/png;base64,AAAA" alt="">'),
    "old/index.html": '<!DOCTYPE html><html><head><title>x</title><meta http-equiv="refresh" content="0; url=/guides/ci/"></head></html>',
    "css/a.css": '/* url(https://example.com/) */ @font-face { src: url("../f.woff2") }',
    "js/a.js": 'document.createElementNS("http://www.w3.org/2000/svg", "svg"); // a comment\n',
    "pagefind/pagefind.js": "new URL(`https://example.com${path}`);\n",
    "pagefind/pagefind-worker.js": "new URL(`https://example.com${path}`);\n",
    "pagefind/pagefind-entry.json": "{}",
    "f.woff2": "font",
    "i.svg": '<svg xmlns="http://www.w3.org/2000/svg"><style>a{}</style><symbol id="icon"/></svg>',
    "sitemap.xml": "<urlset><url><loc>https://docs.fleetrune.com/guides/ci/</loc></url></urlset>",
    "schemas/inventory-v1.json": SCHEMAS["inventory"].decode(),
    "schemas/inventory-v1.4.json": SCHEMAS["inventory"].decode(),
    "schemas/advisories-v1.json": SCHEMAS["advisories"].decode(),
    "schemas/accepted-v1.json": SCHEMAS["accepted"].decode(),
    "schemas/exploited-v1.json": SCHEMAS["exploited"].decode(),
    "schemas/brief-v1.1.json": SCHEMAS["brief"].decode(),
    "schemas/answer-v1.json": SCHEMAS["answer"].decode(),
}
# (name, file, content or what to add to the body or None to delete it, expected message)
BREAK = [
    ("link to a missing page", "index.html", '<a href="/nope/">x</a>', "broken link: /nope/"),
    ("link with the wrong letter case", "index.html", '<a href="/Guides/ci/">x</a>', "broken link: /Guides/ci/"),
    ("link out of a folder without a page", "index.html", '<a href="/guides/">x</a>', "broken link: /guides/"),
    ("absolute link to this site", "index.html", '<a href="https://docs.fleetrune.com/nope/">x</a>', "broken link"),
    ("http link to this site", "index.html", '<a href="http://docs.fleetrune.com/">x</a>', "use https"),
    ("missing anchor on another page", "index.html", '<a href="/guides/ci/#nope">x</a>', "missing anchor: /guides/ci/#nope"),
    ("missing anchor on the same page", "index.html", '<a href="#nope">x</a>', "missing anchor: #nope"),
    ("missing image", "index.html", '<img src="/nope.png">', "broken link: /nope.png"),
    ("missing symbol", "index.html", '<svg><use href="/i.svg#nope"/></svg>', "missing anchor: /i.svg#nope"),
    ("link to a missing repository file", "index.html", '<a href="https://github.com/fleetrune/fleetrune/blob/main/docs/NOPE.md">x</a>', "not a file in this repository"),
    ("sitemap entry without a page", "sitemap.xml", "<loc>https://docs.fleetrune.com/nope/</loc>", "broken link"),
    ("missing font", "css/a.css", "@font-face { src: url(/nope.woff2) }", "broken link: /nope.woff2"),
    ("script from another host", "index.html", '<script src="https://cdn.example.com/a.js"></script>', "other host: src of <script> loads from cdn.example.com"),
    ("protocol-relative script", "index.html", '<script src="//cdn.example.com/a.js"></script>', "other host: src of <script>"),
    ("style sheet from another host", "index.html", '<link rel="stylesheet" href="https://cdn.example.com/a.css">', "other host: <link rel=stylesheet>"),
    ("preconnect", "index.html", '<link rel="preconnect" href="https://fonts.example.com">', "other host: <link rel=preconnect>"),
    ("image from another host", "index.html", '<img src="https://img.example.com/a.png">', "other host: src of <img>"),
    ("srcset from another host", "index.html", '<img src="/i.svg" srcset="/i.svg 1x, https://img.example.com/a.png 2x">', "other host: srcset of <img>"),
    ("frame", "index.html", '<iframe src="https://video.example.com/"></iframe>', "other host: src of <iframe>"),
    ("form", "index.html", '<form action="https://forms.example.com/"></form>', "other host: action of <form>"),
    ("ping", "index.html", '<a href="/" ping="https://log.example.com/">x</a>', "other host: ping of <a>"),
    ("address in a data attribute", "index.html", '<div data-api="https://api.example.com/"></div>', "other host: data-api"),
    ("font from another host", "css/a.css", "@font-face { src: url(https://fonts.example.com/a.woff2) }", "other host: url() or @import"),
    ("@import", "css/a.css", '@import "https://fonts.example.com/a.css";', "other host: url() or @import"),
    ("fetch", "js/a.js", 'fetch("https://api.example.com/x")', "other host: script names https://api.example.com/x"),
    ("web socket", "js/a.js", 'new WebSocket("wss://api.example.com")', "other host: script names wss://"),
    ("protocol-relative fetch", "js/a.js", "fetch('//api.example.com/x')", "other host: script names //api.example.com"),
    ("fetch in the search script", "pagefind/pagefind.js", 'fetch("https://api.example.com/x")', "other host: script names https://api.example.com/x"),
    ("fetch from example.com in the search script", "pagefind/pagefind.js", "fetch(`https://example.com${path}`)", "other host: script names https://example.com"),
    ("example.com in another script", "js/a.js", "new URL(`https://example.com${path}`)", "other host: script names https://example.com"),
    ("search without its script", "pagefind/pagefind.js", None, "broken link: /pagefind/pagefind.js (search)"),
    ("search without its index", "pagefind/pagefind-entry.json", None, "broken link: /pagefind/pagefind-entry.json (search)"),
    ("redirect to another host", "old/index.html", '<meta http-equiv="refresh" content="0; url=https://example.com/">', "other host: redirect"),
    ("inline script", "index.html", "<script>x()</script>", "inline <script>"),
    ("JSON-LD", "index.html", '<script type="application/ld+json">{}</script>', "inline <script>"),
    ("data: script", "index.html", '<script src="data:text/javascript,x()"></script>', "uses a data: URL"),
    ("event handler", "index.html", '<button onclick="x()">x</button>', "onclick attribute"),
    ("javascript: link", "index.html", '<a href="javascript:x()">x</a>', "uses a javascript: URL"),
    ("srcdoc", "index.html", '<iframe srcdoc="x"></iframe>', "srcdoc attribute"),
    ("script in an SVG file", "i.svg", "<svg><script>x()</script></svg>", "i.svg:1: inline code"),
    ("style element", "index.html", "<style>a{}</style>", "<style> element"),
    ("style attribute", "index.html", '<td style="text-align:right">x</td>', "style attribute on <td>"),
    ("base element", "index.html", '<base href="/">', "<base> element"),
    ("second title", "index.html", "<title>Two</title>", "2 titles"),
    ("no title", "x/index.html", page("X", "").replace("<title>X</title>", ""), "x/index.html: no title"),
    ("no description", "x/index.html", page("X", "").replace('name="description"', 'name="other"'), "x/index.html: no description"),
    ("empty description", "x/index.html", page("X", "").replace("About X.", " "), "x/index.html: no description"),
    ("same title", "x/index.html", page("CI", "").replace("About CI.", "Other."), "same title as guides/ci/index.html"),
    ("same description", "x/index.html", page("X", "").replace("About X.", "About CI."), "same description as guides/ci/index.html"),
    ("changed brief schema", "schemas/brief-v1.1.json", " ", "schema differs from `fleetrune schema brief`"),
    ("changed released brief", "schemas/brief-v1.json", " ", "schema differs from schemas/brief-v1.json"),
    ("changed schema", "schemas/inventory-v1.json", " ", "schema differs from `fleetrune schema inventory`"),
    ("changed fixed copy", "schemas/inventory-v1.4.json", " ", "inventory-v1.4.json: schema differs from `fleetrune schema inventory`"),
    ("changed released inventory 1.3", "schemas/inventory-v1.3.json", " ", "schema differs from schemas/inventory-v1.3.json"),
    ("changed released inventory 1.2", "schemas/inventory-v1.2.json", " ", "schema differs from schemas/inventory-v1.2.json"),
    ("changed released inventory", "schemas/inventory-v1.1.json", " ", "schema differs from schemas/inventory-v1.1.json"),
    ("changed fixed copy of an older format", "schemas/inventory-v1.0.json", "{}", "schema differs from schemas/inventory-v1.0.json"),
    ("missing schema", "schemas/advisories-v1.json", None, "schema is not published"),
    ("unknown schema", "schemas/other-v1.json", "{}", "unexpected file in schemas/"),
    ("planning document, by name", "index.html", "See the PRD.", "unpublished document: PRD"),
    ("planning document, by file", "index.html", "<code>example-prd-v2.md</code>", "unpublished document: example-prd-v2.md"),
    ("review", "index.html", "found in the internal\nsecurity review", "unpublished document: internal security review"),
    ("contributing page", "contributing/build/index.html", page("Build", ""), "docs/contributing/ must not be published"),
    ("docs/README.md", "readme/index.html", page("Readme", ""), "docs/README.md must not be published"),
    ("no front page", "index.html", None, "index.html: missing"),
]


def self_test(tmp, base, repo):
    with open(os.path.join(repo, "schemas/inventory-v1.3.json"), encoding="utf-8") as f:
        GOOD["schemas/inventory-v1.3.json"] = f.read()
    with open(os.path.join(repo, "schemas/inventory-v1.2.json"), encoding="utf-8") as f:
        GOOD["schemas/inventory-v1.2.json"] = f.read()
    with open(os.path.join(repo, "schemas/inventory-v1.1.json"), encoding="utf-8") as f:
        GOOD["schemas/inventory-v1.1.json"] = f.read()
    with open(os.path.join(repo, "schemas/brief-v1.json"), encoding="utf-8") as f:
        GOOD["schemas/brief-v1.json"] = GOOD["schemas/brief-v1.0.json"] = f.read()

    def build(changes):
        site = os.path.join(tmp, "site")
        shutil.rmtree(site, ignore_errors=True)
        for name, text in {**GOOD, **changes}.items():
            if text is None:
                continue
            p = os.path.join(site, name)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
        return check(site, base, SCHEMAS, repo)[0]

    failed = 0
    got = build({})
    if got:
        failed += 1
        print("site-check: self-test: the good site must pass, got:", *got, sep="\n  ")
    for what, name, change, want in BREAK:
        if change is not None and name in GOOD:
            old = GOOD[name]
            change = old.replace("</body>", change + "</body>") if "</body>" in old else old + change
        got = build({name: change})
        if not any(want in p for p in got):
            failed += 1
            print("site-check: self-test: %s: expected a problem with %r, got:" % (what, want), *(got or ["none"]), sep="\n  ")
    print("site-check: self-test: 1 good and %d broken sites, %d wrong results" % (len(BREAK), failed))
    return 1 if failed else 0


def main():
    site, base, tmp = sys.argv[1:]
    repo = os.getcwd()
    if not base.endswith("/"):
        base += "/"
    if site == "--self-test":
        return self_test(tmp, "https://docs.fleetrune.com/", repo)
    schemas = {}
    for s in ("inventory", "advisories", "exploited", "accepted", "brief", "answer"):
        with open(os.path.join(tmp, s + ".json"), "rb") as f:
            schemas[s] = f.read()
    problems, counts = check(site, base, schemas, repo)
    for p in problems:
        print("site-check: FAIL " + p)
    print("site-check: %(pages)d pages, %(links)d links, %(resources)d resources checked" % counts)
    print("site-check: " + ("%d problems" % len(problems) if problems else "clean"))
    return 1 if problems else 0


sys.exit(main())
PY

"$PYTHON" "$TMP/site_check.py" "$SITE" "$SITE_URL" "$TMP"
