#!/usr/bin/env bash
# Run the commands in FleetRune's Markdown files and check their links.
#
# Which files: every Markdown file Git knows about or would add (tracked, and
# untracked unless ignored), so a new document is checked without being
# registered anywhere. Files below a testdata/ directory are fixtures and are
# skipped, except README.md files. Give file names to check only those.
#
# Commands. Every fenced block marked sh, bash, shell or console runs in a
# fresh copy of the repository (one copy per document, blocks in document
# order, one shell per document, so variables, `cd` and files carry over from
# block to block):
#   - console blocks: only lines starting with "$ " are commands (a trailing
#     "\" continues them); the other lines are output, see below;
#     output before the first command is an error unless the block is skipped;
#   - sh, bash and shell blocks: every statement (lines are joined until
#     `bash -n` accepts them).
# Output. What a console block shows after a command must be in what the command
# printed, in that order, on either stream. "[...]" stands for anything, also in
# the middle of a line. Not compared: how lines are wrapped, dates, times,
# ages, and the version and platform of a source build. Keep the sample files as shipped.
# Commands that use fixed dates must set an explicit age limit.
#
# Commands run with HOME and TMPDIR inside the sandbox, stdin from /dev/null,
# COLUMNS=100, and the freshly built programs first on PATH. "/tmp/fleetrune-" in a command is rewritten into the sandbox.
# The umask is 002, as for users with a private group on Debian: directories
# are then group-writable unless the command says otherwise, and scan-all
# refuses to write below such a directory.
#
# Expected exit status. A statement that starts with one of the
# programs may exit 0 or 1 (and 5 when it uses --fail-on, 141
# when a pipe reader such as `head` closes early); every other statement must
# exit 0, and every later stage of a pipeline must exit 0. Stderr containing
# "unknown flag", "needs a value", "Run 'fleetrune help", "syntax error" or
# "command not found" is a failure unless exit 2 is expected.
#
# Comments. These blocks get pasted into a terminal, and zsh, the shell of
# macOS, has no comments there: in `rm -r a  # b c` it takes #, b and c for
# more files to delete. A comment behind a command or inside a statement is a
# failure, also in a skipped block. One on a line of its own only prints
# "command not found: #", and is a failure when it has a character that the
# shell acts on (quotes ` ; & | < > $ ( ) !): an apostrophe swallows the next
# lines. Put such text above the block, and output in a block of its own.
#
# Markers, in an HTML comment on the line before the block (blank lines in
# between are allowed):
#   <!-- docs-check: skip (reason) -->  do not run the block; the reason is
#                                      required
#   <!-- docs-check: exit N -->         every statement in the block must exit
#                                      N; a reason in parentheses may follow
# An unknown or malformed marker, or a marker not followed by a code block,
# is a failure. In docs/ and README.md, mark plain text and Markdown examples
# with a reason too, so no report slips past the console comparison. Generated
# blocks are checked by docsgen. A statement that uses sudo, ssh, scp, curl, wget, git clone
# or docker is never run: without a skip marker it is a failure.
#
# Front matter (a "---" block at the very top of a file) is not checked.
# Generated blocks, <!-- BEGIN GENERATED: NAME --> to <!-- END GENERATED -->,
# may be empty or filled; tools/docsgen owns what is between the markers. A
# marker without its pair is a failure here.
#
# Links. Every relative link and image in every checked file must point to an
# existing file or directory inside the repository, with the same letter case
# (macOS disks hide case mistakes that break on GitHub), and an anchor
# (#section) must match a heading of the target Markdown file, using GitHub's
# rules (lower case, punctuation removed, spaces to "-", "-1", "-2" for
# repeated headings). When all files are checked, every Markdown file under
# docs/, at any depth, must be reachable by following links from
# docs/README.md or README.md.
#
# Needs: bash (3.2 or newer), git, go, python3, jq, rsync, tar. No network after the
# Go module cache has golang.org/x/sys. Writes only below a temporary
# directory, which it removes.
#
# Usage: scripts/docs-check.sh [FILE.md...]   (or: make docs-check)
# Exit 0: clean. 1: a command or link failed. 2: setup problem.
set -uo pipefail

cd "$(dirname "$0")/.." || exit 2
GO=${GO:-go}
PYTHON=${PYTHON:-python3}

need() {
	command -v "$1" >/dev/null 2>&1 && return 0
	echo "docs-check: needs $1 ($2)" >&2
	exit 2
}
need git "to list the Markdown files"
need "$GO" "to build the programs"
need "$PYTHON" "to read the Markdown files; set PYTHON=... for another interpreter"
need jq "the documented examples pipe JSON into jq"
need rsync "the snapshot guide copies local test sites with it"
need tar "to copy the repository into the sandbox"
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || {
	echo "docs-check: run it in a Git checkout of FleetRune" >&2
	exit 2
}
REPO=$(pwd -P)

TMP=$(mktemp -d "${TMPDIR:-/tmp}/fleetrune-docs-check.XXXXXX") || exit 2
TMP=$(cd "$TMP" && pwd -P) || exit 2
# shellcheck disable=SC2329 # called by the EXIT trap
cleanup() {
	chmod -R u+w "$TMP" 2>/dev/null
	rm -rf "$TMP"
}
trap cleanup EXIT
umask 022
trap 'exit 130' INT TERM

BIN=$TMP/bin
SB=$TMP/sandbox
mkdir -p "$BIN" "$SB"

# The documents: arguments, or every Markdown file Git tracks or would add.
DOCS=()
if [ $# -gt 0 ]; then
	for f in "$@"; do
		[ -f "$f" ] || {
			echo "docs-check: $f: no such file" >&2
			exit 2
		}
		DOCS+=("${f#./}")
	done
else
	while IFS= read -r -d '' f; do
		case "/$f" in
		*/testdata/*/README.md | */testdata/README.md) ;;
		*/testdata/*) continue ;;
		esac
		[ -f "$f" ] && DOCS+=("$f")
	done < <(git ls-files -z -c -o --exclude-standard -- '*.md' | LC_ALL=C sort -z -u)
fi
[ ${#DOCS[@]} -gt 0 ] || {
	echo "docs-check: no Markdown files found" >&2
	exit 2
}

# Go keeps its caches and settings where they are, although HOME changes.
GOMODCACHE=$("$GO" env GOMODCACHE) GOCACHE=$("$GO" env GOCACHE)
GOPATH=$("$GO" env GOPATH) GOENV=$("$GO" env GOENV)
export GOMODCACHE GOCACHE GOPATH GOENV

echo "docs-check: building the programs"
for c in fleetrune fleetrune-advisories fleetrune-upload; do
	CGO_ENABLED=0 "$GO" build -trimpath -o "$BIN/$c" "./cmd/$c" || {
		echo "docs-check: go build ./cmd/$c failed" >&2
		exit 2
	}
done

# One archive of the working tree (tracked and untracked files, not ignored
# ones such as bin/ and dist/), unpacked once per document.
while IFS= read -r -d '' f; do
	if [ -e "$f" ] || [ -L "$f" ]; then printf '%s\0' "$f"; fi
done < <(git ls-files -z -c -o --exclude-standard) >"$TMP/files.lst"
tar -c -f "$TMP/repo.tar" --null -T "$TMP/files.lst" || {
	echo "docs-check: could not archive the working tree" >&2
	exit 2
}

# extract.py prints one record per statement:
# kind<TAB>expected<TAB>line<TAB>command<TAB>output,
# with newlines in commands and in the expected output encoded as \x1f. kind is "fr" (starts with
# one of the programs), "other", "SKIP" (a statement in a
# skipped block), "DENY" (would need a skip marker) or "BAD" (a marker
# problem; the command field holds the message).
cat >"$TMP/extract.py" <<'PY'
import re, subprocess, sys

path = sys.argv[1]
lines = open(path, encoding="utf-8").read().split("\n")
if lines[0] == "---" and "---" in lines[1:]:  # front matter; keep the line numbers
    end = lines.index("---", 1)
    lines[: end + 1] = [""] * (end + 1)
fence = re.compile(r"^(\s*)(`{3,}|~{3,})\s*([\w+-]*)[^`]*$")
anymarker = re.compile(r"<!--\s*docs-check\b(.*?)-->")
skip_re = re.compile(r"^:\s*skip\s+\((.*\S.*)\)\s*$")
exit_re = re.compile(r"^:\s*exit\s+(\d+)(\s+\(.*\S.*\))?\s*$")
deny = re.compile(r"(^|[\s;&|(`])(sudo|ssh|scp|curl|wget|docker|git\s+clone)(\s|$)")
RUN = ("sh", "bash", "shell", "console")


def out(kind, exp, ln, text, shown=""):
    print("\t".join([kind, exp, str(ln)] + [x.replace("\t", " ").replace("\n", "\x1f") for x in (text, shown)]))


def complete(stmt):
    return subprocess.run(["bash", "-n", "-c", stmt], capture_output=True).returncode == 0


def comment_in(stmt):
    """The first comment in a statement, outside quotes."""
    quote, word, k = "", True, 0
    while k < len(stmt):
        c = stmt[k]
        if quote:
            if c == "\\" and quote == '"':
                k += 1
            elif c == quote:
                quote = ""
        elif c == "\\":
            k += 1
            word = word and stmt[k : k + 1] == "\n"
        elif c == "#" and word:
            return stmt[k:].split("\n")[0]
        elif c in "'\"":
            quote, word = c, False
        else:
            word = c in " \t\n;&|("
        k += 1
    return ""


def is_fr(cmd):
    first = cmd.lstrip().split(None, 1)
    return bool(first) and first[0] in ("fleetrune", "fleetrune-advisories", "fleetrune-upload")


generated = False
pending = None  # (line, "skip"|"exit", value)
i = 0
while i < len(lines):
    l = lines[i]
    if l.startswith("<!-- BEGIN GENERATED: "):
        generated = True
    elif l == "<!-- END GENERATED -->":
        generated = False
    m = anymarker.search(re.sub(r"`+[^`]*`+", "", l))  # not in inline code
    if m:
        body = m.group(1)
        if pending:
            out("BAD", "-", pending[0], "docs-check marker not followed by a code block")
        s, e = skip_re.match(body), exit_re.match(body)
        if s:
            pending = (i + 1, "skip", s.group(1))
        elif e:
            pending = (i + 1, "exit", e.group(1))
        else:
            out("BAD", "-", i + 1, "malformed docs-check marker (use 'skip (reason)' or 'exit N [(reason)]'): " + l.strip())
            pending = None
        i += 1
        continue
    f = fence.match(l)
    if not f:
        if l.strip() and pending:
            out("BAD", "-", pending[0], "docs-check marker not followed by a code block")
            pending = None
        i += 1
        continue
    indent, ticks, lang = f.group(1), f.group(2), f.group(3).lower()
    start = i + 1
    j = start
    close = re.compile(r"^\s*" + re.escape(ticks[0]) + "{%d,}\\s*$" % len(ticks))
    while j < len(lines) and not close.match(lines[j]):
        j += 1
    body = [b[len(indent):] if b.startswith(indent) else b for b in lines[start:j]]
    i = j + 1
    mk, pending = pending, None
    skipped = mk and mk[1] == "skip"
    if lang not in RUN:
        if (path == "README.md" or path.startswith("docs/")) and lang in ("", "text", "markdown") and not generated and not skipped:
            out("BAD", "-", start, "use console with a $ command for output, or docs-check: skip (reason)")
        continue
    stmts = []  # [line number, text, output shown]
    if lang == "console":
        k = 0
        while k < len(body):
            b = body[k]
            if b.startswith("$ "):
                cmd, ln = b[2:], start + k + 1
                while cmd.endswith("\\") and k + 1 < len(body):
                    k += 1
                    cmd = cmd[:-1] + " " + body[k].strip()
                stmts.append([ln, cmd, ""])
            elif stmts:
                stmts[-1][2] += b + "\n"
            elif b.strip() and not skipped:
                out("BAD", "-", start + k + 1, "console output needs a $ command first")
                break
            k += 1
    else:
        cur, ln0 = "", None
        for k, b in enumerate(body):
            if not cur and b.strip().startswith("#"):
                if re.search(r"""['"`;&|<>$()!]""", b):
                    out("BAD", "-", start + k + 1, "a pasted comment with a character that the shell acts on: " + b.strip())
                continue
            if not cur and not b.strip():
                continue
            if not cur:
                ln0 = start + k + 1
            cur = cur + ("\n" if cur else "") + b
            if cur.endswith("\\"):
                continue
            if complete(cur):
                stmts.append([ln0, cur, ""])
                cur = ""
        if cur:
            stmts.append([ln0, cur, ""])
    for ln, s, shown in stmts:
        if comment_in(s):
            out("BAD", "-", ln, "a comment behind a command, which zsh takes for arguments: " + comment_in(s))
            continue
        if mk and mk[1] == "skip":
            out("SKIP", "-", ln, s)
        elif "--accepted=examples/accepted.json" in s or "fleetrune validate examples/accepted.json" in s:
            out("BAD", "-", ln, "use a copy of the sample with a relative expiry date")
        elif re.search(r"--(?:advisories|exploited)=testdata/advisories/sample-", s) and "--max-advisory-age=" not in s and "--dry-run" not in s:
            out("BAD", "-", ln, "fixed sample date: give --max-advisory-age")
        elif "--releases=testdata/advisories/sample-" in s and "--max-release-age=" not in s:
            out("BAD", "-", ln, "fixed sample date: give --max-release-age")
        elif "inspect testdata/advisories/sample-" in s and "--max-age=" not in s:
            out("BAD", "-", ln, "fixed sample date: give --max-age")
        elif deny.search(s):
            out("DENY", "-", ln, s)
        else:
            out("fr" if is_fr(s) else "other", mk[2] if mk else "-", ln, s, shown.strip("\n"))
if pending:
    out("BAD", "-", pending[0], "docs-check marker not followed by a code block")
PY

# compare.py reports every console command whose output is not as shown.
cat >"$TMP/compare.py" <<'PY'
import os, re, sys

CHANGES = [
    (r"\d{4}-\d\d-\d\d([T ]\d\d:\d\d(:\d\d)?(\.\d+)?( UTC|Z)?)?", "DATE"),
    (r"\b(less than an hour|\d+ (minute|hour|day)s?)\b", "AGE"),
    (r"\b(\d+d )?\d+h( \d+m)?\b", "AGE"),
    (r"\b\d+\.\d+\.\d+-dev\b( \(go\S+ \S+\))?", "VERSION"),
    (r"FleetRune \d+\.\d+\.\d+\b", "FleetRune VERSION"),
    (r",\d+,DATE", ",AGE,DATE"),  # scan_age_days in CSV
    (r"\s+", " "),
]


def plain(text):
    for old, new in CHANGES:
        text = re.sub(old, new, text)
    return text.strip()


for record in open(sys.argv[1], encoding="utf-8"):
    kind, _, line, _, shown = record.rstrip("\n").split("\t")
    path = os.path.join(sys.argv[2], line + ".err")
    if kind not in ("fr", "other") or not shown:
        continue
    printed = plain(open(path, encoding="utf-8", errors="replace").read())
    pos = 0
    for part in shown.replace("\x1f", "\n").split("[...]"):
        part = plain(part)
        at = printed.find(part, pos)
        if at < 0:
            print("%s: the command does not print this: %s" % (line, part[:300]))
            break
        pos = at + len(part)
PY

total=0 pass=0 fail=0 skipped=0 helpers=0 helperfail=0
problems=()

for doc in "${DOCS[@]}"; do
	work="$SB/$(printf '%s' "$doc" | tr '/' '_')"
	mkdir -p "$work/repo" "$work/home" "$work/tmp" "$work/err"
	tar -x -f "$TMP/repo.tar" -C "$work/repo" || {
		problems+=("$doc: could not unpack the repository copy")
		continue
	}
	"$PYTHON" "$TMP/extract.py" "$doc" >"$work/stmts.tsv" || {
		problems+=("$doc: could not read the file")
		continue
	}
	while IFS=$'\t' read -r kind _ ln cmd _; do
		case "$kind" in
		BAD) problems+=("$doc:$ln: $cmd") ;;
		DENY) problems+=("$doc:$ln: needs a skip marker (network, remote or root command, not run): $(printf '%s' "$cmd" | tr '\037' ' ' | cut -c1-140)") ;;
		SKIP) skipped=$((skipped + 1)) ;;
		esac
	done <"$work/stmts.tsv"

	# Runner: one bash process per document, statements evaluated in order.
	# The single-quoted $ expressions are meant for the runner, not for here.
	# shellcheck disable=SC2016
	{
		echo 'cd "$1" || exit 1'
		echo 'umask 002'
		# Use the sample files, programs and alert level even on a machine
		# that runs the nightly job with other settings.
		echo 'unset FLEETRUNE_WORDFENCE FLEETRUNE ALERT_ON FAIL_ON_INCOMPLETE ALERT_COPY_WARNINGS RUN_DATE'
		printf 'export PATH=%q:"$PATH" HOME=%q TMPDIR=%q COLUMNS=100\n' "$BIN" "$work/home" "$work/tmp"
		while IFS=$'\t' read -r kind exp ln cmd _; do
			case "$kind" in fr | other) ;; *) continue ;; esac
			cmd=${cmd//$'\x1f'/$'\n'}
			cmd=${cmd//\/tmp\/fleetrune-/$work\/tmp\/fleetrune-}
			# Both streams in one file, in the order they were printed.
			printf 'eval %q </dev/null >"$ERRDIR/%s.err" 2>&1; ps=("${PIPESTATUS[@]}"); printf "%%s\\t%%s\\t%%s\\t%%s\\n" %q %q %q "${ps[*]}" >>"$RES"\n' \
				"$cmd" "$ln" "$kind" "$exp" "$ln"
		done <"$work/stmts.tsv"
	} >"$work/run.sh"
	: >"$work/results.tsv"
	RES=$work/results.tsv ERRDIR=$work/err \
		bash "$work/run.sh" "$work/repo" >/dev/null 2>&1 </dev/null

	while IFS=$'\t' read -r kind exp ln codes; do
		read -r -a cs <<<"$codes"
		first=${cs[0]:-0}
		cmdline=$(awk -F'\t' -v l="$ln" '$3==l {print $4; exit}' "$work/stmts.tsv" | tr '\037' ' ' | cut -c1-140)
		ok=1
		if [ "$exp" != "-" ]; then
			[ "$first" = "$exp" ] || ok=0
		elif [ "$kind" = fr ]; then
			case "$first" in
			0 | 1 | 141) ;;
			5) case "$cmdline" in *--fail-on*) ;; *) ok=0 ;; esac ;;
			*) ok=0 ;;
			esac
		else
			[ "$first" = 0 ] || ok=0
		fi
		# Later pipeline stages must succeed.
		x=1
		while [ "$x" -lt "${#cs[@]}" ]; do
			[ "${cs[$x]}" = 0 ] || ok=0
			x=$((x + 1))
		done
		if [ "$exp" != 2 ] && grep -qE "unknown flag|needs a value|Run 'fleetrune help|syntax error|command not found" "$work/err/$ln.err" 2>/dev/null; then
			ok=0
		fi
		msg="$doc:$ln: exit [$codes], expected ${exp/-/default}: $cmdline :: $(head -c 300 "$work/err/$ln.err" 2>/dev/null | LC_ALL=C tr '\n' ' ')"
		if [ "$kind" = fr ]; then
			total=$((total + 1))
			if [ "$ok" = 1 ]; then pass=$((pass + 1)); else
				fail=$((fail + 1))
				problems+=("$msg")
			fi
		else
			helpers=$((helpers + 1))
			if [ "$ok" = 0 ]; then
				helperfail=$((helperfail + 1))
				problems+=("$msg")
			fi
		fi
	done <"$work/results.tsv"
	if ! "$PYTHON" "$TMP/compare.py" "$work/stmts.tsv" "$work/err" >"$work/comparison"; then
		problems+=("$doc: could not compare the output")
	fi
	while IFS= read -r line; do
		[ -n "$line" ] && problems+=("$doc:$line")
	done < "$work/comparison"
	ran=$(wc -l <"$work/results.tsv" | tr -d ' ')
	want=$(grep -cE $'^(fr|other)\t' "$work/stmts.tsv")
	[ "$ran" = "$want" ] || problems+=("$doc: only $ran of $want statements ran (did a command exit the shell?)")
done

# Relative links and anchors.
if ! "$PYTHON" - "$REPO" "${DOCS[@]}" >"$TMP/links.txt" <<'PY'
import os, re, sys
from urllib.parse import unquote

repo = sys.argv[1]
docs = sys.argv[2:]


def slug(h):
    h = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", h)  # [text](url) -> text
    h = re.sub(r"<[^>]+>", "", h).strip().lower()
    h = re.sub(r"[^\w\- ]", "", h)
    return h.replace(" ", "-")


def strip_code(text, inline=True):
    # Lines of fenced blocks become empty; inline code is removed (links in
    # it are not links), unless inline is False (headings keep it).
    out, fence = [], None
    for l in text.split("\n"):
        m = re.match(r"^\s*(`{3,}|~{3,})", l)
        if fence:
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence):
                fence = None
            out.append("")
            continue
        if m:
            fence = m.group(1)
            out.append("")
            continue
        out.append(re.sub(r"`+[^`]*`+", "", l) if inline else l)
    return out


def read(p):
    # The text of a file, with its front matter blanked.
    lines = open(p, encoding="utf-8").read().split("\n")
    if lines[0] == "---" and "---" in lines[1:]:
        end = lines.index("---", 1)
        lines[: end + 1] = [""] * (end + 1)
    return "\n".join(lines)


def unpaired_markers(lines):
    # Generated-block markers without their pair: (line number, message).
    found, begin = [], None
    for n, l in enumerate(lines, 1):
        l = l.strip()
        if l.startswith("<!-- BEGIN GENERATED"):
            if begin:
                found.append((begin, "generated block has no END marker"))
            begin = n
        elif l.startswith("<!-- END GENERATED"):
            if not begin:
                found.append((n, "END GENERATED without a BEGIN marker"))
            begin = None
    if begin:
        found.append((begin, "generated block has no END marker"))
    return found


cache = {}


def anchors(p):
    if p not in cache:
        seen, ids = {}, set()
        for l in strip_code(read(p), inline=False):
            m = re.match(r"^ {0,3}#{1,6}\s+(.*?)\s*#*\s*$", l)
            if m:
                s = slug(m.group(1))
                n = seen.get(s, 0)
                seen[s] = n + 1
                ids.add(s if n == 0 else "%s-%d" % (s, n))
            for a in re.findall(r'<a\s+(?:name|id)="([^"]+)"', l):
                ids.add(a)
        cache[p] = ids
    return cache[p]


def exact_case(path):
    # True if every component of path (below repo) exists with this spelling.
    rel = os.path.relpath(path, repo)
    cur = repo
    for part in rel.split(os.sep):
        if part in ("", "."):
            continue
        try:
            names = os.listdir(cur)
        except OSError:
            return False
        if part not in names:
            return False
        cur = os.path.join(cur, part)
    return True


bad = 0
links = {}  # document -> the files it links to
for doc in docs:
    p = os.path.join(repo, doc)
    stripped = strip_code(read(p))
    for line, msg in unpaired_markers(stripped):
        print("%s:%d: %s" % (doc, line, msg)); bad += 1
    text = "\n".join(stripped)
    links[doc] = set()
    targets = [(m.start(), m.group(1)) for m in re.finditer(r"\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)", text)]
    targets += [(m.start(), m.group(1)) for m in re.finditer(r"(?m)^ {0,3}\[[^\]]+\]:\s*<?(\S+?)>?(?:\s|$)", text)]
    for pos, t in targets:
        line = text.count("\n", 0, pos) + 1
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", t) or t.startswith("//"):
            continue
        f, _, a = t.partition("#")
        f = unquote(f)
        target = os.path.normpath(os.path.join(os.path.dirname(p), f)) if f else p
        where = "%s:%d" % (doc, line)
        if not (target == repo or target.startswith(repo + os.sep)):
            print("%s: link points outside the repository: %s" % (where, t)); bad += 1; continue
        if not os.path.exists(target):
            print("%s: broken link: %s" % (where, t)); bad += 1; continue
        if not exact_case(target):
            print("%s: link differs in letter case from the file name: %s" % (where, t)); bad += 1; continue
        links[doc].add(os.path.relpath(target, repo))
        if a and target.endswith(".md") and unquote(a) not in anchors(target):
            print("%s: missing anchor: %s" % (where, t)); bad += 1
if "README.md" in docs and "docs/README.md" in docs:
    reached, todo = set(), ["docs/README.md", "README.md"]
    while todo:
        doc = todo.pop()
        if doc in reached or doc not in links:
            continue
        reached.add(doc)
        todo.extend(links[doc])
    for doc in docs:
        if doc.startswith("docs/") and doc not in reached:
            print("%s: no link leads here from docs/README.md or README.md" % doc); bad += 1
elif "README.md" in docs and any(d.startswith("docs/") for d in docs):
    print("docs/README.md: missing, so the index of docs/ cannot be checked"); bad += 1
print("LINKBAD %d" % bad)
PY
then
	problems+=("the link check did not run to the end")
fi

linkbad=$(sed -n 's/^LINKBAD //p' "$TMP/links.txt")
echo
echo "docs-check: ${#DOCS[@]} Markdown files"
echo "docs-check: fleetrune commands run: $total, passed: $pass, failed: $fail; statements in skipped blocks: $skipped"
echo "docs-check: other statements run: $helpers, failed: $helperfail"
grep -v '^LINKBAD' "$TMP/links.txt"
echo "docs-check: broken links or anchors: ${linkbad:-?}"
status=0
if [ ${#problems[@]} -gt 0 ]; then
	echo
	printf 'docs-check: FAIL %s\n' "${problems[@]}"
	status=1
fi
[ "${linkbad:-1}" = 0 ] || status=1
if [ "$status" = 0 ]; then echo "docs-check: clean"; fi
exit "$status"
