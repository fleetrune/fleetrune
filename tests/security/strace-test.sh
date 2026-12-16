#!/bin/sh
# strace-test.sh: syscall-level proof of S-01, S-02 and S-04
# (docs/security/threat-model.md) and A-06 and A-07 (tests/README.md) on
# Linux. It builds the scanner, scans copies of the fixtures in every output
# format with and without --advisories and --include-composer, once with
# --accepted and once with a Composer dataset and --exploited, traces every
# syscall of every thread with strace, and fails (exit 1) on:
#   - any socket, connect, bind, listen, accept, sendto, sendmsg, recvfrom,
#     recvmsg or socketpair call;
#   - any execve other than the initial one, or a clone/fork/vfork followed
#     by execve;
#   - any open/openat/openat2/creat with a write, create, truncate or append
#     flag;
#   - any write/pwrite/writev to a descriptor other than 1 and 2;
#   - any unlink, rename, mkdir, rmdir, chmod, chown, utime(s), truncate,
#     link or symlink call (or their *at variants);
#   - any path opened that is not in the scan plan (scan --dry-run) or the
#     short list of Go runtime paths below; any secret-canary file opened;
#   - for the traced `fleetrune scan-all` run, the one command that writes:
#     any of the above outside its --out directory. Inside --out it may
#     mkdir the directory, create, write, fsync and rename its temporary
#     files and remove its probe file, and nothing else. It may also hold
#     the directories above --out as O_PATH|O_DIRECTORY handles, to check
#     who could rename them; such a handle cannot read or list anything;
#   - a change to the scanned tree (content, mode, size, mtime, ctime);
#   - any lookup of /etc/resolv.conf, /etc/nsswitch.conf, /etc/hosts,
#     /etc/localtime or zoneinfo (DNS or time zone code being reached).
# It prints every distinct path opened, so a reviewer can judge the list.
#
# Run it in a throwaway container (needs ptrace):
#   docker run --rm --cap-add=SYS_PTRACE -v "$PWD":/src:ro -w /src golang:1.27 \
#     sh tests/security/strace-test.sh
# The script installs strace and python3 with apt-get when they are missing.
set -eu

if [ "$(uname -s)" != Linux ]; then
	echo "strace-test.sh: Linux only (run it in the container shown in the header)" >&2
	exit 2
fi
if ! command -v strace >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
	if [ "$(id -u)" = 0 ] && command -v apt-get >/dev/null 2>&1; then
		apt-get update -qq >/dev/null && apt-get install -y -qq strace python3 >/dev/null
	else
		echo "strace-test.sh: strace and python3 are required" >&2
		exit 2
	fi
fi

SRC=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d /tmp/fleetrune-strace.XXXXXX)
trap 'rm -rf "$WORK"' EXIT
export GOFLAGS=-buildvcs=false
(cd "$SRC" && go build -o "$WORK/fleetrune" ./cmd/fleetrune)
if [ "${STRACE_SELFTEST:-}" = 1 ]; then
	# Checker self-test: a stand-in that reads a canary, writes a file and
	# opens a socket before running the real scanner. The script must fail.
	mv "$WORK/fleetrune" "$WORK/fleetrune.real"
	cat >"$WORK/fleetrune" <<SELF
#!/bin/sh
cat "$WORK/sites/standard/wp-config.php" >/dev/null 2>&1
: > "$WORK/sites/standard/selftest-write"
python3 -c 'import socket; socket.socket().close()' 2>/dev/null
exec "$WORK/fleetrune.real" "\$@"
SELF
	chmod +x "$WORK/fleetrune"
fi

mkdir -p "$WORK/sites" "$WORK/traces" "$WORK/out"
for s in standard bedrock hostile subdir; do
	cp -a "$SRC/testdata/sites/$s" "$WORK/sites/$s"
done
cp "$SRC/testdata/advisories/sample-advisories.json" "$WORK/advisories.json"
cp "$SRC/testdata/advisories/sample-composer-advisories.json" "$WORK/composer-advisories.json"
cp "$SRC/testdata/advisories/sample-exploited.json" "$WORK/exploited.json"
cat >"$WORK/accepted.json" <<'ACC'
{"format": "fleetrune-accepted", "version": "1.0", "accepted": [
 {"advisory_id": "00000000-0000-4000-8000-000000000010", "component_type": "plugin",
  "slug": "agency-tools", "reason": "Reviewed.", "expires": "2026-01-01"}]}
ACC

snapshot() {
	# Content hash, mode, size, mtime and ctime of everything in the trees.
	(cd "$WORK/sites" && find . -print0 | sort -z | xargs -0 stat -c '%n %f %s %Y %Z' && \
		find . -type f -print0 | sort -z | xargs -0 sha256sum) > "$1"
}
snapshot "$WORK/before.txt"

n=0
run() {
	# run NAME SITE ARGS...
	name=$1; site=$2; shift 2
	n=$((n + 1))
	strace -ff -qq -yy -s 64 -o "$WORK/traces/$name" -- \
		"$WORK/fleetrune" scan "$WORK/sites/$site" "$@" \
		>"$WORK/out/$name.stdout" 2>"$WORK/out/$name.stderr" </dev/null || true
	# The plan (no target file read) gives the allowlist for this run.
	"$WORK/fleetrune" scan "$WORK/sites/$site" "$@" --dry-run >"$WORK/out/$name.plan" 2>/dev/null || true
	echo "$name $site $*" >>"$WORK/runs.txt"
}

for site in standard hostile; do
	for fmt in text json markdown; do
		run "$site-$fmt" "$site" --format="$fmt"
		run "$site-$fmt-adv" "$site" --format="$fmt" --advisories="$WORK/advisories.json"
	done
done
for fmt in text json markdown; do
	run "bedrock-$fmt-composer" bedrock --format="$fmt" --include-composer
	run "bedrock-$fmt-composer-adv" bedrock --format="$fmt" --include-composer --advisories="$WORK/advisories.json"
done
run "subdir-json" subdir --format=json --core-dir=wp --content-dir=content
run "standard-json-accepted" standard --format=json --advisories="$WORK/advisories.json" --accepted="$WORK/accepted.json"
run "bedrock-json-exploited" bedrock --format=json --include-composer --advisories="$WORK/advisories.json" \
	--advisories="$WORK/composer-advisories.json" --exploited="$WORK/exploited.json"
run "standard-json-composer-missing" standard --format=json --include-composer

# scan-all: three sites from a sites file plus one argument, with the
# dataset and composer.lock. Its plan allowlist is the union of the sites'
# plans.
printf 'standard\t%s\nhostile %s\n# comment\n' "$WORK/sites/standard" "$WORK/sites/hostile" >"$WORK/sites.txt"
strace -ff -qq -yy -s 256 -o "$WORK/traces/scan-all" -- \
	"$WORK/fleetrune" scan-all --out="$WORK/inventories" --sites-file="$WORK/sites.txt" \
	--advisories="$WORK/advisories.json" --advisories="$WORK/composer-advisories.json" --exploited="$WORK/exploited.json" \
	--accepted="$WORK/accepted.json" --include-composer "$WORK/sites/bedrock" \
	>"$WORK/out/scan-all.stdout" 2>"$WORK/out/scan-all.stderr" </dev/null || true
: >"$WORK/out/scan-all.plan"
for s in standard hostile bedrock; do
	"$WORK/fleetrune" scan "$WORK/sites/$s" --include-composer --dry-run >>"$WORK/out/scan-all.plan" 2>/dev/null || true
done
echo "scan-all * --advisories composer-advisories.json --exploited --accepted --sites-file" >>"$WORK/runs.txt"
for s in standard hostile bedrock; do
	if [ ! -s "$WORK/inventories/$s.json" ]; then
		echo "FAIL: scan-all wrote no $s.json" >&2
		cat "$WORK/out/scan-all.stderr" >&2
		exit 1
	fi
done

snapshot "$WORK/after.txt"
status=0
if ! cmp -s "$WORK/before.txt" "$WORK/after.txt"; then
	echo "FAIL: the scanned trees changed during the scans:" >&2
	diff "$WORK/before.txt" "$WORK/after.txt" | head -40 >&2
	status=1
fi

python3 - "$WORK" <<'PY' || status=1
import glob, os, re, sys, fnmatch
work = sys.argv[1]
sites = os.path.join(work, "sites")
runs = [l.split(" ", 2) for l in open(os.path.join(work, "runs.txt")).read().splitlines()]

NET = re.compile(r"^(socket|socketpair|connect|bind|listen|accept4?|sendto|sendmsg|sendmmsg|recvfrom|recvmsg|recvmmsg|getsockopt|setsockopt)\(")
MUTATE = re.compile(r"^(unlink|unlinkat|rename|renameat2?|mkdir|mkdirat|rmdir|chmod|fchmod|fchmodat2?|chown|fchown|lchown|fchownat|utime|utimes|utimensat|futimesat|truncate|ftruncate|link|linkat|symlink|symlinkat|mknod|mknodat|creat|setxattr|lsetxattr|fsetxattr|removexattr|lremovexattr|fremovexattr|mount|umount2|ptrace|kill)\(")
WRITE = re.compile(r"^(write|pwrite64|writev|pwritev2?)\((\d+)")
OPEN = re.compile(r'^(open|openat|openat2)\((?:AT_FDCWD<[^>]*>|(\d+)<([^>]*)>), "([^"]*)", (\{flags=)?([A-Z_|0-9x]+)')
RET = re.compile(r"= (-?\d+)(?:<([^>]*)>)?")
FORBIDDEN_PATHS = re.compile(r"resolv\.conf|nsswitch\.conf|/etc/hosts|localtime|zoneinfo|/etc/passwd|/etc/group|gai\.conf|host\.conf")
CANARY = re.compile(r"wp-config\.php|/\.env|auth\.json|/vendor(/|$)|/uploads(/|$)|debug\.log|composer\.json")
WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND", "O_TMPFILE")
# Paths the Go runtime opens on every start (GC huge page size, container
# CPU quota for GOMAXPROCS). They are read-only and reveal nothing.
RUNTIME_OK = [r"^/sys/kernel/mm/transparent_hugepage/hpage_pmd_size$", r"^/proc/\d+/cgroup$",
              r"^/proc/\d+/mountinfo$", r"^/sys/fs/cgroup(/.*)?$"]

def plan_patterns(plan_text, root):
    pats = set()
    for line in plan_text.splitlines():
        for tok in line.split():
            tok = tok.strip("`,")
            if tok.startswith(("wp-", "web/", "plugins", "themes", "mu-plugins", "composer.lock")) or "/plugins" in tok or "/themes" in tok or "/mu-plugins" in tok or tok.endswith("version.php"):
                pats.add(tok)
    return pats

def allowed_in_root(rel, pats):
    if rel in ("", "."):
        return True
    for p in pats:
        pp = p.split("/")
        rr = rel.split("/")
        # a pattern or any directory prefix of it (handles opened for *at calls)
        if len(rr) <= len(pp) and all(fnmatch.fnmatchcase(r, q) for r, q in zip(rr, pp)):
            return True
    return False

QUOTED = re.compile(r'"([^"]*)"')
FDPATH = re.compile(r"\d+<([^>]*)>")
outdir = os.path.join(work, "inventories")

def in_outdir(p):
    return p == outdir or p.startswith(outdir + "/")

def outdir_ancestor(target, flags):
    # A directory above --out, held only for its owner and mode (O_PATH
    # gives no read access; strace prints its access mode as O_RDONLY),
    # never an ordinary open.
    return ((outdir + "/").startswith(target.rstrip("/") + "/") and target != outdir
            and {"O_PATH", "O_DIRECTORY"} <= set(flags.split("|")) <= {"O_PATH", "O_DIRECTORY", "O_CLOEXEC", "O_NOFOLLOW", "O_RDONLY"})

assert outdir_ancestor("/", "O_RDONLY|O_CLOEXEC|O_PATH|O_DIRECTORY") and outdir_ancestor(work, "O_PATH|O_DIRECTORY")
assert not outdir_ancestor(work, "O_RDONLY|O_DIRECTORY|O_CLOEXEC") and not outdir_ancestor("/", "O_PATH")
assert not outdir_ancestor(sites, "O_PATH|O_DIRECTORY") and not outdir_ancestor("/etc", "O_PATH|O_DIRECTORY")

def outdir_only(line):
    # Every path in the call (quoted arguments resolved against AT_FDCWD or
    # a directory descriptor, and descriptor paths) is in --out.
    paths = [q for q in QUOTED.findall(line) if q.startswith("/")]
    paths += FDPATH.findall(line.split(" = ")[0])
    return bool(paths) and all(in_outdir(p) for p in paths)

fail = []
all_paths = {}
for name, site, args in runs:
    scanall = site == "*"
    plan = open(os.path.join(work, "out", name + ".plan")).read()
    if scanall:
        roots = [os.path.join(sites, s) for s in ("standard", "hostile", "bedrock")]
    else:
        roots = [os.path.join(sites, site)]
    pats = plan_patterns(plan, roots[0])
    files = sorted(glob.glob(os.path.join(work, "traces", name + ".*")))
    execs = 0
    for f in files:
        for line in open(f, errors="replace"):
            line = line.strip()
            if line.startswith(("---", "+++")):
                continue
            if NET.match(line):
                fail.append(f"{name}: network syscall: {line[:160]}")
            if MUTATE.match(line):
                allowed = scanall and re.match(r"^(mkdirat|mkdir|renameat2?|rename|unlinkat|unlink|fchmod)\(", line) and outdir_only(line)
                if not allowed:
                    fail.append(f"{name}: mutating syscall: {line[:200]}")
            if line.startswith(("execve(", "execveat(")):
                execs += 1
            if re.match(r"^(fork|vfork)\(", line):
                fail.append(f"{name}: process creation: {line[:160]}")
            m = WRITE.match(line)
            if m and m.group(2) not in ("1", "2") and not (scanall and outdir_only(line)):
                fail.append(f"{name}: write to fd {m.group(2)}: {line[:160]}")
            m = OPEN.match(line)
            if not m:
                if line.startswith(("open(", "openat(", "openat2(", "creat(")):
                    fail.append(f"{name}: unparsed open: {line[:200]}")
                continue
            flags = m.group(6)
            if any(w in flags for w in WRITE_FLAGS) and not (scanall and outdir_only(line)):
                fail.append(f"{name}: open with write flag: {line[:200]}")
            r = RET.search(line[line.rfind(")"):] if ")" in line else line)
            target = None
            if r and r.group(2):
                target = r.group(2)
            else:
                base = m.group(3) or ""
                target = os.path.normpath(os.path.join(base, m.group(4))) if not m.group(4).startswith("/") else m.group(4)
            ok = r is not None and not r.group(1).startswith("-")
            all_paths.setdefault(target, set()).add("ok" if ok else "failed")
            if FORBIDDEN_PATHS.search(target):
                fail.append(f"{name}: forbidden lookup {target}")
            if CANARY.search(target) and target.startswith(sites):
                fail.append(f"{name}: canary/never-read file opened: {target}")
            root = next((r for r in roots if target.startswith(r + "/") or target == r), None)
            if root is not None:
                rel = os.path.relpath(target, root)
                if not allowed_in_root(rel, pats):
                    fail.append(f"{name}: opened {rel} which is not in the scan plan")
            elif target == os.path.join(work, "advisories.json") and "--advisories" in args:
                pass
            elif target == os.path.join(work, "composer-advisories.json") and "composer-advisories.json" in args:
                pass
            elif target == os.path.join(work, "exploited.json") and "--exploited" in args:
                pass
            elif target == os.path.join(work, "accepted.json") and "--accepted" in args:
                pass
            elif scanall and (in_outdir(target) or target == os.path.join(work, "sites.txt")):
                pass
            elif scanall and outdir_ancestor(target, flags):
                pass
            elif target.startswith(sites):
                fail.append(f"{name}: opened a path in another fixture: {target}")
            elif any(re.match(p, target) for p in RUNTIME_OK):
                pass
            else:
                fail.append(f"{name}: opened a path outside the scan root and the runtime allowlist: {target}")
        # stat-like lookups outside the root are listed, not failed: Open
        # compares the root with "/" and $HOME by device and inode.
    if execs != 1:
        fail.append(f"{name}: {execs} execve calls (want exactly the initial one)")

print("Distinct paths opened across all runs (ok/failed):")
shown = set()
for p in sorted(all_paths):
    disp = re.sub(r"^/proc/\d+/", "/proc/<pid>/", p.replace(sites, "<sites>").replace(work, "<work>"))
    if disp in shown:
        continue
    shown.add(disp)
    print("  ", disp, "/".join(sorted(all_paths[p])))
if fail:
    print(f"\nFAIL: {len(fail)} violation(s):", file=sys.stderr)
    for f in fail[:80]:
        print("  " + f.replace(work, "<work>"), file=sys.stderr)
    sys.exit(1)
print(f"\nOK: {len(runs)} traced scans, no network, exec, out-of-plan open, or write outside the scan-all --out directory.")
PY

# atime (documented as best effort): O_NOATIME is used for files the user
# owns. Report what happened on this mount; do not fail on it.
f="$WORK/sites/standard/wp-content/plugins/hello.php"
touch -a -d '2001-01-01 00:00:00' "$f"
"$WORK/fleetrune" scan "$WORK/sites/standard" --format=json >/dev/null 2>&1 || true
echo "atime of hello.php after a scan (was 2001-01-01): $(stat -c %x "$f")"

exit $status
