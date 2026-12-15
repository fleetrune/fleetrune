#!/usr/bin/env bash
# Trust-boundary guard (S-01, S-02 and S-11 in docs/security/threat-model.md, A-18 in tests/README.md).
#
# Fails when the scanner (./cmd/fleetrune) can reach networking, subprocess,
# plugin or feed-client code, checked two independent ways:
#   1. the package graph: `go list -deps ./cmd/fleetrune` for each release
#      platform;
#   2. the linked binary: `go tool nm` on an unstripped build. Release builds
#      use -s -w, which removes the symbol table that nm reads, so the guard
#      builds its own copy with the same flags minus -s -w. This also catches
#      raw socket and exec system calls (syscall.Socket, unix.Connect,
#      syscall.ForkExec, ...) that need no forbidden package;
#   3. the linker's call graph (-ldflags=-dumpdep, linux and darwin), walked
#      backwards by TestScannerLinkGraph in tests/security: no network or
#      exec symbol is reachable, and filesystem-changing calls (mkdir,
#      rename, remove, chmod, ...) are reachable only through
#      internal/outdir, the one package that writes (scan-all --out).
# The fetcher is checked as a positive control: if the nm check cannot see
# net/http and syscall.Socket in fleetrune-advisories, the check itself is
# broken.
set -euo pipefail

cd "$(dirname "$0")/.."
GO=${GO:-go}
PLATFORMS=${GUARD_PLATFORMS:-"linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64"}

fail=0
forbidden_pkg='^(net|net/.*|os/exec|plugin|crypto/tls|github\.com/fleetrune/fleetrune/internal/feed(/.*)?)$'

for p in $PLATFORMS; do
	goos=${p%/*} goarch=${p#*/}
	deps=$(GOOS=$goos GOARCH=$goarch CGO_ENABLED=0 "$GO" list -deps ./cmd/fleetrune)
	if ! grep -q '^github.com/fleetrune/fleetrune/internal/scanner$' <<<"$deps"; then
		echo "guard: go list -deps output for $p does not contain internal/scanner; guard is broken" >&2
		exit 1
	fi
	if bad=$(grep -E "$forbidden_pkg" <<<"$deps"); then
		echo "guard: FAIL: cmd/fleetrune ($p) depends on forbidden packages:" >&2
		# shellcheck disable=SC2086 # one package path per line, no glob characters
		printf '  %s\n' $bad >&2
		fail=1
	else
		echo "guard: deps ok for $p ($(wc -l <<<"$deps" | tr -d ' ') packages, none forbidden)"
	fi
done

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
CGO_ENABLED=0 "$GO" build -trimpath -o "$tmp/fleetrune" ./cmd/fleetrune
CGO_ENABLED=0 "$GO" build -trimpath -o "$tmp/fleetrune-advisories" ./cmd/fleetrune-advisories

# nm lines look like "  1000a2b30 T net/http.(*Client).Do". Write the symbol
# lists to files first: grep -q on a pipe would SIGPIPE nm under pipefail.
"$GO" tool nm "$tmp/fleetrune" >"$tmp/fleetrune.nm"
"$GO" tool nm "$tmp/fleetrune-advisories" >"$tmp/fleetrune-advisories.nm"
forbidden_sym=' [A-Za-z] (net|net/http|os/exec|plugin|crypto/tls)\.'
if grep -qE "$forbidden_sym" "$tmp/fleetrune.nm"; then
	echo "guard: FAIL: fleetrune binary links forbidden symbols, e.g.:" >&2
	grep -E "$forbidden_sym" "$tmp/fleetrune.nm" | head -20 | sed 's/^/  /' >&2
	fail=1
else
	echo "guard: symbols ok: fleetrune links no net, net/http, os/exec, plugin or crypto/tls ($(wc -l <"$tmp/fleetrune.nm" | tr -d ' ') symbols checked)"
fi
# Raw socket and process-creation entry points, text symbols only (the
# data symbol syscall.ForkLock is linked by every program that opens files).
raw_sym=' [Tt] (syscall|golang\.org/x/sys/unix)\.(Socket|Socketpair|Connect|Bind|Listen|Accept|Accept4|Sendto|Sendmsg|SendmsgN|Exec|ForkExec|StartProcess|forkExec|Fork|Vfork|socket|connect|bind|listen|sendto|sendmsg)([^A-Za-z0-9_]|$)'
if grep -qE "$raw_sym" "$tmp/fleetrune.nm"; then
	echo "guard: FAIL: fleetrune binary links raw socket or process-creation functions, e.g.:" >&2
	grep -E "$raw_sym" "$tmp/fleetrune.nm" | head -20 | sed 's/^/  /' >&2
	fail=1
else
	echo "guard: symbols ok: fleetrune links no raw socket or process-creation function"
fi
if ! grep -qE ' [A-Za-z] net/http\.' "$tmp/fleetrune-advisories.nm" || ! grep -qE "$raw_sym" "$tmp/fleetrune-advisories.nm"; then
	echo "guard: positive control failed: net/http or syscall.Socket not visible in fleetrune-advisories; the nm check is broken" >&2
	exit 1
fi
echo "guard: positive control ok: fleetrune-advisories links net/http and syscall.Socket as expected"

# 3. Call-graph reachability, including the internal/outdir write rule.
if "$GO" test -count=1 -run '^TestScannerLinkGraph$' ./tests/security >"$tmp/linkgraph.out" 2>&1; then
	echo "guard: call graph ok: no network or exec symbol reachable; filesystem writes reachable only through internal/outdir (linux, darwin)"
else
	echo "guard: FAIL: call-graph check (TestScannerLinkGraph):" >&2
	sed 's/^/  /' "$tmp/linkgraph.out" | head -40 >&2
	fail=1
fi

exit "$fail"
