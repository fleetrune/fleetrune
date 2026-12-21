#!/usr/bin/env bash
# Trust-boundary guard (S-01, S-02 and S-11 in docs/security/threat-model.md, A-18 in tests/README.md).
#
# Fails when the scanner (./cmd/fleetrune) can reach networking, subprocess,
# plugin, feed-client or uploader code, checked in three ways:
#   1. the package graph: `go list -deps ./cmd/fleetrune` for each release
#      platform and both Windows architectures;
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
#
# NOTICE, which is in every release archive, must name exactly the modules that
# the programs link, with their versions.
#
# The two programs with network code are checked as a positive control: if the
# nm check cannot see net/http and syscall.Socket in fleetrune-advisories and
# fleetrune-upload, the check itself is broken. They in turn must not contain
# the code that reads a website.
set -euo pipefail

cd "$(dirname "$0")/.."
GO=${GO:-go}
PLATFORMS=${GUARD_PLATFORMS:-"linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64"}

fail=0
forbidden_pkg='^(golang\.org/x/sys/windows(/.*)?|net|net/.*|os/exec|plugin|crypto/tls|github\.com/fleetrune/fleetrune/internal/(feed|upload)(/.*)?)$'
site_pkg='^(os/exec|plugin|github\.com/fleetrune/fleetrune/internal/(fsread|scanner|wordpress|composer)(/.*)?)$'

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
	if [[ $goos == windows ]]; then
		# A stub reader would pass the import check too.
		files=$(GOOS=$goos GOARCH=$goarch CGO_ENABLED=0 "$GO" list -f '{{join .GoFiles " "}}' ./internal/fsread)
		for file in root_windows.go nt_windows.go external_windows.go; do
			if [[ " $files " != *" $file "* ]]; then
				echo "guard: FAIL: $p lacks internal/fsread/$file" >&2
				fail=1
			fi
		done
	fi
	for c in fleetrune-advisories fleetrune-upload; do
		deps=$(GOOS=$goos GOARCH=$goarch CGO_ENABLED=0 "$GO" list -deps "./cmd/$c")
		if bad=$(grep -E "$site_pkg" <<<"$deps"); then
			echo "guard: FAIL: cmd/$c ($p) has network code and depends on packages that read a website or run programs:" >&2
			# shellcheck disable=SC2086 # one package path per line, no glob characters
			printf '  %s\n' $bad >&2
			fail=1
		fi
	done
done
((fail)) || echo "guard: deps ok: fleetrune-advisories and fleetrune-upload have no code that reads a website or runs programs"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
CGO_ENABLED=0 "$GO" build -trimpath -o "$tmp/fleetrune" ./cmd/fleetrune
networked="fleetrune-advisories fleetrune-upload"
for c in $networked; do
	CGO_ENABLED=0 "$GO" build -trimpath -o "$tmp/$c" "./cmd/$c"
done

# nm lines look like "  1000a2b30 T net/http.(*Client).Do". Write the symbol
# lists to files first: grep -q on a pipe would SIGPIPE nm under pipefail.
"$GO" tool nm "$tmp/fleetrune" >"$tmp/fleetrune.nm"
for c in $networked; do "$GO" tool nm "$tmp/$c" >"$tmp/$c.nm"; done

# The override must be absent even when the binary has no symbol table.
# Check the unstripped copy too, and require both matches in a test build.
for c in fleetrune $networked; do
	CGO_ENABLED=0 "$GO" build -trimpath -ldflags="-s -w" -o "$tmp/$c.release" "./cmd/$c"
	if LC_ALL=C grep -aqF FLEETRUNE_TEST_NOW "$tmp/$c.release" || grep -qF 'internal/clock.testNow' "$tmp/$c.nm"; then
		echo "guard: FAIL: $c contains the test clock" >&2
		fail=1
	fi
done
CGO_ENABLED=0 "$GO" build -trimpath -tags=fleetrune_testclock -o "$tmp/tagged" ./cmd/fleetrune
"$GO" tool nm "$tmp/tagged" >"$tmp/tagged.nm"
if ! LC_ALL=C grep -aqF FLEETRUNE_TEST_NOW "$tmp/tagged" || ! grep -qF 'internal/clock.testNow' "$tmp/tagged.nm"; then
	echo "guard: positive control failed: test clock missing from tagged scanner" >&2
	exit 1
fi
((fail)) || echo "guard: test clock found only in the tagged build"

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
for c in $networked; do
	if ! grep -qE ' [A-Za-z] net/http\.' "$tmp/$c.nm" || ! grep -qE "$raw_sym" "$tmp/$c.nm"; then
		echo "guard: positive control failed: net/http or syscall.Socket not visible in $c; the nm check is broken" >&2
		exit 1
	fi
	echo "guard: positive control ok: $c links net/http and syscall.Socket as expected"
done

# 3. Calls by DLL name need a source check as well as the link graph.
if "$GO" test -count=1 -run '^Test(ScannerLinkGraph|NoCgoOrUnsafeInScannerSources|WindowsBindings)$' ./tests/security >"$tmp/linkgraph.out" 2>&1; then
	echo "guard: call graph ok: no network or exec symbol reachable; filesystem writes reachable only through internal/outdir (linux, darwin)"
else
	echo "guard: FAIL: call graph or source check:" >&2
	sed 's/^/  /' "$tmp/linkgraph.out" | head -40 >&2
	fail=1
fi

# 4. NOTICE against the modules recorded in the binaries.
linked=$(for c in fleetrune $networked; do "$GO" version -m "$tmp/$c"; done | awk '$1 == "dep" { print $2 " (" $3 ")" }' | sort -u)
named=$(grep -oE '[a-z0-9.-]+\.[a-z]+/[^ ]+ \(v[0-9][^)]*\)' NOTICE | sort -u)
if [ -z "$linked" ]; then
	echo "guard: no module found in the binaries; the NOTICE check is broken" >&2
	exit 1
elif [ "$linked" = "$named" ]; then
	echo "guard: NOTICE ok: it names the linked modules and their versions"
else
	echo "guard: FAIL: NOTICE does not name the modules that are linked (compare the licence text too)" >&2
	printf '  linked: %s\n  NOTICE: %s\n' "${linked//$'\n'/, }" "${named//$'\n'/, }" >&2
	fail=1
fi

exit "$fail"
