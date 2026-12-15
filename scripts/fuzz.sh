#!/usr/bin/env bash
# Runs every Go fuzz target in the module for a fixed time each.
#
#   scripts/fuzz.sh [FUZZTIME]        # default 5s per target (smoke run)
#   scripts/fuzz.sh --list            # print "<package dir> <FuzzName>" lines
#
# Targets are discovered with grep, so a new Fuzz* function is picked up
# without editing this script. A failing target leaves its reproducer in
# <package>/testdata/fuzz/<FuzzName>/ (Go's standard location); commit it as a
# regression case after fixing the bug.
set -euo pipefail

cd "$(dirname "$0")/.."
GO=${GO:-go}

list_targets() {
	# Fuzz targets live in _test.go files; skip testdata trees and build output.
	grep -rE --include='*_test.go' -l '^func Fuzz[A-Za-z0-9_]*\(' . |
		grep -vE '(^|/)(testdata|bin|dist|\.git)/' |
		LC_ALL=C sort |
		while IFS= read -r file; do
			dir=$(dirname "$file")
			sed -nE 's/^func (Fuzz[A-Za-z0-9_]*)\(.*/\1/p' "$file" | while IFS= read -r name; do
				printf '%s %s\n' "$dir" "$name"
			done
		done
}

if [[ "${1:-}" == "--list" ]]; then
	list_targets
	exit 0
fi

fuzztime=${1:-${FUZZTIME:-5s}}
targets=$(list_targets)
if [[ -z "$targets" ]]; then
	echo "fuzz: no Fuzz* targets found" >&2
	exit 1
fi

count=0
failed=()
while read -r dir name; do
	count=$((count + 1))
	echo "fuzz: $dir $name ($fuzztime)"
	# A target whose file is excluded by build constraints on this OS (for
	# example the Linux/macOS-only filesystem fuzzer) makes go test report
	# "no fuzz tests to fuzz" or match nothing; treat that as a skip.
	if ! out=$("$GO" test -run='^$' -fuzz="^${name}\$" -fuzztime="$fuzztime" "$dir" 2>&1); then
		echo "$out"
		failed+=("$dir $name")
		continue
	fi
	if grep -q 'no fuzz tests to fuzz\|no tests to run\|matches no fuzz tests' <<<"$out"; then
		echo "fuzz:   skipped (not built on $("$GO" env GOOS))"
	fi
done <<<"$targets"

if ((${#failed[@]} > 0)); then
	echo "fuzz: ${#failed[@]} of $count targets FAILED:" >&2
	printf '  %s\n' "${failed[@]}" >&2
	exit 1
fi
echo "fuzz: all $count targets passed ($fuzztime each)"
