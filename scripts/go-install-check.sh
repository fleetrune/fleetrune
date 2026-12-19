#!/usr/bin/env bash
# go-install-check.sh: does `go install github.com/fleetrune/fleetrune/cmd/...@REF`
# work for the current commit? Go packs the repository into a module archive
# first and refuses file names such as the hostile ones in testdata/, which
# `go build` in a checkout never notices. testdata/go.mod keeps them out.
#
# Git is pointed at a local clone, so nothing has to be pushed. Dependencies
# come from the Go module proxy as usual.
set -euo pipefail
cd "$(dirname "$0")/.."

work="$(mktemp -d)"
trap 'chmod -R u+w "$work" 2>/dev/null || true; rm -rf -- "$work"' EXIT
git clone --quiet --no-hardlinks . "$work/repo"
commit="$(git rev-parse HEAD)"

export GIT_CONFIG_COUNT=2
export GIT_CONFIG_KEY_0="url.file://$work/repo.insteadOf" GIT_CONFIG_VALUE_0="https://github.com/fleetrune/fleetrune"
export GIT_CONFIG_KEY_1="protocol.file.allow" GIT_CONFIG_VALUE_1="always"
export GOPRIVATE="github.com/fleetrune/*" GOMODCACHE="$work/mod" GOBIN="$work/bin" GOFLAGS=""

cd "$work"
for program in fleetrune fleetrune-advisories fleetrune-upload; do
  "${GO:-go}" install -trimpath "github.com/fleetrune/fleetrune/cmd/$program@$commit"
  version="$("$work/bin/$program" --version)"
  echo "$version"
  case "$version" in
    *"${commit:0:12}"* | "$program "[0-9]*.[0-9]*.[0-9]*) ;;
    *) echo "go-install-check: unexpected version" >&2; exit 1 ;;
  esac
  case "$version" in
    *-dev*) echo "go-install-check: reports the development version, not the installed one" >&2; exit 1 ;;
  esac
done
echo "go-install-check: OK ($commit)"
