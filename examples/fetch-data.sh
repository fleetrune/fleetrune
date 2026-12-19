#!/bin/sh
# fetch-data.sh: refresh the data before nightly.sh, in a job of its own.
#
# Usage:
#   fetch-data.sh
#   fetch-data.sh --help
#
# Put WORDFENCE_API_KEY in ~/fleetrune/wordfence.env (mode 0600).
# Set FLEETRUNE_ADVISORIES to the full program path if needed.
# Print only failures, so cron sends no mail on success.
set -eu
umask 077
case "${1:-}" in
  -h | --help) awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; exit 0 ;;
esac
if [ "$#" -ne 0 ]; then echo "fetch-data.sh: takes no arguments; see fetch-data.sh --help" >&2; exit 2; fi
PATH="$PATH:/usr/local/bin:/opt/homebrew/bin"
export PATH
fetch=${FLEETRUNE_ADVISORIES:-fleetrune-advisories}
if ! path=$(command -v "$fetch") || [ ! -f "$path" ] || [ ! -x "$path" ]; then
  echo "fetch-data.sh: cannot find fleetrune-advisories on PATH; set FLEETRUNE_ADVISORIES=/path/to/fleetrune-advisories" >&2
  exit 2
fi
# shellcheck source=/dev/null
. "$HOME/fleetrune/wordfence.env"
export WORDFENCE_API_KEY
# Try both even if a source fails. Keep the first failure for cron.
code=0
refresh() {
  out=$("$path" fetch "--source=$1" --out-dir="$HOME/fleetrune/data" "--timeout=$2" 2>&1) || {
    failed=$?
    printf 'fetch failed (%s): %s\n' "$1" "$out" >&2
    if [ "$code" -eq 0 ]; then code=$failed; fi
  }
}
refresh all 15m
unset WORDFENCE_API_KEY
refresh releases 30m
exit "$code"
