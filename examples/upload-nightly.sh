#!/usr/bin/env bash
# upload-nightly.sh: run nightly.sh, then send the results that it has just
# reported to FleetRune Cloud. Nothing is scanned a second time, so the service
# gets what you got, with the same accepted findings, marks and packages.
#
# Usage:
#   upload-nightly.sh [DIR] --url=URL [OPTION...]
#   upload-nightly.sh --help
#
# DIR is "$HOME/fleetrune" unless you give one: the folder that nightly.sh uses.
# DIR/upload-list.txt says which report belongs to which site. The options are
# those of fleetrune-upload:
#   --send                                    send; without it you see what would be sent
#   --token-file=FILE                         where the token is
#   --include-composer or --remove-composer   needed when Composer packages are checked
#   --include-reasons or --remove-reasons     needed when there is an accepted.json
#   --remove-label
#
# Use this in cron in place of nightly.sh, not next to it. It prints what
# nightly.sh prints, and what the upload says when something was not sent. When all
# went well and nothing is new, it prints nothing. DIR/last-upload.txt has what
# the last upload said.
#
# Only results of this run are sent. A site that could not be copied or scanned
# has none: its last result is not sent in its place, and the upload names it.
#
# Exit codes, this script's own:
#   0, 3, 4, 5, 6  everything on the list was sent (without --send: is ready to be
#      sent); the number is that of nightly.sh
#   2  the check could not run or could not be compared, or the options or the
#      list are missing or wrong; nothing was sent
#   1  not everything was sent: no site could be checked, fleetrune-upload
#      ended with an error (what it said is printed), a site on the list was not
#      sent, or a result is not on the list
#
# Environment: FAIL_ON_INCOMPLETE, ALERT_ON, REMATCH_FAILED, WAIT_MINUTES and
# FLEETRUNE_WORDFENCE, as in nightly.sh.
set -uo pipefail
umask 077

help() { awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; }
die() { echo "upload-nightly.sh: $*" >&2; exit 2; }

case "${1:-}" in -h | --help) help; exit 0 ;; esac
base="$HOME/fleetrune"
case "${1:-}" in '' | -*) ;; *) base="$1"; shift ;; esac

# A mistake here shows up now, not after all sites were copied.
url=0
send=0
for option in "$@"; do
  case "$option" in
    --url=?*) url=1 ;;
    --send) send=1 ;;
    --token-file=?* | --include-composer | --remove-composer | --include-reasons | --remove-reasons | --remove-label) ;;
    *) die "cannot use $option; see upload-nightly.sh --help" ;;
  esac
done
if [ "$url" -eq 0 ]; then die "give the address of the service with --url=URL"; fi
if [ ! -f "$base/upload-list.txt" ] || [ ! -r "$base/upload-list.txt" ]; then die "cannot read $base/upload-list.txt; nothing was checked or sent"; fi

here="$(cd "$(dirname "$0")" && pwd)"
# Cron searches only /usr/bin and /bin.
PATH="$PATH:/usr/local/bin:/opt/homebrew/bin"
export PATH

# nightly.sh keeps what it has reported in a folder for each ALERT_ON, and makes
# that folder anew each time. So one that still has this mark is from an earlier
# run. inventories/DATE does not tell: it can have results of the same day from
# before, and another run can write to it while this one sends.
reported="$base/reported/${ALERT_ON:-high,exploited}"
for folder in "$reported" "$reported.old"; do
  if [ -d "$folder" ] && ! { : > "$folder/.before"; } 2> /dev/null; then die "cannot write to $folder; nothing was checked or sent"; fi
done

"$here/nightly.sh" "$base"
check=$?
if [ "$check" -ne 0 ]; then echo; fi
case "$check" in
  0 | 3 | 4 | 5 | 6) ;;
  *) echo "Nothing was sent to FleetRune Cloud, because the check did not finish (exit code $check)."
     exit 2 ;;
esac
if [ ! -f "$reported/when" ] || [ -e "$reported/.before" ]; then
  echo "Nothing was sent to FleetRune Cloud, because no site could be checked."
  exit 1
fi

said="$(fleetrune-upload "$reported/last" --sites="$base/upload-list.txt" "$@" 2>&1)"
upload=$?
printf '%s\n' "$said" 2> /dev/null > "$base/last-upload.txt" || :
if [ "$upload" -ne 0 ] || [ "$send" -eq 0 ]; then printf '%s\n' "$said"; fi
if [ "$upload" -ne 0 ]; then
  if [ "$send" -eq 1 ]; then echo "Not everything was sent to FleetRune Cloud (exit code $upload of fleetrune-upload)."; fi
  exit 1
fi
exit "$check"
