#!/usr/bin/env bash
# nightly.sh: check every site with check-sites.sh, compare the result with
# that of the last run on an earlier day, and print only what needs attention.
#
# Usage:
#   nightly.sh [DIR]            DIR is "$HOME/fleetrune" unless you give one
#
# DIR holds your lists and data, as check-sites.sh describes them. Both scripts
# must be in the same folder. Fetch the data in a job of its own: this script
# does not need the API key.
#
# It prints nothing and ends with 0 when nothing needs attention, so cron sends
# no mail. Otherwise it prints what to look at, and ends with
#   5  something is new: a finding, an old finding that attackers are now known
#      to use or that is rated higher now, an acceptance that ended, or a site
#      that could not be compared with the last time. Findings that were there
#      the last time are not repeated
#   4  a site could not be checked
#   3  the vulnerability data is too old
#   2  the check could not run at all
# When several are true, all of it is printed and the highest number wins.
# The first run has nothing to compare with and prints every finding.
#
# A partial scan is no reason for a mail. The complete output of the last run is
# in DIR/last-run.log, and `fleetrune report FILE` shows one saved result.
#
# Environment:
#   ALERT_ON   which findings count: low, medium, high, critical, exploited, or
#              a severity and "exploited". Default: high,exploited
set -uo pipefail
umask 077

case "${1:-}" in
  -h | --help) sed -n '2,/^set /{/^#/s/^# \{0,1\}//p;}' "$0"; exit 0 ;;
  -*) echo "nightly.sh: unknown option $1 (see --help)" >&2; exit 2 ;;
esac
base="${1:-$HOME/fleetrune}"
alert_on="${ALERT_ON:-high,exploited}"
here="$(cd "$(dirname "$0")" && pwd)"
# Cron searches only /usr/bin and /bin.
PATH="$PATH:/usr/local/bin:/opt/homebrew/bin"
export PATH

new="$base/inventories/$(date +%F)"
old=""
for day in "$base"/inventories/????-??-??; do
  if [ "$day" \< "$new" ] && ls "$day"/*.json > /dev/null 2>&1; then old="$day"; fi
done

log="$base/last-run.log"
"$here/check-sites.sh" "$base" > "$log" 2>&1
scan=$?
case "$scan" in
  0 | 1) ;;
  4) if ! ls "$new"/*.json > /dev/null 2>&1; then
       echo "FleetRune: no site could be checked."
       cat "$log"
       exit 4
     fi ;;
  *) echo "FleetRune: the check could not run (exit code $scan)."
     cat "$log"
     exit 2 ;;
esac

status=0
if [ -n "$old" ]; then
  news="$(fleetrune fleet diff "$old" "$new" --new-only --min-severity="$alert_on" --fail-on="$alert_on" 2>&1)"
  compare=$?
  # Not new for --fail-on, but worth a mail: an acceptance that ended, and sites
  # or findings that could not be compared with the last time.
  if [ "$compare" -le 1 ] &&
    fleetrune fleet diff "$old" "$new" --new-only --min-severity="$alert_on" --format=json 2> /dev/null |
    grep -E '"acceptances_(expired|withdrawn)": *\[ *($|\{)|"(findings_)?not_compared": *[1-9]' > /dev/null; then compare=5; fi
else
  news="$(fleetrune fleet findings "$new" --min-severity="$alert_on" --fail-on="$alert_on" 2>&1)"
  compare=$?
fi
stale="$(sed -n 's/^fleetrune: warning: .*: the \(.* is older than the allowed age (.*)\).*/\1/p' "$log" | sort -u)"
case "$compare" in
  0 | 1) ;;
  5) status=5 ;;
  *) status=2 ;;
esac
if [ -n "$stale" ] && [ "$status" -lt 3 ]; then status=3; fi
if [ "$scan" -eq 4 ] && [ "$status" -lt 4 ]; then status=4; fi
if [ "$status" -eq 0 ]; then exit 0; fi

if [ -n "$old" ]; then
  echo "FleetRune: ${new##*/} compared with ${old##*/}"
else
  echo "FleetRune: ${new##*/}, the first run"
fi
if [ -n "$stale" ]; then
  echo
  echo "THE VULNERABILITY DATA IS OLD. Newer vulnerabilities were not checked:"
  printf '%s\n' "$stale" | sed 's/^/  /'
fi
if [ "$scan" -eq 4 ]; then
  echo
  echo "NOT CHECKED:"
  sed -n 's/^\(.*: COPY FAILED\)$/  \1/p; s/^fleetrune: error: /  /p' "$log"
fi
echo
printf '%s\n' "$news"
exit "$status"
