#!/usr/bin/env bash
# nightly.sh: check every site with check-sites.sh, compare the result with the
# last one that this script reported, and print only what needs attention.
#
# Usage:
#   nightly.sh [DIR]            DIR is "$HOME/fleetrune" unless you give one
#   nightly.sh --help
#
# DIR holds your lists and data, as check-sites.sh describes them. Both scripts
# must be in the same folder. Fetch the data in a job of its own: this script
# does not need the API key.
#
# It prints nothing and ends with 0 only when nothing got worse, so cron sends no
# mail. Otherwise it prints what to look at, and ends with
#   5  something is new: a finding, an old finding that attackers are now known
#      to use or that is rated higher now, or an acceptance that ended
#   4  less was checked than the last time: a site is missing, also when it was
#      taken off the list; a scan is partial for another component or reason; a
#      finding could not be checked again; composer.lock names another plugin or
#      theme that was not found; or the Composer packages, or with
#      "exploited" the list of exploited vulnerabilities, were left out. Also a
#      site on the list that could not be copied or scanned, and open findings
#      that the last run could not have found, because it did not check for them
#   3  the vulnerability data is too old
#   2  the check could not run or could not be compared
# When several are true, all of it is printed and the highest number wins.
#
# Each thing is said once. These are said on every run until they are solved: a
# listed site that cannot be scanned, data that is too old, and everything with
# exit code 2. The first run has nothing to compare with: it prints every finding
# and names the sites that are only partly checked or miss a plugin or theme that
# composer.lock names.
#
# DIR/reported holds what the next run compares with: the last result of each
# site, also of a site that has been missing for days. It changes only after a run
# has printed its result, so a run that stops halfway loses nothing. Every
# ALERT_ON has its own. To start again, delete DIR/reported.
#
# When a site could not be copied or scanned, the reason is printed with it. The
# complete output of the last run is in DIR/last-run.log, the last thing this
# script printed in DIR/last-report.txt, and `fleetrune report FILE` shows one
# saved result.
#
# Environment:
#   ALERT_ON   which findings count: low, medium, high, critical, exploited, or
#              a severity and "exploited". Default: high,exploited
set -uo pipefail
umask 077

help() { awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; }

case "${1:-}" in
  -h | --help) help; exit 0 ;;
  -*) echo "nightly.sh: unknown option $1; see nightly.sh --help" >&2; exit 2 ;;
esac
if [ $# -gt 1 ]; then echo "nightly.sh: give one directory; see nightly.sh --help" >&2; exit 2; fi
base="${1:-$HOME/fleetrune}"
alert_on="${ALERT_ON:-high,exploited}"
here="$(cd "$(dirname "$0")" && pwd)"
# Cron searches only /usr/bin and /bin.
PATH="$PATH:/usr/local/bin:/opt/homebrew/bin"
export PATH

case "$alert_on" in
  *[!a-z,]*) echo "nightly.sh: ALERT_ON must be a level such as high,exploited" >&2; exit 2 ;;
esac

new="$base/inventories/$(date +%F)"
# last/ has the sites of the last reported run, gone/ those that were missing
# from it, when says when that was. work is only used while this script runs.
state="$base/reported/$alert_on"
work="$base/reported/.work"
if [ ! -d "$state" ] && [ -d "$state.old" ]; then mv "$state.old" "$state"; fi

log="$base/last-run.log"
logged() { echo "The complete output of this run is in $log"; }
# Without control characters: a server that is copied from can send any text.
clean() { LC_ALL=C tr -d '\000-\010\013-\037\177'; }

# not_checked: each site without a result, with the reason. For a copy that
# failed these are the last lines of the script that copied it.
not_checked() {
  echo "NOT CHECKED:"
  clean < "$log" | awk '
    /^check-sites\.sh: copying / { label = $3; n = 0; next }
    label != "" && $0 == label ": COPY FAILED" {
      print "  " $0
      for (i = (n > 5 ? n - 4 : 1); i <= n; i++) print "    " line[i]
      failed[label] = 1; label = ""; next
    }
    label != "" { if ($0 !~ /^(sftp> .*)?$/) line[++n] = $0 }
    /^fleetrune: error: / {
      text = substr($0, 19); name = text; sub(/: .*/, "", name)
      if (!(name in failed)) print "  " text
    }'
}

# errors: why a run stopped, without the sites that went well before it.
errors() {
  clean < "$log" | awk '
    /^check-sites\.sh: (copying|using) / { keep = 0; next }
    /^fleetrune: error: / || /(^|\/)check-sites\.sh: / { keep = 1; print; next }
    keep && /^  / { print; next }
    { keep = 0 }'
}

# tell TEXT: print it, and keep it for who gets no mail.
tell() {
  printf '%s\n' "$1" > "$base/last-report.txt"
  printf '%s\n' "$1"
}
no_site() {
  echo "FleetRune: $(date '+%F %H:%M'), no site could be checked."
  echo
  not_checked
  echo
  logged
}
could_not_run() {
  local why
  echo "FleetRune: $(date '+%F %H:%M'), the check could not run (exit code $scan)."
  why="$(errors)"
  if [ -n "$why" ]; then printf '%s\n' "$why"; else clean < "$log" | tail -n 20; fi
  echo
  logged
}

"$here/check-sites.sh" "$base" > "$log" 2>&1
scan=$?
case "$scan" in
  0 | 1) ;;
  4) if ! ls "$new"/*.json > /dev/null 2>&1; then
       tell "$(no_site)"
       exit 4
     fi ;;
  *) tell "$(could_not_run)"
     exit 2 ;;
esac

# What to compare with: the last run, and the last result of each site that was
# missing then and is back now.
cannot() { echo "FleetRune: cannot write to $base/reported, so nothing was compared."; exit 2; }
rm -rf "$work"
mkdir -p "$work/old" "$work/next/last" "$work/next/gone" || cannot
since=""
if [ -d "$state" ]; then
  since="$(cat "$state/when")"
  cp "$state"/last/*.json "$work/old/" || cannot
  for file in "$state"/gone/*.json; do
    if [ -f "$new/${file##*/}" ]; then cp "$file" "$work/old/" || cannot; fi
  done
fi

status=0
if [ -n "$since" ]; then
  news="$(fleetrune fleet diff "$work/old" "$new" --new-only --min-severity="$alert_on" --fail-on="$alert_on" 2>&1)"
else
  news="$(fleetrune fleet findings "$new" --min-severity="$alert_on" --fail-on="$alert_on" 2>&1)"
fi
compare=$?
# These lines repeat what the report says, for who gave that flag.
news="$(printf '%s\n' "$news" | sed '/^fleetrune: --fail-on=/d; /^fleetrune: note: --fail-on=/d; /^fleetrune: warning: --fail-on=/d')"
case "$compare" in
  0) ;;
  1) status=4 ;;
  5) status=5 ;;
  *) status=2 ;;
esac
# The first run has nothing to compare with, and "fleet findings" ends with 0 for
# plugins and themes that only composer.lock has. Say it this once.
if [ -z "$since" ] && [ "$status" -eq 0 ] && printf '%s\n' "$news" | grep '^ *composer\.lock names ' > /dev/null; then status=4; fi
stale="$(sed -n 's/^fleetrune: warning: .*: the \(.* is older than the allowed age (.*)\).*/\1/p' "$log" | sort -u)"
if [ -n "$stale" ] && [ "$status" -lt 3 ]; then status=3; fi
if [ "$scan" -eq 4 ] && [ "$status" -lt 4 ]; then status=4; fi

report() {
  if [ -n "$since" ]; then
    echo "FleetRune: $(date '+%F %H:%M'), compared with the run of $since"
  else
    echo "FleetRune: $(date '+%F %H:%M'), the first run for $alert_on"
  fi
  if [ -n "$stale" ]; then
    echo
    echo "THE VULNERABILITY DATA IS OLD. Newer vulnerabilities were not checked:"
    printf '%s\n' "$stale" | sed 's/^/  /'
  fi
  if [ "$scan" -eq 4 ]; then
    echo
    not_checked
  fi
  echo
  printf '%s\n' "$news"
  case "$compare" in
    0 | 1 | 5) ;;
    *) echo
       echo "Nothing was compared. If the saved results cannot be read, delete $base/reported to start again." ;;
  esac
  if [ "$scan" -eq 4 ] || [ "$status" -eq 2 ]; then
    echo
    logged
  fi
}
if [ "$status" -ne 0 ]; then
  tell "$(report)" || exit 2 # not told, so the next run tells it
fi
case "$compare" in 0 | 1 | 5) ;; *) exit "$status" ;; esac

# Told. Remember it for the next run: the results of now, and the last one of
# each site that has none.
save() {
  cp "$new"/*.json "$work/next/last/" || return 1
  for file in "$state"/last/*.json "$state"/gone/*.json; do
    if [ -f "$file" ] && [ ! -f "$new/${file##*/}" ]; then cp "$file" "$work/next/gone/" || return 1; fi
  done
  date '+%F %H:%M' > "$work/next/when" || return 1
  rm -rf "$state.old"
  if [ -d "$state" ]; then mv "$state" "$state.old" || return 1; fi
  mv "$work/next" "$state" && rm -rf "$state.old" "$work"
}
if ! save; then
  echo "FleetRune: cannot write to $base/reported, so the next run compares with $since again."
  exit 2
fi
exit "$status"
