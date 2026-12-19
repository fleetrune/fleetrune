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
# It prints nothing and ends with 0 only when nothing needs attention, so cron sends no
# mail. Otherwise it prints what to look at.
#
# Exit codes, this script's own (3 means something else for fleetrune scan):
#   0  nothing needs attention; nothing is printed
#   5  something is new: a finding, an old finding that attackers are now known
#      to use or that is rated higher now, an acceptance that ended, a core
#      file difference with checksums, or an update with ALERT_ON=updates
#   4  less was checked than the last time: a site is missing, also when it was
#      taken off the list; a scan is partial for another component or reason; a
#      finding could not be checked again; composer.lock names another plugin or
#      theme that was not found; or the Composer packages, or with
#      "exploited" the list of exploited vulnerabilities, were left out. Also a
#      site on the list that could not be copied or scanned, and open findings
#      that the last run could not have found, because it did not check for them.
#      Also copy warnings alone with ALERT_COPY_WARNINGS=1
#   6  a coverage gap appeared or went away with FAIL_ON_INCOMPLETE=1
#   3  stale or wrongly dated vulnerability data, or stale release data
#      with ALERT_ON=updates
#   2  the check could not run or could not be compared, or DIR cannot be written;
#      also a failed coverage check, an unknown option or a wrong ALERT_ON, FAIL_ON_INCOMPLETE,
#      ALERT_COPY_WARNINGS or WAIT_MINUTES
# When several are true, the order is 5, 4, 6, 3, 2.
# 1 is not used.
#
# Each thing is said once. These are said on every run until they are solved: a
# listed site that cannot be scanned, data that is too old or has a date in the
# future, and everything with exit code 2. The first run has nothing to compare with: it prints every finding
# and names the sites that are only partly checked or miss a plugin or theme that
# composer.lock names.
#
# DIR/reported holds what the next run compares with: the last result of each
# site, also of a site that has been missing for days. It changes only after a run
# has printed its result, so a run that stops halfway loses nothing. Every
# ALERT_ON has its own. To start again, delete DIR/reported.
#
# One run at a time works in DIR. Another one waits for it, so that two levels
# can have the same time in cron, and each copies and scans the sites again. The
# mark of a run, DIR/.nightly.lock, does not stop later ones when the run was
# killed. A check-sites.sh of your own for DIR is waited for too, but does not
# wait itself: do not start one while this script runs. A run in another container
# or on another computer is not seen.
#
# When a site could not be copied or scanned, the reason is printed with it. The
# complete output of the last run is in DIR/last-run.log, the last thing this
# script printed in DIR/last-report.txt, and `fleetrune report FILE` shows one
# saved result.
#
# Environment:
#   ALERT_ON   which findings count: low, medium, high, critical, exploited, or
#              a severity and "exploited". Add checksums for differing or missing
#              core files, or use checksums alone. Default: high,exploited,
#              plus checksums when a site uses --core-checksums.
#              Use updates alone for newly available releases. Needs
#              DIR/data/releases.json. The default ignores updates.
#   FAIL_ON_INCOMPLETE  1 to report changes in coverage, including all gaps
#              on the first run. Sites without a new inventory are listed
#              separately. Skipped entries have counts only. Default: 0.
#   ALERT_COPY_WARNINGS  1 to report copy warnings even on an otherwise
#              quiet night. Default: 0 (include them in other reports only).
#   FLEETRUNE  path to the scanner (default: fleetrune on PATH)
#   FLEETRUNE_WORDFENCE  path to the WordPress dataset for check-sites.sh
#              (default: DIR/data/wordfence.json)
#   FLEETRUNE_RSYNC  path to rsync for copies (default: rsync on PATH)
#   WAIT_MINUTES  how long to wait for another run. After that this one ends
#              with 2. Default: 180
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
scanner="${FLEETRUNE:-fleetrune}"
here="$(cd "$(dirname "$0")" && pwd)"
# Cron searches only /usr/bin and /bin.
PATH="$PATH:/usr/local/bin:/opt/homebrew/bin"
export PATH

case "$alert_on" in
  *[!a-z,]*) echo "nightly.sh: ALERT_ON must be a level such as high,exploited" >&2; exit 2 ;;
esac

case "${FAIL_ON_INCOMPLETE:-0}" in
  0 | 1) ;;
  *) echo "nightly.sh: FAIL_ON_INCOMPLETE must be 0 or 1" >&2; exit 2 ;;
esac
case "${ALERT_COPY_WARNINGS:-0}" in
  0 | 1) ;;
  *) echo "nightly.sh: ALERT_COPY_WARNINGS must be 0 or 1" >&2; exit 2 ;;
esac
wait_minutes="${WAIT_MINUTES:-180}"
case "$wait_minutes" in
  '' | *[!0-9]* | ??????*) echo "nightly.sh: WAIT_MINUTES must be a number of minutes" >&2; exit 2 ;;
esac

# started PID: when that process started, as text that only this computer can
# compare. Nothing for one that has ended and is only still in the list.
started() {
  local stat
  stat="$(cat "/proc/$1/stat" 2> /dev/null)"
  if [ -n "$stat" ]; then # its name can have spaces and brackets
    printf '%s\n' "${stat##*) }" | awk '$1 !~ /^[ZX]/ { print $20 }'
  else
    LC_ALL=C TZ=UTC0 ps -o stat= -o lstart= -p "$1" 2> /dev/null | awk '$1 !~ /^Z/ { gsub(/:/, ""); print $2 $3 $4 $5 $6 }'
  fi
}

# The lock is a symbolic link to PID:STARTED:SCRIPT. That makes it at once, with
# its content, or not at all, on every system.
lock="$base/.nightly.lock"
self="$(basename "$0")"
since_start="$(started "$$")"
me="$$:$since_start:$self"
# shellcheck disable=SC2329 # the trap calls it
release() { if [ "$(readlink "$lock" 2> /dev/null)" = "$me" ]; then rm -f "$lock"; fi; }
trap release EXIT

# runs PID:STARTED:SCRIPT: whether that run is still there. After a restart another
# program can have the number. In a container the numbers start again, so it can
# even be the number of this run, which does not wait for itself. Some small
# systems do not say when a process started, or have no ps.
runs() {
  local pid="${1%%:*}" at args
  case "$pid" in '' | "$$" | *[!0-9]*) return 1 ;; esac
  at="${1#*:}"
  at="${at%%:*}"
  if [ -n "$at" ] && [ -n "$since_start" ]; then [ "$(started "$pid")" = "$at" ]; return; fi
  if [ -z "$(ps -ww -p "$$" -o args= 2> /dev/null)" ]; then kill -0 "$pid" 2> /dev/null; return; fi
  args="$(ps -ww -p "$pid" -o args= 2> /dev/null)"
  case "$args" in *"${1##*:}"*) return 0 ;; esac
  return 1
}

# check_sites: the process ID of a check-sites.sh for the same folder. One that
# a killed nightly.sh started goes on without it. The shell that runs a line of
# cron with both scripts in it is none.
check_sites() {
  ps -A -ww -o pid= -o args= 2> /dev/null | LC_ALL=C FR_CALL="check-sites.sh $base" awk -v shell="$PPID" '
    { at = length($0) - length(ENVIRON["FR_CALL"]) + 1 }
    at > 0 && !seen && $1 != shell && substr($0, at) == ENVIRON["FR_CALL"] { print $1; seen = 1 }'
}

waiting() { # WHAT PID
  if [ "$SECONDS" -ge $((wait_minutes * 60)) ]; then
    echo "FleetRune: $1 is still running for $base (process $2), so this run checked nothing (exit code 2)."
    echo "It waited $wait_minutes minutes. To see what the other one does: ps -ww -p $2"
    exit 2
  fi
  if [ -t 2 ] && [ -z "$said" ]; then echo "nightly.sh: waiting for $1 (process $2)" >&2; said=1; fi
  sleep 1
}

cannot_write() { echo "FleetRune: cannot write to ${1:-$base}, so nothing was checked (exit code 2)."; exit 2; }
clear_away() { rm -f "$1" 2> /dev/null || cannot_write; }

again() { # the lock was free a moment ago, or no file can be made here
  failed=$((failed + 1))
  if [ "$failed" -ge 5 ]; then cannot_write; fi
  sleep 0.2 2> /dev/null || sleep 1
}

said=""
failed=0
until ln -s "$me" "$lock" 2> /dev/null; do
  held="$(readlink "$lock" 2> /dev/null)"
  if [ -z "$held" ]; then # released just now, or it cannot be made
    again
  elif runs "$held"; then
    failed=0
    waiting "another nightly.sh" "${held%%:*}"
  elif ln -s "$me" "$lock.old" 2> /dev/null; then
    # Only who has this second lock may clear the first one, and looks again.
    if [ "$(readlink "$lock" 2> /dev/null)" = "$held" ]; then clear_away "$lock"; fi
    clear_away "$lock.old"
  else
    clearing="$(readlink "$lock.old" 2> /dev/null)"
    if [ -z "$clearing" ]; then
      again
    elif runs "$clearing"; then
      waiting "another nightly.sh" "${clearing%%:*}"
    else
      clear_away "$lock.old"
    fi
  fi
done
while other="$(check_sites)"; [ -n "$other" ]; do waiting check-sites.sh "$other"; done

# Asked once: at midnight check-sites.sh would get another answer, and results of
# an earlier run would pass for those of this one.
today="$(date +%F)"
new="$base/inventories/$today"
log="$base/last-run.log"
last="$base/last-report.txt"
if ! { : >> "$last"; } 2> /dev/null; then cannot_write "$last"; fi
logged() { echo "The complete output of this run is in $log"; }
# Without control characters: a server that is copied from can send any text.
clean() { LC_ALL=C tr -d '\000-\010\013-\037\177'; }

# not_checked: each site without a result, with the reason. For a copy that
# failed these are the last lines of the script that copied it.
not_checked() {
  local why
  echo "NOT CHECKED:"
  why="$(reasons)"
  if [ -n "$why" ]; then printf '%s\n' "$why"; else clean < "$log" | tail -n 5 | sed 's/^/  /'; fi
}
reasons() {
  clean < "$log" | awk '
    /^# copy-warning / { next }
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

# tell TEXT: print it, and keep it for who gets no mail. It fails when it cannot
# be printed. One that cannot be kept was still told.
tell() {
  local kept=1
  printf '%s\n' "$1" 2> /dev/null > "$last" || kept=0
  printf '%s\n' "$1" || return 1
  if [ "$kept" -eq 0 ]; then echo "FleetRune: cannot write to $last, so it does not have this report."; fi
}
# Only fixed phrases and a hosting.txt label go into a warning. A server
# can put anything in the log, including a line that looks like a message.
copy_warnings() {
  LC_ALL=C awk '
    BEGIN {
      note["nested"] = "nested WordPress sites left out"
      note["links"] = "symbolic links near the top"
      note["case"] = "names with other capitals left out"
      note["config"] = "wp-config.php left out"
      note["lock"] = "composer.lock left out"
      note["other"] = "check the copy"
    }
    /^# copy-warning / && $3 ~ /^[A-Za-z0-9_][A-Za-z0-9._-]*$/ && !seen[$3]++ {
      if (++count > 20) next
      text = ""
      for (i = 4; i <= NF; i++) if ($i in note) text = text (text ? ", " : "") note[$i]
      print "  " substr($3, 1, 100) ": " substr(text, 1, 150)
    }
    END { if (count > 20) print "  and " count - 20 " more" }' "$log"
}
show_warnings() {
  if [ -n "$warnings" ]; then
    echo
    echo "COPY WARNINGS:"
    printf '%s\n' "$warnings"
  fi
}
no_site() {
  echo "FleetRune: $(date '+%F %H:%M'), no site could be checked."
  echo
  not_checked
  show_warnings
  echo
  logged
}
could_not_run() {
  local why
  echo "FleetRune: $(date '+%F %H:%M'), the check could not run (exit code $scan)."
  why="$(errors)"
  if [ -n "$why" ]; then printf '%s\n' "$why"; else clean < "$log" | tail -n 20; fi
  show_warnings
  echo
  logged
}

RUN_DATE="$today" "$here/check-sites.sh" "$base" > "$log" 2>&1
scan=$?
# When the log cannot be written, check-sites.sh did not run, or the disk is full and
# the results are not complete either.
if ! { echo "nightly.sh: check-sites.sh ended with exit code $scan" >> "$log"; } 2> /dev/null; then cannot_write "$log"; fi
warnings="$(copy_warnings)" || cannot_write "$log"
case "$scan" in
  0 | 1) ;;
  4) if ! ls "$new"/*.json > /dev/null 2>&1; then
       tell "$(no_site)"
       exit 4
     fi ;;
  *) tell "$(could_not_run)"
     exit 2 ;;
esac

# Use the options passed to scan-all. Ignore comments and site names.
if [ -z "${ALERT_ON:-}" ] && [ -f "$base/scan-list.txt" ] && awk -F '\t' '
  { sub(/\r$/, "") }
  /^[[:space:]]*#/ { next }
  { for (i = 3; i <= NF; i++) if ($i ~ /(^|[[:space:]])--core-checksums=/) found = 1 }
  END { exit !found }' "$base/scan-list.txt"; then
  alert_on="$alert_on,checksums"
fi

# last/ has the sites of the last reported run, gone/ those that were missing
# from it, when says when that was. work is only used while this script runs.
state="$base/reported/$alert_on"
work="$base/reported/.work"
if [ ! -d "$state" ] && [ -d "$state.old" ]; then mv "$state.old" "$state"; fi

# What to compare with: the last run, and the last result of each site that was
# missing then and is back now.
cannot() { echo "FleetRune: cannot write to $base/reported, so nothing was compared."; exit 2; }
rm -rf "$work" || cannot
mkdir -p "$work/old" "$work/next/last" "$work/next/gone" || cannot
since=""
if [ -d "$state" ]; then
  since="$(cat "$state/when" 2> /dev/null)"
  if [ -z "$since" ]; then
    echo "FleetRune: cannot read $state/when, so nothing was compared. Delete $base/reported to start again."
    exit 2
  fi
  cp "$state"/last/*.json "$work/old/" || cannot
  for file in "$state"/gone/*.json; do
    if [ -f "$new/${file##*/}" ]; then cp "$file" "$work/old/" || cannot; fi
  done
fi

status=0
# checksums is a gate, not a severity. Pass the original list to --fail-on.
severity=",$alert_on,"
severity="${severity/,checksums,/,}"
severity="${severity#,}"
severity="${severity%,}"
# Keep the lines of the mail the same when started from a narrow terminal.
export COLUMNS=100
# Compare only scanner-written fields with fixed grammars. A site can have
# two entries under the same plugin slug. Never compare their versions as one.
new_updates() {
  local file previous
  for file in "$new"/*.json; do
    previous="$work/old/${file##*/}"
    if [ ! -f "$previous" ]; then previous=/dev/null; fi
    LC_ALL=C awk -F '"' '
      /^  "release_data": [{]/ && FILENAME == ARGV[2] { have = 1 }
      /^  "wordpress": [{]/ { section = "core"; id = "wordpress"; changed = 0 }
      /^  "(plugins|themes)": / { section = $2 }
      /^  "(composer|composer_development_left_out)": / { section = "" }
      /^    [{]$/ { id = ""; changed = 0 }
      /^      "(slug|entry_id)": / { id = $4 }
      /^ +"latest": / { latest = $4 }
      /^ +"state": "update_available"/ { changed = 1 }
      section && changed && (/^  [}]/ || /^    [}]/ && section != "core") {
        key = section SUBSEP id SUBSEP latest
        if (FILENAME == ARGV[1]) old[key] = 1
        else if (!(key in old)) found = 1
        changed = 0
      }
      END { if (!have) exit 2; if (found) exit 5 }
    ' "$previous" "$file"
    case $? in
      0) ;;
      5) found_updates=1 ;;
      *) return 2 ;;
    esac
  done
}

if [ "$alert_on" = updates ]; then
  found_updates=0
  if ! new_updates; then
    news="ALERT_ON=updates needs data/releases.json and a readable inventory for every result."
    compare=2
  else
    news="$("$scanner" fleet updates "$new" 2>&1)"
    compare=$?
    if [ "$compare" -eq 0 ] && [ "$found_updates" -eq 1 ]; then compare=5; fi
  fi
elif [ -n "$since" ]; then
  news="$("$scanner" fleet diff "$work/old" "$new" --new-only ${severity:+--min-severity="$severity"} --fail-on="$alert_on" 2>&1)"
  compare=$?
else
  news="$("$scanner" fleet findings "$new" ${severity:+--min-severity="$severity"} --fail-on="$alert_on" 2>&1)"
  compare=$?
fi
# The reader chose an alert level, not the flags used to get this view.
# Leave the attribution and the links to the advisories intact.
level="the alert level"
if [ -n "${ALERT_ON:-}" ]; then level="ALERT_ON=$alert_on"; fi
news="$(printf '%s\n' "$news" | sed -E "
  /^fleetrune: ((note|warning): )?--fail-on=/d
  /^Attribution required by the advisory data source:/,\$b
  /^(  )?[^ ]/ {
    s/--min-severity(=[a-z,]+)?/$level/
    s/never a reason for --fail-on/never a reason for an alert/
    s|Scan with --exploited=FILE\.|Check data/cisa-kev.json.|
    s/Scanned (now|before) without --exploited/Scanned \1 without the list/
  }
")"
case "$compare" in
  0) ;;
  1) status=4 ;;
  5) status=5 ;;
  *) status=2 ;;
esac
# The first run has nothing to compare with, and "fleet findings" ends with 0 for
# plugins and themes that only composer.lock has. Say it this once.
if [ -z "$since" ] && [ "$status" -eq 0 ] && cat "$new"/*.json | grep -E '^  "missing_software": [1-9]' > /dev/null; then status=4; fi

# dates old|future: the data that the scans did not take for current. This is
# read from the results: fleetrune writes each field on a line of its own, and no
# text in them can look like one. Data counts as stale too when its date is more
# than 24 hours after the scan.
dates() {
  cat "$new"/*.json | LC_ALL=C awk -v want="$1" -v level="$alert_on" '
    function seconds(t,   y, m) {
      y = substr(t, 1, 4) + 0; m = substr(t, 6, 2) + 0
      if (m < 3) { y--; m += 12 }
      return (365 * y + int(y / 4) - int(y / 100) + int(y / 400) + int((153 * (m - 3) + 2) / 5) + substr(t, 9, 2)) * 86400 \
        + substr(t, 12, 2) * 3600 + substr(t, 15, 2) * 60 + substr(t, 18, 2)
    }
    function value(   v) { v = $0; sub(/^[^:]*: "?/, "", v); sub(/"?,?$/, "", v); return v }
    function shown(t) { return substr(t, 1, 10) " " substr(t, 12, 5) " UTC" }
    /^[{]/ { scanned = ""; name = "" }
    /^  "collected_at": / { scanned = value() }
    /^  "[a-z_]*": [{]$/ {
      name = fetched = second = ""; stale = 0
      if ($1 == "\"advisories\":") name = "advisory dataset"
      if ($1 == "\"composer_advisories\":") name = "Composer advisory dataset"
      if ($1 == "\"release_data\":" && level == "updates") name = "release data"
      if ($1 == "\"known_exploited\":") name = "list of known exploited vulnerabilities"
    }
    name == "" { next }
    /^    "(fetched_at|generated_at)": "/ { fetched = value() }
    /^    "feed_updated_at": "/ { second = value(); what = "feed updated" }
    /^    "released_at": "/ { second = value(); what = "released" }
    /^    "stale": true/ { stale = 1 }
    /^  [}]/ {
      if (stale) {
        limit = seconds(scanned) + 86401
        future = seconds(fetched) > limit || second != "" && seconds(second) > limit
        text = " (fetched " shown(fetched) (second != "" ? ", " what " " shown(second) : "") ")"
        if (want == "future" && future) print name text
        if (want == "old" && !future) print name " is older than the allowed age" text
      }
      name = ""
    }' | sort -u
}
old="$(dates old)"
future="$(dates future)"
if [ -n "$old$future" ] && [ "$status" -lt 3 ]; then status=3; fi
if [ "$scan" -eq 4 ] && [ "$status" -lt 4 ]; then status=4; fi

if [ "$status" -eq 0 ] && [ -n "$warnings" ] && [ "${ALERT_COPY_WARNINGS:-0}" = 1 ]; then status=4; fi

# Keep one line per site and gap. Compare the whole set, even when two
# gaps trade places and the count stays the same. Keep the last good set
# if this check fails. The comparison of findings can still be saved.
added=""
gone=""
unchecked=""
coverage_error=""
if [ "${FAIL_ON_INCOMPLETE:-0}" = 1 ]; then
  before="$state/gaps"
  after="$work/next/gaps"
  # Earlier development scripts joined labels and gaps with ": ", which
  # can also be part of a label. List all gaps once after that change.
  if [ ! -f "$before" ] || LC_ALL=C grep -v $'\t' "$before" > /dev/null; then before=/dev/null; fi
  "$scanner" fleet findings "$new" --fail-on=incomplete > /dev/null 2> "$work/coverage"
  result=$?
  case "$result" in
    0 | 6)
      # A site label can contain a colon, but never a tab.
      LC_ALL=C sed -nE 's/^fleetrune: warning: (.*): --fail-on=incomplete: /\1	/p' "$work/coverage" |
        LC_ALL=C sort -u > "$after" || cannot
      if [ "$result" -eq 6 ] && [ ! -s "$after" ]; then
        coverage_error="could not read the coverage gaps"
      else
        added="$(LC_ALL=C comm -13 "$before" "$after" | sed 's/	/: /')" || cannot
        LC_ALL=C comm -23 "$before" "$after" > "$work/removed" || cannot
        if [ -s "$work/removed" ]; then
          # Use the same display names as fleet findings, even when they
          # differ from the file names. Only quotes and backslashes need
          # unescaping in these single-line names.
          if "$scanner" fleet summary "$new" --format=json 2>> "$log" |
            LC_ALL=C sed -nE '1,/^  \],/s/^      "name": "(.*)",$/\1/p' |
            LC_ALL=C sed -E 's/\\(["\\])/\1/g' > "$work/checked" && [ -s "$work/checked" ]; then
            : > "$work/unchecked" || cannot
            gone="$(LC_ALL=C MISSING="$work/unchecked" awk -F '\t' '
              NR == FNR { checked[$0] = 1; next }
              $1 in checked { print $1 ": " $2; next }
              !seen[$1]++ { print $1 > ENVIRON["MISSING"] }
            ' "$work/checked" "$work/removed")" || cannot
            unchecked="$(cat "$work/unchecked")" || cannot
          else
            coverage_error="could not list the sites checked tonight"
            added=""
          fi
        fi
        if [ -n "$unchecked" ] && [ "$status" -lt 4 ]; then status=4; fi
        if [ -n "$added$gone" ] && [ "$status" -lt 4 ]; then status=6; fi
      fi ;;
    *) coverage_error="could not check coverage (exit code $result)" ;;
  esac
  if [ -n "$coverage_error" ]; then
    cat "$work/coverage" >> "$log" || cannot
    cp "$before" "$after" || cannot
    if [ "$status" -eq 0 ]; then status=2; fi
  fi
fi

report() {
  if [ -n "$since" ]; then
    echo "FleetRune: $(date '+%F %H:%M'), compared with the run of $since"
  else
    echo "FleetRune: $(date '+%F %H:%M'), the first run for $alert_on"
  fi
  if [ -n "$added" ]; then
    echo
    echo "INCOMPLETE COVERAGE:"
    printf '%s\n' "$added" | sed 's/^/  /'
  fi
  if [ -n "$gone" ]; then
    echo
    echo "COVERAGE: No longer listed as gaps in the current inventories:"
    printf '%s\n' "$gone" | sed 's/^/  /'
  fi
  if [ -n "$unchecked" ]; then
    echo
    echo "COVERAGE: Not checked tonight:"
    printf '%s\n' "$unchecked" | sed 's/^/  /'
  fi
  if [ -n "$coverage_error" ]; then
    echo
    echo "FleetRune: $coverage_error. Check the log and run the check again."
  fi
  if [ -n "$old" ]; then
    echo
    if [ "$alert_on" = updates ]; then echo "OLD DATA. Check the dates before acting on updates."
    else echo "THE VULNERABILITY DATA IS OLD. Newer vulnerabilities were not checked:"; fi
    printf '%s\n' "$old" | sed 's/^/  /'
  fi
  if [ -n "$future" ]; then
    echo
    if [ "$alert_on" = updates ]; then echo "DATA DATED IN THE FUTURE."
    else echo "THE VULNERABILITY DATA HAS A DATE IN THE FUTURE, so nobody can tell how old it is."; fi
    echo "Check the clock of this computer and of the one that fetched it, then fetch it again:"
    printf '%s\n' "$future" | sed 's/^/  /'
  fi
  if [ "$scan" -eq 4 ]; then
    echo
    not_checked
  fi
  show_warnings
  echo
  printf '%s\n' "$news"
  case "$compare" in
    0 | 1 | 5) ;;
    *) echo
       echo "Nothing was compared. If the saved results cannot be read, delete $base/reported to start again." ;;
  esac
  if [ "$scan" -eq 4 ] || [ "$status" -eq 2 ] || [ -n "$coverage_error" ] || [ -n "$warnings" ]; then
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
  rm -rf "$state.old" || return 1
  if [ -d "$state" ]; then mv "$state" "$state.old" || return 1; fi
  mv "$work/next" "$state" && rm -rf "$state.old" "$work"
}
if ! save; then
  echo "FleetRune: cannot write to $base/reported, so the next run compares with $since again."
  exit 2
fi
exit "$status"
