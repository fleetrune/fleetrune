#!/usr/bin/env bash
# nightly.sh: check every site with check-sites.sh, compare the result with the
# last one that this script reported, and print only what needs attention.
#
# Usage:
#   nightly.sh [--notify=SERVICE] [DIR]
#                              DIR is "$HOME/fleetrune" unless you give one
#   nightly.sh --help
#
# DIR holds your lists and data, as check-sites.sh describes them. Both scripts
# must be in the same folder. Fetch the data in a job of its own: this script
# does not need the API key.
# A site can name a saved WP-CLI list with --wp-cli=FILE in sites.txt
# or hosting.txt. Refresh it separately. Activation never lowers an alert.
#
# --notify=SERVICE also calls notify.sh in this folder for each report.
# Use slack, teams, chat, discord, webhook or ntfy. Set FLEETRUNE_NOTIFY_URL_FILE
# or FLEETRUNE_NOTIFY_URL. See notify.sh --help for the optional report link.
# Settings are checked before copying. Bad settings or a failed post
# give 2 and keep the previous comparison.
#
# It prints nothing and ends with 0 only when nothing needs attention, so cron sends no
# mail. Otherwise it prints what to look at.
#
# Exit codes, this script's own (3 means something else for fleetrune scan):
#   0  nothing needs attention; nothing is printed
#   5  something is new: a finding, an old finding that attackers are now known
#      to use or that is rated higher now, an acceptance that ended, a core
#      file difference with checksums, or a new update from fresh release data
#      with ALERT_ON=updates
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
#      ALERT_COPY_WARNINGS, BY_CLIENT, REMATCH_FAILED, REMATCH_KEEP_DAYS or WAIT_MINUTES
# When several are true, the order is 5, 4, 6, 3, 2.
# 1 is not used.
#
# A rematch compares with the original scan, so its alerts can repeat.
# These are said on every run until they are solved: a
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
#              Use updates alone for new releases confirmed with fresh
#              data. Stale results are listed separately. Needs
#              DIR/data/releases.json. The default ignores updates.
#   FAIL_ON_INCOMPLETE  1 to report changes in coverage, including all gaps
#              on the first run. Sites without a new inventory are listed
#              separately. Skipped entries have counts only. Default: 0.
#   NOTIFY_SITES  1 to include up to five site labels and client IDs in
#              chat alerts. Off by default: names can identify clients.
#   BY_CLIENT  1 to add a summary per client to the mail (default: 0)
#   ALERT_COPY_WARNINGS  1 to report copy warnings even on an otherwise
#              quiet night. Default: 0 (include them in other reports only).
#   REMATCH_FAILED  1 to check the last scan after a failed copy against
#              tonight's advisory data (default). At most 7 days old.
#              New findings at your level give 5. The copy still failed.
#              Results go to DIR/rematch.XXXXXXXX, never to reported.
#              Set to 0 to skip this. ALERT_ON=updates needs a fresh scan.
#   REMATCH_KEEP_DAYS  remove rematch folders older than this many days
#              on each run (default: 7). Set to 0 to keep all of them.
#   FLEETRUNE  path to the scanner (default: fleetrune on PATH)
#   FLEETRUNE_EXTRA_ADVISORIES  more WordPress files, one path per line
#   FLEETRUNE_ADVISORY_AGES  age limits by source, one SOURCE:AGE per line
#   FLEETRUNE_WORDFENCE  path to the WordPress dataset for check-sites.sh
#              (default: DIR/data/wordfence.json)
#   FLEETRUNE_RSYNC  path to rsync for copies (default: rsync on PATH)
#   WAIT_MINUTES  how long to wait for another run. After that this one ends
#              with 2. Default: 180
set +x
set -uo pipefail
# No scanner, copy program or log helper needs the webhook secret.
export -n FLEETRUNE_NOTIFY_URL
umask 077

help() { awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; }

notify=""
case "${1:-}" in
  --notify=slack | --notify=teams | --notify=chat | --notify=discord | --notify=webhook | --notify=ntfy)
    notify="${1#*=}"; shift ;;
  --notify*) echo "nightly.sh: unknown service, see nightly.sh --help" >&2; exit 2 ;;
esac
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

if [ -n "$notify" ]; then
  if [ ! -x "$here/notify.sh" ]; then echo "nightly.sh: install notify.sh beside nightly.sh" >&2; exit 2; fi
  FLEETRUNE_NOTIFY_URL="${FLEETRUNE_NOTIFY_URL:-}" "$here/notify.sh" "$notify" --check || exit 2
fi

case "$alert_on" in
  *[!a-z,]*) echo "nightly.sh: ALERT_ON must be a level such as high,exploited" >&2; exit 2 ;;
esac

case "${FAIL_ON_INCOMPLETE:-0}" in
  0 | 1) ;;
  *) echo "nightly.sh: FAIL_ON_INCOMPLETE must be 0 or 1" >&2; exit 2 ;;
esac
case "${BY_CLIENT:-0}" in
  0 | 1) ;;
  *) echo "nightly.sh: BY_CLIENT must be 0 or 1" >&2; exit 2 ;;
esac
case "${ALERT_COPY_WARNINGS:-0}" in
  0 | 1) ;;
  *) echo "nightly.sh: ALERT_COPY_WARNINGS must be 0 or 1" >&2; exit 2 ;;
esac
case "${REMATCH_FAILED:-1}" in
  0 | 1) ;;
  *) echo "nightly.sh: REMATCH_FAILED must be 0 or 1" >&2; exit 2 ;;
esac
keep_days="${REMATCH_KEEP_DAYS:-7}"
case "$keep_days" in
  *[!0-9]* | ??????*) echo "nightly.sh: REMATCH_KEEP_DAYS must be 0 to 99999" >&2; exit 2 ;;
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

# Under the job lock, remove only empty folders and single rematch
# reports. Never descend into a link or remove a tree recursively.
clean_rematches() (
  local dir files
  export LC_ALL=C
  CDPATH='' cd -- "$base" || return 1
  shopt -s nullglob dotglob
  find . -maxdepth 1 -type d -name 'rematch.????????' -mmin "+$((10#$keep_days * 1440))" -print0 |
    while IFS= read -r -d '' dir; do
      [[ "$dir" =~ ^\./rematch\.[A-Za-z0-9]{8}$ ]] && [ ! -L "$dir" ] || continue
      files=("$dir"/*)
      if [ "${#files[@]}" -ne 0 ]; then
        [ "${#files[@]}" -eq 1 ] && [[ "${files[0]}" = *.json ]] || continue
        [ ! -L "${files[0]}" ] && [ -f "${files[0]}" ] || continue
        grep -q '^  "rematched": true' "${files[0]}" || continue
        rm -f "${files[0]}" || return 1
      fi
      rmdir "$dir" || return 1
    done
)
if [ "$keep_days" -gt 0 ] && ! clean_rematches; then
  echo "nightly.sh: could not clean old rematch folders" >&2
fi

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

# tell TEXT CODE: print it, and keep it for who gets no mail. It fails when it cannot
# be printed. One that cannot be kept was still told.
tell() {
  local kept=1
  printf '%s\n' "$1" 2> /dev/null > "$last" || kept=0
  printf '%s\n' "$1" || return 1
  if [ "$kept" -eq 0 ]; then echo "FleetRune: cannot write to $last, so it does not have this report."; fi
  if [ -n "$notify" ]; then
    # Keep copy errors and log excerpts out of the input. The scanner
    # supplies the counts and component rows, even after a failed copy.
    FLEETRUNE_NOTIFY_URL="${FLEETRUNE_NOTIFY_URL:-}" "$here/notify.sh" "$notify" "$2" <<< "$(notice "$2")" || return 1
  fi
}
# Use only the list passed to scan-all and fields written by the scanner.
# A copy error or advisory title can look like a site name in the mail.
# Keep the records before the report so notify.sh can stop at the first
# other line. A second comparison is needed only for a new finding.
notice_sites() {
  failed_copies notify
  if [ -z "${compare:-}" ]; then return; fi
  {
    cat "$new"/*.json
    if [ "$compare" -eq 5 ] && [ -n "$severity" ] && [ "$alert_on" != updates ]; then
      echo "FLEET"
      if [ -n "$since" ]; then
        "$scanner" fleet diff "$work/old" "$new" --new-only --min-severity="$severity" --format=json
      else
        "$scanner" fleet findings "$new" --min-severity="$severity" --format=json
      fi
    fi
  } 2>> "$log" | LC_ALL=C awk -F '"' -v level="$alert_on" '
    # The scanner writes one field per line. Indentation distinguishes
    # inventory fields from the two fleet views. Never decode free text.
    /^[{]/ { client = "-"; label = ""; next }
    /^  "client": / { client = $4 }
    /^  "label": / { label = $4; clients[label] = client }
    /^  "release_data": / { release = 1 }
    /^  [}]/ { release = 0 }
    /^    "stale": true/ && (!release || level == "updates") && !old[label]++ {
      print "stale data\t" label "\t" client
    }
    /^FLEET$/ { fleet = 1 }
    !fleet { next }
    /^  "findings": \[$/ { first = 1 }
    /^  \]/ { first = 0 }
    /^      "site": / { label = $4 }
    /^      "(findings_new|findings_now_exploited|acceptances_suspended|severity_raised|acceptances_expired|acceptances_withdrawn)": \[$/ { changes = 1 }
    /^      \]/ { changes = 0 }
    (first && /^      "accepted": null/ || changes && /^          "accepted": null/) && label in clients && !seen[label]++ {
      print "new findings\t" label "\t" clients[label]
    }'
}
notice() {
  if [ "${NOTIFY_SITES:-0}" = 1 ] && [ "$1" -ne 2 ]; then
    # Give each reason a place before repeating one. Bound the sample
    # here too, so names cannot displace the counts in a long report.
    notice_sites | LC_ALL=C awk -F '\t' '
      $2 ~ /^[A-Za-z0-9_][A-Za-z0-9_. -]*$/ && length($2) <= 100 {
        if (!seen[$1]++) print
        else if (n < 4) more[++n] = $0
      }
      END { for (i = 1; i <= n; i++) print more[i] }'
    echo "END SITES"
  fi
  if [ -n "$warnings" ]; then echo "COPY WARNINGS:"; fi
  if [ "$1" -eq 2 ]; then return; fi
  if [ -n "${coverage_error:-}" ]; then echo "COVERAGE CHECK FAILED"; fi
  if [ -n "${added:-}" ]; then echo "INCOMPLETE COVERAGE:"; fi
  if [ -n "${gone:-}" ]; then echo "COVERAGE: No longer listed as gaps"; fi
  if [ -n "${old:-}${future:-}" ]; then echo "OLD DATA."; fi
  if [ "$scan" -eq 4 ]; then
    # Count missing results from the scan list and this run's files.
    # A server message in the log can look like a failed scan.
    local expected saved failed file
    expected="$(awk '!/^[[:space:]]*(#|$)/ { n++ } END { print n+0 }' "$base/scan-list.txt")"
    saved=0
    for file in "$new"/*.json; do
      if [ -f "$file" ]; then saved=$((saved + 1)); fi
    done
    failed="$(failed_copies notify | awk 'END { print NR }')"
    if [ "$expected" -gt "$saved" ]; then
      echo "NOT CHECKED: $((expected - saved)) $failed $rematched"
    else
      echo "NOT CHECKED:"
    fi
  fi
  printf '%s\n' "${news:-}"
  if [ -n "$rematches" ]; then
    echo "REMATCHED COPIES"
    printf '%s\n' "$rematches"
  fi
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
# A failed copy can also be a site with gaps in the last report.
# Give the reason and the date once, even when both lists have the site.
show_unchecked() {
  if [ -n "$copies$unchecked" ]; then
    echo
    printf 'COVERAGE: Not checked tonight:%s\n' "$copies"
    if [ -n "$unchecked" ]; then
      printf '%s\n' "$unchecked" | LC_ALL=C awk -v failed="$(printf '%s\n' "$failed_labels" | cut -f1)" '
        BEGIN { n = split(failed, labels, "\n"); for (i = 1; i <= n; i++) seen[labels[i]] = 1 }
        !($0 in seen) { print "  " $0 }'
    fi
  fi
}
# Fleet views wrap each attribution with two spaces on continuation
# lines. Keep every distinct notice in full, including those from an
# older dataset in a diff. The fullest legend covers the optional columns.
client_mail() {
  LC_ALL=C awk '
    function finish() {
      if (kind == "legend") {
        if (length(block) > length(legend)) legend = block
      } else if (block != "" && !seen[block]++) credit[++n] = block
      block = ""
    }
    block != "" && /^  / { block = block "\n" $0; next }
    block != "" { finish() }
    /^  - means not available:/ { kind = "legend"; block = $0; next }
    /^Attribution required by the advisory data source:/ { kind = "credit"; block = $0; next }
    /^$/ { space = 1; next }
    { if (space) print ""; space = 0; print }
    END {
      finish()
      if (legend != "") print "\n" legend
      for (i = 1; i <= n; i++) print "\n" credit[i]
    }'
}

client_summary() {
  if [ "${BY_CLIENT:-0}" = 1 ]; then
    echo
    echo "Current scans by client (all levels):"
    "$scanner" fleet summary "$new" --by=client --sites="$base/scan-list.txt" 2>&1
    case $? in 0 | 1) ;; *) echo "Could not summarise every inventory." ;; esac
  fi
}
mail_details() {
  if [ "${BY_CLIENT:-0}" = 1 ] || [ -n "$rematches" ]; then
    details "$@" | client_mail
  else
    details "$@"
  fi
}
details() {
  if [ "${1:-}" = no_site ]; then
    if [ -n "$rematches" ]; then printf '%s\n' "$rematches"; fi
    client_summary
    echo
    logged
    return
  fi
  printf '%s\n' "$news$rematches"
  client_summary
  case "$compare" in
    0 | 1 | 3 | 5) ;;
    *) echo
       echo "Nothing was compared. If the saved results cannot be read, delete $base/reported to start again." ;;
  esac
  if [ "$scan" -eq 4 ] || [ "$status" -eq 2 ] || [ -n "$coverage_error" ] || [ -n "$warnings" ]; then
    echo
    logged
  fi
}
no_site() {
  echo "FleetRune: $(date '+%F %H:%M') local, no site could be checked."
  show_unchecked
  echo
  not_checked
  show_warnings
  mail_details no_site
}
could_not_run() {
  local why
  echo "FleetRune: $(date '+%F %H:%M') local, the check could not run (exit code $scan)."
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
  0 | 1 | 4) ;;
  *) tell "$(could_not_run)" 2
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

# checksums is a gate, not a severity. Pass the original list to --fail-on.
severity=",$alert_on,"
severity="${severity/,checksums,/,}"
severity="${severity#,}"
severity="${severity%,}"
# Keep the lines of the mail the same when started from a narrow terminal.
export COLUMNS=100

# The reader chose an alert level, not the flags used to get this view.
# Leave the attribution and the links to the advisories intact.
level="the alert level"
if [ -n "${ALERT_ON:-}" ]; then level="ALERT_ON=$alert_on"; fi
mail_text() {
  printf '%s\n' "$1" | sed -E "
  /^fleetrune: ((note|warning): )?--fail-on=/d
  /^Attribution required by the advisory data source:/,\$b
  /^(  )?[^ ]/ {
    s/--min-severity(=[a-z,]+)?/$level/
    s/never a reason for --fail-on/never a reason for an alert/
    s|Scan with --exploited=FILE\.|Check data/cisa-kev.json.|
    s/Scanned (now|before) without --exploited/Scanned \1 without the list/
  }
"
}

seconds='
    function seconds(t,   y, m) {
      y = substr(t, 1, 4) + 0; m = substr(t, 6, 2) + 0
      if (m < 3) { y--; m += 12 }
      return (365 * y + int(y / 4) - int(y / 100) + int(y / 400) + int((153 * (m - 3) + 2) / 5) + substr(t, 9, 2)) * 86400 \
        + substr(t, 12, 2) * 3600 + substr(t, 15, 2) * 60 + substr(t, 18, 2)
    }
'

# The copy log can contain any text from a server. Take failed labels
# only from the list that scan-all just read, also with a separate collector.
failed_copies() {
  LC_ALL=C awk -v mode="${1:-}" -F '\t' '
    /^[[:space:]]*#/ { next }
    {
      failed = 0; client = "-"; data = ""
      for (i = 3; i <= NF; i++) {
        n = split($i, opts, /[[:space:]]+/)
        for (j = 1; j <= n; j++) {
          if (opts[j] == "--copy-failed") failed = 1
          if (opts[j] ~ /^--advisories=./) data = data "\t" opts[j]
          if (opts[j] ~ /^--client=/) client = substr(opts[j], 10)
        }
      }
      if (!failed) next
      if (mode == "notify") print "copy failed\t" $1 "\t" client
      else if ($1 ~ /^[A-Za-z0-9_][A-Za-z0-9._-]*$/) print $1 data
    }' "$base/scan-list.txt"
}

# A second run can already have replaced today's directory. Look in
# reported too, including sites missing from the last run. Use the date
# and label in a validated inventory, never the file's modification time.
last_scan() {
  local LC_ALL=C label="$1" file stamp
  stem="$(printf '%s\n' "$label" | sed -E 's/[.-]+$//')"
  original=""
  collected=""
  for file in "$base"/inventories/????-??-??/"$stem.json" "$base"/reported/*/{last,gone}/"$stem.json"; do
    [ ! -L "${file%/*}" ] && [ ! -L "$file" ] && [ -f "$file" ] || continue
    stamp="$("$scanner" fleet summary "$file" --format=json 2>> "$log" |
      LC_ALL=C awk -F '"' -v label="$label" '
        /^      "name": / { same = $0 == "      \"name\": \"" label "\"," }
        /^      "collected_at": / { date = $4 }
        /^      "rematched": false,/ && same { print date }
      ')" || continue
    # UTC, with optional fractions of a second. Drop Z before comparing.
    if [[ "${stamp%Z}" > "${collected%Z}" && "${stamp%Z}" < "$now" ]]; then
      original="$file"
      collected="$stamp"
    fi
  done
}

# Use the same data as check-sites.sh, including the two older locations.
there() { [ -e "$1" ] || [ -L "$1" ]; }
rematch_copies() {
  local label stem original collected wordfence exploited out age days date unit result changes now
  local max_days=7
  wordfence="$base/data/wordfence.json"
  exploited="$base/data/cisa-kev.json"
  if ! there "$wordfence"; then wordfence="$base/advisories.json"; fi
  if ! there "$exploited"; then exploited="$base/cisa-kev.json"; fi
  local options=(--advisories="${FLEETRUNE_WORDFENCE:-$wordfence}" --max-collection-age="${max_days}d")
  local path age fields site_options
  while IFS= read -r path; do
    if [ -n "$path" ]; then options+=(--advisories="$path"); fi
  done <<< "${FLEETRUNE_EXTRA_ADVISORIES:-}"
  while IFS= read -r age; do
    if [ -n "$age" ]; then options+=(--advisory-age="$age"); fi
  done <<< "${FLEETRUNE_ADVISORY_AGES:-}"
  if there "$base/data/osv-packagist.json"; then options+=(--composer-advisories="$base/data/osv-packagist.json"); fi
  if there "$exploited"; then options+=(--exploited="$exploited"); fi
  if there "$base/accepted.json"; then options+=(--accepted="$base/accepted.json"); fi

  while IFS=$'\t' read -r -a fields; do
    label="${fields[0]}"
    site_options=("${options[@]}" "${fields[@]:1}")
    copies="$copies
  $label: copy failed"
    now="$(date -u +%FT%TZ)" || return 1
    last_scan "$label"
    if [ -z "$original" ]; then
      copies="$copies, no earlier scan to rematch"
      continue
    fi
    date="${collected%%T*}"
    age="$(awk -v now="$now" -v at="$collected" "$seconds"' BEGIN { printf "%.0f", seconds(now) - seconds(at) }')" || return 1
    if [ "$age" -gt $((max_days * 86400)) ]; then
      copies="$copies, no rematch: copy of $date older than $max_days days"
      continue
    fi

    # rematch needs a new or empty directory. Keep it out of both
    # inventories and reported, even when this is the only site.
    out="$(mktemp -d "$base/rematch.XXXXXXXX")" || { copies="$copies, could not save the rematch"; continue; }
    "$scanner" rematch "$original" "${site_options[@]}" --out-dir="$out" >> "$log" 2>&1
    result=$?
    if [ "$result" -gt 1 ] || [ ! -f "$out/$stem.json" ] || [ -L "$out/$stem.json" ]; then
      copies="$copies, could not rematch the copy of $date (see last-run.log)"
      continue
    fi
    # The collection can cross the limit while the command starts.
    if grep -q '^  "collection_stale": true' "$out/$stem.json"; then
      clear_away "$out/$stem.json"
      copies="$copies, no rematch: copy of $date older than $max_days days"
      continue
    fi
    if ! grep -q '^  "advisories": [{]' "$out/$stem.json"; then
      copies="$copies, advisory comparison failed for the copy of $date (see last-run.log)"
      continue
    fi
    copies="$copies, rematched copy of $date"
    rematched=$((rematched + 1))
    days=$((age / 86400))
    unit=days
    if [ "$days" -eq 1 ]; then unit=day; fi
    if [ "$alert_on" = updates ]; then
      # Release data in a rematch still belongs to the old scan.
      copies="$copies ($days $unit old), no fresh update data"
      rematches="$rematches

$label: copy failed tonight; the copy of $date was checked against tonight's advisory data.
Saved in $out/$stem.json"
      continue
    fi
    changes="$("$scanner" fleet diff "$original" "$out/$stem.json" --new-only ${severity:+--min-severity="$severity"} --fail-on="$alert_on" 2>&1)"
    case $? in
      0 | 1 | 3) ;;
      5) copy_status=5 ;;
      *) copies="$copies, could not compare the reports"; printf '%s\n' "$changes" >> "$log"; continue ;;
    esac
    rematches="$rematches

$label: copy failed tonight; findings below are from the copy of $date ($days $unit old), checked against tonight's advisory data.
$(mail_text "$changes")
Saved in $out/$stem.json"
  done <<< "$failed_labels"
  return 0
}

copies=""
failed_labels=""
unchecked=""
rematches=""
rematched=0
copy_status=4
if [ "$scan" -eq 4 ]; then
  if [ "${REMATCH_FAILED:-1}" = 1 ]; then
    failed_labels="$(failed_copies)" || cannot_write "$base/scan-list.txt"
    if [ -n "$failed_labels" ]; then rematch_copies || cannot_write "$log"; fi
  fi
  if ! ls "$new"/*.json > /dev/null 2>&1; then
    tell "$(no_site)" "$copy_status" || exit 2
    exit "$copy_status"
  fi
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
if [ "$alert_on" = updates ]; then
  news="$("$scanner" fleet updates "$new" --since="$work/old" 2>&1)"
  compare=$?
  if [ "$compare" -eq 2 ]; then
    news="ALERT_ON=updates needs data/releases.json and a readable inventory for every result.
$news"
  fi
elif [ -n "$since" ]; then
  news="$("$scanner" fleet diff "$work/old" "$new" --new-only ${severity:+--min-severity="$severity"} --fail-on="$alert_on" 2>&1)"
  compare=$?
else
  news="$("$scanner" fleet findings "$new" ${severity:+--min-severity="$severity"} --fail-on="$alert_on" 2>&1)"
  compare=$?
fi
news="$(mail_text "$news")"
case "$compare" in
  0) ;;
  1) status=4 ;;
  3) status=3 ;;
  5) status=5 ;;
  *) status=2 ;;
esac
# The first run has nothing to compare with, and "fleet findings" ends with 0 for
# plugins and themes that only composer.lock has. Say it this once.
if [ -z "$since" ] && { [ "$status" -eq 0 ] || [ "$status" -eq 3 ]; } && cat "$new"/*.json | grep -E '^  "missing_software": [1-9]' > /dev/null; then status=4; fi

# dates old|future: the data that the scans did not take for current. This is
# read from the results: fleetrune writes each field on a line of its own, and no
# text in them can look like one. Data counts as stale too when its date is more
# than 24 hours after the scan.
dates() {
  cat "$new"/*.json | LC_ALL=C awk -v want="$1" -v level="$alert_on" "$seconds"'
    function value(   v) { v = $0; sub(/^[^:]*: "?/, "", v); sub(/"?,?$/, "", v); return v }
    function shown(t) { return substr(t, 1, 10) " " substr(t, 12, 5) " UTC" }
    /^[{]/ { scanned = ""; name = "" }
    /^  "collected_at": / { scanned = value() }
    /^  "additional_advisories": \[$/ { extra = 1; next }
    extra && /^  \]/ { extra = 0; next }
    extra { sub(/^  /, "") }
    extra && /^  [{]$/ { name = "advisory dataset"; fetched = second = ""; stale = 0; next }
    /^  "[a-z_]*": [{]$/ {
      name = fetched = second = ""; stale = 0
      if ($1 == "\"advisories\":") name = "advisory dataset"
      if ($1 == "\"composer_advisories\":") name = "Composer advisory dataset"
      if ($1 == "\"release_data\":" && level == "updates") name = "release data"
      if ($1 == "\"known_exploited\":") name = "list of known exploited vulnerabilities"
    }
    name == "" { next }
    extra && /^    "source": "/ { name = value() " " name }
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
if [ "$scan" -eq 4 ] && [ "$status" -lt "$copy_status" ]; then status="$copy_status"; fi

if [ "$status" -eq 0 ] && [ -n "$warnings" ] && [ "${ALERT_COPY_WARNINGS:-0}" = 1 ]; then status=4; fi

# Keep one line per site and gap. Compare the whole set, even when two
# gaps trade places and the count stays the same. Keep the last good set
# if this check fails. The comparison of findings can still be saved.
added=""
gone=""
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
    echo "FleetRune: $(date '+%F %H:%M') local, compared with the run of $since local"
  else
    echo "FleetRune: $(date '+%F %H:%M') local, the first run for $alert_on"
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
  show_unchecked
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
  mail_details
}
if [ "$status" -ne 0 ]; then
  tell "$(report)" "$status" || exit 2 # not told, so the next run tells it
fi
case "$compare" in 0 | 1 | 3 | 5) ;; *) exit "$status" ;; esac

# Told. Remember it for the next run: the results of now, and the last one of
# each site that has none.
save() {
  cp "$new"/*.json "$work/next/last/" || return 1
  # Keep the last fresh comparison for a site through a stale night.
  # As in dates(), read only fields written by scan-all.
  if [ "$alert_on" = updates ] && [ -n "$old" ]; then
    LC_ALL=C awk '
      /^  "release_data": [{]$/ { release = 1 }
      /^  [}]/ { release = 0 }
      release && /^    "stale": true/ { sub(/^.*\//, "", FILENAME); print FILENAME }
    ' "$new"/*.json > "$work/stale" || return 1
    while IFS= read -r name; do
      if [ -f "$work/old/$name" ]; then cp "$work/old/$name" "$work/next/last/" || return 1; fi
    done < "$work/stale"
  fi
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
