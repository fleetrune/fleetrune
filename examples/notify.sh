#!/usr/bin/env bash
# notify.sh: send a short alert from nightly.sh.
#
# Usage:
#   notify.sh SERVICE CODE < REPORT
#   notify.sh SERVICE --check   check settings without sending
#   notify.sh --help
#
# SERVICE is slack, teams, chat, discord, webhook or ntfy.
# CODE is the nightly exit code (0 sends nothing).
# Set FLEETRUNE_NOTIFY_URL_FILE or FLEETRUNE_NOTIFY_URL. Never give the
# address on the command line. FLEETRUNE_NOTIFY_BASE_URL is an optional
# public link to your report page. A URL file must belong to you or root
# with no access for group or others (chmod 600). See docs/guides/schedule.md.
#
# NOTIFY_SITES=1 includes up to five site labels and client IDs supplied
# by nightly.sh. Off by default because the receiver can identify clients.
#
# Exit 0 on HTTP 2xx or a quiet night, 1 if delivery was not confirmed,
# 2 for bad settings or missing curl.
set +x
set -uo pipefail
umask 077
export LC_ALL=C
unset url
url="${FLEETRUNE_NOTIFY_URL:-}"
unset FLEETRUNE_NOTIFY_URL
file="${FLEETRUNE_NOTIFY_URL_FILE:-}"
base="${FLEETRUNE_NOTIFY_BASE_URL:-}"
bad() { echo "notify.sh: ${1:-check the service and nightly exit code}" >&2; exit 2; }

case "${1:-}" in
  -h | --help) awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; exit 0 ;;
  slack | teams | chat | discord | webhook | ntfy) service="$1" ;;
  *) bad ;;
esac
[ "$#" -eq 2 ] || bad
case "${NOTIFY_SITES:-0}" in
  0 | 1) ;;
  *) bad "NOTIFY_SITES must be 0 or 1" ;;
esac
case "$2" in
  --check) ;;
  0) exit 0 ;;
  2) reason="check failed" ;;
  3) reason="check data dates" ;;
  4) reason="some checks could not finish" ;;
  5) reason="the report has new alerts" ;;
  6) reason="coverage changed" ;;
  *) bad ;;
esac
# Check the open file, as for the upload token. BSD stat without a
# file name uses standard input. GNU stat follows /dev/stdin to it.
read_url() {
  local info
  info="$(stat -Lc '%u %a' /dev/stdin 2> /dev/null || stat -f '%u %Lp')" || bad "cannot check the URL file"
  case "${info% *}" in 0 | "$EUID") ;; *) bad "the URL file must belong to you or root" ;; esac
  case "${info#* }" in *00) ;; *) bad "the URL file allows group or other access, use chmod 600" ;; esac
  # Read through the last newline. Reject NUL, extra lines and oversized files.
  if IFS= read -r -d '' -n 8194 url; then bad "the URL file must contain one URL"; fi
  url="${url%$'\n'}"
}
if [ -n "$file" ]; then
  [ -z "$url" ] || bad "set only one of FLEETRUNE_NOTIFY_URL_FILE and FLEETRUNE_NOTIFY_URL"
  [ -f "$file" ] && [ ! -L "$file" ] && [ -r "$file" ] || bad "FLEETRUNE_NOTIFY_URL_FILE must name a readable regular file, no symbolic link"
  read_url < "$file" || bad "cannot read the URL file"
elif [ -z "$url" ]; then
  bad "set FLEETRUNE_NOTIFY_URL_FILE or FLEETRUNE_NOTIFY_URL"
fi
# No quotes, backslashes, controls, user info or second curl config line.
# Allow plain HTTP only for a local receiver.
address='^(https://[a-zA-Z0-9][a-zA-Z0-9.-]*|http://127\.0\.0\.1)(:[0-9]{1,5})?(/[a-zA-Z0-9._~%/:?&=+,-]*)?$'
if ! [[ ${#url} -le 8192 && "$url" =~ $address ]]; then
  case "$url" in http://*) bad "use HTTPS for the notification URL, HTTP only for 127.0.0.1" ;; esac
  bad "invalid notification URL"
fi
if [ -n "$base" ]; then
  link='^https://[a-zA-Z0-9][a-zA-Z0-9.-]*(:[0-9]{1,5})?(/[a-zA-Z0-9._~%/-]*)?$'
  [[ ${#base} -le 512 && "$base" =~ $link && "$base" != "$url" ]] || bad "invalid FLEETRUNE_NOTIFY_BASE_URL"
fi
command -v curl > /dev/null || bad "cannot find curl on PATH"
if [ "$2" = --check ]; then exit 0; fi

# Read only counts and component names in the fleet views. Site names
# come only from the optional lines before the report. Never send a
# title, reference, path, log line or error.
# Limit the sample as well as the post. A long report stays on this machine.
sample=""
IFS= read -r -d '' -n 65536 sample || :
counts=""
case "$2" in 2 | 3) counts="$reason" ;; esac
missing=""
earlier=""
previous=0
unchecked='^NOT CHECKED: ([0-9]{1,4}) ([0-9]{1,4}) ([0-9]{1,4})$'
items=""
names=""
named=0
prefix="${NOTIFY_SITES:-0}"
record=$'^(copy failed|new findings|stale data)\t([a-zA-Z0-9_][a-zA-Z0-9_. -]{0,99})\t(-|[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,99})$'
shown=0
section=""
number='([0-9][0-9,]{0,8})'
finding="^  $number possible known vulnerabilit"
affected=" on $number sites?"
updates="^  $number (confirmed )?updates? "
changes="^  (Core files checked on .*, )?$number sites? compared( for vulnerabilities)?\. $number new finding"
row='^  (critical|high|medium|low)[*]? +([^ ]+) +\('
core='^  (critical|high|medium|low)[*]? +WordPress core '
release='^  (plugin|theme) +([^ ]+) +'
files="^  .+: $number (different|missing):"
risk=" $number (now known to be exploited|with a higher severity|no longer accepted)"
count() {
  [ ${#counts} -lt 250 ] || return 0
  local label="$1"
  if [ "${2:-}" = 1 ]; then label="${label%s}"; fi
  counts="${counts:+$counts, }$label"
}
findings() {
  local n="$1" kind="$2" line="$3" text sites
  if [ -n "$earlier" ]; then
    # The scanner groups thousands with commas. Only add bounded digits.
    n="${n//,/}"
    if [[ "$n" =~ ^[0-9]{1,9}$ ]]; then previous=$((previous + 10#$n)); fi
    return
  fi
  text="$n ${kind}findings"
  if [ "$n" = 1 ]; then text="${text%s}"; fi
  if [[ "$line" =~ $affected ]]; then
    sites="${BASH_REMATCH[1]}"
    text="$text on $sites sites"
    if [ "$sites" = 1 ]; then text="${text%s}"; fi
  fi
  count "$text"
}
not_checked() {
  local n="$1" copies="$2" again="$3" why=""
  missing="$n sites not checked"
  if [ "$n" = 1 ]; then missing="1 site not checked"; fi
  if [ "$copies" = 0 ]; then return; fi
  why="$copies copies failed"
  if [ "$copies" = 1 ]; then
    why="1 copy failed"
    if [ "$n" = 1 ]; then why="copy failed"; fi
  fi
  if [ "$again" = 1 ]; then
    why="$why, last good copy checked again"
  elif [ "$again" != 0 ]; then
    why="$why, $again earlier copies checked again"
  fi
  missing="$missing ($why)"
}
item() {
  local name="$1"
  # A slug can look like a hostname or a mention. Use only a small
  # alphabet, also safe in JSON and in chat markup.
  [[ "$name" =~ ^[a-zA-Z0-9_][a-zA-Z0-9_/-]*$ || "$name" = "WordPress core" ]] || return 0
  [ "$shown" -lt 5 ] || return 0
  items="$items
- $2 ${name:0:100}"
  shown=$((shown + 1))
}

while IFS= read -r line; do
  if [ "$prefix" = 1 ]; then
    if [[ "$line" =~ $record ]]; then
      if [ "$named" -lt 5 ]; then
        entry="${BASH_REMATCH[1]}: ${BASH_REMATCH[2]}"
        if [ "${BASH_REMATCH[3]}" != - ]; then entry="$entry (${BASH_REMATCH[3]})"; fi
        # Break host names. Leave room for the card, counts and link.
        entry="${entry//./[.]}"
        if [ $((${#names} + ${#entry})) -le 850 ]; then
          names="$names
- $entry"
          named=$((named + 1))
        fi
      fi
      continue
    fi
    case "$line" in
      'copy failed'$'\t'* | 'new findings'$'\t'* | 'stale data'$'\t'*) continue ;;
    esac
    prefix=0
  fi
  if [[ "$line" =~ $unchecked ]]; then
    not_checked "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}"
    continue
  fi
  case "$line" in
    FINDINGS | 'NEW FINDINGS ('* | 'NOW KNOWN TO BE EXPLOITED ('*) section=findings; continue ;;
    'FLEET CHANGES:'*) section=changes; continue ;;
    UPDATES) section=updates; continue ;;
    'INCOMPLETE COVERAGE:') count "new gaps"; continue ;;
    'COVERAGE: No longer listed'*) count "gaps cleared"; continue ;;
    'COVERAGE: Not checked tonight:'* | 'NOT CHECKED:') missing="some sites were not checked"; continue ;;
    'COPY WARNINGS:') count "copy warnings"; continue ;;
    'THE VULNERABILITY DATA '* | 'OLD DATA.'* | 'DATA DATED IN THE FUTURE.')
      if [ "$2" != 3 ]; then count "check data dates"; fi
      continue ;;
    'CORE FILES') section=files; continue ;;
    *'not counted: release data is stale'*) section=""; continue ;;
    'REMATCHED COPIES') earlier=" from an earlier copy"; section=""; continue ;;
    'COVERAGE CHECK FAILED') count "coverage check failed"; continue ;;
    'Attribution required by '* | 'STALE '* | 'ACCEPTED '*) section=""; continue ;;
  esac
  case "$section" in
    files)
      if [[ "$line" =~ $files ]]; then
        count "${BASH_REMATCH[1]} ${BASH_REMATCH[2]} core files" "${BASH_REMATCH[1]}"
      fi ;;
    findings)
      if [[ "$line" =~ $finding ]]; then findings "${BASH_REMATCH[1]}" "" "$line"
      elif [[ "$line" =~ $core ]]; then item "WordPress core" "${BASH_REMATCH[1]}"
      elif [[ "$line" =~ $row ]]; then item "${BASH_REMATCH[2]}" "${BASH_REMATCH[1]}"
      fi ;;
    changes)
      if [[ "$line" =~ $changes ]]; then
        findings "${BASH_REMATCH[4]}" "new " "${line#*new finding}"
      fi
      if [[ "$line" =~ $risk ]]; then count "${BASH_REMATCH[1]} ${BASH_REMATCH[2]}$earlier"; fi ;;
    updates)
      if [[ "$line" =~ $updates ]]; then count "${BASH_REMATCH[1]} confirmed updates" "${BASH_REMATCH[1]}"
      elif [[ "$line" =~ $release ]]; then item "${BASH_REMATCH[2]}" "${BASH_REMATCH[1]}"
      elif [[ "$line" = '  WordPress core '* ]]; then item "WordPress core" update
      fi ;;
  esac
  [ ${#counts} -lt 250 ] || break
done <<< "$sample"
if [ "$previous" -gt 0 ]; then
  old="$previous new findings from earlier copies"
  if [ "$previous" = 1 ]; then old="1 new finding from an earlier copy"; fi
  counts="${counts:+$counts and }$old"
fi
if [ -n "$missing" ]; then counts="${counts:+$counts and }$missing"; fi
if [ -z "$counts" ]; then counts="$reason"; fi
if [ -n "$names" ]; then
  if [ $((${#items} + ${#names} + ${#base})) -gt 1370 ]; then items=""; fi
  items="$names$items"
fi
if [ -n "$base" ]; then items="$items
$base"; fi

# Keep the envelope when a service refuses formatted text. Only the
# heading uses Markdown. Webhooks and ntfy start with plain text.
mark='*'
case "$service" in
  discord | teams) mark='**' ;;
  webhook | ntfy) mark="" ;;
esac
for attempt in 1 2 3; do
  message="${mark}FleetRune${mark}: $counts.$items"
  text="${message//$'\n'/\\n}"
  type=application/json
  case "$service" in
    slack | chat | webhook) body="{\"text\":\"$text\"}" ;;
    discord) body="{\"content\":\"$text\",\"allowed_mentions\":{\"parse\":[]}}" ;;
    teams)
      body='{"type":"message","attachments":[{"contentType":"application/vnd.microsoft.card.adaptive","content":{"type":"AdaptiveCard","version":"1.2","body":[{"type":"TextBlock","wrap":true,"text":"'"$text"'"}]}}]}' ;;
    ntfy) type=text/plain; body="$message" ;;
  esac
  # fd 3 includes a final newline. -q must be first: ignore .curlrc.
  [ "${#body}" -lt 2000 ] || bad
  status="$(printf 'url = "%s"\n' "$url" |
    curl -q --config - --globoff --noproxy '*' --proto '=https,http' --silent --output /dev/null \
      --connect-timeout 5 --max-time 15 --write-out '%{http_code}' \
      --header "Content-Type: $type" --data-binary @/dev/fd/3 3<<< "$body" 2> /dev/null)" || status=000
  case "$status" in
    2??) exit 0 ;;
    400 | 415 | 422) [ -n "$mark" ] || break; mark="" ;;
    000 | 408 | 429 | 5??) [ "$attempt" -lt 3 ] && sleep "$attempt" ;;
    *) break ;;
  esac
done
echo "notify.sh: delivery not confirmed" >&2
exit 1
