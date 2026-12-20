#!/usr/bin/env bash
# check-sites.sh: scan every site on your lists with one command. Sites on
# other servers are copied first, with snapshot-rsync.sh or snapshot-sftp.sh.
#
# Usage:
#   check-sites.sh [DIR]        DIR is "$HOME/fleetrune" unless you give one
#   check-sites.sh --copy-only DIR
#   check-sites.sh --help
#
# Set FLEETRUNE to the scanner path and FLEETRUNE_RSYNC to the rsync path
# if they are not on PATH. The programs are checked before the first copy.
#
# The lists, one or both, with Unix or Windows line endings:
#   DIR/hosting.txt   sites on other servers: a label, how to copy, where from
#     bakery.example   rsync   bakery:public_html
#     florist.example  sftp    florist:public_html
#     agency.example   rsync   --core-dir=wp --content-dir=content agency:site
#     shop             rsync   --identity=/keys/read --port=2222 reader@example.com:./
#   DIR/sites.txt     sites on this machine: a label and a directory
#     shop.example     /var/www/shop.example
#
# A site whose WordPress is in neither the standard nor the Bedrock layout gets
# its directories as in the third line: between rsync and FROM, relative to
# FROM, as for `fleetrune scan`. They are used for the copy and for its scan.
# --identity=KEY goes only to the copy. KEY is an absolute path, FROM is
# USER@HOST:./ for the site that the server lets this key read. See
# setup-collector.sh --help. With --identity you can give --port=N and
# --ssh-config=FILE for a trusted SSH config. Layout and login options need rsync. Paths
# take only the letters a to z, digits, '.', '_', '-' and '/'. Nothing in
# the file is run. sites.txt is read as `fleetrune scan-all --sites-file` reads
# it: there the options come after the directory and a tab.
# To group sites, use LABEL<TAB>DIR<TAB>--client=ID in sites.txt or
# LABEL rsync --client=ID FROM in hosting.txt (also with sftp).
# For either list add --wp-cli=FILE for a saved list outside every site.
# In hosting.txt give it before FROM, with an absolute local path. It goes
# only to the scan, never to the copy. Neither script runs WP-CLI.
#
# Use fetch --source=all for vulnerability data and a separate fetch
# --source=releases for releases.json, both with --out-dir=DIR/data:
#   DIR/data/wordfence.json       needed
#   DIR/data/osv-packagist.json   if it is there, Composer packages are checked
#   DIR/data/releases.json        if present, compare public releases offline
#   DIR/data/cisa-kev.json        if it is there, findings on this list of known
#                                 exploited vulnerabilities are marked
# DIR/advisories.json and DIR/cisa-kev.json, where earlier versions of this
# script had them, still work; a file in DIR/data is used first.
# Set FLEETRUNE_WORDFENCE=/path/to/file.json to use that dataset instead.
# FLEETRUNE_EXTRA_ADVISORIES adds WordPress files, one path per line.
# FLEETRUNE_ADVISORY_AGES sets age limits, one SOURCE:AGE per line.
# Add --advisories=FILE to a site line for a file for that site alone.
# In hosting.txt use absolute local paths before FROM.
# A relative path starts in the working directory. A missing override stops the run.
#
# With data/osv-packagist.json the automatic Composer check needs at least
# inventory 1.2 for sites without composer.lock. A client ID needs 1.3.
# A WP-CLI list needs 1.4. Upgrade readers before scanning.
#
# DIR/accepted.json, if it is there, names the findings you have accepted.
#
# Copies go to DIR/snapshots, results to DIR/inventories/DATE. A second run on
# the same day replaces the results of the first. DATE is today, or RUN_DATE from
# the environment: nightly.sh sets it, so that both use one date at midnight.
#
# A site that could not be copied is reported as not scanned, never scanned from
# an old copy. Why the copy failed is in the lines of snapshot-rsync.sh or
# snapshot-sftp.sh above "LABEL: COPY FAILED"; see also
# https://docs.fleetrune.com/troubleshooting/
#
# --copy-only takes an absolute DIR. It reads hosting.txt and writes
# DIR/snapshots/.sites.txt for a separate scan. It returns 0 for a finished
# list, including any --copy-failed lines, and 2 if it cannot make the list.
#
# Exit codes, those of fleetrune scan-all and this script's own 2:
#   0  every site was copied and scanned completely
#   1  a scan was partial
#   2  nothing was scanned: a mistake in a list, the data is missing or cannot be
#      used, the accepted file cannot be used, or DIR cannot be written
#   4  a site could not be copied or scanned, or its result not written
# 3 and 5 are not used: a site without WordPress is one that could not be scanned.
set -euo pipefail
umask 077

die() {
  echo "check-sites.sh: $*" >&2
  exit 2
}

help() { awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; }

copy_only=0
case "${1:-}" in
  --copy-only)
    shift
    case "${1:-}" in /*) copy_only=1 ;; *) die "give --copy-only an absolute directory" ;; esac ;;
  -h | --help) help; exit 0 ;;
  -*) die "unknown option $1; see check-sites.sh --help" ;;
esac
if [ $# -gt 1 ]; then die "give one directory; see check-sites.sh --help"; fi
base="${1:-$HOME/fleetrune}"
if [ "$copy_only" -eq 1 ]; then
  # Only a finished list may reach the second service.
  rm -f "$base/snapshots/.sites.txt" || die "cannot clear the previous list"
fi
here="$(cd "$(dirname "$0")" && pwd)"
today="${RUN_DATE:-$(date +%F)}"
case "$today" in
  [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) ;;
  *) die "RUN_DATE must be a date such as 2026-01-31" ;;
esac
out="$base/inventories/$today"

# Letters are a to z only, in every language setting. Labels are the names of the
# copies, and a disk can take two spellings for the same name: Acme and acme.
bad_label() { local LC_ALL=C; case "$1" in *[!A-Za-z0-9._-]* | .* | -*) return 0 ;; esac; return 1; }
lower() { printf '%s' "$1" | LC_ALL=C tr '[:upper:]' '[:lower:]'; }

# valid_dir PATH: a value for --core-dir or --content-dir, as fleetrune accepts it,
# in letters that need no quotes.
valid_dir() {
  local LC_ALL=C
  case "$1" in
    .) return 0 ;;
    '' | *[!A-Za-z0-9._/-]* | /* | */ | -*) return 1 ;;
  esac
  case "/$1/" in *//* | */./* | */../*) return 1 ;; esac
  return 0
}

# there: also a link that leads nowhere, so that fleetrune reports it instead
# of this script going on without the file.
there() { [ -e "$1" ] || [ -L "$1" ]; }

# pick NAME [OLDNAME]: the file to use, data/NAME or else OLDNAME, or nothing.
pick() {
  if there "$base/data/$1"; then
    if [ -n "${2:-}" ] && there "$base/$2"; then echo "check-sites.sh: using data/$1, not the older place $2; remove that file" >&2; fi
    printf '%s' "$base/data/$1"
  elif [ -n "${2:-}" ] && there "$base/$2"; then
    printf '%s' "$base/$2"
  fi
}
wordfence="${FLEETRUNE_WORDFENCE:-$(pick wordfence.json advisories.json)}"
[ -n "$wordfence" ] || die "$base/data/wordfence.json is missing. Fetch it with fleetrune-advisories or set FLEETRUNE_WORDFENCE=/path/to/file.json"
there "$wordfence" || die "$wordfence is missing. Check FLEETRUNE_WORDFENCE"
packages="$(pick osv-packagist.json)"
exploited="$(pick cisa-kev.json cisa-kev.json)"
for list in hosting.txt sites.txt; do
  if there "$base/$list" && { [ ! -f "$base/$list" ] || [ ! -r "$base/$list" ]; }; then die "cannot read $base/$list"; fi
done
[ -f "$base/hosting.txt" ] || [ -f "$base/sites.txt" ] || die "$base has no sites.txt and no hosting.txt; make a list of your sites"

if [ "$copy_only" -eq 1 ] && [ ! -f "$base/hosting.txt" ]; then die "--copy-only needs hosting.txt"; fi

options=(--advisories="$wordfence")
while IFS= read -r path; do
  if [ -n "$path" ]; then options+=(--advisories="$path"); fi
done <<< "${FLEETRUNE_EXTRA_ADVISORIES:-}"
while IFS= read -r age; do
  if [ -n "$age" ]; then options+=(--advisory-age="$age"); fi
done <<< "${FLEETRUNE_ADVISORY_AGES:-}"
composer=()
if [ -n "$packages" ]; then
  options+=(--include-composer=if-present --advisories="$packages")
  composer=(--composer)
fi
if [ -n "$exploited" ]; then options+=(--exploited="$exploited"); fi
if there "$base/data/releases.json"; then options+=(--releases="$base/data/releases.json"); fi
if there "$base/accepted.json"; then options+=(--accepted="$base/accepted.json"); fi

# Check the programs of this job only. In particular, the collector can
# run on a machine without the scanner.
need() {
  local path
  path="$(type -P -- "$1")" && [ -f "$path" ] && [ -x "$path" ] && return 0
  die "cannot find $2 on PATH; $3"
}
scanner="${FLEETRUNE:-fleetrune}"
if [ "$copy_only" -eq 0 ]; then
  need "$scanner" fleetrune "set FLEETRUNE=/path/to/fleetrune"
fi

# Whatever stops this script, such as a full disk, must not look like the exit
# code 1 of a scan: then the results of an earlier run would count as new.
scanning=0
scan_list="$base/scan-list.txt"
if [ "$copy_only" -eq 1 ]; then scan_list="$base/snapshots/.sites.txt.part"; fi
# shellcheck disable=SC2329 # the trap calls it
ended() {
  local code=$?
  rm -f "$scan_list.new" 2> /dev/null || :
  if [ "$code" -ne 0 ] && [ "$scanning" -eq 0 ]; then exit 2; fi
}
trap ended EXIT
cannot_write() { die "cannot write to $base"; }
mkdir -p "$base/snapshots"
if [ "$copy_only" -eq 0 ]; then mkdir -p "$base/inventories"; fi

# The loops below say themselves when they cannot write: the bash of macOS goes on
# after a loop whose file cannot be opened.
#
# Read the whole list before the first copy, so that a mistake in the last line
# does not show up after an hour.
: > "$scan_list.new"
if [ -f "$base/hosting.txt" ]; then
  seen=$'\n'
  while IFS= read -r line || [ -n "$line" ]; do
    read -r label how src <<< "${line%$'\r'}"
    case "$label" in '' | '#'*) continue ;; esac
    if bad_label "$label"; then die "use only the letters a to z, digits, '.', '_' and '-' in the label: $label"; fi
    case "$how" in rsync | sftp) ;; *) die "$label: write LABEL, then rsync or sftp, then HOST:PATH" ;; esac
    # The options of the copy: words before FROM. No line of earlier versions
    # had one there, as no copy can start with '-'.
    given=""
    client=""
    wp_cli=""
    advisories=""
    login=""
    identity=""
    port=""
    ssh_config=""
    while :; do
      case "$src" in -*) ;; *) break ;; esac
      word="${src%%[[:space:]]*}"
      src="${src#"$word"}"
      src="${src#"${src%%[![:space:]]*}"}"
      name="${word%%=*}"
      case "$word" in
        --identity=* | --port=* | --ssh-config=*)
          if [ "$how" != rsync ]; then die "$label: $name works only with rsync"; fi
          # shellcheck source=examples/collector.inc
          . "$here/collector.inc"
          if [ "$name" = --identity ]; then
            if [ -n "$identity" ]; then die "$label: --identity is there twice"; fi
            identity="${word#*=}"
            if ! collector_key "$identity"; then die "$label: --identity must be an absolute key path without spaces"; fi
          elif ! collector_option "$word"; then
            die "$label: invalid or repeated $name"
          fi
          login="${login:+$login }$word"
          continue ;;
        --client=*)
          if [ -n "$client" ]; then die "$label: --client is there twice"; fi
          client="${word#*=}"
          if [ -z "$client" ] || [ "${#client}" -gt 100 ] || bad_label "$client"; then
            die "$label: --client needs a client ID of 1 to 100 letters, digits, dots, underscores or hyphens, no dot or hyphen first"
          fi
          continue ;;
        --advisories=*)
          case "${word#*=}" in
            *[!a-zA-Z0-9._/-]* | /) die "$label: --advisories needs an absolute local file name" ;;
            /*) advisories="${advisories:+$advisories }$word" ;;
            *) die "$label: --advisories needs an absolute local file name" ;;
          esac
          continue ;;
        --wp-cli=*)
          if [ -n "$wp_cli" ]; then die "$label: --wp-cli is there twice"; fi
          case "${word#*=}" in
            *[!a-zA-Z0-9._/-]* | /) die "$label: --wp-cli needs an absolute local file name" ;;
            /*) wp_cli="$word" ;;
            *) die "$label: --wp-cli needs an absolute local file name" ;;
          esac
          continue ;;
        --core-dir=* | --content-dir=*) ;;
        *) die "$label: only --core-dir=PATH and --content-dir=PATH can come before FROM for the layout, and --identity=KEY with optional --port=N and --ssh-config=FILE for the login, or --client=ID, --advisories=FILE and --wp-cli=FILE for the scan; see check-sites.sh --help" ;;
      esac
      if [ "$how" != rsync ]; then die "$label: --core-dir and --content-dir work only with rsync; snapshot-sftp.sh copies the standard layout only"; fi
      if ! valid_dir "${word#*=}"; then
        die "$label: $name must be a relative path inside the site, such as wp or public/wp: the letters a to z, digits, '.', '_', '-' and '/', no '..', and no '/' first or last"
      fi
      case " $given " in *" $name="*) die "$label: $name is there twice" ;; esac
      given="${given:+$given }$word"
    done
    if [ -z "$src" ]; then die "$label: write LABEL, then rsync or sftp, then HOST:PATH"; fi
    if [ -n "$login" ] && [ -z "$identity" ]; then die "$label: --port and --ssh-config need --identity"; fi
    if [ -n "$identity" ] && ! collector_source "${src%/}/"; then die "$label: use --identity with USER@HOST:./"; fi
    case "$seen" in *$'\n'"$(lower "$label")"$'\n'*) die "the label is there twice (capital letters make no difference): $label" ;; esac
    seen="$seen$(lower "$label")"$'\n'
    case "$how" in
      rsync) need "${FLEETRUNE_RSYNC:-rsync}" rsync "set FLEETRUNE_RSYNC=/path/to/rsync" ;;
      sftp) need sftp sftp "add its directory to PATH" ;;
    esac
    case "$src" in *:*) need ssh ssh "add its directory to PATH" ;; esac
    # FROM last, as it may have a tab in it. The options get a '+' first, so
    # that the field is never empty: read takes two tabs for one.
    scan_only="${client:+--client=$client}"
    if [ -n "$advisories" ]; then scan_only="${scan_only:+$scan_only }$advisories"; fi
    if [ -n "$wp_cli" ]; then scan_only="${scan_only:+$scan_only }$wp_cli"; fi
    printf '%s\t%s\t+%s\t+%s\t+%s\t%s\n' "$label" "$how" "$login" "$given" "$scan_only" "${src%/}" || cannot_write
  done < "$base/hosting.txt" > "$scan_list.new" || cannot_write
fi

: > "$scan_list"
if [ "$copy_only" -eq 0 ] && [ -f "$base/sites.txt" ]; then
  # With a line end after the last line, also when the file has none.
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    case "$line" in
      '# copy-warning '*) printf '%s\n' "$line" >&2 ;;
      *) printf '%s\n' "$line" || cannot_write ;;
    esac
  done < "$base/sites.txt" >> "$scan_list" || cannot_write
fi

# Keep the details in the log. Give nightly.sh only the label and the
# kinds of warning, never a name from the server. With two services, pass
# them as a comment in the same list as the copy, so neither can go stale
# on its own. Strip those comments above before scan-all counts the lines.
copy_notes() {
  LC_ALL=C LIST="$scan_list" awk -v label="$1" -v separate="$copy_only" '
    /^# copy-warning / { print "  " $0; next }
    { print }
    /^snapshot-(rsync|sftp)\.sh: (note|warning): / {
      if (/folders hold WordPress/) kind = "nested"
      else if (/symbolic links/) kind = "links"
      else if (/other capital letters/) kind = "case"
      else if (/hold passwords/) kind = "config"
      else if (/composer\.lock/) kind = "lock"
      else if (/folders of a theme/) next
      else kind = "other"
      if (!seen[kind]++) kinds = kinds " " kind
    }
    END {
      if (kinds == "") exit
      line = "# copy-warning " label kinds
      if (separate) print line >> ENVIRON["LIST"]
      else print line
    }'
}
while IFS=$'\t' read -r label how login given scan_only src; do
  login="${login#+}"
  given="${given#+}"
  scan_only="${scan_only#+}"
  extra=()
  if [ -n "$given$login" ]; then IFS=' ' read -r -a extra <<< "$given $login"; fi
  copy="$base/snapshots/$label"
  echo "check-sites.sh: copying $label" >&2 # nightly.sh looks for this line
  if "$here/snapshot-$how.sh" ${composer[@]+"${composer[@]}"} ${extra[@]+"${extra[@]}"} "$src/" "$copy" < /dev/null 2>&1 | copy_notes "$label" >&2; then
    if [ -n "$scan_only" ]; then given="${given:+$given }$scan_only"; fi
    if [ -n "$given" ]; then copy="$copy"$'\t'"$given"; fi
    printf '%s\t%s\n' "$label" "$copy" >> "$scan_list" || cannot_write
  else
    [ "${PIPESTATUS[1]}" -eq 0 ] || cannot_write
    echo "$label: COPY FAILED" >&2 # nightly.sh looks for this line too
    # scan-all says that the copy failed, and never opens a directory for it.
    printf '%s\t%s\t--copy-failed%s\n' "$label" "$base/snapshots/FAILED/$label" "${scan_only:+ $scan_only}" >> "$scan_list" || cannot_write
  fi
done < "$scan_list.new" || cannot_write

if [ "$copy_only" -eq 1 ]; then
  mv "$scan_list" "$base/snapshots/.sites.txt" || cannot_write
  exit 0
fi
rm -f "$out"/*.json
scanning=1
"$scanner" scan-all --out="$out" "${options[@]}" --sites-file="$scan_list"
