#!/usr/bin/env bash
# check-sites.sh: scan every site on your lists with one command. Sites on
# other servers are copied first, with snapshot-rsync.sh or snapshot-sftp.sh.
#
# Usage:
#   check-sites.sh [DIR]        DIR is "$HOME/fleetrune" unless you give one
#   check-sites.sh --help
#
# The lists, one or both:
#   DIR/hosting.txt   sites on other servers: a label, how to copy, where from
#     bakery.example   rsync   bakery:public_html
#     florist.example  sftp    florist:public_html
#   DIR/sites.txt     sites on this machine: a label and a directory
#     shop.example     /var/www/shop.example
#
# The vulnerability data, as `fleetrune-advisories fetch --source=all
# --out-dir=DIR/data` writes it:
#   DIR/data/wordfence.json       needed
#   DIR/data/osv-packagist.json   if it is there, Composer packages are checked
#   DIR/data/cisa-kev.json        if it is there, findings on this list of known
#                                 exploited vulnerabilities are marked
# DIR/advisories.json and DIR/cisa-kev.json, where earlier versions of this
# script had them, still work; a file in DIR/data is used first.
#
# DIR/accepted.json, if it is there, names the findings you have accepted.
#
# Copies go to DIR/snapshots, results to DIR/inventories/DATE. A second run on
# the same day replaces the results of the first. DATE is today, or RUN_DATE from
# the environment: nightly.sh sets it, so that both use one date at midnight.
#
# The exit code is that of fleetrune scan-all, or 2 when this script stops before
# the scan. A site that could not be copied is reported as not scanned (exit code
# 4), never scanned from an old copy.
set -euo pipefail
umask 077

die() {
  echo "check-sites.sh: $*" >&2
  exit 2
}

help() { awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; }

case "${1:-}" in
  -h | --help) help; exit 0 ;;
  -*) die "unknown option $1; see check-sites.sh --help" ;;
esac
if [ $# -gt 1 ]; then die "give one directory; see check-sites.sh --help"; fi
base="${1:-$HOME/fleetrune}"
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
wordfence="$(pick wordfence.json advisories.json)"
packages="$(pick osv-packagist.json)"
exploited="$(pick cisa-kev.json cisa-kev.json)"
[ -n "$wordfence" ] || die "$base/data/wordfence.json is missing; fetch it with fleetrune-advisories"
for list in hosting.txt sites.txt; do
  if there "$base/$list" && { [ ! -f "$base/$list" ] || [ ! -r "$base/$list" ]; }; then die "cannot read $base/$list"; fi
done
[ -f "$base/hosting.txt" ] || [ -f "$base/sites.txt" ] || die "$base has no sites.txt and no hosting.txt; make a list of your sites"

options=(--advisories="$wordfence")
composer=()
if [ -n "$packages" ]; then
  options+=(--include-composer --advisories="$packages")
  composer=(--composer)
fi
if [ -n "$exploited" ]; then options+=(--exploited="$exploited"); fi
if there "$base/accepted.json"; then options+=(--accepted="$base/accepted.json"); fi

# Whatever stops this script, such as a full disk, must not look like the exit
# code 1 of a scan: then the results of an earlier run would count as new.
scanning=0
# shellcheck disable=SC2329 # the trap calls it
ended() {
  local code=$?
  rm -f "$base/scan-list.txt.new" 2> /dev/null || :
  if [ "$code" -ne 0 ] && [ "$scanning" -eq 0 ]; then exit 2; fi
}
trap ended EXIT
cannot_write() { die "cannot write to $base"; }
mkdir -p "$base/snapshots" "$base/inventories"

# The loops below say themselves when they cannot write: the bash of macOS goes on
# after a loop whose file cannot be opened.
#
# Read the whole list before the first copy, so that a mistake in the last line
# does not show up after an hour.
: > "$base/scan-list.txt.new"
if [ -f "$base/hosting.txt" ]; then
  seen=$'\n'
  while read -r label how src || [ -n "$label" ]; do
    case "$label" in '' | '#'*) continue ;; esac
    if bad_label "$label"; then die "use only the letters a to z, digits, '.', '_' and '-' in the label: $label"; fi
    case "$how:$src" in
      rsync:?* | sftp:?*) ;;
      *) die "$label: write LABEL, then rsync or sftp, then HOST:PATH" ;;
    esac
    case "$seen" in *$'\n'"$(lower "$label")"$'\n'*) die "the label is there twice (capital letters make no difference): $label" ;; esac
    seen="$seen$(lower "$label")"$'\n'
    printf '%s\t%s\t%s\n' "$label" "$how" "${src%/}" || cannot_write
  done < "$base/hosting.txt" > "$base/scan-list.txt.new" || cannot_write
fi

: > "$base/scan-list.txt"
if [ -f "$base/sites.txt" ]; then
  # With a line end after the last line, also when the file has none.
  while IFS= read -r line || [ -n "$line" ]; do
    printf '%s\n' "$line" || cannot_write
  done < "$base/sites.txt" >> "$base/scan-list.txt" || cannot_write
fi
while IFS=$'\t' read -r label how src; do
  copy="$base/snapshots/$label"
  echo "check-sites.sh: copying $label" >&2 # nightly.sh looks for this line
  if ! "$here/snapshot-$how.sh" ${composer[@]+"${composer[@]}"} "$src/" "$copy" < /dev/null; then
    echo "$label: COPY FAILED" >&2
    copy="$base/snapshots/FAILED/$label"
  fi
  printf '%s\t%s\n' "$label" "$copy" >> "$base/scan-list.txt" || cannot_write
done < "$base/scan-list.txt.new" || cannot_write

rm -f "$out"/*.json
scanning=1
fleetrune scan-all --out="$out" "${options[@]}" --sites-file="$base/scan-list.txt"
