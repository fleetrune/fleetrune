#!/usr/bin/env bash
# check-sites.sh: scan every site on your lists with one command. Sites on
# other servers are copied first, with snapshot-rsync.sh or snapshot-sftp.sh.
#
# Usage:
#   check-sites.sh [DIR]        DIR is "$HOME/fleetrune" unless you give one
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
# script had them, are used when DIR/data does not have the file.
#
# DIR/accepted.json, if it is there, names the findings you have accepted.
#
# Copies go to DIR/snapshots, results to DIR/inventories/DATE. A second run on
# the same day replaces the results of the first.
#
# The exit code is that of fleetrune scan-all. A site that could not be copied
# is reported as not scanned (exit code 4), never scanned from an old copy.
set -euo pipefail
umask 077

die() {
  echo "check-sites.sh: $*" >&2
  exit 2
}

case "${1:-}" in
  -h | --help) sed -n '2,/^set /{/^#/s/^# \{0,1\}//p;}' "$0"; exit 0 ;;
  -*) die "unknown option $1 (see --help)" ;;
esac
base="${1:-$HOME/fleetrune}"
here="$(cd "$(dirname "$0")" && pwd)"
out="$base/inventories/$(date +%F)"

# data NAME OLD-NAME: the path of a data file, or nothing.
data() {
  if [ -e "$base/data/$1" ]; then
    printf '%s\n' "$base/data/$1"
  elif [ -n "$2" ] && [ -e "$base/$2" ]; then
    printf '%s\n' "$base/$2"
  fi
}
wordfence="$(data wordfence.json advisories.json)"
packages="$(data osv-packagist.json '')"
exploited="$(data cisa-kev.json cisa-kev.json)"
[ -n "$wordfence" ] || die "$base/data/wordfence.json is missing; fetch it with fleetrune-advisories"
[ -f "$base/hosting.txt" ] || [ -f "$base/sites.txt" ] || die "$base has no sites.txt and no hosting.txt; make a list of your sites"

options=(--advisories="$wordfence")
composer=()
if [ -n "$packages" ]; then
  options+=(--include-composer --advisories="$packages")
  composer=(--composer)
fi
if [ -n "$exploited" ]; then options+=(--exploited="$exploited"); fi
if [ -e "$base/accepted.json" ]; then options+=(--accepted="$base/accepted.json"); fi

mkdir -p "$base/snapshots" "$base/inventories"
trap 'rm -f "$base/scan-list.txt.new"' EXIT

# Read the whole list before the first copy, so that a mistake in the last line
# does not show up after an hour.
: > "$base/scan-list.txt.new"
if [ -f "$base/hosting.txt" ]; then
  seen=$'\n'
  while read -r label how src || [ -n "$label" ]; do
    case "$label" in '' | '#'*) continue ;; esac
    case "$label" in
      *[!A-Za-z0-9._-]* | .* | -*) die "use only letters, digits, '.', '_' and '-' in the label: $label" ;;
    esac
    case "$how:$src" in
      rsync:?* | sftp:?*) ;;
      *) die "$label: write LABEL, then rsync or sftp, then HOST:PATH" ;;
    esac
    case "$seen" in *$'\n'"$label"$'\n'*) die "the label is there twice: $label" ;; esac
    seen="$seen$label"$'\n'
    printf '%s\t%s\t%s\n' "$label" "$how" "${src%/}"
  done < "$base/hosting.txt" > "$base/scan-list.txt.new"
fi

: > "$base/scan-list.txt"
if [ -f "$base/sites.txt" ]; then
  # With a line end after the last line, also when the file has none.
  while IFS= read -r line || [ -n "$line" ]; do
    printf '%s\n' "$line"
  done < "$base/sites.txt" >> "$base/scan-list.txt"
fi
while IFS=$'\t' read -r label how src; do
  copy="$base/snapshots/$label"
  if ! "$here/snapshot-$how.sh" ${composer[@]+"${composer[@]}"} "$src/" "$copy" < /dev/null; then
    echo "$label: COPY FAILED" >&2
    copy="$base/snapshots/FAILED/$label"
  fi
  printf '%s\t%s\n' "$label" "$copy" >> "$base/scan-list.txt"
done < "$base/scan-list.txt.new"

rm -f "$out"/*.json
fleetrune scan-all --out="$out" "${options[@]}" --sites-file="$base/scan-list.txt"
