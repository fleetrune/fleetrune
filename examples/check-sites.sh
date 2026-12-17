#!/usr/bin/env bash
# check-sites.sh: copy every site on a list with snapshot-rsync.sh or
# snapshot-sftp.sh, then scan the copies together with fleetrune.
#
# Usage:
#   check-sites.sh [DIR]        DIR is "$HOME/fleetrune" unless you give one
#   check-sites.sh --help
#
# DIR/hosting.txt is the list: a label, how to copy, and where from.
#
#   bakery.example   rsync   bakery:public_html
#   florist.example  sftp    florist:public_html
#
# DIR/data holds the vulnerability data, as this command writes it:
#
#   fleetrune-advisories fetch --source=all --out-dir="$HOME/fleetrune/data"
#
# data/wordfence.json is needed. data/cisa-kev.json, if it is there, is the list
# of known exploited vulnerabilities, and marks the findings on it. The places
# of older versions, DIR/advisories.json and DIR/cisa-kev.json, still work; a
# file in data is used first.
# DIR/accepted.json, if it is there, names the findings you have accepted.
# Composer packages are not checked: the copies have no composer.lock, so
# data/osv-packagist.json is not used.
# Copies go to DIR/snapshots, results to DIR/inventories/DATE.
#
# The exit code is that of fleetrune scan-all. A site that could not be copied
# is reported as not scanned (exit code 4), never scanned from an old copy.
set -euo pipefail
umask 077

help() { awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; }

case "${1:-}" in
  -h | --help) help; exit 0 ;;
  -*) echo "check-sites.sh: unknown option $1; see check-sites.sh --help" >&2; exit 2 ;;
esac
if [ $# -gt 1 ]; then echo "check-sites.sh: give one directory; see check-sites.sh --help" >&2; exit 2; fi

# Letters are a to z only, in every language setting. Labels are the names of the
# copies, and a disk can take two spellings for the same name: Acme and acme.
bad_label() { local LC_ALL=C; case "$1" in *[!A-Za-z0-9._-]* | .* | -*) return 0 ;; esac; return 1; }
lower() { printf '%s' "$1" | LC_ALL=C tr '[:upper:]' '[:lower:]'; }

# there: also a link that leads nowhere, so that fleetrune reports it instead
# of this script going on without the file.
there() { [ -e "$1" ] || [ -L "$1" ]; }

# pick NAME OLDNAME: the file to use, data/NAME or else OLDNAME.
pick() {
  if there "$base/data/$1"; then
    if there "$base/$2"; then echo "check-sites.sh: using data/$1, not the older place $2; remove that file" >&2; fi
    printf '%s' "$base/data/$1"
  elif there "$base/$2"; then
    printf '%s' "$base/$2"
  fi
}

base="${1:-$HOME/fleetrune}"
here="$(cd "$(dirname "$0")" && pwd)"
list="$base/hosting.txt"
out="$base/inventories/$(date +%F)"
[ -f "$list" ] || { echo "check-sites.sh: $list is missing" >&2; exit 2; }
advisories="$(pick wordfence.json advisories.json)"
exploited="$(pick cisa-kev.json cisa-kev.json)"
if [ -z "$advisories" ]; then
  echo "check-sites.sh: $base/data/wordfence.json is missing; see check-sites.sh --help" >&2
  exit 2
fi
mkdir -p "$base/snapshots" "$base/inventories"
trap 'rm -f "$base/scan-list.txt.new"' EXIT

: > "$base/scan-list.txt"
seen=$'\n'
while read -r label how src || [ -n "$label" ]; do
  case "$label" in '' | '#'*) continue ;; esac
  if bad_label "$label"; then echo "check-sites.sh: use only the letters a to z, digits, '.', '_' and '-' in the label: $label" >&2; exit 2; fi
  case "$how:$src" in
    rsync:?* | sftp:?*) ;;
    *) echo "check-sites.sh: $label: write LABEL, then rsync or sftp, then HOST:PATH" >&2; exit 2 ;;
  esac
  case "$seen" in *$'\n'"$(lower "$label")"$'\n'*) echo "check-sites.sh: the label is there twice (capital letters make no difference): $label" >&2; exit 2 ;; esac
  seen="$seen$(lower "$label")"$'\n'
  printf '%s\t%s\t%s\n' "$label" "$how" "${src%/}"
done < "$list" > "$base/scan-list.txt.new"

while IFS=$'\t' read -r label how src; do
  copy="$base/snapshots/$label"
  if ! "$here/snapshot-$how.sh" "$src/" "$copy" < /dev/null; then
    echo "$label: COPY FAILED" >&2
    copy="$base/snapshots/FAILED/$label"
    rm -f "$out/$label.json"
  fi
  printf '%s\t%s\n' "$label" "$copy" >> "$base/scan-list.txt"
done < "$base/scan-list.txt.new"

options=()
if [ -n "$exploited" ]; then options+=(--exploited="$exploited"); fi
if there "$base/accepted.json"; then options+=(--accepted="$base/accepted.json"); fi
fleetrune scan-all --out="$out" --advisories="$advisories" ${options[@]+"${options[@]}"} --sites-file="$base/scan-list.txt"
