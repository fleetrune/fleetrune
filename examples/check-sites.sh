#!/usr/bin/env bash
# check-sites.sh: copy every site on a list with snapshot-rsync.sh or
# snapshot-sftp.sh, then scan the copies together with fleetrune.
#
# Usage:
#   check-sites.sh [DIR]        DIR is "$HOME/fleetrune" unless you give one
#
# DIR/hosting.txt is the list: a label, how to copy, and where from.
#
#   bakery.example   rsync   bakery:public_html
#   florist.example  sftp    florist:public_html
#
# DIR/advisories.json is the vulnerability data (fleetrune-advisories fetch).
# DIR/cisa-kev.json, if it is there, is the list of known exploited
# vulnerabilities (fetch --source=cisa-kev), and marks the findings on it.
# DIR/accepted.json, if it is there, names the findings you have accepted.
# Composer packages are not checked: the copies have no composer.lock.
# Copies go to DIR/snapshots, results to DIR/inventories/DATE.
#
# The exit code is that of fleetrune scan-all. A site that could not be copied
# is reported as not scanned (exit code 4), never scanned from an old copy.
set -euo pipefail
umask 077

base="${1:-$HOME/fleetrune}"
here="$(cd "$(dirname "$0")" && pwd)"
list="$base/hosting.txt"
out="$base/inventories/$(date +%F)"
for f in "$list" "$base/advisories.json"; do
  [ -f "$f" ] || { echo "check-sites.sh: $f is missing" >&2; exit 2; }
done
mkdir -p "$base/snapshots" "$base/inventories"
trap 'rm -f "$base/scan-list.txt.new"' EXIT

: > "$base/scan-list.txt"
seen=$'\n'
while read -r label how src || [ -n "$label" ]; do
  case "$label" in '' | '#'*) continue ;; esac
  case "$label" in
    *[!A-Za-z0-9._-]* | .* | -*) echo "check-sites.sh: use only letters, digits, '.', '_' and '-' in the label: $label" >&2; exit 2 ;;
  esac
  case "$how:$src" in
    rsync:?* | sftp:?*) ;;
    *) echo "check-sites.sh: $label: write LABEL, then rsync or sftp, then HOST:PATH" >&2; exit 2 ;;
  esac
  case "$seen" in *$'\n'"$label"$'\n'*) echo "check-sites.sh: the label is there twice: $label" >&2; exit 2 ;; esac
  seen="$seen$label"$'\n'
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
if [ -e "$base/cisa-kev.json" ]; then options+=(--exploited="$base/cisa-kev.json"); fi
if [ -e "$base/accepted.json" ]; then options+=(--accepted="$base/accepted.json"); fi
fleetrune scan-all --out="$out" --advisories="$base/advisories.json" ${options[@]+"${options[@]}"} --sites-file="$base/scan-list.txt"
