#!/bin/sh
# setup-collector.sh: make a key for one machine, print the lines for the
# servers and check what the key can do. See docs/guides/collect.md.
#
# Usage:
#   setup-collector.sh keygen KEY
#   setup-collector.sh authorize [--from=IP] KEY.pub SITE [SITE ...]
#   setup-collector.sh verify [--core-dir=PATH] KEY USER@HOST
#   setup-collector.sh --help
#
# KEY is an absolute file name without spaces. keygen makes an Ed25519 key
# without a passphrase. Keep it private. Give the server only the printed
# line, one SITE per account, never the private key.
# SITE is the absolute directory on the server. Spaces are allowed. IP is
# the IPv4 address the server sees. Check that /usr/bin/rrsync is installed.
#
# verify needs the server in known_hosts. It reads wp-includes/version.php
# (for Bedrock add --core-dir=web/wp), tries a dry-run upload and a listing
# of the parent directory, and asks for a shell command. Only explicit
# refusals by rrsync count. No file is written on the server.
#
# Exit codes, this script's own:
#   0  the key was made, all lines were printed or all four checks passed
#   1  could not make the key, write the output or confirm a restriction
#   2  wrong usage, unsafe path or address, or invalid public key
set -eu
umask 077
LC_ALL=C
export LC_ALL

help() { awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; }
usage() { echo "setup-collector.sh: $1 (see --help)" >&2; exit 2; }
fail() { echo "setup-collector.sh: $1" >&2; exit 1; }

case "${1:-}" in
  -h | --help) help; exit 0 ;;
  keygen | authorize | verify) action="$1"; shift ;;
  *) usage "give keygen, authorize or verify" ;;
esac
# shellcheck source=examples/collector.inc
. "$(dirname "$0")/collector.inc"

case "$action" in
  keygen)
    if [ "$#" -ne 1 ] || ! collector_key "$1"; then usage "give one absolute key path"; fi
    for file in "$1" "$1.pub"; do
      if [ -e "$file" ] || [ -L "$file" ]; then fail "the key or its public key already exists"; fi
    done
    ssh-keygen -q -t ed25519 -N '' -C fleetrune-collector -f "$1" < /dev/null || fail "could not make the key"
    exit 0
    ;;
  authorize)
    from=""
    case "${1:-}" in
      --from=*)
        ip="${1#--from=}"
        case "$ip" in '' | *[!0-9.]*) usage "give one IPv4 address" ;; esac
        printf '%s\n' "$ip" | awk -F '[.]' '
          NF != 4 { exit 1 }
          { for (i = 1; i <= 4; i++) if ($i !~ /^[0-9]+$/ || $i ~ /^0./ || $i > 255) exit 1 }
        ' || usage "give one IPv4 address"
        from="from=\"$ip\","
        shift ;;
    esac
    [ "$#" -ge 2 ] || usage "give a public key and at least one site"
    # Drop the comment. A second line must never become another grant.
    [ -f "$1" ] || usage "cannot read the public key"
    public=$(awk '
      NR != 1 || $1 != "ssh-ed25519" || length($2) != 68 || $2 ~ /[^A-Za-z0-9+\/]/ { exit 1 }
      { print $1, $2 }
    ' < "$1") || usage "give one Ed25519 public key"
    printf '%s\n' "$public" | ssh-keygen -l -f - > /dev/null 2>&1 || usage "invalid public key"
    shift
    # sshd reads the outer double quotes. The account shell reads the
    # single quotes around the path. Check every site before printing any.
    for site do
      case "$site" in /*) ;; *) usage "give an absolute site path" ;; esac
      case "$site/" in
        *[!A-Za-z0-9._/\ -]* | *//* | */./* | */../* | *'/ '* | *' /'*) usage "unsafe site path" ;;
      esac
    done
    for site do
      printf "%srestrict,command=\"/usr/bin/rrsync -ro '%s'\" %s\n" "$from" "$site" "$public" || fail "could not write the output"
    done
    exit 0
    ;;
esac

core=.
case "${1:-}" in
  --core-dir=*)
    core="${1#--core-dir=}"
    case "$core" in .) ;; '' | -* | /* | */ | *[!A-Za-z0-9._/-]* | *..* | *//*) usage "unsafe core directory" ;; esac
    shift ;;
esac
if [ "$#" -ne 2 ] || ! collector_key "$1" || ! collector_source "$2:./"; then usage "give KEY and USER@HOST"; fi
[ -f "$1" ] && [ -r "$1" ] || fail "cannot read the collection key"
RSYNC_RSH=$(collector_rsh "$1")
export RSYNC_RSH
host="$2"
work=$(mktemp -d "${TMPDIR:-/tmp}/fleetrune-verify.XXXXXX") || fail "cannot make a temporary folder"
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
version=wp-includes/version.php
if [ "$core" != . ]; then version="$core/$version"; fi
if ! rsync "$host:./$version" "$work/version.php" || [ ! -f "$work/version.php" ] || [ ! -s "$work/version.php" ]; then
  fail "could not read version.php"
fi

# No success, transport error or missing file counts as a refusal.
refused() {
  test_name="$1"
  reason="$2"
  shift 2
  if "$@" < /dev/null > /dev/null 2> "$work/error"; then
    fail "$test_name succeeded"
  else
    code=$?
  fi
  if [ "$code" -eq 255 ] || ! grep -Ei "^([/A-Za-z0-9._-]*/)?rrsync( error)?:.*($reason)" "$work/error" > /dev/null; then
    fail "could not confirm that rrsync refused $test_name"
  fi
}

: > "$work/empty"
refused "the upload" 'read-only|read only' rsync --dry-run "$work/empty" "$host:./.fleetrune-probe"
bad_path='(do not use|invalid|unsafe|insecure|forbidden|disallowed|not allowed|not permitted).*\.\.'
bad_path="$bad_path"'|\.\..*(not allowed|not permitted|forbidden)|outside|path traversal|dot-dot'
refused "the parent listing" "$bad_path" rsync --list-only "$host:../"
# The same words that rsync passes to ssh. collector_key excludes spaces.
# shellcheck disable=SC2086
refused "the shell command" 'does not run rsync|not an? rsync|invalid command|not allowed to run' $RSYNC_RSH "$host" true
echo "setup-collector.sh: read version.php. rrsync refused the upload, parent listing and shell command."
