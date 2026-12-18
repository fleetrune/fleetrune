#!/bin/sh
# setup-collector.sh: make a key for one machine, print the lines for the
# servers and check what the key can do. See docs/guides/collect.md.
#
# Usage:
#   setup-collector.sh keygen KEY
#   setup-collector.sh authorize [--from=LIST] [--rrsync=PATH] KEY.pub SITE [SITE ...]
#   setup-collector.sh verify [--core-dir=PATH] [--port=N] [--ssh-config=FILE] KEY USER@HOST
#   setup-collector.sh --help
#
# KEY is an absolute file name without spaces. keygen makes an Ed25519 key
# without a passphrase. Keep it private. Give the server only the printed
# line, one SITE per account, never the private key.
# SITE is the absolute directory on the server. Spaces are allowed.
# --rrsync gives the absolute server path (default /usr/bin/rrsync).
# --from takes comma-separated IPv4 or IPv6 addresses and CIDR networks
# as seen by the server, without spaces. Lists, networks and IPv6 need Python 3.
# --port is the SSH port (1 to 65535). --ssh-config names a trusted file
# instead of /dev/null. Use absolute paths without spaces as for KEY.
# Only the settings in docs/guides/collect.md work. No Match or Include.
# Give each ProxyJump alias its own Host section with the jump key's
# IdentityFile. There and in every section with IdentityFile, set
# IdentitiesOnly yes and BatchMode yes. Leave agent
# forwarding off. verify and copies with --identity run without an SSH agent.
# For an IPv6 address use a Host alias. Set FLEETRUNE_RSYNC to the local rsync path.
#
# verify needs the server in known_hosts. It reads wp-includes/version.php
# (for Bedrock add --core-dir=web/wp), tries a dry-run upload and a listing
# of the parent directory, and asks for a shell command, a TCP connection
# and a terminal. Each check has 30 seconds. Only explicit refusals by
# rrsync and SSH count. No file is written on the server. Only forwarding to
# 127.0.0.1:22 is tested. Install the printed restrict line unchanged.
#
# Exit codes, this script's own:
#   0  the key was made, all lines were printed or all six checks passed
#   1  could not make the key, write the output or confirm a restriction
#   2  wrong usage, unsafe path, port or address, or invalid public key
set -eu
umask 077
LC_ALL=C
export LC_ALL

help() { awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; }
usage() { echo "setup-collector.sh: $1 (see --help)" >&2; exit 2; }
fail() { echo "setup-collector.sh: $1" >&2; exit 1; }

valid_from() {
  case "$1" in
    '' | *[!0-9a-fA-F:.,/]*) return 1 ;;
    *[!0-9.]*) ;;
    *)
      # Keep the original single IPv4 form working without Python.
      printf '%s\n' "$1" | awk -F '[.]' '
        NF != 4 { exit 1 }
        { for (i = 1; i <= 4; i++) if ($i !~ /^[0-9]+$/ || $i ~ /^0./ || $i > 255) exit 1 }
      '
      return ;;
  esac
  # Like sshd, reject a network with host bits set. Accept only
  # decimal prefix lengths, not dotted masks or signed numbers.
  command -v python3 > /dev/null || fail "address lists, networks and IPv6 need Python 3"
  python3 -I -S -c '
import ipaddress
import re
import sys

for entry in sys.argv[1].split(","):
    address, slash, mask = entry.partition("/")
    if slash and not re.fullmatch("0|[1-9][0-9]{0,2}", mask):
        sys.exit(1)
    if "." in address and re.search(r"(^|[.])0[0-9]", address.rsplit(":", 1)[-1]):
        sys.exit(1)
    try:
        ipaddress.ip_network(entry, strict=True)
    except ValueError:
        sys.exit(1)
' "$1"
}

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
    rrsync=""
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --from=*)
          [ -z "$from" ] || usage "give --from once"
          addresses="${1#*=}"
          valid_from "$addresses" || usage "give IPv4 or IPv6 addresses or CIDR networks separated by commas"
          from="from=\"$addresses\"," ;;
        --rrsync=*)
          if [ -n "$rrsync" ] || ! collector_key "${1#*=}"; then usage "give --rrsync once with an absolute path"; fi
          rrsync="${1#*=}" ;;
        -*) usage "unknown authorize option" ;;
        *) break ;;
      esac
      shift
    done
    rrsync="${rrsync:-/usr/bin/rrsync}"
    [ "$#" -ge 2 ] || usage "give a public key and at least one site"
    # Drop the comment. A second line must never become another grant.
    [ -f "$1" ] || usage "cannot read the public key"
    public=$(awk '
      { sub(/\r$/, "") }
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
      printf "%srestrict,command=\"%s -ro '%s'\" %s\n" "$from" "$rrsync" "$site" "$public" || fail "could not write the output"
    done
    exit 0
    ;;
esac

core=""
port=""
ssh_config=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --core-dir=*)
      [ -z "$core" ] || usage "give --core-dir once"
      core="${1#--core-dir=}"
      case "$core" in .) ;; '' | -* | /* | */ | *[!A-Za-z0-9._/-]* | *..* | *//*) usage "unsafe core directory" ;; esac ;;
    --port=* | --ssh-config=*) collector_option "$1" || usage "invalid or repeated ${1%%=*}" ;;
    -*) usage "unknown verify option" ;;
    *) break ;;
  esac
  shift
done
core="${core:-.}"
if [ "$#" -ne 2 ] || ! collector_key "$1" || ! collector_source "$2:./"; then usage "give KEY and USER@HOST"; fi
unset SSH_AUTH_SOCK
RSYNC_RSH=$(collector_rsh "$1" "$2") || fail "cannot set up SSH"
export RSYNC_RSH
host="$2"
work=$(mktemp -d "${TMPDIR:-/tmp}/fleetrune-verify.XXXXXX") || fail "cannot make a temporary folder"
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
version=wp-includes/version.php
if [ "$core" != . ]; then version="$core/$version"; fi

# ConnectTimeout ends at the handshake. An allowed -W can stay open even
# with stdin closed. Bound each check, also on systems without timeout.
probe() {
  "$@" < /dev/null &
  client=$!
  (
    sleep 30 &
    timer=$!
    trap 'kill "$timer" 2>/dev/null || :; exit 0' TERM
    wait "$timer" && kill -KILL "$client"
  ) > /dev/null 2>&1 &
  watchdog=$!
  code=0
  wait "$client" || code=$?
  kill "$watchdog" 2>/dev/null || :
  wait "$watchdog" 2>/dev/null || :
  return "$code"
}

rsync_bin="${FLEETRUNE_RSYNC:-rsync}"
if ! probe "$rsync_bin" "$host:./$version" "$work/version.php" || [ ! -f "$work/version.php" ] || [ ! -s "$work/version.php" ]; then
  fail "could not read version.php"
fi

# Match the refusal for this request. A missing file, a read-only filesystem
# or an rsync transport error alone proves nothing. Perl die can exit 255.
refused() {
  test_name="$1"
  reason="$2"
  perl_reason="$3"
  shift 3
  if probe "$@" > "$work/output" 2> "$work/error"; then
    fail "$test_name succeeded"
  else
    code=$?
  fi
  prefix='rrsync( error)?'
  if [ "$code" -eq 255 ]; then prefix=rrsync; fi
  if [ ! -s "$work/output" ] && [ "$code" -ne 137 ]; then
    if grep -Ei "^([/A-Za-z0-9._-]*/)?$prefix:[[:blank:]]*($reason)[[:space:]]*$" "$work/error" > /dev/null; then return 0; fi
    # Older Perl rrsync omits the colon or the whole program name.
    if [ -n "$perl_reason" ] && grep -Ex "$perl_reason" "$work/error" > /dev/null; then return 0; fi
  fi
  fail "could not confirm that rrsync refused $test_name"
}

: > "$work/empty"
refused "the upload" 'sending to read-only server (is )?not allowed[.!]?' \
  '(/([A-Za-z0-9._-]+/)*)?rrsync sending to read-only server not allowed' "$rsync_bin" --dry-run "$work/empty" "$host:./.fleetrune-probe"
refused "the parent listing" 'do not use \.\. in .*' 'Do not use \.\. in any path!' "$rsync_bin" --list-only "$host:../"
# The same words that rsync passes to ssh. collector_key excludes spaces.
# shellcheck disable=SC2086
refused "the shell command" 'SSH_ORIGINAL_COMMAND does not run rsync|.* is not rsync[.!]?' '' $RSYNC_RSH "$host" true

ssh_refused() {
  test_name="$1"
  reason="$2"
  shift 2
  code=0
  # shellcheck disable=SC2086
  probe $RSYNC_RSH "$@" > "$work/output" 2> "$work/error" || code=$?
  # A jump can also refuse a channel. Reject any other diagnostic, such
  # as a broken connection to the destination, and any forwarded bytes.
  if [ "$code" -ne 255 ] || [ -s "$work/output" ] ||
     ! awk -v reason="$reason" '
       { sub(/[[:space:]]+$/, ""); line = tolower($0) }
       line ~ ("^" reason "$") { refused++; next }
       line != "stdio forwarding failed" { bad = 1 }
       END { exit (bad || refused != 1) }
     ' "$work/error"; then
    fail "could not confirm that SSH refused $test_name"
  fi
}

ssh_refused "port forwarding" 'channel [0-9]+: open failed: administratively prohibited(: .*)?' -N -W 127.0.0.1:22 "$host"
ssh_refused "a terminal" 'pty allocation request failed on channel [0-9]+' -tt "$host" true
echo "setup-collector.sh: read version.php. rrsync refused the upload, parent listing and shell command. SSH refused port forwarding and a terminal."
