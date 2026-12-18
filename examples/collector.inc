# shellcheck shell=sh
# Shared by setup-collector.sh, snapshot-rsync.sh and check-sites.sh.
# rsync splits RSYNC_RSH into words. Keep each path one word and give ssh no
# quoting, environment references or %-expansions to interpret.
collector_key() (
  LC_ALL=C
  [ -n "$1" ] || return 1
  case "$1/" in
    *[!A-Za-z0-9._/-]* | *//* | */./* | */../*) return 1 ;;
    /*) return 0 ;;
    *) return 1 ;;
  esac
)

collector_source() (
  LC_ALL=C
  case "$1" in
    *@*:./) set -- "${1%%@*}" "${1#*@}" ;;
    *) return 1 ;;
  esac
  case "$1" in '' | [-.]* | *[!A-Za-z0-9._-]*) return 1 ;; esac
  case "${2%:./}" in '' | [-.]* | *[!A-Za-z0-9._-]*) return 1 ;; esac
)

# The caller clears port and ssh_config for each login. Reject a second
# value, also when the first one was the default.
collector_option() {
  case "$1" in
    --port=*)
      [ -z "$port" ] || return 1
      port="${1#*=}"
      case "$port" in '' | 0* | *[!0123456789]* | ??????*) return 1 ;; esac
      [ "$port" -le 65535 ] ;;
    --ssh-config=*)
      [ -z "$ssh_config" ] && collector_key "${1#*=}" || return 1
      ssh_config="${1#*=}" ;;
    *) return 1 ;;
  esac
}

# KEY USER@HOST. Command-line values come first. ControlMaster=no alone
# still uses an existing socket. A missing -i can enable the default keys.
collector_rsh() (
  [ -f "$1" ] && [ -r "$1" ] || { echo "cannot read the collection key" >&2; exit 1; }
  ssh_options="-F ${ssh_config:-/dev/null} -oIdentityFile=$1 -oCertificateFile=none -oIdentitiesOnly=yes"
  ssh_options="$ssh_options -oPreferredAuthentications=publickey -oBatchMode=yes -oConnectTimeout=20"
  ssh_options="$ssh_options -oStrictHostKeyChecking=yes -oVerifyHostKeyDNS=no -oUpdateHostKeys=no"
  ssh_options="$ssh_options -oRequestTTY=no -oAddKeysToAgent=no -oTunnel=no"
  ssh_options="$ssh_options -oForwardAgent=no -oForwardX11=no -oClearAllForwardings=yes -oPermitLocalCommand=no"
  ssh_options="$ssh_options -oControlMaster=no -oControlPath=none -oControlPersist=no"
  if [ -n "$port" ]; then ssh_options="$ssh_options -oPort=$port"; fi
  if [ -n "$ssh_config" ]; then
    [ -f "$ssh_config" ] && [ -r "$ssh_config" ] || { echo "cannot read the SSH configuration" >&2; exit 1; }
    # A Match on the remote command can give rsync a different key
    # from the one ssh -G sees. Keep the file static and self-contained.
    if ! LC_ALL=C awk '
      { line = tolower($0); sub(/^[[:space:]]*/, "", line) }
      line ~ /^(match|include|proxycommand|knownhostscommand)([[:space:]=]|$)/ { exit 1 }
    ' < "$ssh_config"; then
      echo "use a dedicated SSH config without Match, Include, ProxyCommand or KnownHostsCommand" >&2
      exit 1
    fi
    # IdentityFile and CertificateFile add to the list even with
    # IdentitiesOnly. Ask SSH which entries apply to the destination.
    # shellcheck disable=SC2086
    settings=$(ssh -G $ssh_options "$2" < /dev/null) || exit 1
    if ! printf '%s\n' "$settings" | awk -v key="$1" '
      $1 == "identityfile" { count++; if ($2 != key) bad = 1 }
      $1 == "certificatefile" && $2 != "none" { bad = 1 }
      END { exit (count != 1 || bad) }
    '; then
      echo "use only the collection key: remove IdentityFile and CertificateFile for this host" >&2
      exit 1
    fi
  fi
  printf '%s\n' "ssh $ssh_options"
)
