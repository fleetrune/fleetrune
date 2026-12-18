# shellcheck shell=sh
# Shared by setup-collector.sh, snapshot-rsync.sh and check-sites.sh.
# rsync splits RSYNC_RSH into words. Keep KEY one word and give ssh no
# quoting, environment references or %-expansions to interpret.
collector_key() (
  LC_ALL=C
  case "$1" in
    *[!A-Za-z0-9._/-]* | *//* | */ | */./* | */../*) return 1 ;;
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

# Ignore other IdentityFile entries and shared connections. A missing -i
# file can leave ssh using its default keys. Set IdentityFile explicitly.
collector_rsh() {
  printf '%s\n' "ssh -F /dev/null -oIdentityFile=$1 -oIdentitiesOnly=yes -oPreferredAuthentications=publickey -oBatchMode=yes -oStrictHostKeyChecking=yes -oConnectTimeout=20"
}
