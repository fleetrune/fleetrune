#!/usr/bin/env bash
# snapshot-sftp.sh: copy only the files `fleetrune scan` reads from a
# WordPress site into a local snapshot directory, over SFTP. For hosts where
# rsync does not work; where it does, snapshot-rsync.sh is faster.
#
# Usage:
#   snapshot-sftp.sh [--composer] SOURCE DEST
#
#   SOURCE  HOST:PATH, the directory that holds wp-includes and wp-content.
#           HOST is USER@SERVER or a name from ~/.ssh/config (set a port or a
#           key there). PATH is relative to where SFTP starts, or absolute.
#           A local directory works too, which is how this script is tested.
#   DEST    local snapshot directory, e.g. "$HOME/fleetrune/snapshots/example.com"
#           Must not be a site. Its content is replaced on every run.
#
#   --composer  also copy composer.lock, if the site has one (for
#               fleetrune scan --include-composer)
#
# It needs only the `sftp` program of OpenSSH, runs nothing on the server and
# writes nothing there. It copies wp-includes/version.php, plugins/*.php,
# plugins/*/*.php, mu-plugins/*.php, mu-plugins/*/*.php, themes/*/style.css and
# themes/*/*/style.css, and no other file: never wp-config.php, uploads or
# backups. It copies composer.lock only with --composer. Only the standard
# layout is supported, not Bedrock.
#
# A symbolic link in those folders is not followed. The snapshot gets a
# link that leads nowhere, so the scan reports it as skipped.
#
# Other WordPress sites in folders directly under PATH are not copied. The
# script names them, so that you can give each its own copy.
#
# If anything cannot be listed or copied, the script fails and an earlier
# snapshot in DEST stays as it was.
set -euo pipefail
umask 077

die() {
  echo "snapshot-sftp.sh: $*" >&2
  exit 1
}

help() { awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; }
composer=0
while [ $# -gt 0 ]; do
  case "$1" in
    --composer) composer=1 ;;
    -h | --help) help; exit 0 ;;
    --) shift; break ;;
    -*) echo "snapshot-sftp.sh: unknown option $1 (see --help)" >&2; exit 2 ;;
    *) break ;;
  esac
  shift
done
if [ $# -ne 2 ]; then
  help >&2
  exit 2
fi
src="$1"
dest="${2%/}"

# With a password instead of a key, sftp must be allowed to ask for it. It
# asks on the terminal, once for each of three or four connections.
case "$src" in
  -*) die "SOURCE must not start with '-'" ;;
  *:*)
    target=(-oBatchMode=no)
    host="${src%%:*}"
    path="${src#*:}"
    ;;
  *)
    server=""
    for s in /usr/libexec/sftp-server /usr/lib/openssh/sftp-server /usr/libexec/openssh/sftp-server /usr/lib/ssh/sftp-server; do
      if [ -x "$s" ]; then server="$s"; fi
    done
    [ -n "$server" ] || die "SOURCE must be HOST:PATH (no local sftp-server found for a local directory)"
    target=(-D "$server")
    host=""
    path="$(cd "$src" && pwd)"
    ;;
esac
path="${path#\~/}"
path="${path:-.}"

# Characters that sftp would treat as a pattern or as the end of a name.
unsafe() {
  case "$1" in
    *[\"\\*?\[\]]* | *[[:cntrl:]]*) return 0 ;;
  esac
  return 1
}
if unsafe "$path"; then die "the path has a character this script cannot pass to sftp: $path"; fi

[ -n "$dest" ] || die "DEST must not be the root directory"
if [ -L "$dest" ]; then die "DEST is a symbolic link: $dest"; fi
if [ -e "$dest" ] && [ -n "$(ls -A "$dest")" ]; then
  if [ ! -f "$dest/wp-includes/version.php" ] || [ -e "$dest/wp-config.php" ] || [ -e "$dest/wp-admin" ]; then
    die "DEST exists and is not a snapshot, so it is not replaced: $dest"
  fi
fi

mkdir -p "$(dirname "$dest")"
work="$(mktemp -d "$dest.XXXXXX")"
trap 'rm -rf "$work"' EXIT
new="$work/new"
mkdir "$new"

run_sftp() { # BATCHFILE
  if [ -n "$host" ]; then
    sftp "${target[@]}" -b "$1" "$host"
  else
    sftp "${target[@]}" -b "$1"
  fi
}

# list BATCHFILE: run it and turn the result into lines "TYPE PATH", where TYPE
# is the first letter of the mode: - for a file, d for a folder, l for a
# symbolic link. Only folders are listed, never patterns or single files: for
# those sftp describes what a link points to and does not say it is a link.
list() {
  local line p
  if ! run_sftp "$1" > "$work/listing" 2> "$work/errors"; then
    tail -n 5 "$work/errors" >&2
    return 1
  fi
  while IFS= read -r line; do
    case "$line" in
      "sftp> "*) continue ;;
      *" wp-content/"*) p="wp-content/${line#* wp-content/}" ;;
      *" wp-includes/version.php") p="wp-includes/version.php" ;;
      *) continue ;;
    esac
    if unsafe "$p"; then
      # Files with such names are not plugin files; a folder might be one.
      case "$line" in d* | *.php) ;; *) continue ;; esac
      die "a name on the server has a character this script cannot pass to sftp: $p"
    fi
    case "/$p/" in */../* | */./*) die "unexpected name from the server: $p" ;; esac
    printf '%s %s\n' "${line%"${line#?}"}" "$p"
  done < "$work/listing"
}

# take TYPE PATH: note a file to copy, or put a link that leads nowhere in the
# snapshot, so that the scan reports it.
files=()
take() {
  mkdir -p "$new/$(dirname "$2")"
  case "$1" in
    -) files+=("$2") ;;
    l) ln -s symbolic-link-on-the-server "$new/$2" ;;
  esac
}

# First connection: what is in plugins, themes and mu-plugins. A line that
# starts with '-' may fail: most sites have no mu-plugins.
cat > "$work/batch" <<BATCH
cd "$path"
-ls -ln
ls -ln wp-includes
ls -ln wp-content/plugins
ls -ln wp-content/themes
-ls -ln wp-content/mu-plugins
BATCH
list "$work/batch" > "$work/top" ||
  die "cannot connect, or no WordPress in '$path' (it must hold wp-includes and wp-content)"
if ! grep -q ' wp-includes/version.php$' "$work/top"; then
  die "no wp-includes/version.php in '$path'; give the directory of the WordPress site"
fi
if [ "$composer" -eq 1 ]; then
  # In the plain listing of the site's own folder; the name is the ninth column.
  type="$(sed -nE 's/^([-l])([^ ]+ +){8}composer\.lock( -> .*)?$/\1/p' "$work/listing" | head -n 1)"
  if [ -n "$type" ]; then
    take "$type" composer.lock
  elif ! grep -qE '^[dl]([^ ]+ +){8}wp-content( -> .*)?$' "$work/listing"; then
    echo "snapshot-sftp.sh: warning: cannot list '$path' itself, so a composer.lock there would be missing from this copy" >&2
  fi
fi
mkdir -p "$new/wp-content/plugins" "$new/wp-content/themes"
printf 'cd "%s"\n' "$path" > "$work/batch"
while read -r type p; do
  case "$type $p" in
    "- wp-includes/version.php" | "l wp-includes/version.php") take "$type" "$p" ;;
    "d "*)
      mkdir -p "$new/$p"
      printf 'ls -ln "%s"\n' "$p" >> "$work/batch"
      ;;
    "l "* | "- "*.php) take "$type" "$p" ;;
  esac
done < "$work/top"

# Ask also which folders next to wp-content are WordPress sites of their own.
# The names are what follows the eight columns of the plain listing.
sed -nE 's/^d([^ ]+ +){8}([^/]+)$/\2/p' "$work/listing" > "$work/folders"
while IFS= read -r p; do
  case "$p" in . | .. | wp-admin | wp-content | wp-includes) continue ;; esac
  if ! unsafe "$p"; then printf -- '-ls -ln "%s/wp-includes"\n' "$p" >> "$work/batch"; fi
done < "$work/folders"

# Second connection: what is in each of those folders. One that cannot be read
# is an error here, not an empty folder.
list "$work/batch" > "$work/inside" || die "a plugin or theme folder cannot be listed; $dest was not changed"
sed -nE 's/^[-l]([^ ]+ +){8}([^/]+)\/wp-includes\/version\.php$/\2/p' "$work/listing" > "$work/others"
printf 'cd "%s"\n' "$path" > "$work/batch"
grouped=0
# shellcheck disable=SC2094 # the grep in the loop only reads the file
while read -r type p; do
  case "$type $p" in
    [-l]" wp-content/themes/"*/style.css) take "$type" "$p" ;;
    "d wp-content/themes/"*)
      # A folder without its own style.css can hold themes one level down.
      if ! grep -qxF -- "- ${p%/*}/style.css" "$work/inside"; then
        mkdir -p "$new/$p"
        printf 'ls -ln "%s"\n' "$p" >> "$work/batch"
        grouped=1
      fi
      ;;
    [-l]" wp-content/plugins/"*.php | [-l]" wp-content/mu-plugins/"*.php) take "$type" "$p" ;;
  esac
done < "$work/inside"
if [ "$grouped" -eq 1 ]; then
  list "$work/batch" > "$work/grouped" || die "a theme folder cannot be listed; $dest was not changed"
  while read -r type p; do
    case "$type $p" in
      [-l]" "*/style.css) take "$type" "$p" ;;
    esac
  done < "$work/grouped"
fi

# Last connection: copy.
{
  printf 'cd "%s"\nlcd "%s"\n' "$path" "$new"
  for p in ${files[@]+"${files[@]}"}; do
    printf 'get "%s" "%s"\n' "$p" "$p"
  done
} > "$work/batch"
if ! run_sftp "$work/batch" > /dev/null 2> "$work/errors"; then
  tail -n 5 "$work/errors" >&2
  die "not everything could be copied; $dest was not changed"
fi
for p in ${files[@]+"${files[@]}"}; do
  [ -f "$new/$p" ] || die "not copied: $p; $dest was not changed"
done

rm -rf "$dest"
mv "$new" "$dest"
echo "snapshot-sftp.sh: ${#files[@]} files in $dest" >&2
if [ -s "$work/others" ]; then
  echo "snapshot-sftp.sh: note: these folders hold WordPress sites of their own, which are not in this copy:" >&2
  sed 's/^/    /' "$work/others" >&2
fi
