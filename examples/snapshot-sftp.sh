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
# themes/*/*/style.css, and no other file: never uploads or backups. Files named
# wp-config.php in those folders are not copied either, but named on stderr. It
# copies composer.lock only with --composer. Only the standard layout is
# supported, not Bedrock.
#
# What the scan skips on the site, it also skips in the snapshot, and says so.
# A symbolic link in those folders is not followed: the snapshot gets a link
# that leads nowhere. A special file (a pipe, a socket) becomes an empty pipe,
# and a file or folder whose name fleetrune does not accept becomes an empty one
# called "unsafe name N".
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
    *[\"\\*?\{\[\]]* | *[[:cntrl:]]*) return 0 ;;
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
mkdir "$new" "$work/names"

run_sftp() { # BATCHFILE
  if [ -n "$host" ]; then
    sftp "${target[@]}" -b "$1" "$host"
  else
    sftp "${target[@]}" -b "$1"
  fi
}

# list BATCHFILE: run it and turn the result into lines "TYPE PATH", where TYPE
# is the first letter of the mode: - for a file, d for a folder, l for a
# symbolic link, x for anything else. Only folders are listed, never patterns or
# single files: for those sftp describes what a link points to and does not say
# it is a link. A name with a line end in it becomes one line with a '?'.
list() {
  local LC_ALL=C line p="" type="" skip=0
  if ! run_sftp "$1" > "$work/listing" 2> "$work/errors"; then
    tail -n 5 "$work/errors" >&2
    return 1
  fi
  while IFS= read -r line; do
    case "$line" in
      "sftp> "*)
        if [ -n "$p" ]; then printf '%s %s\n' "$type" "$p"; p=""; fi
        # What may fail and is not about wp-content is read elsewhere.
        case "$line" in *"> -ls -ln wp-content"*) skip=0 ;; *"> -"*) skip=1 ;; *) skip=0 ;; esac
        continue
        ;;
      [-dlbcpsDw?][-r][-w]*" wp-content/"* | [-dlbcpsDw?][-r][-w]*" wp-includes/"* | '?'*" wp-content/"*) ;;
      *)
        if [ "$skip" -eq 1 ]; then continue; fi
        [ -n "$p" ] || die "cannot understand what sftp says: $line"
        p="$p?$line"
        continue
        ;;
    esac
    if [ "$skip" -eq 1 ]; then continue; fi
    if [ -n "$p" ]; then printf '%s %s\n' "$type" "$p"; fi
    case "$line" in
      *" wp-content/"*) p="wp-content/${line#* wp-content/}" ;;
      *) p="wp-includes/${line#* wp-includes/}" ;;
    esac
    case "/$p/" in */../* | */./*) die "unexpected name from the server: $p" ;; esac
    type="${line%"${line#?}"}"
    case "$type" in
      [-dl]) ;;
      '?') die "the server does not say whether this is a file or a folder: $p" ;;
      *) type=x ;;
    esac
  done < "$work/listing"
  if [ -n "$p" ]; then printf '%s %s\n' "$type" "$p"; fi
}

# stopped: what sftp was doing when a list failed, from the commands it repeats.
stopped() {
  local last
  last="$(sed -n 's/^sftp> //p' "$work/listing" | tail -n 1)"
  case "$last" in
    "") echo "cannot connect" ;;
    "cd "*) echo "cannot open the folder '$path': it is not there, or your account may not open it" ;;
    "ls -ln "*)
      last="${last#ls -ln }"
      last="${last#\"}"
      echo "cannot list '${last%\"}' in '$path', the folder that must hold wp-includes and wp-content: it is not there, or your account may not list it"
      ;;
    *) echo "the connection ended while '$path' was listed" ;;
  esac
}

# take TYPE PATH: what stands for one entry of the site in the snapshot. A file
# is copied later, a folder is made, and what the scan skips gets a stand-in
# that it skips for the same reason. fleetrune accepts letters, digits, '.', '_'
# and '-' in names.
files=()
odd=0
secrets=""
take() {
  local LC_ALL=C type="$1" p="$2" dir name
  dir="${p%/*}"
  name="${p##*/}"
  if [ "$dir" = "$p" ]; then dir=.; fi
  case "$name" in
    *[!A-Za-z0-9._-]* | -*)
      odd=$((odd + 1))
      case "$name" in *.php) name="unsafe name $odd.php" ;; *) name="unsafe name $odd" ;; esac
      mkdir -p "$new/$dir"
      case "$type" in
        -) : > "$new/$dir/$name" ;;
        d) mkdir "$new/$dir/$name" ;;
        l) ln -s symbolic-link-on-the-server "$new/$dir/$name" ;;
        *) mkfifo "$new/$dir/$name" ;;
      esac
      return 0
      ;;
  esac
  if [ "$type $name" = "- wp-config.php" ]; then
    secrets="$secrets    $p"$'\n'
    return 0
  fi
  # On a disk that takes Forms and forms for one name, the second would replace
  # the first.
  if [ -e "$work/names/$p" ]; then
    die "the disk of $dest takes two names on the server for the same one: $p"
  fi
  mkdir -p "$new/$dir" "$work/names/$dir"
  case "$type" in
    d) mkdir -p "$work/names/$p" "$new/$p" ;;
    *) : > "$work/names/$p" ;;
  esac
  case "$type" in
    -) files+=("$p") ;;
    l) ln -s symbolic-link-on-the-server "$new/$p" ;;
    x) mkfifo "$new/$p" ;;
  esac
}

# named PATH: whether sftp can be asked about this folder, which is so for every
# name that fleetrune accepts.
named() {
  local LC_ALL=C
  case "/$1" in *[!A-Za-z0-9._/-]* | */-*) return 1 ;; esac
}

# First connection: what is in plugins, themes and mu-plugins. Two of the lines
# start with '-' and may fail: the site's own folder is read only for more
# advice, and most sites have no mu-plugins. Whether there is one is in the
# listing of wp-content, whatever the server says about the folder itself.
cat > "$work/batch" <<BATCH
cd "$path"
-ls -ln
ls -ln wp-includes
ls -ln wp-content
ls -ln wp-content/plugins
ls -ln wp-content/themes
-ls -ln wp-content/mu-plugins
BATCH
list "$work/batch" > "$work/top" ||
  die "$(stopped)"
if ! grep -q ' wp-includes/version.php$' "$work/top"; then
  die "no wp-includes/version.php in '$path'; give the directory of the WordPress site"
fi
# In the plain listing of the site's own folder; the name is the ninth column.
type="$(sed -nE 's/^([-dlbcpsDw?])([^ ]+ +){8}composer\.lock( -> .*)?$/\1/p' "$work/listing" | head -n 1)"
if [ "$composer" -eq 0 ]; then
  if [ -n "$type" ]; then echo "snapshot-sftp.sh: note: the site has a composer.lock, which is not in this copy; add --composer to copy it" >&2; fi
else
  case "$type" in "" | [-dl]) ;; *) type=x ;; esac
  if [ -n "$type" ]; then
    take "$type" composer.lock
  elif ! grep -qE '^[dl]([^ ]+ +){8}wp-content( -> .*)?$' "$work/listing"; then
    echo "snapshot-sftp.sh: warning: cannot list '$path' itself, so a composer.lock there would be missing from this copy" >&2
  fi
fi
mkdir -p "$new/wp-content/plugins" "$new/wp-content/themes"
printf 'cd "%s"\n' "$path" > "$work/batch"
mu=0
if grep -q '^. wp-content/mu-plugins/' "$work/top"; then mu=1; fi
while IFS= read -r p; do
  type="${p%% *}"
  p="${p#* }"
  case "$type $p" in
    ?" wp-includes/version.php") take "$type" "$p" ;;
    [-x]" wp-content/plugins" | [-x]" wp-content/themes")
      # Not a folder: the scan says so. Both listings name it.
      if [ -d "$new/$p" ]; then
        rmdir "$new/$p"
        if [ "$type" = - ]; then : > "$new/$p"; else mkfifo "$new/$p"; fi
      fi
      ;;
    "d wp-content/themes/CVS") ;;
    "d wp-content/"*/*)
      take d "$p"
      if named "$p"; then printf 'ls -ln "%s"\n' "$p" >> "$work/batch"; fi
      ;;
    [lx]" wp-content/"*/* | "- wp-content/plugins/"*.php | "- wp-content/mu-plugins/"*.php) take "$type" "$p" ;;
    ?" wp-content/mu-plugins")
      if [ "$mu" -eq 0 ]; then
        mu=1
        # It is there, but nothing came back: it is empty or cannot be listed.
        case "$type" in
          d) printf 'ls -ln wp-content/mu-plugins\n' >> "$work/batch" ;;
          -) : > "$new/$p" ;;
          *) take "$type" "$p" ;;
        esac
      fi
      ;;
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
list "$work/batch" > "$work/inside" || die "$(stopped); $dest was not changed"
sed -nE 's/^[-l]([^ ]+ +){8}([^/]+)\/wp-includes\/version\.php$/\2/p' "$work/listing" > "$work/others"
printf 'cd "%s"\n' "$path" > "$work/batch"
grouped=0
# shellcheck disable=SC2094 # the grep in the loop only reads the file
while IFS= read -r p; do
  type="${p%% *}"
  p="${p#* }"
  case "$type $p" in
    ?" wp-content/themes/"*/style.css) take "$type" "$p" ;;
    "d wp-content/themes/"*/CVS) ;;
    [dl]" wp-content/themes/"*)
      # A folder without its own style.css can hold themes one level down.
      css="${p%/*}/style.css"
      if ! grep -qxF -e "- $css" -e "l $css" -e "d $css" -e "x $css" "$work/inside"; then
        take "$type" "$p"
        if [ "$type" = d ] && named "$p"; then
          printf 'ls -ln "%s"\n' "$p" >> "$work/batch"
          grouped=1
        fi
      fi
      ;;
    [-lx]" wp-content/plugins/"*.php | [-lx]" wp-content/mu-plugins/"*/*.php) take "$type" "$p" ;;
    ?" wp-content/mu-plugins/"*/*) ;;
    ?" wp-content/mu-plugins/"*) die "wp-content/mu-plugins changed while it was read; run this again" ;;
  esac
done < "$work/inside"
if [ "$grouped" -eq 1 ]; then
  list "$work/batch" > "$work/grouped" || die "$(stopped); $dest was not changed"
  while IFS= read -r p; do
    case "$p" in
      *" "*/style.css) take "${p%% *}" "${p#* }" ;;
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
# The mode of a file on the server can be one that only lets others read it.
chmod -R u+rwX "$new"

rm -rf "$dest"
mv "$new" "$dest"
echo "snapshot-sftp.sh: ${#files[@]} files in $dest" >&2
if [ -n "$secrets" ]; then
  echo "snapshot-sftp.sh: note: not copied, because such files hold passwords; a plugin with this file name would be missing here:" >&2
  printf '%s' "$secrets" >&2
fi
if [ -s "$work/others" ]; then
  echo "snapshot-sftp.sh: note: these folders hold WordPress sites of their own, which are not in this copy:" >&2
  sed 's/^/    /' "$work/others" >&2
fi
