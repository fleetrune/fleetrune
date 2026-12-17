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
# called "unsafe name N". A folder is in the snapshot only if the server listed it
# as a folder and then listed what is in it. So your account must be able to list
# PATH itself too.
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

# parse FILE: turn what sftp printed into lines. "> FOLDER" starts the listing of
# a folder, and "TYPE PATH" is an entry of it: TYPE is the first letter of the
# mode, - for a file, d for a folder, l for a symbolic link, x for anything else.
# A folder is listed and nothing else: for a single name sftp describes what a
# link points to and does not say it is a link. A name with a line end in it
# becomes one line with a '?'.
#
# sftp repeats each command before it runs it, and stops at the first one that
# fails. So a listing is complete when another command follows it, and only then
# it counts. The last command of each connection lists nothing.
parse() {
  local LC_ALL=C line entry="" at="" type name last
  local root='^([-dlbcpsDw?]).* [0-9]+ +([0-9]{4}|[0-9]{2}:[0-9]{2}) (.*)$'
  last="$(sed -n '/^sftp> /=' "$1" | tail -n 1)"
  while IFS= read -r line; do
    type=""
    case "$line" in
      "sftp> "*)
        if [ -n "$entry" ]; then printf '%s\n' "$entry"; entry=""; fi
        case "$line" in
          "sftp> ls -ln") at=. ;;
          "sftp> ls -ln "*) at="${line#sftp> ls -ln \"}"; at="${at%\"}" ;;
          *) at="" ;; # what it prints is not read here
        esac
        if [ -n "$at" ]; then printf '> %s\n' "$at"; fi
        continue
        ;;
    esac
    if [ -z "$at" ]; then continue; fi
    if [ "$at" = . ]; then
      if [[ $line =~ $root ]]; then
        type="${BASH_REMATCH[1]}"
        name="${BASH_REMATCH[3]}"
        if [ "$type" = l ]; then name="${name%% -> *}"; fi
      fi
    else
      case "$line" in
        [-dlbcpsDw?][-r][-w]*" $at/"* | '?'*" $at/"*)
          type="${line%"${line#?}"}"
          name="$at/${line#* "$at"/}"
          ;;
        [-dlbcpsDw?][-r][-w]*" $at") continue ;; # it is no folder, says sftp
      esac
    fi
    if [ -z "$type" ]; then # the rest of a name
      [ -n "$entry" ] || die "cannot understand what sftp says: $line"
      entry="$entry?$line"
      continue
    fi
    if [ -n "$entry" ]; then printf '%s\n' "$entry"; fi
    case "/$name/" in */../* | */./*) die "unexpected name from the server: $name" ;; esac
    case "$type" in [-dl?]) ;; *) type=x ;; esac
    entry="$type $name"
  done < <(head -n "${last:-0}" "$1")
}

# stopped COMMAND: what sftp was doing when it stopped.
stopped() {
  case "$1" in
    "") echo "cannot connect" ;;
    "cd "*) echo "cannot open the folder '$path': it is not there, or your account may not open it" ;;
    "ls -ln") echo "cannot list the folder '$path': your account may not list it" ;;
    "ls -ln "*)
      set -- "${1#ls -ln \"}"
      echo "cannot list '${1%\"}' in '$path', the folder that must hold wp-includes and wp-content: it is not there, or your account may not list it"
      ;;
    *) echo "the connection ended while '$path' was listed" ;;
  esac
}

# The rule for the copy: it has a folder only where the server listed one AND
# then listed what is in it. Everything else that stands where the scan looks
# gets a stand-in that the scan skips for the same reason, or stops this script.
# So nothing that could not be read can look like an empty folder.
#
# take TYPE PATH: one entry of the site. A file is copied later. A folder that
# the scan opens is put on the list "todo", and opened() makes it. What the scan
# does not look at is left out.
todo=()
files=()
beside=() # other folders next to wp-content
core=0
odd=0
lock=0
secrets=""
take() {
  local LC_ALL=C type="$1" p="$2" place="folder" dir name
  dir="${p%/*}"
  name="${p##*/}"
  if [ "$dir" = "$p" ]; then dir=.; fi
  if [ ! -d "$new/$dir" ] || [ -L "$new/$dir" ]; then return 0; fi # in no folder of the copy
  case "$p" in
    composer.lock)
      lock=1
      if [ "$composer" -eq 0 ]; then return 0; fi
      place="file"
      ;;
    wp-includes | wp-content | wp-content/plugins | wp-content/mu-plugins | wp-content/themes) ;;
    wp-includes/version.php) place="file" ;;
    wp-content/plugins/*/* | wp-content/mu-plugins/*/*)
      case "$type $name" in d" "*) return 0 ;; *.php) place="file" ;; *) return 0 ;; esac
      ;;
    wp-content/plugins/* | wp-content/mu-plugins/*)
      case "$type $name" in "- "*.php) place="file" ;; "- "*) return 0 ;; esac
      ;;
    wp-content/themes/*/style.css) place="file" ;;
    wp-content/themes/*/*/*) return 0 ;;
    wp-content/themes/*/*)
      # A folder without its own style.css can hold themes one level down.
      case "$type $name" in "d CVS" | [-x]" "*) return 0 ;; esac
      if grep -qxF -e "- $dir/style.css" -e "l $dir/style.css" -e "d $dir/style.css" -e "x $dir/style.css" -e "? $dir/style.css" "$work/entries"; then return 0; fi
      ;;
    wp-content/themes/*)
      case "$type $name" in "d CVS" | "- "*) return 0 ;; esac
      ;;
    *)
      if [ "$type $dir" = "d ." ]; then beside+=("$p"); fi
      return 0
      ;;
  esac
  if [ "$type" = "?" ]; then die "the server does not say whether this is a file or a folder: $p"; fi
  # fleetrune accepts letters, digits, '.', '_' and '-' in names, and skips
  # others without looking at what they are. sftp is not asked about them either.
  case "$name" in
    *[!A-Za-z0-9._-]* | -*)
      odd=$((odd + 1))
      case "$name" in *.php) name="unsafe name $odd.php" ;; *) name="unsafe name $odd" ;; esac
      stand_in "$type" "$dir/$name"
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
  if [ "$type $place" = "d folder" ]; then
    mkdir "$work/names/$p"
    todo+=("$p")
    return 0
  fi
  : > "$work/names/$p"
  if [ "$type $place" = "- file" ]; then
    files+=("$p")
    if [ "$p" = wp-includes/version.php ]; then core=1; fi
  else
    stand_in "$type" "$p"
  fi
}

# stand_in TYPE PATH: for what the scan does not open, because of its name or
# because of what it is.
stand_in() {
  case "$1" in
    -) : > "$new/$2" ;;
    d) mkdir "$new/$2" ;; # in place of a file, or with a name that is skipped
    l) ln -s symbolic-link-on-the-server "$new/$2" ;;
    *) mkfifo "$new/$2" ;;
  esac
}

# no_folder PATH: whether the server listed something else than a folder there,
# or on the way there.
no_folder() {
  local p="$1"
  while :; do
    if [ -L "$new/$p" ] || { [ -e "$new/$p" ] && [ ! -d "$new/$p" ]; }; then return 0; fi
    case "$p" in */*) p="${p%/*}" ;; *) return 1 ;; esac
  done
}

# look FOLDER...: list these folders in one connection, and take what is in them.
# Those that are not known as folders yet can turn out to be none, and only then
# it is no error when one cannot be listed.
look() {
  local f type p code last
  while :; do
    {
      printf 'cd "%s"\n' "$path"
      for f; do
        if [ "$f" = . ]; then echo "ls -ln"; else printf 'ls -ln "%s"\n' "$f"; fi
      done
      cat "$work/ask"
      echo pwd
    } > "$work/batch" || die "cannot write to $work" # the bash of macOS would go on
    code=0
    run_sftp "$work/batch" > "$work/listing" 2> "$work/errors" || code=$?
    parse "$work/listing" > "$work/entries"
    while IFS= read -r p; do
      type="${p%% *}"
      p="${p#* }"
      if [ "$type" != ">" ]; then
        take "$type" "$p"
      elif [ "$p" != . ] && [ -d "$work/names/$p" ]; then
        mkdir "$new/$p"
      fi
    done < "$work/entries"
    last="$(sed -n 's/^sftp> //p' "$work/listing" | tail -n 1)"
    if [ "$code $last" = "0 pwd" ]; then return 0; fi
    f="${last#ls -ln \"}"
    f="${f%\"}"
    if [ "$f" = "$last" ] || ! no_folder "$f"; then
      tail -n 5 "$work/errors" >&2
      die "$(stopped "$last"); $dest was not changed"
    fi
    while [ "$1" != "$f" ]; do shift; done
    shift
  done
}

# First connection: the folders that every site has.
: > "$work/ask"
look . wp-includes wp-content wp-content/plugins wp-content/themes
if [ "$core" -eq 0 ]; then
  die "no wp-includes/version.php in '$path' that is a file in a folder, and not a link; give the directory of the WordPress site"
fi
if [ "$lock" -eq 1 ] && [ "$composer" -eq 0 ]; then
  echo "snapshot-sftp.sh: note: the site has a composer.lock, which is not in this copy; add --composer to copy it" >&2
fi
# The next one also asks which folders next to wp-content are WordPress sites of
# their own. These lines start with '-', because most of them fail.
for p in ${beside[@]+"${beside[@]}"}; do
  if [ "$p" != wp-admin ] && ! unsafe "$p"; then printf -- '-ls -ln "%s/wp-includes"\n' "$p" >> "$work/ask"; fi
done

# Second and third connection: the folders that were found in those, until there
# are no more.
: > "$work/others"
while :; do
  more=()
  for p in ${todo[@]+"${todo[@]}"}; do
    if [ ! -d "$new/$p" ]; then more+=("$p"); fi
  done
  if [ "${#more[@]}" -eq 0 ] && [ ! -s "$work/ask" ]; then break; fi
  todo=()
  look ${more[@]+"${more[@]}"}
  for p in ${more[@]+"${more[@]}"}; do
    [ -d "$new/$p" ] || die "not listed: $p; $dest was not changed"
  done
  if [ -s "$work/ask" ]; then
    sed -nE 's/^[-l].* [0-9]+ +([0-9]{4}|[0-9]{2}:[0-9]{2}) ([^/]+)\/wp-includes\/version\.php$/\2/p' "$work/listing" > "$work/others"
    : > "$work/ask"
  fi
done

# Last connection: copy.
{
  printf 'cd "%s"\nlcd "%s"\n' "$path" "$new"
  for p in ${files[@]+"${files[@]}"}; do
    printf 'get "%s" "%s"\n' "$p" "$p"
  done
} > "$work/batch" || die "cannot write to $work"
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
