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
# called "unsafe name N". Only a name with a line end in it stops this script: in a
# list it looks like two entries. A folder is in the snapshot only if the server listed it
# as a folder and then listed what is in it. So your account must be able to list
# PATH itself too, and to enter each folder: it needs r and x, such as mode 755.
#
# Known limits: what a server does not say, nobody can see from here.
#   - A server can leave names out of a list: one that it may not look at, or all
#     that come after an error of its disk. The server of OpenSSH does both without
#     a word. The snapshot is then without them, and nothing says so. rsync says
#     it, so use snapshot-rsync.sh where you can.
#   - A server that follows links itself shows them as files and folders. Then the
#     snapshot has what the scan of the site would skip.
#   - The site can change while it is copied. A file that has another length than
#     in the list is copied again; other changes are seen by the next run.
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
# asks on the terminal, once for each of three or four connections, and once more
# when a file changed in between.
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
    path="$(cd "$src" 2> /dev/null && pwd)" || die "cannot open the folder '$src'"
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

# What this script takes from the server, and what proves it:
#
#   which folder a   sftp repeats each command before it runs it. Each must come
#   list is of       once, in the order of the batch, and nothing else may look
#                    like one: a name with a line end in it can.
#   a list came to   sftp stops at the first command that fails, so the next one
#   its end          shows that this one went well. The last one lists nothing.
#   an empty list    "." is in it. The server of OpenSSH leaves out, without an
#   is a folder      error, what it may not look at, and in a folder that the
#   without content  account may read but not enter that is everything, "." too.
#                    Another name proves as much, for a server without ".".
#   what an entry    The first letter of its mode. Without one the script stops.
#   is
#   its name         It follows the length and the date, and begins with the folder
#                    that was asked for. Every line must be understood, or the
#                    script stops: so a name with a line end stops it. sftp itself
#                    refuses one with a slash, and says so; that stops it too.
#   nothing is       Only this: the folders that every site has are asked for by
#   left out         name too, and must then be in the list of their parent.
#   the length of    As many bytes must arrive. A server that does not say the
#   a file           length is refused, unless the file is empty.
#   the content      Nothing but the length. ssh protects it on the way.
#
# Without proof, and so a known limit in the text at the top: that a list with
# "." that came to its end has every other name, that the server does not follow
# links itself, and that the site stays the same meanwhile.

# parse FILE 4< BATCH: turn what sftp printed for the commands of BATCH into lines.
#   > FOLDER     the list of this folder begins
#   TYPE PATH    an entry of it. TYPE is the first letter of the mode: - for a
#                file, d for a folder, l for a symbolic link, x for anything else
#   = LENGTH     of the file in the next line
#   ! FOLDER     the list has ended, and nothing proves that it is one
# Only folders are listed: for a single name sftp describes what a link points to
# and does not say it is a link. "reached" is the last command that sftp began.
#
# Every line of a list is an entry that is understood from its first letter to its
# last, or the script stops. No line is passed over or taken for a part of another
# one, because then an entry would be missing without a word. Between the mode and
# the length are the owner and the group, which can be anything, also with spaces.
# So the line is read from both ends: the mode from the left, and from the right
# the name, the date and the length. The name begins with the folder that was asked
# for. In the list of PATH itself it does not, and a line that can be read in two
# ways stops the script too.
reached=""
hint="Most often a file name there has a line end in it; this finds such names on the server: find . -name '*[[:cntrl:]]*'"
parse() {
  local LC_ALL=C line want at="" proof=1 type size name left where=""
  local date='[A-Z][a-z]{2} +[0-9]{1,2} +([0-9]{4}|[0-9]{2}:[0-9]{2})'
  local columns="^([-dlbcpsDw?])[^ ]{9,}( .*)? ([0-9]+) $date"
  reached=""
  IFS= read -r want <&4 || :
  while IFS= read -r line; do
    case "$line" in
      "sftp> "*)
        line="${line#sftp> }"
        # A letter of PATH that the language setting does not have is written as
        # numbers here. Names from the server have that form in their list already,
        # and are not asked for. cd and lcd come before any name.
        case "$reached|$want|$line" in
          "|cd "*"|cd "* | "cd "*"|lcd "*"|lcd "*) line="$want" ;;
        esac
        if [ "$line" != "$want" ]; then
          die "cannot tell the names on the server from the output of sftp, which says '$line' where '$want' should be. $hint"
        fi
        reached="$line"
        want=""
        IFS= read -r want <&4 || :
        if [ "$proof" -eq 0 ]; then printf '! %s\n' "$at"; fi
        proof=0
        case "$line" in
          "ls -lan") at=. ;;
          "ls -lan "*) at="${line#ls -lan \"}"; at="${at%\"}" ;;
          *) at=""; proof=1 ;; # what it prints is not read here
        esac
        where="'$at' in '$path'"
        if [ "$at" = . ]; then where="'$path'"; fi
        if [ -n "$at" ]; then printf '> %s\n' "$at"; fi
        continue
        ;;
    esac
    if [ -z "$at" ]; then continue; fi
    type=""
    if [ "$at" = . ]; then
      if [[ $line =~ $columns\ (.*)$ ]]; then
        type="${BASH_REMATCH[1]}"
        size="${BASH_REMATCH[3]}"
        name="${BASH_REMATCH[5]}"
        left="${BASH_REMATCH[2]} $size "
        # This is the last place where the name can begin. Is there one before it, or
        # the mode of a second entry?
        if [[ $left =~ \ [0-9]+\ $date\  ]] || [[ $left =~ [-dlbcpsDw?][-rwxsStT?]{9} ]]; then
          die "a line in the list of $where can be read in two ways, because a name there looks like a length and a date: '$line'"
        fi
      fi
    else
      left="${line%%" $at/"*}"
      name="${line#"$left $at/"}"
      if [ "$left" = "$line" ]; then # no entry, or sftp says that it is no folder
        left="${line%" $at"}"
        name=""
      fi
      if [ "$left" != "$line" ] && [[ $left =~ $columns$ ]]; then
        if [ -z "$name" ] && [ "$line" = "$left $at" ]; then continue; fi
        type="${BASH_REMATCH[1]}"
        size="${BASH_REMATCH[3]}"
      fi
    fi
    if [ -z "$type" ] || [ -z "$name" ]; then # no name: it begins with a line end
      die "cannot understand a line in the list of $where, so something could be missing: '$line'. $hint"
    fi
    case "$name" in
      ..) continue ;;
      .) proof=1; continue ;;
      */*) die "unexpected name from the server in the list of $where: '$name'" ;;
    esac
    proof=1
    if [ "$at" != . ]; then name="$at/$name"; fi
    case "$type" in [-dl?]) ;; *) type=x ;; esac
    if [ "$type" = - ]; then printf '= %s\n' "$size"; fi
    printf '%s %s\n' "$type" "$name"
  done < "$1"
}

# ask: run $work/batch. It sets "code", the exit code, and "reached", and writes
# $work/entries and, with the lengths of files, $work/sizes.
: > "$work/sizes"
ask() {
  code=0
  # cat fails when the disk is full. sftp would go on, and names would be missing.
  run_sftp "$work/batch" 2> "$work/errors" | cat > "$work/listing" || code=$?
  if grep 'suspect path' "$work/errors" >&2; then die "the server gave a name that cannot be one; $dest was not changed"; fi
  parse "$work/listing" 4< "$work/batch" > "$work/entries"
  awk '/^= / { size = $2; next } /^- / { print size, substr($0, 3) }' "$work/entries" >> "$work/sizes"
}

# stopped COMMAND: what sftp was doing when it stopped.
stopped() {
  case "$1" in
    "") echo "cannot connect" ;;
    "cd "*) echo "cannot open the folder '$path': it is not there, or your account may not open it" ;;
    "ls -lan") echo "cannot list the folder '$path': your account may not list it" ;;
    "ls -lan "*)
      set -- "${1#ls -lan \"}"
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
# A folder that cannot be listed, or only without proof, stops the script. There
# is no honest stand-in for it: an empty folder that nobody may read is just
# empty for root, and a link or a pipe gives a wrong reason in the report.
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
  case "$name" in .*) return 0 ;; esac # nor does WordPress look at these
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
  local f type p bad count unlisted
  while :; do
    {
      printf 'cd "%s"\n' "$path"
      for f; do
        if [ "$f" = . ]; then echo "ls -lan"; else printf 'ls -lan "%s"\n' "$f"; fi
      done
      cat "$work/ask"
      echo pwd
    } > "$work/batch" || die "cannot write to $work" # the bash of macOS would go on
    ask
    bad=""
    count=0
    unlisted=""
    while IFS= read -r p; do
      type="${p%% *}"
      p="${p#* }"
      case "$type" in
        =) ;;
        '>')
          if [ "$p" = . ]; then continue; fi
          if [ -d "$work/names/$p" ]; then mkdir "$new/$p"; elif ! no_folder "$p"; then unlisted="${unlisted:-$p}"; fi
          ;;
        '!')
          if [ -d "$work/names/$p" ]; then
            count=$((count + 1))
            if [ "$count" -le 10 ]; then bad="$bad${bad:+, }$p"; fi
          fi
          ;;
        *) take "$type" "$p" ;;
      esac
    done < "$work/entries"
    if [ "$count" -gt 10 ]; then bad="$bad and $((count - 10)) more"; fi
    if [ -n "$bad" ]; then
      die "the server shows nothing at all in these folders of '$path': $bad. Most likely your account may read them but not enter them, so nobody knows what is in them; give it both rights on the server (chmod u+rx, or mode 755). A folder that is really empty looks like this only on a server that does not list '.'; delete it there. $dest was not changed"
    fi
    if [ -n "$unlisted" ] && [ "$reached" != "ls -lan \"$unlisted\"" ]; then
      die "the server has the folder '$unlisted', but not in the list of the folder it is in, so it can leave out other names as well; $dest was not changed"
    fi
    if [ "$code $reached" = "0 pwd" ]; then return 0; fi
    f="${reached#ls -lan \"}"
    f="${f%\"}"
    if [ "$f" = "$reached" ] || ! no_folder "$f"; then
      tail -n 5 "$work/errors" >&2
      die "$(stopped "$reached"); $dest was not changed"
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
  if [ "$p" != wp-admin ] && ! unsafe "$p"; then printf -- '-ls -lan "%s/wp-includes"\n' "$p" >> "$work/ask"; fi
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
  if [ -s "$work/ask" ]; then
    sed -nE 's/^[-l].* [0-9]+ +([0-9]{4}|[0-9]{2}:[0-9]{2}) ([^/]+)\/wp-includes\/version\.php$/\2/p' "$work/listing" > "$work/others"
    : > "$work/ask"
  fi
done

# Last connection: copy. A file that does not arrive as long as it was listed has
# changed in between, or was cut off. It gets one new try, with a new list.
wanted=("${files[@]}")
again=0
while :; do
  {
    printf 'cd "%s"\nlcd "%s"\n' "$path" "$new"
    if [ "$again" -eq 1 ]; then
      for p in "${wanted[@]}"; do case "$p" in */*) printf 'ls -lan "%s"\n' "${p%/*}" ;; *) echo "ls -lan" ;; esac; done | sort -u
    fi
    for p in "${wanted[@]}"; do printf 'get "%s" "%s"\n' "$p" "$p"; done
    echo pwd
  } > "$work/batch" || die "cannot write to $work"
  ask
  if [ "$code" -ne 0 ]; then
    tail -n 5 "$work/errors" >&2
    die "not everything could be copied; $dest was not changed"
  fi
  # The mode of a file on the server can be one that only lets others read it.
  chmod -R u+rwX "$new"
  for p in "${wanted[@]}"; do
    [ -f "$new/$p" ] || die "not copied: $p; $dest was not changed"
  done
  (cd "$new" && find . -type f -exec wc -c {} +) > "$work/arrived"
  printf '%s\n' "${wanted[@]}" | awk '
    FILENAME == ARGV[1] { listed[substr($0, length($1) + 2)] = $1; next }
    FILENAME == ARGV[2] { sub(/^\.\//, "", $2); arrived[$2] = $1; next }
    !($0 in listed) || !($0 in arrived) || listed[$0] != arrived[$0]' "$work/sizes" "$work/arrived" - > "$work/other"
  if [ ! -s "$work/other" ]; then break; fi
  wanted=()
  while IFS= read -r p; do wanted+=("$p"); done < "$work/other"
  if [ "$again" -eq 1 ]; then
    die "${#wanted[@]} files did not arrive as long as the server lists them, also not the second time, such as ${wanted[0]}. They change right now, or the server does not send all of them. $dest was not changed"
  fi
  again=1
  : > "$work/sizes"
done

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
