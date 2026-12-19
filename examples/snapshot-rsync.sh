#!/usr/bin/env bash
# snapshot-rsync.sh: copy only the files `fleetrune scan` reads from a
# WordPress site into a local snapshot directory, then scan the snapshot.
#
# Usage:
#   snapshot-rsync.sh [--identity=KEY [--port=N] [--ssh-config=FILE]]
#                     [--composer] [--core-dir=PATH --content-dir=PATH] SOURCE DEST
#
#   SOURCE  rsync source of the site root, with a trailing slash, e.g.
#           deploy@web1.example.com:/var/www/example.com/
#           Without wp-includes/version.php or the usual content directory
#           the script stops. Give --content-dir=PATH if content moved.
#           (a local directory works too, which is how this script is tested)
#   DEST    local snapshot directory, e.g. "$HOME/fleetrune/snapshots/example.com"
#           Must not be a site, or inside the site. Its content is replaced
#           on every run.
#
#   --identity=KEY      use only this SSH key, an absolute path without spaces.
#                       Give USER@HOST:./ for the root set by rrsync on the
#                       server. Needs collector.inc beside this script and the
#                       host key in known_hosts. Ignores RSYNC_RSH, the SSH agent
#                       and the usual SSH config.
#   --port=N            SSH port, 1 to 65535. Needs --identity.
#   --ssh-config=FILE   trusted SSH config for this key, absolute path without
#                       spaces. Needs --identity. See docs/guides/collect.md.
#   --composer          also copy composer.lock (for fleetrune scan --include-composer)
#   --core-dir=PATH     copy core from PATH instead of the two detected candidates
#   --content-dir=PATH  copy content from PATH instead of wp-content and web/app
#                       (same meaning as the fleetrune scan flags; relative to the site root)
#
# The rules mirror `fleetrune scan DIR --dry-run`: wp-includes/version.php,
# plugins/*.php, plugins/*/*.php, mu-plugins/*.php, mu-plugins/*/*.php,
# themes/*/style.css and themes/*/*/style.css, for both the standard
# (., wp-content) and the Bedrock (web/wp, web/app) layout. Everything else is
# excluded: never uploads or backups. Files named wp-config.php in those folders are not copied either,
# but named on stderr.
# So is a file or folder whose name has other capitals than these, such as
# Style.css or MU-Plugins: WordPress uses it on some servers and not on others.
#
# The first connection only lists those folders. After the copy, everything on
# that list must be in the snapshot. If it is not, or if anything that the scan
# needs cannot be read, the script fails and an earlier snapshot in DEST stays as
# it was. What cannot be read inside a theme with a style.css of its own, such as
# node_modules, is not needed; then the script lists once more without it.
#
# What the scan skips on the site, it also skips in the snapshot, and says so:
# a symbolic link is never followed and is a link in the snapshot too, and a
# special file (a pipe, a socket) becomes an empty pipe. Set RSYNC_LINKS=drop to
# leave links out; the scan of the snapshot then cannot tell you they existed.
# The script lists the symlinks in the top two levels of the snapshot on stderr:
# a symlinked wp-content or web/app means the snapshot holds a link instead of
# the plugins and themes, and the scan will find little. Copy the link's target
# directory instead, or point --content-dir at it.
#
# Every run copies all of these files again, usually a few megabytes, so it does
# not matter whether an update changed the size or the time of a file.
#
# Other WordPress sites in folders directly under SOURCE are not copied. The
# script looks for them with one more rsync, which only lists, and names them.
#
# Environment:
#   FLEETRUNE_RSYNC  path to the local rsync program (default: rsync on PATH)
#   RSYNC_RSH        remote shell for rsync, e.g. RSYNC_RSH='ssh -i ~/.ssh/fleetrune_ro'
#                    (read by rsync itself)
#   RSYNC_LINKS      set to "drop" to leave out symbolic links (see above)
#
# Exit codes, this script's own:
#   0  the snapshot is in DEST
#   1  no snapshot was made; an earlier one in DEST stays as it was. The lines
#      above say why. Another number than 0 and 2, from a command that failed,
#      means the same
#   2  wrong usage: an unknown option, a wrong --core-dir or --content-dir, or
#      not SOURCE and DEST; nothing was copied
set -euo pipefail
umask 077

die() {
  echo "snapshot-rsync.sh: $*" >&2
  exit 1
}

help() { awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; }
identity=""
port=""
ssh_config=""
composer=0
core_dir=""
content_dir=""
while [ $# -gt 0 ]; do
  case "$1" in
    --identity=*)
      if [ -n "$identity" ] || [ "$1" = --identity= ]; then
        echo "snapshot-rsync.sh: give --identity=KEY once, with a value" >&2
        exit 2
      fi
      identity="${1#--identity=}" ;;
    --port=* | --ssh-config=*)
      # shellcheck source=examples/collector.inc
      . "$(dirname "$0")/collector.inc"
      if ! collector_option "$1"; then
        echo "snapshot-rsync.sh: invalid or repeated ${1%%=*}" >&2
        exit 2
      fi ;;
    --composer) composer=1 ;;
    -h | --help) help; exit 0 ;;
    --core-dir=*) core_dir="${1#--core-dir=}" ;;
    --content-dir=*) content_dir="${1#--content-dir=}" ;;
    --) shift; break ;;
    -*) echo "snapshot-rsync.sh: unknown option $1 (see --help)" >&2; exit 2 ;;
    *) break ;;
  esac
  shift
done
if [ $# -ne 2 ]; then
  help >&2
  exit 2
fi
src="$1"
rsync_bin="${FLEETRUNE_RSYNC:-rsync}"
if [ -n "$identity$port$ssh_config" ]; then
  # shellcheck source=examples/collector.inc
  . "$(dirname "$0")/collector.inc"
  if ! collector_key "$identity" || ! collector_source "$src"; then
    echo "snapshot-rsync.sh: use --identity=/path/to/key with USER@HOST:./" >&2
    exit 2
  fi
  unset SSH_AUTH_SOCK
  RSYNC_RSH="$(collector_rsh "$identity" "${src%:./}")" || die "cannot set up SSH"
  export RSYNC_RSH
fi
dest="${2%/}"
[ -n "$dest" ] || die "DEST must not be the root directory"
if [ -L "$dest" ]; then die "DEST is a symbolic link: $dest"; fi

for p in "$core_dir" "$content_dir"; do
  case "$p" in
    /* | *..*) echo "snapshot-rsync.sh: --core-dir and --content-dir must be relative, without '..'" >&2; exit 2 ;;
  esac
done

rules=()    # what is copied; rsync uses the first rule that matches
listed=()   # the same, and every link and special file that the scan reports
contents=() # the content directories
tops=()     # the folders that the scan opens by name, and their parents
named=()    # what the scan opens by name, see capitals()

# anycase PATH: a pattern for this path with its last name in any capitals.
anycase() {
  case "$1" in */*) printf '%s/' "${1%/*}" ;; esac
  printf '%s\n' "${1##*/}" | LC_ALL=C awk '{
    for (i = 1; i <= length($0); i++) {
      c = substr($0, i, 1)
      printf "%s", (c ~ /[A-Za-z]/ ? "[" toupper(c) tolower(c) "]" : c)
    }
  }'
}
css="$(anycase style.css)"
config="$(anycase wp-config).php"

both() {
  rules+=("$@")
  listed+=("$@")
}

# add_parents DIR: include DIR and each of its parent directories, so rsync
# descends into it.
add_parents() {
  local path="" part
  local IFS=/
  for part in $1; do
    if [ -z "$part" ] || [ "$part" = "." ]; then
      continue
    fi
    path="$path/$part"
    # The directory. Anything else of that name is only listed.
    both "--include=$path/"
    listed+=("--include=$path")
    tops+=("${path#/}")
  done
}

add_core() {
  local c="${1%/}"
  if [ -z "$c" ] || [ "$c" = "." ]; then
    c=""
  else
    add_parents "$c"
    c="$c/"
  fi
  both "--include=/${c}wp-includes/" "--include=/${c}wp-includes/version.php"
  listed+=("--include=/$(anycase "${c}wp-includes")" "--include=/$(anycase "${c}wp-includes/version.php")")
  named+=("D ${c}wp-includes" "F ${c}wp-includes/version.php")
}

add_content() {
  local c="${1%/}" d
  contents+=("$c")
  add_parents "$c"
  listed+=("--include=/$(anycase "$c")")
  named+=("D $c" "T $c/themes/")
  for d in plugins mu-plugins themes; do
    # The scan ignores names with a dot first.
    both "--include=/$c/$d/" "--exclude=/$c/$d/.*" "--exclude=/$c/$d/*/.*"
    listed+=("--include=/$(anycase "$c/$d")")
    named+=("D $c/$d")
    tops+=("$c/$d")
    # Every folder, whatever its name: one called uploads or old.zip counts too.
    both "--include=/$c/$d/*/"
    listed+=("--include=/$c/$d/*")
  done
  for d in plugins mu-plugins; do
    listed+=("--include=/$c/$d/*/*.php")
    rules+=(
      "--exclude=/$c/$d/$config"
      "--exclude=/$c/$d/*/$config"
      "--include=/$c/$d/*.php"   # single-file plugins
      "--include=/$c/$d/*/*.php" # entry candidates inside each folder
    )
  done
  listed+=("--include=/$c/themes/*/*")
  both "--include=/$c/themes/*/style.css"
  both "--include=/$c/themes/*/*/" # folders one level down, for grouped themes
  both "--include=/$c/themes/*/*/style.css"
  listed+=("--include=/$c/themes/*/*/$css")
}

if [ -n "$core_dir" ]; then
  add_core "$core_dir"
  if [ -n "$content_dir" ]; then
    add_content "$content_dir"
  elif [ "${core_dir%/}" = "." ]; then
    add_content wp-content
  elif [ "${core_dir%/}" = "web/wp" ]; then
    add_content web/app
  else
    add_content "${core_dir%/}/wp-content"
  fi
else
  add_core .
  add_core web/wp
  if [ -n "$content_dir" ]; then
    add_content "$content_dir"
  else
    add_content wp-content
    add_content web/app
  fi
fi
if [ "$composer" -eq 1 ]; then rules+=(--include=/composer.lock); fi
listed+=("--include=/$(anycase composer.lock)")
named+=("F composer.lock")
both --exclude='*'

top() { # PATH: whether it is one of those folders
  local t
  for t in "${tops[@]}"; do if [ "$t" = "$1" ]; then return 0; fi; done
  return 1
}

if [ -e "$dest" ]; then
  while IFS= read -r p; do
    # An empty file can stand for one that is in place of a folder.
    if [ -s "$p" ] || ! top "${p#"$dest"/}"; then
      die "DEST holds files that no snapshot has, so it is not replaced: $dest"
    fi
  done < <(find "$dest" ! -type d ! -type l ! -type p ! -name '*.php' ! -name style.css ! -name composer.lock)
fi

drop=0
options=(-a)
if [ "${RSYNC_LINKS:-}" = "drop" ]; then
  drop=1
  options+=(--no-links)
fi

mkdir -p "$(dirname "$dest")"
work="$(mktemp -d "$dest.XXXXXX")"
trap 'chmod -R u+rwX "$work"; rm -rf "$work"' EXIT
new="$work/new"
mkdir "$new" "$work/names"
printf '%s\n' "${named[@]}" > "$work/named"

# entries FILE: turn the list that rsync prints into lines "TYPE PATH", where
# TYPE is the first letter of the mode. A name with a line end in it becomes one
# line with a '?'.
entries() {
  local LC_ALL=C line type="" entry=""
  local re='^([-dlpscbDS])[^ ]{9,10} +([^ ]+ +)?[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9:]{8} (.*)$'
  while IFS= read -r line; do
    if [[ $line =~ $re ]]; then
      if [ -n "$type" ]; then printf '%s %s\n' "$type" "$entry"; fi
      type="${BASH_REMATCH[1]}"
      entry="${BASH_REMATCH[3]}"
    elif [ -n "$type" ]; then
      entry="$entry?$line"
    fi
  done < "$1"
  if [ -n "$type" ]; then printf '%s %s\n' "$type" "$entry"; fi
}

# First what is there. Every exit code but 0 stops the script, also 23, for what
# cannot be read: the rules name nothing that the scan does not need, and the copy
# below can go well all the same. rsync takes a name that it may not look at for a
# file, and a file in place of a folder is left out. The options are those of -a
# without -l: then rsync names a link without " -> TARGET", which could also
# be part of a name.
list() {
  code=0
  "$rsync_bin" -rptgoD --list-only "${listed[@]}" "$src" > "$work/listing" || code=$?
  if [ "$code" -ne 0 ] && [ "$code" -ne 23 ]; then die "cannot list $src"; fi
  entries "$work/listing" > "$work/entries"
}

# capitals: name what is there under a name with other capitals than the one that
# WordPress and the scan open, such as Style.css. It depends on the disk of the
# server whether they find it, and nobody can see that from here. A plugin file
# that ends in .PHP is none of these: no WordPress takes it for a plugin.
# "named" has the names: D for a folder, F for a file, T for a folder of themes.
capitals() {
  local found
  found="$(LC_ALL=C awk '
    FILENAME == ARGV[1] {
      p = substr($0, 3)
      if ($1 == "T") themes[++t] = p
      else { name[tolower(p)] = p; kind[tolower(p)] = $1 }
      next
    }
    /^[=>!] / { next } # no entry
    {
      p = substr($0, 3)
      if (p in type) next
      path[++n] = p
      type[p] = substr($0, 1, 1)
      base = p
      sub(/.*\//, "", base)
      if (tolower(base) == "style.css" && (type[p] != "d" || base == "style.css")) own[substr(p, 1, length(p) - 9)] = 1
    }
    END {
      for (i = 1; i <= n; i++) {
        p = path[i]
        base = p
        sub(/.*\//, "", base)
        dir = substr(p, 1, length(p) - length(base))
        right = ""
        wrong = "d" # a folder cannot be meant
        if (tolower(p) in name) {
          right = name[tolower(p)]
          if (index(right, dir) != 1) right = ""
          if (kind[tolower(p)] == "D") wrong = "-"
        } else if (tolower(base) == "style.css") {
          for (j = 1; j <= t; j++) {
            if (index(dir, themes[j]) != 1) continue
            inside = substr(dir, length(themes[j]) + 1)
            # THEME/ or GROUP/THEME/. The scan skips other names, and does not
            # look further into a folder that is a theme.
            if (inside !~ /^[A-Za-z0-9._-]+\/([A-Za-z0-9._-]+\/)?$/ || ("/" inside) ~ /\/CVS\//) continue
            group = themes[j] substr(inside, 1, index(inside, "/"))
            if (group == dir || !(group in own)) right = dir "style.css"
          }
        }
        if (right == "" || p == right || (right in type) || type[p] == wrong) continue
        sub(/.*\//, "", right)
        printf "    %s (not %s)\n", p, right
      }
    }' "$work/named" "$work/entries")"
  if [ -n "$found" ]; then
    {
      echo "snapshot-rsync.sh: note: these are not in this copy, because their names have other capital letters than the ones that WordPress looks for:"
      printf '%s\n' "$found"
      echo "  On most servers (Linux) WordPress does not find them either. On a server that takes capital and small letters for the same (Windows, macOS) it uses them, and a scan of this copy misses them. If the site uses them, rename them on the server to the name in brackets, and copy again."
    } >&2
  fi
}

list
if ! grep -qE '^[^ ] (.*/)?wp-includes/version\.php$' "$work/entries"; then
  capitals
  case "$src" in */) ;; *) die "no WordPress in $src: SOURCE needs a slash at the end" ;; esac
  die "no wp-includes/version.php in $src; give the directory of the WordPress site, or --core-dir"
fi
# One thing that cannot be read is not needed: a folder inside a theme that has a
# style.css of its own, such as node_modules. The scan does not look there. Leave
# out those folders and list again. Only a list without any error proves that
# nothing else was in the way.
if [ "$code" -eq 23 ]; then
  own=()
  for c in "${contents[@]}"; do
    while IFS= read -r entry; do
      p="${entry#* }"
      case "$p" in *[*?[\\]*) continue ;; esac # it would be a pattern below
      # The file first: a folder can have its name, and the scan reports that.
      case "$p" in "$c"/themes/*/style.css) own+=("--include=/$p" "--exclude=/${p%/*}/*/") ;; esac
    done < "$work/entries"
  done
  if [ "${#own[@]}" -gt 0 ]; then
    listed=("${own[@]}" "${listed[@]}")
    rules=("${own[@]}" "${rules[@]}")
    list
    if [ "$code" -eq 0 ]; then
      echo "snapshot-rsync.sh: note: what rsync could not read is in folders of a theme that the scan does not look at" >&2
    fi
  fi
fi
if [ "$code" -eq 23 ]; then
  die "not everything in $src can be listed; rsync names it above. Your account may not read it, or may read a folder but not enter it: folders need both rights (chmod u+rx, or mode 755). $dest was not changed"
fi
if [ "$composer" -eq 0 ] && grep -q '^. composer\.lock$' "$work/entries"; then
  echo "snapshot-rsync.sh: note: the site has a composer.lock, which is not in this copy; add --composer to copy it" >&2
fi

"$rsync_bin" "${options[@]}" "${rules[@]}" "$src" "$new/" ||
  die "not everything could be copied; $dest was not changed"
# The mode of a file on the server can be one that only lets others read it.
chmod -R u+rwX "$new"

# compare TYPE PATH REST: check that the entry is in the snapshot, or put in
# what the scan skips for the same reason. REST is PATH below the content
# directory. fleetrune accepts letters, digits, '.', '_' and '-' in names and
# skips others without reading them.
odd=0
secrets=""
compare() {
  local LC_ALL=C type="$1" p="$2" rest="$3" parent
  case "$type $rest" in
    ?" themes/"*/*/style.css) ;;
    ?" themes/"*/*/*) return 0 ;; # Style.css, see capitals()
    "- themes/"*/style.css | "- plugins/"*.php | "- mu-plugins/"*.php) ;;
    "- "*) return 0 ;;                            # not a file the scan reads
    "d plugins/"*/* | "d mu-plugins/"*/*) return 0 ;; # a folder inside a plugin
  esac
  # shellcheck disable=SC2254 # a pattern
  case "$type ${p##*/}" in
    "- "$config)
      secrets="$secrets    $p"$'\n'
      return 0
      ;;
  esac
  if [ "$type" = l ] && [ "$drop" -eq 1 ]; then return 0; fi
  parent="${p%/*}"
  case "${parent#"${p%"$rest"}"}" in
    *[!A-Za-z0-9._/-]* | */-*) return 0 ;; # the folder itself is skipped
  esac
  case "${p##*/}" in
    *[!A-Za-z0-9._-]* | -*)
      # rsync copied the files and the folders, and links that end in .php.
      case "$type $rest" in [-d]" "* | ?" plugins/"*.php | ?" mu-plugins/"*.php) return 0 ;; esac
      odd=$((odd + 1))
      p="$parent/unsafe name $odd"
      ;;
    *)
      # On a disk that takes Forms and forms for one name, the second replaces
      # the first.
      if [ -e "$work/names/$p" ]; then die "the disk of $dest takes two names on the site for the same one: $p"; fi
      mkdir -p "$work/names/$parent"
      if [ "$type" = d ]; then mkdir -p "$work/names/$p"; else : > "$work/names/$p"; fi
      if [ -e "$new/$p" ] || [ -L "$new/$p" ]; then return 0; fi
      ;;
  esac
  case "$type" in
    l) ln -s symbolic-link-on-the-server "$new/$p" ;;
    [-d]) die "not copied: $p; $dest was not changed" ;;
    *) mkfifo "$new/$p" ;;
  esac
}
while IFS= read -r entry; do
  p="${entry#* }"
  if top "$p"; then
    # A link, a file or something else in place of a folder: the scan says so,
    # and nothing of it is copied.
    case "$entry" in
      "d "*) ;;
      "l "*) if [ "$drop" -eq 0 ]; then ln -s symbolic-link-on-the-server "$new/$p"; fi ;;
      "- "*) : > "$new/$p" ;;
      *) mkfifo "$new/$p" ;;
    esac
  fi
  for c in "${contents[@]}"; do
    case "$p" in
      "$c"/plugins/* | "$c"/mu-plugins/* | "$c"/themes/*) compare "${entry%% *}" "$p" "${p#"$c"/}" ;;
    esac
  done
done < "$work/entries"

# Check the staged copy before replacing yesterday's. Only the content
# path paired with this core counts. Keep stand-ins (including broken
# links): they let the scanner report exactly what it skipped.
if [ -z "$content_dir" ]; then
  expected="${contents[0]}"
  if [ -z "$core_dir" ] && ! grep -Fxq -- '- wp-includes/version.php' "$work/entries"; then
    expected=web/app
  fi
  if [ ! -L "$new/$expected" ] && [ ! -e "$new/$expected" ]; then
    capitals
    die "no $expected in the copy; pass --content-dir=PATH for the directory that holds plugins and themes, relative to SOURCE. In hosting.txt put it between rsync and FROM. $dest was not changed"
  fi
fi

if [ -d "$dest" ]; then chmod -R u+rwX "$dest"; fi
rm -rf "$dest"
mv "$new" "$dest"
echo "snapshot-rsync.sh: snapshot in $dest" >&2
capitals
if [ -n "$secrets" ]; then
  echo "snapshot-rsync.sh: note: not copied, because such files hold passwords; a plugin with this file name would be missing here:" >&2
  printf '%s' "$secrets" >&2
fi

# Symlinks near the top (wp-content, web/app, plugins, themes) hide the
# whole tree behind them: the scanner refuses to follow them.
top_links=$(cd "$dest" && find . -mindepth 1 -maxdepth 2 -type l | sort)
if [ -n "$top_links" ]; then
  {
    echo "snapshot-rsync.sh: warning: the snapshot has symbolic links near the top;"
    echo "  fleetrune does not follow them, so what is behind them is not scanned:"
    printf '%s\n' "$top_links" | sed 's|^\./|    |'
    echo "  Copy the target directory instead (or use --content-dir), then rescan."
  } >&2
fi

# Sites in folders next to wp-content. The names are what follows the four
# columns of the list. Not being able to look is no reason to fail.
others=$("$rsync_bin" --list-only -r --include='/*/' --include='/*/wp-includes/' \
  --include='/*/wp-includes/version.php' --exclude='*' "$src" 2> /dev/null |
  sed -nE 's/^[-l]([^ ]+ +){4}([^/]+)\/wp-includes\/version\.php( -> .*)?$/\2/p' |
  grep -vxF -- "${core_dir%/}" || true)
if [ -n "$others" ]; then
  echo "snapshot-rsync.sh: note: these folders hold WordPress sites of their own, which are not in this copy:" >&2
  printf '%s\n' "$others" | sed 's/^/    /' >&2
fi
