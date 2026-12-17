#!/usr/bin/env bash
# snapshot-rsync.sh: copy only the files `fleetrune scan` reads from a
# WordPress site into a local snapshot directory, then scan the snapshot.
#
# Usage:
#   snapshot-rsync.sh [--composer] [--core-dir=PATH --content-dir=PATH] SOURCE DEST
#
#   SOURCE  rsync source of the site root, with a trailing slash, e.g.
#           deploy@web1.example.com:/var/www/example.com/
#           (a local directory works too, which is how this script is tested)
#   DEST    local snapshot directory, e.g. "$HOME/fleetrune/snapshots/example.com"
#           Must not be inside the site. Files in DEST that are not part of
#           the snapshot are deleted on every run.
#
#   --composer          also copy composer.lock (for fleetrune scan --include-composer)
#   --core-dir=PATH     copy core from PATH instead of the two detected candidates
#   --content-dir=PATH  copy content from PATH instead of wp-content and web/app
#                       (same meaning as the fleetrune scan flags; relative to the site root)
#
# The rules mirror `fleetrune scan DIR --dry-run`: wp-includes/version.php,
# plugins/*.php, plugins/*/*.php, mu-plugins/*.php, mu-plugins/*/*.php,
# themes/*/style.css and themes/*/*/style.css, for both the standard (., wp-content) and the Bedrock
# (web/wp, web/app) layout. Everything else is excluded, and secrets and
# customer data are excluded by name first, at any depth, in case a later
# rule would match them.
#
# Symbolic links are copied as links (rsync -a), never followed. The scanner
# refuses them and reports symlink_skipped, exactly as it would on the live
# site. Use --no-links to drop them instead; the scan of the
# snapshot then cannot tell you they existed. Set RSYNC_LINKS=drop for that.
# After copying, the script lists the symlinks in the top two levels of the
# snapshot (find -maxdepth 2 -type l) on stderr: a symlinked wp-content or
# web/app means the snapshot holds a link instead of the plugins and themes,
# and the scan will find little. Copy the link's target directory instead,
# or point --content-dir at it.
#
# Other WordPress sites in folders directly under SOURCE are not copied. The
# script looks for them with a second rsync, which only lists, and names them.
#
# Environment:
#   RSYNC_RSH     remote shell for rsync, e.g. RSYNC_RSH='ssh -i ~/.ssh/fleetrune_ro'
#                 (read by rsync itself)
#   RSYNC_LINKS   set to "drop" to pass --no-links (see above)
set -euo pipefail

help() { awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; }

composer=0
core_dir=""
content_dir=""
while [ $# -gt 0 ]; do
  case "$1" in
    -h | --help) help; exit 0 ;;
    --composer) composer=1 ;;
    --core-dir=*) core_dir="${1#--core-dir=}" ;;
    --content-dir=*) content_dir="${1#--content-dir=}" ;;
    --) shift; break ;;
    -*) echo "snapshot-rsync.sh: unknown option $1" >&2; exit 2 ;;
    *) break ;;
  esac
  shift
done
if [ $# -ne 2 ]; then
  sed -n '2,20p' "$0" >&2
  exit 2
fi
src="$1"
dest="$2"

for p in "$core_dir" "$content_dir"; do
  case "$p" in
    /* | *..*) echo "snapshot-rsync.sh: --core-dir and --content-dir must be relative, without '..'" >&2; exit 2 ;;
  esac
done

rules=(
  # Never copied, at any depth. These come first: rsync uses the first match.
  --exclude=wp-config.php
  --exclude=.env
  --exclude='.env.*'
  --exclude=auth.json
  --exclude=.git/
  --exclude=uploads/
  --exclude='*.log'
  --exclude='*.sql'
  --exclude='*.sql.gz'
)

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
    # The directory, and the same name as a symlink (copied as a link so
    # the warning below can name it).
    rules+=("--include=$path/" "--include=$path")
  done
}

add_core() {
  local c="${1%/}"
  if [ -z "$c" ] || [ "$c" = "." ]; then
    rules+=(--include=/wp-includes/ --include=/wp-includes/version.php)
  else
    add_parents "$c"
    rules+=("--include=/$c/wp-includes/" "--include=/$c/wp-includes/version.php")
  fi
}

add_content() {
  local c="${1%/}" d ext
  add_parents "$c"
  # Archives, backups and data files left next to the plugins never leave the
  # site. Folders are matched first, so a folder with such a name still counts.
  for d in plugins mu-plugins themes; do
    rules+=("--include=/$c/$d/*/")
    for ext in zip gz tgz tar bz2 xz zst 7z rar bak old orig json xml csv txt md html; do
      rules+=("--exclude=/$c/$d/*.$ext")
    done
  done
  rules+=(
    "--include=/$c/plugins/"
    "--include=/$c/plugins/*"          # every entry: single-file plugins, plugin folders, symlinks
    "--include=/$c/plugins/*/*.php"    # entry candidates inside each plugin folder
    "--include=/$c/mu-plugins/"
    "--include=/$c/mu-plugins/*"       # every entry: must-use files, subfolders, symlinks
    "--include=/$c/mu-plugins/*/*.php" # Bedrock-style loaders in subfolders
    "--include=/$c/themes/"
    "--include=/$c/themes/*"           # every theme folder (and symlinks the scan reports)
    "--include=/$c/themes/*/style.css"
    "--include=/$c/themes/*/*/"        # folders one level down, for grouped themes
    "--include=/$c/themes/*/*/style.css"
  )
}

if [ -n "$core_dir" ]; then
  add_core "$core_dir"
  if [ -n "$content_dir" ]; then
    add_content "$content_dir"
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
if [ "$composer" -eq 1 ]; then
  rules+=(--include=/composer.lock)
fi
rules+=(--exclude='*')

links=()
if [ "${RSYNC_LINKS:-}" = "drop" ]; then
  links=(--no-links)
fi

mkdir -p "$dest"
rsync -a ${links[@]+"${links[@]}"} --delete --delete-excluded "${rules[@]}" "$src" "$dest/"

# rsync cannot tell a symlink from a stray file by name, so "every entry"
# above also matches files such as plugins/notes. The scanner reads only .php
# files there (style.css in themes): remove the rest from the snapshot.
# Symlinks stay, because the scan reports them.
(cd "$dest" && find . -type f ! -name '*.php' ! -name style.css ! -path ./composer.lock -exec rm -f -- {} +)
echo "snapshot-rsync.sh: snapshot in $dest" >&2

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
others=$(rsync --list-only -r --include='/*/' --include='/*/wp-includes/' \
  --include='/*/wp-includes/version.php' --exclude='*' "$src" 2> /dev/null |
  sed -nE 's/^[-l]([^ ]+ +){4}([^/]+)\/wp-includes\/version\.php( -> .*)?$/\2/p' |
  grep -vxF -- "${core_dir%/}" || true)
if [ -n "$others" ]; then
  echo "snapshot-rsync.sh: note: these folders hold WordPress sites of their own, which are not in this copy:" >&2
  printf '%s\n' "$others" | sed 's/^/    /' >&2
fi
