---
title: "fleetrune scan-all"
description: "Scan a list of sites and save one inventory each. The sites file, file names, and the rules for the output directory."
weight: 20
---

# fleetrune scan-all

Scans each site directory in turn, exactly like `fleetrune scan`, saves each
inventory as `DIR/LABEL.json` and prints a fleet summary. A walk-through is in
[scan many sites](../../guides/scan-many-sites.md).

<!-- BEGIN GENERATED: help scan-all -->

```text {class=flow}
Usage: fleetrune scan-all --out=DIR [flags] SITE_DIR...
       fleetrune scan-all --out=DIR --sites-file=FILE [flags]
       fleetrune scan-all --out=DIR --dry-run [--verbose] SITE_DIR...
       fleetrune scan-all --out=DIR --missing --sites-file=FILE

On Windows scan-all exits 4, also with --dry-run or --missing. It cannot
check the owner and permissions of --out. Use scan for one site at a time.

Scans each site directory in turn, exactly like 'fleetrune scan', and saves
each inventory as DIR/LABEL.json. It never searches for sites: every site is
named on the command line or in --sites-file. One status line per site and a
fleet summary go to stdout; warnings and errors go to stderr, each naming the
site. Each advisory counts once per component and site, even when several
entry files match. The inventory keeps every matching file.
The status line names stale data even on a complete scan.

  --out=DIR                     where the inventories are written. Must be outside
                                every site directory (checked by file identity, so
                                another spelling, case or symlink of a site does not
                                pass). Created with mode 0700 when missing (its parent
                                must exist). Files are written with mode 0600, each
                                to a temporary file first and then renamed, so a
                                half-written inventory never appears. This is the
                                only place scan-all writes.
                                DIR must be yours and not writable by group or
                                others, and no other user may be able to rename it
                                or a directory above it (sticky directories such as
                                /tmp are accepted above DIR); otherwise exit code 2.
                                Use a directory under your home.
  --sites-file=FILE             one site per line: "LABEL<TAB>DIR", "LABEL DIR" or
                                "DIR". Blank lines and lines that start with # are
                                ignored; a # later in a line is part of the label or
                                directory. With a tab the label may contain spaces; a
                                directory with spaces needs a label before it. At
                                most 1 MiB and 5,000 lines. May be repeated, but
                                not with the same file.
                                After "LABEL<TAB>DIR", another tab can give options
                                for that site only, separated by spaces:
                                --client=ID (as for scan), --core-dir=PATH,
                                --content-dir=PATH, --core-checksums=FILE,
                                --advisories=FILE (repeatable),
                                --composer-unversioned=PACKAGE (repeatable),
                                --wp-cli=FILE (only here, one list per site),
                                --plugin-coverage (also available for all sites)
                                and --copy-failed, from a script that copies the
                                sites first: the copy failed, so the site is
                                reported as not scanned without opening DIR.
                                Nothing else is accepted there.
  --releases=FILE               as for scan. Read once for all sites, outside them.
  --max-release-age=AGE         as for scan (default 7d). Both flags are global.
  --core-checksums=FILE|DIR     as for scan. A site can give its own file or directory.
                                Up to 256 files and 32 MiB outside every site.
                                A site with no matching file is partial (1).
  --advisories=FILE             as for scan. Repeat for all sites. A site line adds
                                its files after these. Keep files outside every site.
  --plugin-coverage             as for scan, for every site. Saves coverage in
                                each inventory. Use fleet coverage DIR to read it.
  --max-wp-cli-age=AGE          age limit for all activation lists (default 7d).
                                Compare the file modification time and scan
                                time in whole seconds.
                                A later second counts as after the scan.
                                Copy with cp -p or rsync -t to keep it.
  --exploited=FILE              as for scan; read once, and outside every site
  --accepted=FILE               as for scan; one file for the whole run, and it must
                                be outside every site. An entry is reported as unused
                                only when it matched on no site of the run
  --include-composer            as for scan
  --include-composer=if-present check Composer where there is a composer.lock.
                                A missing file is no gap. Reading the resulting
                                inventory 1.2 needs FleetRune 0.4.0 or later.
  --composer-unversioned=PACKAGE as for scan, for every site. Repeat as needed.
                                Use vendor/package@YYYY-MM-DD (last day in UTC,
                                at most 12 months ahead).
                                Without a date the review never expires. A site
                                line overrides the date for that package.
  --no-composer-dev             as for scan
  --fail-on=low|medium|high|critical|exploited|checksums
                                exit with code 5 when any site has a finding at or
                                above this severity, or one known to be exploited;
                                checksums counts different or missing core files
  --fail-on=incomplete          as for scan, exit 6 for gaps on any site.
                                Combine with a level as in high,incomplete
  --max-advisory-age=AGE        as for scan (default 7d)
  --advisory-age=SOURCE:AGE     as for scan. Includes datasets on site lines.
  --offline                     accepted for compatibility. It has no effect.
                                The scanner is always offline.
  --no-color                    accepted for symmetry with scan; the status lines
                                and the summary are never coloured
  --dry-run                     one line per site with label, client ID, directory,
                                options and what would happen. Opens no site and
                                writes nothing, not even DIR
  --verbose                     with --dry-run, show layout candidates and every
                                path the scan would check
  --missing                     scan nothing, and name the sites on the list that
                                have no result in DIR, one on each line. Also a file
                                that cannot be read or is of another site. It does
                                not say how old a result is. Exit code 1 when a site
                                is named, 0 when every site has a result. The list
                                hosting.txt of check-sites.sh works too, read as
                                that script reads it (a list where every line is
                                LABEL, rsync or sftp, and FROM, with options of the
                                copy before FROM): give sites.txt first when you
                                have both

Labels and file names: the label is the one given in --sites-file, else the
directory's name. When that name is a common one (public_html, httpdocs,
htdocs, html, www, web, public, wordpress, wp, site, current) or another site
of the run has it too, the name of the directory above is put in front, at most
three levels up: bakery-public_html. That can be the name of a client or an
account, and it is stored in the inventory; give a label to avoid it. The order
of the sites never changes such a label. Sites that still cannot be told apart
need labels: the run stops before the first scan (exit code 2).
The file name is the label reduced to letters, digits, '.', '_' and '-'. When
you give two sites the same label, the order of the list decides which file is
which: the later ones get -2, -3, ... and a warning. If an accepted entry names
that label, the run stops.

Each site has its own 30-second deadline. A site that cannot be scanned (a
missing directory, no WordPress) is reported and the others still run. An
invalid advisory dataset stops the run, as it would fail every site. An
invalid accepted file, --releases file, --core-checksums file, --wp-cli list
or --exploited list stops it before the first scan. Keep WP-CLI lists outside
every site. Together they can have up to 32 MiB and 100,000 entries.
When DIR has an inventory from an earlier run of a site that was not scanned or
written now, it is renamed to LABEL.json.old, which the fleet views do not read,
and stderr says so.

Examples:
  mkdir -p -m 700 "$HOME/fleetrune" "$HOME/fleetrune/inventories"
  out="$HOME/fleetrune/inventories/$(date +%F)"
  fleetrune scan-all --out="$out" \
    --advisories="$HOME/fleetrune/data/wordfence.json" \
    /srv/www/acme /srv/www/bakery
  fleetrune scan-all --out="$out" --sites-file=sites.txt --dry-run
  fleetrune scan-all --out="$out" --sites-file=sites.txt
  fleetrune scan-all --out="$out" --sites-file=sites.txt --missing
  fleetrune fleet summary "$out"

Exit codes: 5 for findings or core files that count, else 4 if any site could
not be scanned or written, else 6 for incomplete coverage with
--fail-on=incomplete, else 1 if any scan was partial, else 0. 2 for invalid
usage, an --out that is refused, sites that need labels, or an invalid advisory
dataset, list, accepted file or core checksums file. With --missing: 1 if a site has no
result, 4 if DIR cannot be read.
```

<!-- END GENERATED -->

The sample has fixed dates. Use the long age limit only for this example.

```sh
mkdir -p -m 700 "$HOME/fleetrune-demo"
fleetrune scan-all --out="$HOME/fleetrune-demo/scan-all" --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d testdata/sites/standard testdata/sites/bedrock
```

[Release data](scan.md#release-data) is global. Put `--releases=FILE` and
`--max-release-age=AGE` on the command line. Neither goes in the sites file.
The scanner checks the file outside every site and loads it once before
creating any inventories. Old data gives a warning on stderr for each site.
The summary shows coverage for both directories.

## The sites

- Directories on the command line and `--sites-file` can be combined; the
  arguments come first, then the sites from the file.
- In the sites file blank lines and lines that start with `#` are ignored. A
  `#` after a directory is not a comment: it becomes part of the path. With a tab between label and
  directory the label may contain spaces; otherwise the label is the first
  word and the rest of the line is the directory, so a directory containing
  spaces needs a label in front of it. Relative directories are relative to the
  current directory. The file must be a regular file (FIFOs and devices are
  refused).
- `--sites-file` may be given more than once; the sites come in the order of the
  files. The same file twice, also under another name, is refused (exit code 2).
- With `--missing`, a list of which every line is a label, `rsync` or `sftp`, and where
  from is read as [check-sites.sh](../../guides/scan-many-sites.md#sites-on-many-servers)
  reads its `hosting.txt`: the label is the first word, whatever spaces and tabs follow.
  The [copy options](../../guides/collect.md) `--identity=KEY`, `--port=N` and
  `--ssh-config=FILE` are ignored here. They cannot be given to the scanner as flags
  or options after a directory.
- Per-site options go after the directory and a tab:
  `LABEL<TAB>DIR<TAB>--core-dir=wp --content-dir=content`. Each line needs both tabs; with spaces
  the options become part of the directory, and the error then says that they must follow a tab
  ([example](../../guides/scan-many-sites.md#sites-with-an-unusual-layout)).
  A site takes `--client=ID`, `--core-dir=PATH`, `--content-dir=PATH`, `--core-checksums=FILE`, `--wp-cli=FILE`, `--plugin-coverage` and
  `--copy-failed`, each at most once. Separate them with spaces or tabs.
  Repeat `--advisories=FILE` to add files for that site after the ones
  given on the command line. The [limits](../matching.md#several-wordpress-datasets)
  apply per site. Keep every file outside all sites.
  Set `--advisory-age=local:30d` on the command line for all files with
  source `local`, including those on individual lines.
  Repeat `--composer-unversioned=vendor/package@YYYY-MM-DD` for
  [branches checked by hand](../../guides/check-composer-packages.md#check-a-branch-by-hand).
  On the command line it applies to all sites. A site line overrides
  it for that package, even when the date has passed. The last entry
  wins. Every date must be at most 12 months ahead. The review
  counts through the given UTC day. Without a date
  it never expires and the scanner warns.
  It needs `--include-composer` and a Composer dataset. Keep the review
  reason in a `#` comment on its own line above the site.
  `--client=ID` follows the [scan rules](scan.md#details).
  It groups sites without changing labels or file names.
  See [group sites by client](../../guides/scan-many-sites.md#group-sites-by-client).
  A checksum file or directory on the line replaces the default given to `scan-all`.
  No spaces in option values. Relative file names start at the current directory.
  The scanner checks each distinct checksum input before writing anything, up to 256 files
  and 32 MiB across all inputs per run. In a directory only `checksums-*.json`
  count. A site with no matching file has a partial inventory.
  See [compare core files](../../guides/core-checksums.md).
- `--plugin-coverage` applies to one site on its line or to all sites
  on the command line. Supply a WordPress dataset with `--advisories`.
  Read the results with [`fleet coverage`](fleet.md#coverage).
- [`--wp-cli=FILE`](scan.md#wp-cli-lists) belongs on the site line only.
  Set `--max-wp-cli-age` on the command line for all sites.
  Keep the file outside every site. Distinct paths are checked before
  creating `--out`. Together they can have up to 32 MiB and 100,000 rows.
  A line with `--copy-failed` needs no list. Neither `--dry-run` nor
  `--missing` reads the lists.
- With `--include-composer`, a site without `composer.lock` gets
  `composer: skipped not_found`. This counts for `--fail-on=incomplete`.
  Use `--include-composer=if-present` for a mixed list. An absent lockfile
  then gives `skipped optional_not_found` and no gap. A refused, unreadable
  or malformed file still counts.
  With the Composer dataset, `check-sites.sh` passes this option automatically.
  Sites without `composer.lock` then need at least inventory 1.2.
  A client ID or a known activation state needs
  [1.3](../inventory-schema.md#what-13-adds). Saved coverage, WP-CLI list details and branches checked by hand need
  [1.4](../inventory-schema.md#what-14-adds).

## Labels and file names

A label you give in `--sites-file` is used as it is. For a site without one, the
label is made from the path you gave:

| Sites in the run | Labels |
| --- | --- |
| `/srv/acme` | `acme` |
| `/home/bakery/public_html` | `bakery-public_html` |
| `/home/bakery/public_html/wordpress` | `bakery-public_html-wordpress` |
| `/home/acme/shop`, `/home/bakery/shop` | `acme-shop`, `bakery-shop` |

- The label is the directory's name. When that says too little, the name of the
  directory above goes in front of it: when it is `public_html`, `httpdocs`,
  `htdocs`, `html`, `www`, `web`, `public`, `wordpress`, `wp`, `site` or `current`
  (in any letter case), or when another site of the run would have the same label.
  If the name above is one of these too, the next one is added, at most three
  levels up.
- The order of the sites never changes a label. Adding a second `shop` to the list
  does change the first one from `shop` to `acme-shop`, and a site that takes the
  place of another can get its old label: with `/home/bakery/shop` alone in the list,
  the label is `shop` again. Labels of your own never change, so use them for every
  list that lives longer than one scan. A warning says so when an entry of the
  accepted file was used because it names a label made this way.
- A relative path gives the same label as the absolute one. A symbolic link is
  named as you wrote it, not after its target.
- Sites that still have the same label stop the run with exit code 2 before
  anything is scanned. The same goes for a directory given twice. Give them labels.
- **The name above can be a client or an account** (`bakery` in
  `/home/bakery`). It ends up in the file name, the inventory and the messages. Give
  the site a label if you do not want that.

The file name is the label reduced to `[A-Za-z0-9._-]`: other characters become
`-`, at most 100 characters, and an empty name becomes `site`. An existing file of
the same name in `--out` is replaced. When the site could not be scanned or written, the
existing file is [renamed](#output-and-failures) instead.

If you give two sites the same label, or labels with the same file name (compared
without case), the first one in the list gets the name and the next ones get `-2`,
`-3`. A warning says so: swap the two lines, and the files change places. If an
entry of the [accepted file](../accepted-file.md) names a label that two sites
have, the run stops with exit code 2 before the first scan, because the entry could
apply to the wrong site.

## The output directory

This is the only place `scan-all` writes, so it is checked before
anything is scanned (exit code 2 if it is refused):

- **Yours alone.** An existing directory that belongs to another user, or that
  group or others can write to, is refused; so is a place where another user
  could rename the directory or one above it. Directories with the sticky bit,
  such as `/tmp`, are accepted above it, but not a directory someone else
  created there.
- **Outside every site.** The check compares device and inode, so
  `../site/./inventories`, a different letter case on a case-insensitive disk
  or a symlink to the site are all refused.
- **Created if missing**, with mode 0700; its parent must exist. Each inventory
  is written with mode 0600 to a temporary file in the same directory and
  renamed into place, so a reader never sees half a file.
- **Nothing else is written, anywhere.** Writing is confined to one package
  (`internal/outdir`), and a link-graph test fails the build if any other code
  in the scanner can create, rename or remove a file.

<!-- docs-check: exit 2 -->
```console
$ fleetrune scan-all --out=testdata/sites/standard/inventories testdata/sites/standard
fleetrune: error: --out is inside a site directory that would be scanned
  scan-all never writes into a site. Pick a directory outside every site, e.g. --out="$HOME/fleetrune/inventories/$(date +%F)"
```

## Check the list first

Check the list and the file names first with `--dry-run`:

```console
$ fleetrune scan-all --dry-run --out="$HOME/fleetrune-demo/new" testdata/sites/standard testdata/sites/bedrock
Dry run for: fleetrune scan-all (2 sites)
Output directory: new (would be created with mode 0700)
Label   Client ID  Directory   Options Action
standard    -   testdata/sites/standard -   scan and write standard.json
bedrock -   testdata/sites/bedrock  -   scan and write bedrock.json
```

The columns are separated by tabs. A dash means no client ID or no
site options. Absolute paths show only the last name. A failed copy
says “not scanned”. Add `--verbose` to see the layouts and paths for
each site. Only a scan can tell which layout the site uses.

## Output and failures

Output: one status line per site on stdout as soon as it is done
(`LABEL: STATUS, WordPress X, N plugins, N themes, N possible known
vulnerabilities -> FILE`), then `Wrote N inventories ...` and the fleet
summary (`fleetrune fleet summary` of the sites just scanned). Warnings and
errors go to stderr, each prefixed with the site's label.

Both counts use one finding per advisory, component and site. The inventory
keeps one record per matching file. Informational notices and accepted
findings stay out of the open vulnerability count.

Each site has its own 30-second deadline. A site that cannot be scanned is
reported and the run continues; an invalid advisory dataset stops the run
(exit 2), because it would fail every site. An accepted file or an `--exploited` list that
cannot be used stops it before `--out` is touched: what is there stays as it is.

In a reused `--out`, the inventory of an earlier run must not pass as the result of this
one. When a site could not be scanned or written, or the run stopped before its turn, its
earlier `LABEL.json` is renamed to `LABEL.json.old` (in place of an older one), and a
warning names the files. The fleet views do not read `.old` files. Where one of
these names is a symbolic link or a folder, nothing is renamed, and a warning tells you to
delete it. A run that is killed cannot rename anything, so use a new directory for each day.

With `--accepted`, the status line also counts the accepted findings, and one
warning at the end names the entries that matched on no site of the run.

`--fail-on=incomplete` checks [coverage](../exit-codes.md#incomplete-coverage)
site by site, including the Composer and core checks requested for that site.
It still writes each usable inventory. The summary counts only the sites written.

The exit code is the most serious outcome over all sites
([exit codes](../exit-codes.md#fleetrune-scan-all)).
