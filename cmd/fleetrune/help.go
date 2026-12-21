package main

import (
	"cmp"
	"fmt"
	"sort"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report"
	tf "github.com/fleetrune/fleetrune/internal/report/textfmt"
	"github.com/fleetrune/fleetrune/internal/scanner"
)

const overview = `FleetRune lists a WordPress site's core, plugins and themes, and possible known
vulnerabilities from a local advisory dataset. It reads files without running
them, never writes to the site and never uses the network.

Most used:
  fleetrune scan DIR                              what is installed in one site
  fleetrune scan DIR --advisories=FILE            ... and which of it has known vulnerabilities
  fleetrune scan DIR --label=NAME --format=json > NAME.json     save an inventory
  fleetrune scan-all --out=DIR SITE...            save an inventory of each site in DIR
  fleetrune fleet summary INVENTORY-DIR           every saved site at a glance
  fleetrune fleet find SLUG INVENTORY-DIR         which sites run a plugin, and which version

Quick start: the second line waits for the key. Paste it and press Enter.
  mkdir -p -m 700 "$HOME/fleetrune" "$HOME/fleetrune/data" && cd "$HOME/fleetrune/data"
  read -rs WORDFENCE_API_KEY && export WORDFENCE_API_KEY
  fleetrune-advisories fetch --source=all --out-dir=.; unset WORDFENCE_API_KEY
  fleetrune scan /var/www/example.com --include-composer --advisories=wordfence.json \
    --advisories=osv-packagist.json --exploited=cisa-kev.json
  fleetrune help advisories       how to get the free key, and what findings mean

Commands: scan, scan-all, rematch, accept, report, fleet, validate, schema, version, help
Help:     fleetrune help scan | scan-all | rematch | accept | report | fleet | validate | schema
Topics:   fleetrune help advisories | exploited | accepted | brief | exit-codes | security | snapshots | ci
`

var helpScan = `Usage: fleetrune scan DIR [flags]
       fleetrune scan --component DIR [--slug=NAME] [flags]
       fleetrune scan --explain | --list-checks | --list-data-fields

Lists WordPress core, plugins, must-use plugins and themes found in DIR (and
Composer packages if asked or in component mode), and matches them against a local advisory
dataset if one is given. DIR is the site directory itself: FleetRune never
searches for installations and never reads outside DIR except the datasets,
the list of exploited vulnerabilities, the accepted file, the WP-CLI list
and core checksums.

On Windows build from source and scan one site at a time on local NTFS.
Give DIR and input files without .. or reparse points (including junctions).
The scanner expands 8.3 names in those paths. Use long names below DIR, also
in --core-dir and --content-dir. Windows has no scan-all.

Text and Markdown show gaps in coverage and a work list before the details.
Count each advisory once per component. JSON keeps a finding per entry file.
The work list ranks unconfirmed advisories by severity. Check these by hand.
They count separately. Format 1.2 includes affected versions and fixes.
Stale data appears in the status line and on stderr, also in text mode.
Check the plugin's origin first when its own Update URI makes a match doubtful.

Output:
  --format=text|json|markdown   text for people (default), json for files and CI
                                (one document on stdout, nothing else), markdown
                                for tickets and maintenance reports. --format=md
                                is short for --format=markdown.
  --plugin-coverage             with --advisories, list plugin and theme slugs
                                without WordPress advisory records. Add --releases
                                to flag slugs missing from the public directory.
                                Text and Markdown show up to 10 per list. JSON
                                keeps every slug in 1.4. No effect on --fail-on.
  --all-findings                text: detail every finding. By default at most 3
                                per component, the worst first, and a line that
                                counts the rest by severity. json and markdown
                                always hold them all.
  --label=TEXT                  site name stored in the inventory (fleet views use it)
  --client=ID                   store the client ID for this site (format 1.3).
                                Use 1 to 100 letters A-Z or a-z, digits, dots,
                                underscores or hyphens. No leading dot or hyphen.
                                Case matters. The site label stays separate.
  --no-color                    no ANSI colour (also: NO_COLOR=1, TERM=dumb, or
                                output that is not a terminal)

Available releases:
  --releases=FILE               compare core and public plugins and themes offline.
                                Use releases.json from fleetrune-advisories fetch
                                --source=releases --out-dir=DIR. Keep it outside
                                every site. No API key or site data is sent.
                                Each directory needs 99% coverage. The report
                                shows the percentages. A missing slug gives
                                not_listed. The fetch may have missed it.
                                See the newest core release overall and on the
                                installed branch. Verify the origin of entries
                                marked "identity uncertain". With several
                                entries, one file named after the folder
                                (ignoring case) takes precedence. Without
                                a unique match, check each "main file unknown"
                                row before updating.
                                Updates do not count for --fail-on.
  --max-release-age=AGE         warn on old data (default 7d). The report shows
                                its age and still uses it. Dates before 2003-01-01
                                or more than 24h ahead stop the scan.

Plugin and theme activation:
  --wp-cli=FILE                 read a saved list outside every site. No final link.
                                Use wp plugin list --format=json or wp theme list
                                --format=json, or one object with plugins and themes
                                arrays. A plain list of active plugin names also works.
                                Match exact slugs. For hello.php use hello.
                                Unlisted entries stay unknown. Truncated JSON
                                errors give the line and byte column at the end.
                                A warning counts names missing from the inventory
                                and lists up to five. Must-use plugins count as
                                active. The scanner never runs WP-CLI.
                                Up to 2 MiB and 5,000 entries. Format 1.4 saves
                                the file name, modification time, unmatched count
                                and warning code. Severity and --fail-on stay the same.
  --max-wp-cli-age=AGE          mark older lists stale at scan time (default 7d).
                                Use a positive duration such as 36h or 14d.
                                Compare the file modification time and scan
                                time in whole seconds.
                                A later second counts as after the scan.
                                Copy with cp -p or rsync -t to keep it.

Core files:
  --core-checksums=FILE|DIR     compare listed core files with local MD5 checksums.
                                Keep them outside every site. Links are resolved
                                as for --advisories. Save a flat response as
                                checksums-VERSION.json or checksums-VERSION-LOCALE.json.
                                A directory uses only checksums-*.json. Each file
                                must list a core path. Skip wp-content/ and vendor/.
                                Select by release and package locale (en_US if
                                absent). No match makes the scan partial (1).
                                If version.php differs, compare the rest and
                                mark the scan partial. Check the release and locale.
                                Text and Markdown show up to 20 paths per kind.
                                JSON keeps the full lists. No download.
  --fail-on=checksums           exit 5 for a different or missing listed core file,
                                including version.php. Needs --core-checksums.
                                Combine with a severity or exploited, for example
                                --fail-on=high,exploited,checksums.

Vulnerability check:
  --advisories=FILE             dataset written by fleetrune-advisories; must be
                                outside DIR. On Unix it may be a link, such as
                                advisories.json -> advisories-2026-12-15.json; the
                                file it leads to is checked. Without this flag no
                                vulnerability check runs. Repeat for up to eight
                                WordPress datasets with distinct sources and one
                                Composer dataset (--include-composer or --component).
                                Each file has its own age. Several WordPress
                                datasets need inventory 1.4.
  --exploited=FILE              list of vulnerabilities known to be exploited, also
                                written by fleetrune-advisories (needs --advisories;
                                must be outside DIR). Findings on it are marked and
                                come first. See 'fleetrune help exploited'
  --fail-on=low|medium|high|critical|exploited
                                exit with code 5 when a finding is at or above this
                                severity (needs --advisories; informational notices,
                                which have no severity rating, never count), or with
                                'exploited' when one is known to be exploited,
                                whatever its severity (needs --exploited). Both:
                                --fail-on=high,exploited. Development packages count
                                like the others. With Wordfence data 'medium' and
                                'low' are hit on every site: see 'fleetrune help ci'
  --fail-on=incomplete          exit 6 for a partial scan, a skipped vulnerability
                                check, stale data (also the exploited list), an
                                unknown version, a requested check that did not
                                run, packages listed without Composer advisories or
                                a plugin or theme found only in composer.lock.
                                A guessed component slug counts too.
                                A missing must-use version header alone does not count.
                                Works alone or with other values, for example
                                --fail-on=high,incomplete. Exit 5 wins over 6.
  --accepted=FILE               findings you have reviewed and accepted, each with a
                                reason and an expiry date (needs --advisories). They
                                stay in every report, marked, but do not count for
                                --fail-on, unless they are known to be exploited and
                                the entry does not allow for that. Must be outside DIR; an invalid file is an
                                error. See 'fleetrune help accepted'
  --max-advisory-age=AGE        warn and mark the dataset stale when it was fetched,
                                or the feed was last updated, longer than this before
                                the scan (default 7d; e.g. 36h, 14d). A dataset dated
                                more than 24 hours after the scan counts as stale too.
                                This applies to each dataset and the --exploited list.
                                A scan in 1.2 or later refuses WordPress or Composer data fetched
                                more than 24 hours after the scan
  --advisory-age=SOURCE:AGE     set the limit for one dataset source, for example
                                local:30d. Repeat once per source. Other datasets
                                and --exploited keep --max-advisory-age.

What to read:
  --component                   scan one theme or plugin repository without core.
                                Look for Theme Name in style.css or Plugin Name in
                                one top-level PHP file. Read composer.lock if present.
                                No layout, checksum, release or WP-CLI options.
                                Writes inventory 1.4.
  --slug=NAME                   with --component, set the installed slug.
                                Otherwise use Text Domain in the header. If it
                                differs from the folder name, print both. Without
                                a usable value, warn and guess from the folder
                                name. A guess makes the scan partial (exit 1).
                                With --fail-on=incomplete it gives 6. A finding
                                that counts still gives 5.
  --composer-unversioned=PACKAGE record a dev branch checked by hand for this scan.
                                Give vendor/package@YYYY-MM-DD. The last day
                                counts in UTC, at most 12 months ahead.
                                After it the branch needs checking again.
                                Without a date the review never expires and
                                the scan warns. Repeat for other packages.
                                Needs a Composer dataset and a lockfile scan.
                                Keeps the work item and any findings (format 1.4).
                                Keep the reason in a comment above the site line.
  --include-composer            also read DIR/composer.lock (up to ` + mibText(policy.MaxComposerLockBytes) + `).
                                Off by default for sites. Package names can reveal
                                private code. To check them
                                for vulnerabilities, add a Composer dataset: see
                                'fleetrune help advisories'
  --include-composer=if-present as above, but a missing composer.lock is no gap.
                                An unreadable or invalid file still counts.
  --no-composer-dev             with --include-composer: leave out the development
                                packages (packages-dev), for a site deployed with
                                composer install --no-dev. The inventory says so
                                (composer_development_left_out, format 1.2)
  --core-dir=PATH               directory holding wp-includes/, relative to DIR
  --content-dir=PATH            directory holding plugins/ and themes/, relative to DIR
                                (default: wp-content next to core; web/app for Bedrock)
                                With no layout, see --dry-run for the paths
                                checked for suggestions. For an unreadable folder
                                check permissions or run as the site's user.
                                Values starting with '-' are refused (a forgotten PATH).
  --offline                     accepted for scripts that want to say so; FleetRune
                                is always offline

Explain instead of scanning (no site needed, nothing is opened):
  --dry-run                     show exactly which paths a scan of DIR would read
  --explain                     what is read, never read, output, and not knowable
  --list-checks                 the checks, their limits, statuses and reason codes
  --list-data-fields            every field of the JSON output and what it means

Examples:
  fleetrune scan ./example.com
  fleetrune scan ./example.com --advisories=$HOME/fleetrune/data/wordfence.json --fail-on=high
  fleetrune scan ./bedrock-site --include-composer --format=markdown > report.md
  fleetrune scan ./bedrock-site --include-composer \
    --advisories=$HOME/fleetrune/data/wordfence.json \
    --advisories=$HOME/fleetrune/data/osv-packagist.json \
    --exploited=$HOME/fleetrune/data/cisa-kev.json
  fleetrune scan --component . --slug=sample-theme --advisories=../wordfence.json
  fleetrune scan ./project --core-dir=public/wp --content-dir=public/content

Write output files outside DIR: scan itself writes nothing, but a shell
redirect into the site tree would. On Linux and macOS, use scan-all to
save many inventories.

Exit codes: 0 complete, 1 partial, 2 usage error or unusable input file,
3 no or ambiguous WordPress layout, 4
cannot scan, 5 finding or checksum threshold hit, 6 incomplete coverage with --fail-on=incomplete. See 'fleetrune help exit-codes'.
`

const helpScanAll = `Usage: fleetrune scan-all --out=DIR [flags] SITE_DIR...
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
`

const helpFleet = `Usage: fleetrune fleet COMMAND FILES-OR-DIRS... [flags]

Works on saved inventories (fleetrune scan --format=json), never on sites.
A directory argument stands for the *.json files directly in it: sorted,
regular files only (symlinks are not followed), hidden files skipped, no
subdirectories. Files that fail to load are listed on stderr and skipped, and so
are directories without such a file (exit code 1); if nothing loads, the exit
code is 4. With --sites, an empty directory can show missing sites.

For find, components, findings and updates, add --active or --inactive
to show only plugins and themes in that state. Both leave out unknowns,
core and Composer packages. Collect states with scan --wp-cli=FILE.
The filter never narrows --fail-on. Leave it out for client reports.
A saved activation list gives its date, age at the scan and unmatched count.
The scan marks lists older than --max-wp-cli-age (default 7d) as stale.

Commands:
  summary    FILES...                 one row per site: WordPress, counts, findings, status
  find       SLUG-OR-GLOB FILES...    which sites have a component, at which version
               --type=plugin|theme|composer|core|any   (default: plugin, or
                                      composer when the query has a '/')
               --version='<8.2.1'     only versions matching (<, <=, >, >=, =, !=);
                                      a bare version such as 8.2 means =8.2,
                                      which also finds 8.2.0.
                                      Give it once; for a range, join comparisons
                                      with commas: --version='>=4.0,<5.3.2'
  updates    FILES...                 only components behind. Latest releases,
                                      sites behind and coverage. Uses only results
                                      saved by scan with --releases. Core rows
                                      show the newest release on the installed
                                      branch when listed. Counts separate sites
                                      behind on that branch from those current
                                      there with a newer major available.
               --all                  include current and unchecked entries
               --since=DIR            compare with saved inventories by site name.
                                      Text or Markdown only. Exit 5 for new
                                      updates from fresh release data. Stale at
                                      scan time: listed separately, exit 3 unless
                                      a fresh update is new. An empty DIR starts
                                      the first run.
                                      Later, * marks each site with a new update.
  coverage   FILES...                 sites and coverage counts per plugin or
                                      theme. Scan with --plugin-coverage.
               --by=site              list names with no advisory record by site.
                                      CSV and JSON always use these rows.
  components FILES...                 every component and the versions in use.
                                      Counts sites with a matching component.
               --client=ID            select by exact client ID
               --drift                only components with more than one release
  findings   FILES...                 every possible known vulnerability: those
                                      known to be exploited first, then the worst
               --by=site              group work by site, exploited first, then
                                      highest severity and site name
               --work-list            counts, jobs, warnings and sources
                                      (text or Markdown, also with --by=site)
               --advisory=ID          show only this advisory ID or CVE number,
                                      including other reports of the same issue
               --min-severity=low|medium|high|critical|exploited
                                      (or informational: also list informational
                                      notices). What is known to be exploited is
                                      always listed; exploited lists only that
               --fail-on=low|medium|high|critical|exploited|checksums
                                      exit code 5 when hit; high,exploited means
                                      either. Counts every open finding, also
                                      those hidden by either filter (informational notices count only for
                                      exploited). Exit code 1 when a site was
                                      not, or only partly, checked: no advisory
                                      result, a partial scan, Composer packages
                                      listed but not checked, or, for exploited,
                                      a scan without --exploited. stderr names
                                      the sites
               --fail-on=incomplete   as for scan, exit 6 for gaps at scan time
                                      on any loaded site. Can be combined with
                                      the other values. Exit 5 wins over 6
  diff       OLD NEW                  what changed between two scans: of one site
                                      (two files), or of all sites (two
                                      directories, compared by site label)
               --new-only             only what needs attention: new findings,
                                      findings now known to be exploited or with a
                                      higher severity, acceptances that no longer
                                      count, and what is checked less than in
                                      OLD. Prints one line when there is nothing
                                      of the kind
               --min-severity=LEVEL   as for findings
               --fail-on=low|medium|high|critical|exploited|checksums
                                      exit code 5 when something of this kind is
                                      new. diff does not accept incomplete.
                                      Counts also what the flags above leave out.
                                      Exit code 1 when less was checked than in
                                      OLD: a site was not scanned now or could
                                      not be compared, a scan is partial for
                                      another reason, a finding could not be
                                      checked again, or composer.lock names
                                      another plugin or theme that was not
                                      found. What OLD could not check
                                      either is only named: for a gate that
                                      wants every site checked, use findings
  brief      FILES...                 the findings without names of sites, as JSON
                                      or Markdown, for an AI assistant or another
                                      tool
  check-answer BRIEF ANSWER           is the answer of an AI assistant to a brief
                                      complete, with nothing invented? For both,
                                      see 'fleetrune help brief'

Common flags: --format=text|markdown|csv|json  --no-color

--format=md is short for --format=markdown.

For summary, coverage, findings, updates, components, find and diff:
  --sites=FILE             use the scan-all list to name sites not scanned.
                           Match by label and client ID in the current results
                           (NEW for diff). Exit 1 for missing sites. For a
                           nightly run use scan-list.txt.

If --client matches nothing, check the list with scan-all --missing.
The error lists up to ten known client IDs.

For summary, coverage, findings and updates:
  --client=ID              select sites by the exact client ID in the inventory.
                           This also selects which sites --fail-on checks.
  --by=client              one section and totals per client. Sites without a
                           client ID come last. JSON has by_client, CSV starts with
                           the client ID and the counts for that group.
                           Text and Markdown give the full source notices
                           once at the end, after all clients.

For a client (updates and diff only):
  --audience=client        write Markdown without command hints. With updates,
                           list releases by site. Add --all to include every
                           entry. Leave out --since. With diff OLD NEW, make
                           one monthly report of fixes, open findings, accepted
                           findings and updates. Start with counts and a data
                           date. Count items to check by hand separately.
                           Give two files or two directories. Leave out --by.
                           Leave out --new-only, --min-severity
                           and --fail-on. Only the required attribution
                           names the data sources.
  --client=ID              select by client ID. With diff, select both months.
  --out-dir=DIR            one Markdown file per client ID on Linux and macOS.
                           Give a new or empty directory outside all sites.
                           Leave out --client and --client-name. Sites without
                           a client ID are skipped with a warning.
                           Prints each file name on stdout after writing it.
  --client-names=FILE      with --out-dir, one client ID, a tab and a display name
                           per line. Up to 1 MiB and 5,000 lines. An ID missing
                           from the file stays in the heading.
                           A bad line stops the command before writing (exit 2).
  --client-name=TEXT       display name in the heading, up to 100 printable characters
  --agency-name=TEXT       who prepared it, same limit. Neither selects sites.
                           A file that fails to load stops the report (exit 4).

In text and Markdown, summary shows coverage when any site has a gap.
Scans complete counts the sites with STATUS complete. They can still have gaps.
summary includes rematched and matched_at in JSON and CSV. Both CSV cells
are empty for scans. The collection date stays in collected_at.
The summary CSV always has the core file and update columns. Without
those checks the cells are empty. In updates JSON, branch_latest,
branch_status and note are null when they do not apply.
Without --releases, updates says "no data" and exits 0 for valid inputs.
Each advisory counts once per component and site, even for a plugin with
several main files. The work list starts with exploited findings, then goes
by worst severity, action and name. Filters leave out jobs but keep the
update needed for all open findings. With --by=site, text and Markdown
refer to shared advisory details and list sites without matches.
Text and Markdown rank unconfirmed advisories in the work list too.
Check them by hand. They never count as findings or trigger --fail-on.
With updates --since, the headline counts updates from stale data apart.

summary counts sites with different or missing core files. diff shows new
differences. Only a different or missing file can be marked resolved.
--new-only omits resolved files.
Add checksums to --fail-on for these differences, alone or with a level,
as in high,checksums. Only new differences count in diff. --min-severity
filters vulnerability findings only. A new gap in a requested core check
gives 1 with --fail-on=checksums. A file that still differs does not
count again, even if it changed again. No file checksums are saved.

Findings accepted at scan time (scan --accepted) are counted and listed apart
from the open ones and never count for --fail-on. An acceptance that has
expired since the scan no longer counts here. diff reports findings that were
accepted, acceptances that expired or were withdrawn, and findings that are
now known to be exploited, between the scans.

diff on two directories: a site only in OLD is "not scanned now". A site only in
NEW has nothing to compare with, so all its findings count as new. The flags
--new-only and --min-severity on two files show the same view for one site.

diff says when both reports use the same collection and names the sites that
used different advisory data. A finding that disappears on rematch is "no
longer in the advisory data". The same applies when a new scan checks the
same version with different data and loses the finding. On a new scan this
gives 1 with --fail-on for findings, also with --new-only. A changed version
or a removal can still resolve a finding. If the component could not be
checked, diff says so. A component is "removed" or "added" only when the
list of the other scan is complete, and else "not seen now" or "not known
before".

"Update to" is the version that clears all findings of a component that have a
fix and brings no other known vulnerability. Findings that nobody has a fix for
remain ("unfixed"). An inventory of schema 1.2 or later can name a later version than the
highest fix ("6.7.2, not 6.7.1"), or say that every fix in the data has a known
vulnerability ("later than 6.7.1"). It says "at least" when that version may
bring another one, when the sites need different versions, or when an inventory
does not say: one of schema 1.0 or 1.1, or made by 0.2.0. Then the report of the
scan itself can name a better version. "Fixed in" is about one finding only.

FleetRune 0.2.0 and earlier missed vulnerabilities of a WordPress version with
two numbers, such as 6.9. The views name the sites with such a result: scan them
again. The first diff after that can have new or resolved findings on a site
that did not change, and says so.

Text and Markdown name the sites that were not, or only partly, checked, and say
what --min-severity leaves out. With CSV and JSON, stderr says it. A site where
composer.lock names plugins or themes that were not found is named too.
This counts for --fail-on=incomplete, as in scan.

The views print the attribution the advisory data requires; keep it in every
copy you pass on. JSON: the "attribution" field. CSV: the last column of
findings and diff (once per text, on the first row it covers), and on stderr.
fleet diff on two files warns on stderr when OLD is newer than NEW or the labels
differ.

Workflow: scan every site into one dated directory, then ask questions
across all of them.

  out="$HOME/fleetrune/inventories/$(date +%F)"
  fleetrune scan-all --out="$out" --advisories="$HOME/fleetrune/data/wordfence.json" \
    /srv/www/acme /srv/www/bakery
  fleetrune fleet summary "$out"
  fleetrune fleet findings "$out" --min-severity=high

Zero-day morning ("is anyone below the fixed version?"):
  fleetrune fleet find contact-form-7 "$out" --version='<6.0.2'

After a maintenance window:
  fleetrune fleet diff "$HOME/fleetrune/inventories/2026-12-08/acme.json" "$out/acme.json"

What is new since yesterday, for a nightly job:
  fleetrune fleet diff "$HOME/fleetrune/inventories/2026-12-08" "$out" \
    --new-only --fail-on=high,exploited

A leading v or V, also with a dot, does not count. A release shown as both
3.4.1 and v3.4.1 counts once. The views show both spellings. WordPress 6.9
and 6.9.0 are one release. Plugin and theme tags 2.0 and 2.0.0 count as two.
Neither is newer. A search for <2.0.0 includes 2.0 because an advisory can
cover that tag. Different words such as hotfix and lts can also tie. They
count as two releases. Check versions marked "not comparable" by hand.
A plugin build such as 1.0+abc has no order. find --version lists it as
unknown. Advisory checks still read + as a separator, as PHP does.

In components CSV, also_written lists the other spellings or is empty.
In diff CSV, change=spelling means that only the spelling changed.

--version and --drift only compare version numbers. Whether a version has a
known vulnerability is decided during the scan; ask for that with findings.
`

const helpBrief = `Usage: fleetrune fleet brief FILES-OR-DIRS... [flags]
       fleetrune fleet brief FILES-OR-DIRS... --names-for=BRIEF
       fleetrune fleet check-answer BRIEF ANSWER [flags]

For working with an AI assistant, or another tool outside your computer, without
giving it the names of your clients. FleetRune itself has no AI in it and sends
nothing anywhere: you decide who gets the brief.

fleet brief prints the findings of saved inventories in a small document:
  - Sites are site-01, site-02 and so on, in an order that says nothing about
    their names. No client ID, label, file name, path or reason of an
    accepted finding.
  - Only components with a finding are named, by the name in the public
    vulnerability data. The others are counted.
  - No release comparisons or update_advice. To see which sites are behind,
    run fleet updates locally. It prints site names.
  - The same finding on many sites is one entry. Those known to be exploited
    come first, then the worst. Versions that differ only in spelling share
    a row. The same rules for leaving out private text apply to each spelling.
    Informational notices count separately in totals.notices. A brief with
    notices or a spellings list has version 1.1. Otherwise it has 1.0.
    check-answer reads both. The answer has version 1.0 in either case.
  - When a site has a coverage gap, Markdown gives counts across sites.
    With JSON the counts go to stderr.
  - The part coverage says what was not checked, and on which sites. That
    includes results of FleetRune 0.2.0 and earlier that can miss findings of
    WordPress itself. It cannot know about a site without an inventory, such as
    one whose scan failed: fleetrune scan-all --missing compares with your list.
  --format=json|markdown   json (default) is what check-answer reads
                           --format=md is short for --format=markdown
  --no-color               has no effect. A brief never uses colour.
  --min-severity=LEVEL     a smaller brief; the levels are those of fleet
                           findings. What is left out is counted in the brief
  --names-for=BRIEF        prints which site is which in a brief you made, from
                           the same inventories. Keep that list to yourself

fleet check-answer compares what the assistant wrote with the brief: every ID
exists, every open finding is in a batch for each of its sites and only once, the
counts are right, no coverage warning is left out, and the texts name no ID of
an advisory, site or version that the brief does not have for them.
It refuses a direct "Update SLUG to 1.2.3" or "1.2.3 is enough" below update_to
when the target is clear. It also checks some claims such as "Version 1.2.3
should be fine" or "Updating SLUG to 1.2.3 fixes it". Other wording can pass.
It cannot tell whether the advice is good. It warns about a few cases such
as an exploited finding that comes late. "-" in place of ANSWER reads it from
standard input.
  --work-list              prints the answer as a list of work: first a line for
                           each batch, then versions, fixes and links from the
                           brief
  --names-from=FILE-OR-DIR the same with the real names of the sites, from the
                           inventories the brief was made from. May be repeated.
                           Keep this output to yourself
  --format=text|markdown   for the work list. --format=md also gives Markdown.
  --no-color               no ANSI colour in the text work list
  --for-client             prints the answer as the draft of a report for a client,
                           in Markdown. The brief has to be about one site, without
                           --min-severity, and something must have been checked.
                           Accepted findings are not in the tables: one line says
                           only how many were assessed separately. Texts with a
                           number of the brief, the name or ID of a component or
                           finding that is only accepted, or words such as "work
                           list" are refused; what the texts say in other words is
                           not noticed. With --names-from the name is the title

Neither command prints a name of a site or an inventory, also not in an error,
unless you ask with --names-for or --names-from. To keep client names out
of an assistant's command output, these flags require a terminal on stdout
or stderr. You can redirect stdout to a file or pipe if stderr stays on the
terminal. A pseudo-terminal passes too. Other commands do print names.

Example:
  fleetrune fleet brief "$HOME/fleetrune/inventories/2026-12-15" > brief.json
Then the assistant reads brief.json and writes answer.json, and you check it:
  fleetrune fleet check-answer brief.json answer.json
  fleetrune fleet check-answer brief.json answer.json \
    --names-from="$HOME/fleetrune/inventories/2026-12-15"

The format of the answer: fleetrune schema answer. A skill that tells Claude Code
and Codex how to do this: https://docs.fleetrune.com/guides/ai-assistant/
`

const helpRematch = `Usage: fleetrune rematch INVENTORY.json|DIR --advisories=FILE [flags]

Compare the components in a saved inventory with local advisory data. No site
files are read. DIR contributes its visible .json files, one level only.
Every inventory is validated first. Keep the originals for fleet diff.
A rematch keeps the component scope, client ID, activation states and WP-CLI
list details. It recalculates saved plugin coverage and writes at least 1.2.
Check Composer branches again against the new data.

  --advisories=FILE           local dataset for core, plugins and themes. Repeat
                              for up to eight distinct WordPress sources.
                              Each site keeps its sources in the saved order.
                              Give a file for each. Extra files are checked but
                              add no findings. A first WordPress comparison
                              uses the first file.
  --replace-advisories        use all given WordPress files in argument order
                              for every site, even when the sources change
  --composer-advisories=FILE  local dataset for the saved Composer packages
  --exploited=FILE            mark findings on this list
  --accepted=FILE             apply these rules as of the comparison date
  --max-advisory-age=AGE      mark old data stale as for scan (default 7d)
  --advisory-age=SOURCE:AGE   set one source's limit as for scan, e.g. local:30d
  --max-collection-age=AGE    older collections count as partial (default 7d,
                              also 36h or 90m).
  --out-dir=DIR               save one inventory per site as LABEL.json.
                              Use a new or empty directory outside every site.
                              Same permissions as scan-all. Unavailable on Windows.
                              Text prints one status line per site. JSON and
                              Markdown still print full reports.
  --format=text|json|markdown report on stdout (default text). JSON is one
                              inventory for a file, an array for a directory.
                              --format=md is short for --format=markdown.

Give the files for every check you want. Earlier findings, marks and advisory
data are replaced. Without stored packages Composer is not checked. File
checks and entry details are from collected_at. So are release_data and
every release object: a rematch does not compare releases again. Scan with
--releases for newer release data. matched_at dates the new comparison. scanner_version names the build that collected the components.
matched_by names the build that compared them. A rematch always writes
rematched: true. For Cloud, upload the original scan.

After a failed copy, examples/nightly.sh checks the last scan up to 7 days
old and reports new findings at your alert level. The site still counts as
not scanned. Set REMATCH_FAILED=0 to skip this comparison.

Full text and Markdown reports name both builds. They show coverage and the work list
as for scan, with data ages at matched_at. A collection up to 24 hours ahead
gets a clock warning. A collection further ahead is refused. In a directory
the other inventories are still compared. If a report exceeds the output
limit, the run stops and names the input and how many reports were written.

Exit codes: 0 complete, 1 partial, 2 bad options or data, 4 invalid inventory,
a collection more than 24 hours ahead or output failure. Findings alone do
not change the code.
rematch has no --fail-on. Use --fail-on with fleet findings on the saved results.

  fleetrune rematch before --advisories=data.json --out-dir=after
  fleetrune fleet diff before after
  fleetrune fleet findings after --fail-on=high,incomplete
`

const helpAccept = `Usage: fleetrune accept --file=FILE --advisory=ID SCOPE --reason=TEXT --expires=DATE [--by=NAME] [--accept-exploited]
       fleetrune accept --file=FILE --remove --advisory=ID SCOPE
       fleetrune accept --list [--file=FILE]

Record one decision for scan --accepted. Give the advisory ID.
With --from-report, a CVE that matches only by number gives a hint
with the advisory IDs. No decision is saved in that case.
For the scope, give --type and --slug with --site or --all-sites, or use
--from-report to take them from a saved inventory.

  --file=FILE          accepted file outside every site. Use a simple name
                       ending in .json in an existing directory you control
  --type=TYPE          plugin, theme, core or composer
  --slug=SLUG          wordpress for core, vendor/package for Composer
  --site=LABEL         limit the decision to one exact site label
  --all-sites          apply it on every site scanned with this file
  --from-report=FILE   fill in the component and label. Give --type and --slug
                       if several components match. For an inventory without a
                       label give --site or --all-sites
  --exploited=FILE     without --from-report, check CVEs against this local
                       list when adding a decision
  --advisories=FILE    look up the advisory ID, type and slug for that check.
                       Give once per dataset, as for scan
  --accept-exploited   required to add a finding marked as exploited in the
                       report or found on the list. Sets accept_exploited to true
  --reason=TEXT        one line, visible in reports, at most 500 characters
  --by=NAME            append "Reviewed by NAME." within the same limit
  --expires=DATE       last day in UTC (YYYY-MM-DD), today to 12 months ahead
  --list               show all entries, including expired ones. The default
                       for --list is accepted.json in this directory
  --remove             remove just this site, or with --all-sites only an
                       entry that applies everywhere

No data files are found automatically. If exploitation cannot be checked,
accept prints a note. Use --from-report with a scan made with --exploited.

On Linux and macOS, creates or replaces the file atomically (0600). The
directory must pass the same permission checks as scan-all --out. An entry
cannot overlap another, even one that expired. See 'fleetrune help accepted'.
Exit 0 on success, 2 for invalid arguments or decisions, 4 for a file or
output error.
`

const helpReport = `Usage: fleetrune report FILE [flags]
       fleetrune report DIR --audience=client [--client=ID | --out-dir=DIR]

Shows saved inventories from scan, scan-all or rematch. A directory needs
--audience=client. Select a client or give an output directory if the
inventories have different client IDs. Nothing is checked again.
For a rematch it gives both dates and names the builds that collected
and compared the versions. As in scan, each list
of core paths shows up to 20 names and the number left out. The JSON
inventory keeps the full lists.
Coverage shows gaps at scan time and notes must-use plugins without a
version header. The headline and work list count each advisory once per component,
even for a plugin with several main files. Exploited findings come first,
then the worst severity. Review a component with no fix for its worst finding.
Check unconfirmed advisories by hand. They are counted separately.
Text warns on stderr too when data was stale at scan time.
An acceptance that has run out since the scan counts as expired.

Flags:
  --format=text|markdown   text for people (default), markdown for tickets and
                           maintenance reports. --format=md also gives Markdown.
  --audience=client        Markdown with a summary, open and accepted findings,
                           a count of items to check by hand, updates and dates.
                           For changes use fleet diff OLD NEW --audience=client
  --sites=FILE             with --audience=client, include sites on the scan-all
                           list without a current inventory as not scanned
  --client=ID              with --audience=client, select this exact client ID
  --out-dir=DIR            with --audience=client, save one Markdown file per
                           client ID. Linux and macOS only. Give a new or
                           empty directory outside every site. Leave out
                           --client and --client-name. Sites without a client ID
                           are skipped with a warning.
                           Prints each file name on stdout after writing it.
  --client-names=FILE      with --out-dir, one client ID, a tab and a display name
                           per line. Up to 1 MiB and 5,000 lines. An ID missing
                           from the file stays in the heading.
                           A bad line stops the command before writing (exit 2).
  --client-name=TEXT       display name in the heading, with --audience=client
  --agency-name=TEXT       who prepared it. Both names take up to 100 printable
                           characters on one line
  --all-findings           text: detail every finding, as for scan
  --width=N                columns of the text, 40 to 300 (default: COLUMNS, else
                           100)
  --color                  colour also when the output is not a terminal, such as
                           for less -R
  --no-color               no ANSI colour

Format 1.4 can show saved plugin coverage and the age of an activation list
at scan time, with the number of names that did not match a plugin or theme.
Client reports omit the activation list. They give vulnerability data
dates and name sources only in the required attribution. Finding titles
link to the notices. Addresses with a source ID go with the attribution.

"Update to" names the version that a scan found to clear all findings of a
component that have a fix, and to bring no other known vulnerability. An
inventory of schema 1.2 or later holds what the scan said also when that is not the
highest "fixed in" version ("6.7.2, not 6.7.1"), or when no version is clean.
One of schema 1.0 does not hold it, and one made by 0.2.0 can have it wrong. For
these, and for one of schema 1.1 where the highest "fixed in" version is
vulnerable itself, report gives that version as "at least". Only the report of
the scan itself can then name a better one.

FleetRune 0.2.0 and earlier missed vulnerabilities of a WordPress version with two
numbers, such as 6.9. The report of such a file says so: scan the site again.

Exit code 0 when printed or saved, 1 for missing sites with --sites,
2 for invalid usage and 4 for an input or output failure.
For several sites: fleetrune fleet summary DIR.

Examples:
  fleetrune report "$HOME/fleetrune/inventories/2026-12-15/acme.json"
  fleetrune report acme.json --format=markdown > acme.md
`

const helpValidate = `Usage: fleetrune validate FILES-OR-DIRS... [--no-color]

Checks that each file is a valid FleetRune inventory: strict JSON (no unknown
or duplicate keys), every limit and grammar of schemas/inventory-v1.json, and
the cross-field rules (status matches the checks, findings present exactly
when a dataset was given). A directory stands for the *.json files directly in it,
as in the fleet views. For a rematch the line gives both dates, when the site
was read and when the saved versions were compared.

This build reads inventories through 1.4.
Reading 1.4 needs FleetRune 0.6.0 or later.
Reading 1.3 needs FleetRune 0.5.0 or later.
In 1.2 or later a numbered writer must be from the 0.3.1 line or later.
On a rematch that is matched_by. A scan in these formats cannot have
advisory data fetched more than 24 hours after collected_at.

An accepted file (for --accepted) is recognised by its format
field and checked with the rules of a scan. The line says how many entries are
current, expire within 30 days or have expired; an expired entry is no error.
Only a scan can check that the file is outside the site.

Prints one line per file: valid files on stdout, invalid ones as errors on
stderr. Exit code 0 only when every file is valid, 4 when one is not, 2 for
invalid usage. --no-color is accepted for symmetry; the output is never
coloured.

Examples:
  fleetrune validate example.com.json
  fleetrune validate "$HOME/fleetrune/inventories/2026-12-15"
  fleetrune validate "$HOME/fleetrune/accepted.json"
`

const helpSchema = `Usage: fleetrune schema inventory|advisories|exploited|accepted|brief|answer

Prints the JSON Schema (draft 2020-12) built into this binary:
  inventory    the output of fleetrune scan --format=json, versions 1.0 through 1.4
  advisories   a dataset written by fleetrune-advisories
  exploited    the list of known exploited vulnerabilities, also written by it
  accepted     the file of accepted findings you write for --accepted
  brief        the output of fleetrune fleet brief, versions 1.0 and 1.1
  answer       what an AI assistant writes for fleetrune fleet check-answer
`

// exampleExpiry is the date in the help's example file.
const exampleExpiry = "2027-06-30"

var topics = map[string]string{
	"advisories": `Vulnerability check: advisories

FleetRune ships no vulnerability data. You download it with the separate
fleetrune-advisories program (it uses the network and never reads website
files), then scans match against that file offline.

1. Get a Wordfence Intelligence API key (free)
   Sign in at wordfence.com, open your account's Integrations section and
   create a Vulnerability Data Feed API key. The key is shown once; keep it
   like a password. It is for your account only: fetch on one machine you
   control and copy the dataset to others. Never put the key on a client's
   server. The data has its own licence (the Wordfence Intelligence Terms and
   Conditions): every copy of findings, also one pasted into a ticket or
   email, must keep the attribution stored in the dataset, which FleetRune
   prints with the findings. Summary: docs/guides/vulnerability-data.md.

2. Fetch the dataset (once a day is plenty; the feed is rate-limited). The first
   line waits for the key: paste it and press Enter.
     read -rs WORDFENCE_API_KEY && export WORDFENCE_API_KEY
     mkdir -p -m 700 "$HOME/fleetrune" "$HOME/fleetrune/data"
     fleetrune-advisories fetch --source=wordfence --out-dir="$HOME/fleetrune/data"
     unset WORDFENCE_API_KEY
   Typed like this the key is not shown, not stored in the shell history and
   not visible in the process list. There is no flag for it. For cron or
   systemd keep it in an environment file that only the fetch user can read
   (mode 0600), never in the crontab line.
   The file is data/wordfence.json. Keep it outside every site directory: scan
   refuses a dataset inside the directory it scans.

3. Inspect it
     fleetrune-advisories inspect "$HOME/fleetrune/data/wordfence.json"
   shows source, feed and fetch time, age, record counts and attribution.

4. Air-gapped machines
   Download the Wordfence production feed on a connected machine, carry the
   file over, and convert it there:
     fleetrune-advisories convert --source=wordfence --in=production.json --out=advisories.json
   Give the time you got the data with --fetched-at=RFC3339. Otherwise convert
   uses the file date, which can change when you copy the file.

5. Scan
     fleetrune scan ./example.com --advisories="$HOME/fleetrune/data/wordfence.json"
   An unreadable, invalid or oversized dataset is an error (exit code 2): the
   scan never quietly continues without the check.

Composer packages (Bedrock and other sites with a composer.lock)
   A second dataset covers them. It needs no key:
     fleetrune-advisories fetch --source=osv-packagist --out-dir="$HOME/fleetrune/data"
     fleetrune scan ./bedrock --include-composer \
       --advisories="$HOME/fleetrune/data/wordfence.json" \
       --advisories="$HOME/fleetrune/data/osv-packagist.json"
   With the Wordfence key in the environment, --source=all fetches vulnerability data
   in one step: wordfence.json, osv-packagist.json and cisa-kev.json. When one
   fails, its old file stays, the others are still written, and the exit code
   says that something went wrong.
   Fetch releases separately with --source=releases --out-dir=DIR. This reads
   both public directories and core offers, without a list of installed plugins.
   Schedule at most one fetch a day. The default timeout is 30 minutes.
   Progress goes to stderr every 25 pages. Use fleetrune-advisories inspect
   DIR/releases.json to see coverage and why rows were skipped.
   Use scan --releases=DIR/releases.json without or alongside advisories.
   Either dataset can be used alone; the report then says what was not checked.
   Only packages in composer.lock are checked, at the version locked there.
   Development packages are checked too and marked; they count for --fail-on.
   A package locked to a branch, such as dev-main, has no version to compare:
   when it has advisories it is listed as could not be checked.
   After reviewing the commit and advisories, give
   --composer-unversioned=vendor/name@YYYY-MM-DD. The review counts through
   that UTC day, at most 12 months ahead. Without a date it never expires.
   Check again when either changes.
   WordPress core installed as a package (roots/wordpress, for example) is
   checked by its version with the Wordfence data, never as a package.
   A plugin installed through Composer can be in both datasets. The same
   vulnerability (by CVE number) is then one finding, under the plugin, that
   also names the package; update it with Composer. Reports without a CVE number
   in common stay two findings that name each other.
   "Malicious package" means that the package itself is malware: remove it, do
   not update it.

Staleness: the dataset is stale when it was fetched, or the feed itself was
last updated, more than 7 days before the scan (either one is enough: a
fresh download of a feed that stopped updating is still old data). A stale
dataset is still used. The status line and stderr warn. In JSON, check
stale in advisories, each entry of additional_advisories and
composer_advisories. Change the threshold with --max-advisory-age=36h
or =14d. Add --advisory-age=local:30d for a dataset with source local.
The other sources keep the shared limit.
Advisories published after the fetch are missing whatever the
threshold. A dataset dated more than 24 hours after the scan counts as stale
as well, because its age cannot be known: check the clock, or recreate the
dataset. Up to 24 hours is reported as a clock difference only. A scan
that writes format 1.2 or later refuses a fetch date more than 24 hours ahead.
Use --fail-on=incomplete for exit 6 on stale data, also with a severity.

What a finding means: the installed version of a component with that slug
falls inside an affected version range of an advisory. It is a POSSIBLE known
vulnerability: exposure by version, not proof that the site can be exploited
(the plugin may be inactive, the vulnerable feature unused, or mitigated).
Even with --wp-cli, inactive plugins count at full severity. Their files
can still be reached directly. Delete an inactive plugin if you no longer need it.

Two spellings of one version: WordPress 6.9 is the release that advisories call
6.9.0. For a plugin or theme, 2.0 can be 2.0.0 or an older version. Nobody can
tell, so a finding is shown when either is affected. A "v" in front of a version
does not count: v3.4.1 is 3.4.1.

Renamed plugin folders: advisories are matched by the plugin's folder name
(its slug). A plugin installed under another folder name, as some premium
bundles and manual uploads do, misses advisories under the original slug.
Use --plugin-coverage with scan or scan-all and a WordPress dataset.
A record for another version still counts. Read saved results with
fleet coverage DIR. Add --releases to flag missing directory entries.
For a local advisory file, use fleetrune schema advisories and check the
file with fleetrune-advisories inspect FILE. Add --advisories=local.json
to the regular scan. A rematch keeps each site's WordPress sources.
Use --replace-advisories to change them. Use a distinct source for each WordPress
file. With a shared CVE on the same installed component, the first file
supplies the finding and also_reported lists the other reports. The
highest severity counts. Any of the IDs can be accepted. Local records
match by slug and version. They cannot specify a publisher or override
low confidence. Compare the installed files with the publisher's copy.
An accepted file marks reviewed findings. It cannot supply an advisory.

Informational notices: advisories without a severity rating (CVSS 0 or
rating None in the source) are listed last as "informational", are not
counted as vulnerabilities and never trigger --fail-on.

Fixed version: the lowest patched version above the installed one, so a
site on an older branch sees that branch's fix (WordPress 5.8.1 is told
5.8.3, not 6.7.2). None is shown when no patched version is newer.
"branch fix" after the version means the advisory lists several fixes and
this one is itself inside an affected range: it fixes its own branch only,
so read the advisory before moving to a newer branch.

Confidence "low" (marked * in text output): the plugin declares a custom
Update URI. A fork can share the same slug. Check the edition and version
even for a local advisory. The severity and --fail-on stay the same.

"Could not be checked": the component has advisories but its version is
unknown or not comparable (and core is always listed when its version is
unknown). It was NOT found safe; check it by hand. This makes the
vulnerability check, and so the scan, partial (exit code 1).

What no finding does NOT mean: that the site is secure. Premium plugins,
custom code, themes from marketplaces and anything disclosed after the fetch
may be absent from the dataset. The server, PHP and code bundled inside plugins
are not checked, and Composer packages only with a dataset for them.
`,
	"exploited": `Known exploited vulnerabilities

A few of the vulnerabilities in the datasets are known to be used in attacks.
Deal with those first. CISA, a US government agency, publishes a catalogue of
them, which is free and needs no key:

  fleetrune-advisories fetch --source=cisa-kev --out-dir="$HOME/fleetrune/data"
  fleetrune scan ./example.com --advisories="$HOME/fleetrune/data/wordfence.json" \
    --exploited="$HOME/fleetrune/data/cisa-kev.json"

Findings whose CVE number is in the list are marked "known to be exploited",
with the date they were added to it and whether ransomware campaigns use them.
They come first in every report and fleet view, and a severity filter never
hides them. The list adds no findings of its own.

To fail a job on those alone, or on those and on high and critical ones:
  --fail-on=exploited
  --fail-on=high,exploited

No mark means "not on the list". It never means "not exploited":
  - the list covers all kinds of software and has few WordPress plugins;
  - an attack can be under way before it is added;
  - a finding without a CVE number cannot be looked up;
  - a scan without --exploited knows nothing about it, and says nothing.

Accepted findings: an entry of the --accepted file does not cover a finding that
is known to be exploited. The finding counts, and the report says why. If you
knew that and accept it all the same, use accept --accept-exploited or add:
  "accept_exploited": true
The entry has no date on which you wrote it, so FleetRune cannot tell whether
you knew; therefore you have to say so.

Staleness: the list is stale when it was fetched more than 7 days before the
scan (--max-advisory-age changes that), or when the catalogue was released more
than 30 days before it. The report warns and the marks stay.
With --fail-on=incomplete a stale list counts towards exit 6. A list that is
missing, damaged or inside the site directory stops the scan (exit code 2).

The catalogue also has due dates. They bind US federal agencies only, so they
are not shown. The mark does not mean that CISA has reviewed your site or
endorses FleetRune.
`,
	"accepted": `Accepted findings

Some findings cannot be fixed: no fixed version exists, or the vulnerable
feature is not used. Record that decision in an accepted file:

  fleetrune scan ./example.com --advisories="$HOME/fleetrune/data/wordfence.json" \
    --accepted="$HOME/fleetrune/accepted.json" --fail-on=high

An accepted finding is never hidden. Every report lists it, with your reason
and the expiry date, in a section of its own, and the JSON marks it. It is not
counted as open and does not count for --fail-on.

To add, list or remove an entry, see 'fleetrune help accept'.

The file (schema: fleetrune schema accepted):

  {
    "format": "fleetrune-accepted",
    "version": "1.0",
    "accepted": [
      {
        "advisory_id": "00000000-0000-4000-8000-000000000001",
        "component_type": "plugin",
        "slug": "example-forms",
        "reason": "Uploads are switched off. Reviewed by the web team.",
        "expires": "` + exampleExpiry + `"
      }
    ]
  }

  advisory_id     the finding's advisory ID, not its CVE number
  component_type  core, plugin, theme or composer
  slug            the component's folder name; wordpress for core; the package
                  name, such as acme/library, for composer
  reason          one line, at most ` + fmt.Sprint(policy.MaxReasonLen) + ` characters. It is printed in reports, also
                  in Markdown ones that clients may read
  expires         the last day the entry counts (UTC), at most ` + fmt.Sprint(policy.MaxAcceptedMonths) + ` months ahead
  labels          optional list, such as ["acme", "bakery"]: only for sites
                  scanned with one of these labels. Without it the entry counts
                  for every site scanned with the file
  accept_exploited
                  optional: set by accept --accept-exploited. True accepts the finding although it is known to be
                  exploited. Without it such a finding counts (see 'fleetrune
                  help exploited')

Every field except the last two is required. An entry covers one advisory for one
component, in every installed version the advisory applies to. Components with
the same type and slug share it, such as a plugin folder and a must-use plugin
of the same name. A warning lists separate installations. A plugin decision
covers all entry files in one folder without a warning. A Composer decision
can still warn about several files it covers. There are no wildcards.

To check the file without a scan: fleetrune validate accepted.json

Finding the advisory ID: the text and Markdown reports link to it (in a
Wordfence link it is the part after /id/), and print it when the link does not
hold it. Or list what to copy from a saved inventory:

  jq '.findings | map({advisory_id, component_type, slug, title}) | unique' example.com.json

What happens when
  - the entry has expired: it has no effect. The finding counts again, and the
    report says when the acceptance expired. To renew it, review the finding
    and set a new date.
  - the vulnerability is, or later becomes, known to be exploited, and the scan
    has the --exploited list: the finding counts again, unless the entry says
    accept_exploited.
  - an entry matches nothing: a warning on stderr names it. Remove it when the
    finding was fixed.
  - an entry has labels and the scan has no --label: the entry is not used,
    the finding counts, and a warning says so.
  - two entries could apply to the same finding on one site, or a field is
    missing, unknown or wrong: the file is refused (exit code 2) and nothing
    is scanned. The same goes for a file that cannot be read, is larger than
    ` + mibText(policy.MaxAcceptedBytes) + ` or has more than ` + report.FormatInt(policy.MaxAcceptedEntries) + ` entries.

Keep the file outside every site directory. A scan refuses a file inside the
directory it scans, because a site could then accept its own findings. The
file is used only when you name it with --accepted; it is never searched for.

Accepting changes no check, no exit code other than 5, and nothing about
components that could not be checked. For a finding that several datasets
report, use the finding's advisory ID or any ID in also_reported. Use the
component type and slug that go with that ID.
`,
	"brief": helpBrief,

	"exit-codes": `Exit codes

fleetrune scan
  0  Scan complete for every selected check. Findings do not change this
     unless --fail-on is given. Available releases and stale release data
     do not change scan exit codes.
  1  Partial: an inventory was written, but a check could not finish (an
     unreadable or missing directory, a skipped symlink, a limit, an
     uncomparable version). Treat the lists as possibly incomplete; the
     report says which check and why. Also when a requested core comparison
     has no matching file or version.php differs. A guessed component slug
     or a branch left unchecked after its review expires also gives 1.
  2  Invalid usage: unknown flag, bad value, missing or non-directory DIR,
     unsafe --core-dir/--content-dir, dataset, --releases file, --exploited list, accepted file,
     --wp-cli list or --core-checksums file inside DIR, or one that is unreadable, invalid or oversized.
     Also a bad --advisory-age or a branch review more than 12 months ahead.
     Nothing is written to stdout.
  3  No supported WordPress layout found, or two installations found and none
     chosen. Nothing is written to stdout; the message says what was looked
     for and which --core-dir/--content-dir to try. With --component,
     no single plugin or theme could be identified, or core was found.
  4  Cannot scan: DIR is /, your home directory or above it; DIR cannot be
     opened, the platform cannot confine reads or there is no usable result.
     Nothing is written to stdout.
  5  With --fail-on=checksums, a listed core file differs or is missing.
     This includes version.php. A hit wins over a partial scan.
     For vulnerability thresholds, at least one open finding is at or above that
     severity or, with exploited, known to be exploited. Findings accepted with
     --accepted do not count until the acceptance expires, or the vulnerability
     is known to be exploited and the entry does not allow for that. The full report is still written. When the scan is also
     partial, 5 wins over 1: the threshold is the signal a pipeline acts on.
  6  With --fail-on=incomplete, a partial scan, no vulnerability check,
     stale data (including the exploited list), an unknown version, a
     requested check skipped, a guessed component slug, Composer packages
     listed but not checked or a plugin or theme found only in composer.lock.
     A missing must-use version header alone does not count.
     A missing composer.lock counts with --include-composer, but not
     with --include-composer=if-present.
     The report is written. Exit 5 wins over 6, and 6 over 1.

fleetrune scan-all
  0  Every site scanned completely and written.
  1  At least one scan was partial. With --missing: a site has no result.
  2  Invalid usage, --out inside a site, or an invalid advisory dataset,
     --exploited list, --releases file, accepted file, --wp-cli list or --core-checksums file.
  4  At least one site could not be scanned or its inventory not written.
     On Windows scan-all always stops here, including --dry-run and --missing.
  5  Finding or checksum threshold hit on at least one site.
  6  With --fail-on=incomplete, gaps on at least one site.
     Precedence: 5, then 4, then 6, then 1.

fleetrune rematch
  0  All comparisons complete.
  1  A partial result, including a collection older than --max-collection-age.
  2  Invalid flags, data files or output directory, or a missing WordPress source.
  4  Invalid or unreadable inventory, no inputs or output failure.
     A collection more than 24 hours ahead is skipped. The rest of the
     directory is still compared. The run ends with 4.

fleetrune fleet ...
  0  All inputs loaded.
  1  Some files or directories skipped, or sites missing with --sites.
     With fleet findings
     --fail-on also: a site has no advisory result, its scan was partial, its
     Composer packages were listed but not checked, or, for exploited, it was
     scanned without --exploited. With fleet diff --fail-on also: any of these
     that the old scan did not have, a site that was not scanned now or could
     not be compared, a finding that could not be checked again, or another
     plugin or theme that composer.lock names and the scan did not find.
     Also 1 when a rescan with different advisory data loses findings for
     unchanged versions. This applies to --fail-on for findings only.
  2  Invalid usage, no subcommand or an invalid --sites or --client-names file.
  3  fleet updates --since found stale release data. Exit 5 wins over 3.
  4  No usable input, unknown client ID or --since failed.
     Also 4 if --out-dir found no client ID or a report could not be saved.
     For a client report, an input failed or the comparison was ambiguous.
  5  --fail-on hit (wins over 1): with fleet findings by an open finding, with
     fleet diff by one that is new, counts again or became known to be exploited.
     With checksums, different or missing core files count too, only new ones
     in diff. checksums alone needs no vulnerability data.
     Also 5 with fleet updates --since=DIR for new updates from fresh data.
  6  With fleet findings --fail-on=incomplete, gaps at scan time as for scan.
     Exit 5 wins over 6, and 6 over 1. diff does not take incomplete.
  fleet brief uses 0, 1, 2 and 4 in the same way, but 1 also for links and other
  files that those commands only name. What its sites were not checked for is in
  the brief, and does not change the exit code. --names-for: also 2 without a
  terminal, and 4 when the inventories do not make that brief.

fleetrune fleet check-answer
  0  The answer matches the brief, also with a warning about bad advice.
  2  Invalid usage, or --names-from without a terminal.
  4  It does not, or one of the files cannot be used; with --names-from also: the
     inventories do not make that brief. Nothing is written to stdout.

Every command exits 4 when writing its output fails (a full disk, a closed
pipe), so a truncated file is never taken for a success.

fleetrune accept
  0  Listed or saved the decisions.
  2  Invalid flags, decision, dataset, exploited list or accepted file during
     an edit. Includes adding a finding known to be exploited from a report
     or local data without --accept-exploited.
  4  Could not read, lock or write the file, load the inventory or print the list.

fleetrune report FILE or DIR
  0  The reports were printed or saved.
  1  With --sites, a site had no current scan.
  2  Invalid usage, including mixed client IDs without --client or --out-dir,
     or an invalid --sites or --client-names file.
  4  Missing or invalid inventory, no matching client ID or output failure.

fleetrune validate FILE
  0  Valid.
  2  Invalid usage.
  4  Not a valid inventory or accepted file.
`,
	"security": `Security: what FleetRune does and does not guarantee

The boundary
  - Reads only the fixed paths listed by 'fleetrune scan --explain', each with
    a byte limit, through one confined reader: every open is relative to a
    handle on DIR, and a symbolic link anywhere below DIR is refused, not
    followed (openat2 RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS on Linux,
    O_NOFOLLOW_ANY on macOS). FIFOs, sockets and devices are never opened.
  - On Windows scan opens one name at a time on local NTFS.
    It refuses every reparse point, including junctions and volume mounts,
    also on the way to DIR and the files you give with flags. Only those
    paths allow 8.3 aliases. It gets the long path from the open handle.
    It requests list access only where it lists a directory. Device names
    and alternate data streams are refused everywhere. No scan-all.
  - scan opens files read-only; it never creates, writes, renames or deletes
    anything. scan-all writes only the inventories, only into its --out
    directory, which must be outside every site. rematch reads saved inventories
    and local data. Give it a new or empty --out-dir outside every site.
    Client reports with --out-dir save Markdown under the same rules on
    Linux and macOS. Check each site's client ID before sharing a report.
    accept edits only --file on Linux and macOS. Leave sites unmounted.
    Give it a private directory outside the sites. It cannot know custom
    site roots. Reasons and reviewer names can appear in reports.
  - Executes nothing: no PHP, no WP-CLI, no shell, no subprocess. The binary
    contains no network or subprocess code (checked in its tests).
  - Treats every file name, header and dataset string as hostile: bounded
    grammars, control and bidi characters removed before display, JSON
    escaped. Errors never print file content, OS error text or absolute paths.
  - Refuses /, your home directory and anything above it as DIR.
  - Fixed limits (no flag or environment variable raises them):
` + bulletList(scanner.Limits(), "      ") + `

Residual risks (not prevented by FleetRune)
  - It runs with the permissions of the account that starts it. Confinement
    limits which paths it opens, not what that account could read.
  - Hard links inside DIR to files elsewhere are ordinary files and are read.
  - On Unix a filesystem mounted below DIR is entered like any directory.
  - On Windows a filter driver can redirect a folder without a reparse
    point. Use a local copy outside mapped folders. NTFS can block renames
    of directories above DIR while the scanner holds it open.
  - A tree that changes during the scan can give inconsistent results.
  - Access times may change, and reads affect caches and disk load.
  - The deadline is checked between reads; a read that hangs in the kernel
    (a dead network filesystem) is not interrupted.
  - Component names, versions and advisory text are untrusted metadata: they
    can be false, and a crafted name can still carry encoded data. Review
    reports before sharing; JSON with --include-composer may name private
    packages.
  - An old or false --wp-cli list can give a wrong state. Check before deleting a plugin.
  - A false or incomplete checksum file can hide or invent differences.
    Only listed core paths are compared. MD5 does not prove authenticity.
  - A false release file can invent or hide updates. Only fleetrune-advisories
    downloads public releases. It sends no inventory or site name.
  - A tampered dataset can hide or invent findings, and a tampered --exploited
    list can hide or invent marks.
  - Whoever can edit the --accepted file decides which findings count for
    --fail-on. They stay visible in every report.

Strongest setup: scan a sanitized snapshot (no secrets, no symlinks) in a
read-only container without network, as a non-root user. See
'fleetrune help snapshots'.

How to verify
  - Source: go list -deps ./cmd/fleetrune | grep -E '^(net|net/http|os/exec)$'
    prints nothing.
  - Binary: go tool nm fleetrune | grep -c -E 'net/http\.|os/exec\.' prints 0.
  - Behaviour (Linux): strace -f -e trace=network,process,openat,openat2 fleetrune scan DIR
    shows no socket or exec calls and only opens below DIR.
  - Snapshot unchanged: before and after a scan, record the size, time and
    mode of every file and a checksum, and compare. Linux:
      find DIR -exec stat -c "%n %s %Y %a" {} + ; find DIR -type f -exec sha256sum {} +
    macOS and BSD:
      find DIR -exec stat -f "%N %z %m %Lp" {} + ; find DIR -type f -exec shasum -a 256 {} +
  - Run it with --network=none and a read-only mount (see snapshots): it
    still works, because it needs neither.
`,
	"snapshots": `Snapshots and isolated runs

FleetRune never writes to the site, but the strongest guarantee comes from not
trusting that: scan a copy, read-only, without network.

1. A sanitized copy with rsync (run from your workstation)
     mkdir -p -m 700 "$HOME/fleetrune" "$HOME/fleetrune/snapshots"
     rsync -a --include='*plugins/*/' --include='themes/*/' --include='themes/*/*/' \
       --exclude=wp-config.php --exclude=.env --exclude='.env.*' \
       --exclude=auth.json --exclude=uploads/ --exclude='*.log' \
       --exclude=.git/ --exclude=node_modules/ --exclude=vendor/ \
       user@server:/var/www/example.com/ \
       "$HOME/fleetrune/snapshots/example.com-$(date +%F)/"
     fleetrune scan "$HOME/fleetrune/snapshots/example.com-$(date +%F)" \
       --label=example.com --advisories="$HOME/fleetrune/data/wordfence.json"
   The excludes keep secrets and customer data off your machine. The includes
   come first, so that a plugin called uploads or vendor is not left out. Use a
   new directory for each copy. Symbolic links stay links: the scan does not
   follow them and says so. examples/snapshot-rsync.sh copies only the files
   that a scan needs, and checks that none is missing. If the usual content
   directory is missing, the script stops. Give --content-dir=app to both
   the copy and the scan if app holds plugins and themes. In hosting.txt
   put it between rsync and the source. Neither reads wp-config.php.

   For scheduled copies, restrict a separate key on the server. See
   examples/setup-collector.sh --help to make the key and check the restriction.
     examples/snapshot-rsync.sh --identity=/keys/read reader@example.com:./ \
       "$HOME/fleetrune/snapshots/example.com"
   authorize takes --rrsync=PATH and --from=LIST (IP addresses or CIDR networks).
   verify and the copy take --port=N and --ssh-config=FILE for a dedicated
   SSH configuration. Use the settings in docs/guides/collect.md. No Match or
   Include. In hosting.txt give these with --identity=KEY after rsync.
   Give each ProxyJump alias its own Host section with the jump key's
   IdentityFile. There and in sections with IdentityFile, set
   IdentitiesOnly yes and BatchMode yes. Leave forwarding of
   the agent off. Both scripts run these logins without an SSH agent.
   Set FLEETRUNE_RSYNC to the local rsync path if needed.
   verify checks the read and refusals of an upload, a parent listing, a shell
   command, forwarding to 127.0.0.1:22 and a terminal. Install the printed
   restrict line unchanged. The forced rrsync -ro command is
   no jail. A stolen key can read secrets, even through links out of the site
   if the server allows it. The scanner never uses the key.

2. On the server, as the site user
   Copy the fleetrune binary (one static file) to the server and run it as
   the account that owns the site, never as root:
     sudo -u www-data ./fleetrune scan /var/www/example.com --format=json \
       > "$HOME/example.com.json"
   Write the output outside the site directory. To include the vulnerability
   check, copy the dataset too (it must not be inside the site directory),
   but never the API key.

3. In Docker: read-only, no network, no capabilities
     docker run --rm --pull=never \
       --read-only --network=none --cap-drop=ALL \
       --security-opt=no-new-privileges:true \
       --user=65534:65534 --memory=128m --cpus=0.25 --pids-limit=32 \
       --mount type=bind,src=/absolute/path/to/snapshot,dst=/site,readonly,bind-recursive=disabled \
       --mount type=bind,src=/absolute/path/to/wordfence.json,dst=/wordfence.json,readonly \
       ghcr.io/fleetrune/cli@sha256:<verified-digest> \
       scan /site --advisories=/wordfence.json --format=json > inventory.json
   The digest is in digests.txt on the release page. Verify the image, then
   docker pull it by that digest. Or build one from the source code with
   docker build -t fleetrune:dev . and use that name instead.
   Fetch the dataset beforehand, outside the container, on a machine without
   site files. The snapshot and the dataset must be readable by UID 65534, and
   fetch writes files that only you can read: give the container a copy with
   mode 644. Docker option support varies by version (bind-recursive needs a
   recent engine).

On Windows build from source and use a local NTFS copy without links,
junctions, mapped folders or data deduplication. Use the Linux container
above for isolation or to run scan-all.
`,
	"ci": `FleetRune in CI

Scan the checked-out site, fail the job on high or critical findings, keep the
inventory as an artifact. Fetch the dataset in its own step so the API key is
never in the scanner's environment, and write it outside the checkout: scan
refuses a dataset inside the directory it scans. Fetch at most once a day
(the feed is rate-limited); cache the file between jobs.

Use --fail-on=incomplete to stop on gaps in coverage (exit 6). Combine it
with a severity as in --fail-on=high,incomplete. A finding that counts still
gives 5. Save the inventory in both cases. See 'fleetrune help exit-codes'.
Use --include-composer=if-present when a site need not have a lockfile.
For one theme or plugin use scan --component DIR. It reads composer.lock
if present. In examples/github-actions-component.yml FLEETRUNE_REF
pins the release to build. Component scans need FleetRune 0.6.0 or later.
Set COMPONENT_SLUG to the installed slug or leave it empty to use Text
Domain. A folder guess makes the scan partial.
It fails the default job (6). Without incomplete the job warns on exit 1.

For core files, set --core-checksums=DIR and add checksums to --fail-on,
for example --fail-on=high,checksums. Use a trusted directory outside the site.
A different or missing core file gives 5. No matching file gives 1.

Use --fail-on=high. With Wordfence data, --fail-on=medium (or low) fails for
every site, also a fully updated one: CVE-2017-14990 (medium) covers all known
WordPress versions and has no fix. The report's headline says how many findings
have no fix. To use a stricter limit, accept such a finding with a reason and
an expiry date in a file outside the checkout, and add --accepted=FILE: see
'fleetrune help accepted'.

A site with a composer.lock: fetch with --source=all --out-dir=DIR, and scan
with --include-composer and --advisories given twice (see 'fleetrune help
advisories'). To fail on what attackers are known to use as well, add
--exploited=FILE and --fail-on=high,exploited (see 'fleetrune help exploited').

Complete templates, ready to copy, with Composer packages, the list of exploited
vulnerabilities and a readable report: examples/github-actions.yml and
examples/gitlab-ci.yml in the source code, explained at
https://docs.fleetrune.com/guides/ci/. The parts below show only the principle.

GitHub Actions:
  - name: Fetch advisories
    env:
      WORDFENCE_API_KEY: ${{ secrets.WORDFENCE_API_KEY }}
    run: fleetrune-advisories fetch --source=wordfence --out="$RUNNER_TEMP/advisories.json"
  - name: Scan
    run: |
      fleetrune scan . --advisories="$RUNNER_TEMP/advisories.json" \
        --format=json --fail-on=high > "$RUNNER_TEMP/inventory.json"
  - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
    if: always()
    with: { name: wordpress-inventory, path: "${{ runner.temp }}/inventory.json" }

GitLab CI (two jobs, so the scanner never sees the key):
  fleetrune-advisories:
    stage: build
    environment: { name: advisories, action: prepare }
    script:
      - fleetrune-advisories fetch --source=wordfence --out=/tmp/advisories.json
      - mv /tmp/advisories.json advisories.json
    artifacts: { paths: [advisories.json], expire_in: 1 day }
  wordpress-vulns:
    stage: test
    script:
      - mv advisories.json /tmp/advisories.json
      - >
        fleetrune scan . --advisories=/tmp/advisories.json
        --format=json --fail-on=high > inventory.json
    artifacts:
      when: always
      paths: [inventory.json]
  (set WORDFENCE_API_KEY as a masked CI/CD variable, scoped to the
  environment "advisories")

Exit codes a pipeline sees: 5 = finding or checksum threshold hit,
6 = incomplete coverage with the option above, 1 = partial inventory (something could not be read or compared; the
report says what), 2/3/4 = no inventory. To fail only on findings and accept
partial scans:
  code=0; fleetrune scan ... || code=$?; [ "$code" -eq 1 ] && code=0; exit "$code"

stdout carries exactly one JSON document; warnings go to stderr. Validate a
stored inventory with 'fleetrune validate inventory.json'; the schema is
'fleetrune schema inventory'.
`,
}

func cmdHelp(args []string, e env) int {
	if len(args) == 0 {
		return e.text(overview)
	}
	if len(args) > 1 {
		return usageErr(e, "help takes one command or topic", "")
	}
	switch args[0] {
	case "scan":
		return e.text(helpScan)
	case "scan-all":
		return e.text(helpScanAll)
	case "rematch":
		return e.text(helpRematch)
	case "accept":
		return e.text(helpAccept)
	case "report":
		return e.text(helpReport)
	case "fleet":
		return e.text(helpFleet)
	case "validate":
		return e.text(helpValidate)
	case "schema":
		return e.text(helpSchema)
	case "version":
		return e.text("Usage: fleetrune version   (or fleetrune --version)\n\nPrints the FleetRune version, Go version and platform.\n")
	case "help":
		return e.text(overview)
	default:
		t, ok := topics[args[0]]
		if !ok {
			names := make([]string, 0, len(topics))
			for k := range topics {
				names = append(names, k)
			}
			sort.Strings(names)
			return usageErr(e, "no help for "+quoteArg(args[0])+"; commands: scan, scan-all, rematch, accept, report, fleet, validate, schema, version; topics: "+strings.Join(names, ", "), "")
		}
		return e.text(t)
	}
}

// bulletList renders items as "- item" lines with the given indent, without
// a trailing newline.
func bulletList(items []string, indent string) string {
	lines := make([]string, len(items))
	for i, it := range items {
		lines[i] = indent + "- " + it
	}
	return strings.Join(lines, "\n")
}

// kibText and mibText glue number and unit with a no-break space, which
// Wrap and Reflow keep on one line and print as an ordinary space.
func kibText(n int64) string { return fmt.Sprintf("%d"+tf.NBSP+"KiB", n>>10) }
func mibText(n int64) string { return fmt.Sprintf("%d"+tf.NBSP+"MiB", n>>20) }

// ---------------------------------------------------------------- --explain

func explainText() string {
	return `What 'fleetrune scan DIR' does

FleetRune parses a few small, fixed files below DIR as text and prints an
inventory. It never runs PHP or anything else, never writes to DIR, never
opens a network connection and never asks a question.

With --component, check both core paths below by type and refuse core.
List DIR only. Read the first 8 KiB of style.css and eligible *.php files
except wp-config.php. Require one Theme Name or Plugin Name. Use --slug,
then Text Domain, then the directory name for matching. Warn on the last
choice. Read composer.lock if present.

1. Which WordPress (nothing is read for this, only file types are checked)
   Standard layout: DIR/wp-includes/version.php, content in DIR/wp-content.
   Bedrock layout:  DIR/web/wp/wp-includes/version.php, content in DIR/web/app.
   Exactly one must exist. Both: the scan stops and asks for --core-dir.
   Neither: it stops; name the directories with --core-dir and --content-dir
   (relative to DIR; absolute paths and '..' are refused). Folder names alone
   never count. Without overrides, if neither exists, a fixed list of
   subdirectories is checked by type for suggestions. See --dry-run.
   No directory is listed for this. You choose the paths.

2. What is read (CORE and CONTENT are the directories chosen above)
   CORE/wp-includes/version.php      first ` + kibText(policy.MaxCoreVersionBytes) + `; only a literal
                                     $wp_version = '...'; assignment is used
   CONTENT/plugins/*.php             first ` + kibText(policy.MaxHeaderBytes) + ` of each: plugin headers
   CONTENT/plugins/*/*.php           first ` + kibText(policy.MaxHeaderBytes) + ` of each: plugin headers
   CONTENT/mu-plugins/*.php          first ` + kibText(policy.MaxHeaderBytes) + ` of each: must-use plugins
   CONTENT/mu-plugins/*/*.php        first ` + kibText(policy.MaxHeaderBytes) + ` of each: must-use plugins in
                                     subfolders, listed only with a Plugin Name
                                     header (see below)
   CONTENT/themes/*/style.css        first ` + kibText(policy.MaxHeaderBytes) + `: theme headers (one level
                                     deeper only where a theme folder has none;
                                     a folder with no style.css is not a theme)
   DIR/composer.lock                 with --include-composer or --component, up to
                                     ` + mibText(policy.MaxComposerLockBytes) + `: package name, version, group
   The --wp-cli file                outside DIR, at most 2 MiB and 5,000 entries.
                                    Read names and statuses. Never run WP-CLI.
   The --core-checksums files       outside DIR, up to 256 files and 32 MiB in total.
                                    Each up to 2 MiB and 10,000 entries. List up to
                                    1,024 directory entries. Read checksums-*.json.
   Listed core files                only with --core-checksums, at the core root
                                    and under wp-admin/ and wp-includes/. Read
                                    whole, up to 16 MiB each (version.php 64 KiB)
                                    and 128 MiB in total. Skip vendor/.
   The --advisories files            outside DIR, streamed, up to ` + mibText(policy.MaxAdvisoryBytes) + `
                                     each; up to eight for WordPress and one for
                                     Composer packages
   The --releases file               outside DIR, up to 32 MiB for core, plugins
                                     and themes. No site data leaves the scanner.
   The --exploited file              outside DIR, whole file up to ` + mibText(policy.MaxExploitedBytes) + `: CVE
                                     numbers known to be exploited
   The --accepted file               outside DIR, whole file up to ` + mibText(policy.MaxAcceptedBytes) + `: the
                                     findings you accept, with reason and expiry
   Component scans can keep Text Domain as the slug. Other header fields
   kept are Version, Requires PHP, Requires at least, Template and
   whether an Update URI points away from WordPress.org. Plugin and
   theme names, descriptions, authors, URLs and licence keys are read past,
   never output. Directory listings count against a budget of ` + report.FormatInt(policy.MaxDirEntries) + `
   entries. Run 'fleetrune scan DIR --dry-run' for the exact paths.
   Must-use plugins: WordPress itself loads only the files directly in
   mu-plugins/. Loaders such as Bedrock's autoloader also load one file in
   each subfolder, so a subfolder's PHP files that declare a Plugin Name are
   listed too (kind must_use, slug = the subfolder, entry = folder/file.php).
   Entries that are refused (symbolic links, special files, unsafe names,
   unreadable files) are counted per check in checks[].skipped and in the report; their names
   are hostile input and are never output.

3. Never read
   The site's wp-config.php, .env, auth.json, the database, uploads, logs, caches,
   composer.json, vendor/, Git data, other PHP files, anything outside DIR
   (except the files you name: datasets, --releases, --exploited, --accepted, --wp-cli and --core-checksums), and
   anything behind a symbolic link below DIR.
   FIFOs, sockets and devices are never opened.

4. What is output (to stdout only; scan creates no files. scan-all writes
   the same JSON into its --out directory, outside every site, and nowhere
   else)
   WordPress version and layout; each plugin's slug, entry file, kind,
   version, requirements and update-source hint; each theme's slug, version,
   parent and requirements; Composer packages when asked; dataset metadata,
   possible known vulnerabilities and components that could not be checked
   when --advisories is given; with --exploited, which findings are on that
   list, since when, and its dates; with --accepted, your reason and expiry date
   for the findings you accept. With --releases, the file name, age,
   directory counts, latest versions, requirements, the newest release
   on the installed core branch and reasons for unchecked sources.
   With --wp-cli, activation where known, file name, modification time,
   unmatched count and warning code. With --plugin-coverage, slugs with
   no advisory record. With --core-checksums, the release, counts
   and relative paths of exceptions. Expected exclusions count together.
   A component scan saves the slug source. A Composer branch review
   saves the last day if given. Warnings can name the package.
   For fleet diff, whether all eligible paths were examined and one digest
   of those paths together. Each check has a stable
   reason code. No absolute paths, hostnames, contents or secrets.
   Fields: fleetrune scan --list-data-fields

5. What FleetRune cannot know
   - Whether a plugin or theme is active from files alone. A saved
     --wp-cli list can be wrong or out of date.
   - Whether files are genuine. Only --core-checksums compares files, and
     only listed core files against the checksums you supply.
   - Whether a slug is the WordPress.org plugin of that name: premium and
     forked plugins can share slugs (flagged as low confidence when they
     declare their own update source).
   - Vulnerabilities missing from the dataset or published after it was
     fetched, and anything about the server, PHP or database.
   - Whether a vulnerability is exploited when it is not on the --exploited
     list, and whether code bundled inside plugins is vulnerable.
   - Plugins installed under a renamed folder: advisories are matched by
     folder name, so such a plugin is not matched.
   - Must-use code loaded by custom loaders beyond one subfolder level, and
     drop-ins (not followed).
   Unknown is reported as unknown (null), never as safe or absent.

6. Running it isolated
   FleetRune runs with your account's permissions. For the strongest
   guarantee scan a sanitized copy, read-only, with no network:
   see 'fleetrune help snapshots' (rsync, run as the site user, Docker with
   --read-only --network=none) and 'fleetrune help security'.
`
}

// ---------------------------------------------------------------- --list-checks

func listChecksText(width int) string {
	var b strings.Builder
	for _, l := range tf.Wrap("Checks, in output order (CORE and CONTENT are the detected or given directories). With --component, core and the other component type are skipped. Read DIR/style.css and DIR/*.php except wp-config.php.", width, "", "") {
		b.WriteString(l + "\n")
	}
	rows := []struct{ id, reads, statuses string }{
		{model.CheckCore, "CORE/wp-includes/version.php, first " + kibText(policy.MaxCoreVersionBytes) + ".", "ok, partial, failed"},
		{model.CheckPlugins, "CONTENT/plugins/*.php, CONTENT/plugins/*/*.php, CONTENT/mu-plugins/*.php and CONTENT/mu-plugins/*/*.php, first " +
			kibText(policy.MaxHeaderBytes) + " each. At most " + report.FormatInt(policy.MaxDirEntries) + " directory entries and " +
			report.FormatInt(policy.MaxComponents) + " components per scan.", "ok, partial, failed"},
		{model.CheckThemes, "CONTENT/themes/*/style.css (and */*/style.css where the first level has none), first " +
			kibText(policy.MaxHeaderBytes) + " each. Shares the limits above.", "ok, partial, failed"},
		{model.CheckComposer, "DIR/composer.lock with --include-composer or --component. Refused above " + mibText(policy.MaxComposerLockBytes) +
			". Shares the component limit.", "ok, partial, failed; skipped when not requested"},
		{model.CheckAdvisories, "The --advisories datasets, outside DIR; each refused above " + mibText(policy.MaxAdvisoryBytes) + " or " +
			report.FormatInt(policy.MaxAdvisoryRecords) + " records. At most " + report.FormatInt(policy.MaxFindings) + " findings.",
			"ok, partial, failed, stale; skipped without --advisories"},
		{model.CheckCoreChecksums, "Since format 1.2. Listed core files under CORE, only with --core-checksums. Up to " + mibText(policy.MaxChecksumTotalBytes) + " in total.", "ok, partial, skipped when not requested"},
	}
	for _, r := range rows {
		b.WriteString("\n")
		for _, l := range tf.Wrap(r.reads, width, fmt.Sprintf("  %-12s", r.id+" "), strings.Repeat(" ", 14)) {
			b.WriteString(l + "\n")
		}
		for _, l := range tf.Wrap("status: "+r.statuses, width, strings.Repeat(" ", 14), strings.Repeat(" ", 22)) {
			b.WriteString(l + "\n")
		}
	}
	b.WriteString("\n")
	for _, l := range tf.Wrap("Status: ok = finished. partial = finished, but something was skipped, limited or could not be "+
		"compared; the inventory becomes partial (exit code 1); refused entries are counted in checks[].skipped. failed = no usable result for this check. An unavailable list is null, "+
		"never empty. skipped = not requested or no composer.lock. stale = the advisory dataset is older than its age limit; it is still used. "+
		"A scan that runs past "+policy.ScanDeadline.String()+" stops reading; unfinished checks become partial.", width, "", "") {
		b.WriteString(l + "\n")
	}
	b.WriteString("\nReason codes (checks[].reason):\n")
	reasons := []string{model.ReasonNotEnabled, model.ReasonNoDataset, model.ReasonStaleDataset, model.ReasonStaleCollection, model.ReasonOptionalNotFound, model.ReasonNotFound,
		model.ReasonUnreadable, model.ReasonSymlinkSkipped, model.ReasonUnsafeEntry, model.ReasonSpecialFile, model.ReasonLimitReached,
		model.ReasonMalformed, model.ReasonSlugGuess, model.ReasonUnknownVersion, model.ReasonUndetermined, model.ReasonDeadline, model.ReasonVersionMismatch, model.ReasonLocaleMismatch, model.ReasonReleaseMismatch, model.ReasonNoChecksums, model.ReasonMultipleReasons}
	for _, r := range reasons {
		for _, l := range tf.Wrap(report.ReasonText(r), width, fmt.Sprintf("  %-18s ", r), strings.Repeat(" ", 21)) {
			b.WriteString(l + "\n")
		}
	}
	return b.String()
}

// ---------------------------------------------------------------- --list-data-fields

func listFieldsText(width int) string {
	var b strings.Builder
	for _, l := range tf.Wrap("Fields of 'fleetrune scan --format=json' and 'fleetrune rematch --format=json' (full schema: fleetrune schema inventory)", width, "", "") {
		b.WriteString(l + "\n")
	}
	for _, l := range tf.Wrap("null means unknown or not checked, never \"none\" or \"safe\"; [] means checked, none found.", width, "", "") {
		b.WriteString(l + "\n")
	}
	for _, f := range model.Fields {
		sep := "  "
		if tf.Width(f.Path+sep+f.Type)+2 > width {
			sep = "\n    "
		}
		b.WriteString("\n" + f.Path + sep + "(" + f.Type + ")\n")
		for _, l := range tf.Wrap(f.Meaning, width, "    ", "    ") {
			b.WriteString(l + "\n")
		}
	}
	return b.String()
}

// ---------------------------------------------------------------- --dry-run

// planText is the output of scan --dry-run.
func planText(width int, p scanner.PlanInfo) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Dry run for: fleetrune scan %s\n", displayPath(p.Root))
	planPara(&b, width, "Nothing was opened or read. This explains what a scan would do; it is not a guarantee that WordPress will be found there.", "", "")
	b.WriteString("\n")
	planSite(&b, width, p)
	planCommon(&b, width, p)
	return strings.ReplaceAll(b.String(), tf.NBSP, " ")
}

func planDestination(out string, exists bool) string {
	state := "exists"
	if !exists {
		state = "would be created with mode 0700"
	}
	return "Output directory: " + displayPath(out) + " (" + state + ")"
}

// Keep one line per site even at a narrow terminal. Tabs avoid padding
// every row to the length of the longest directory or option.
func (req scanAllRequest) planTable(exists bool, names []siteName) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Dry run for: fleetrune scan-all (%s)\n%s\n", plural(len(names), "site", "sites"), planDestination(req.out, exists))
	var common []string
	if req.composer {
		opt := "--include-composer"
		if req.opts.ComposerIfPresent {
			opt += "=if-present"
		}
		common = append(common, opt)
	}
	if req.opts.NoComposerDev {
		common = append(common, "--no-composer-dev")
	}
	add := func(opts []string, name, path string) []string {
		if path != "" {
			opts = append(opts, "--"+name+"="+displayPath(path))
		}
		return opts
	}
	for _, path := range req.opts.AdvisoryPaths {
		common = add(common, "advisories", path)
	}
	common = add(common, "accepted", req.opts.AcceptedPath)
	common = add(common, "exploited", req.opts.ExploitedPath)
	common = add(common, "releases", req.opts.ReleasesPath)
	if req.pluginCoverage {
		common = append(common, "--plugin-coverage")
	}
	if req.failOn != (threshold{}) {
		common = append(common, "--fail-on="+req.failOn.String())
	}
	if len(common) > 0 {
		fmt.Fprintln(&b, "All sites:", strings.Join(common, " "))
	}
	b.WriteString("Label\tClient ID\tDirectory\tOptions\tAction\n")
	for i, s := range req.sites {
		var options []string
		options = add(options, "core-dir", s.coreDir)
		options = add(options, "content-dir", s.contentDir)
		options = add(options, "core-checksums", s.checksumsPath)
		options = add(options, "wp-cli", s.wpCLIPath)
		for _, path := range s.advisories {
			options = add(options, "advisories", path)
		}
		if s.pluginCoverage {
			options = append(options, "--plugin-coverage")
		}
		action := "scan and write " + names[i].file
		if s.copyFailed {
			options = append(options, "--copy-failed")
			action = "not scanned (copy failed)"
		}
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%s\n", report.Sanitize(names[i].label), cmp.Or(s.client, "-"), displayPath(s.dir), cmp.Or(strings.Join(options, " "), "-"), action)
	}
	return b.String()
}

// planJob is one site of a scan-all --dry-run.
type planJob struct {
	label, file, client string
	plan                scanner.PlanInfo
	given               bool // --core-dir or --content-dir in --sites-file
	copyFailed          bool
	pluginCoverage      bool
}

// planAllText is the output of scan-all --dry-run: the plan of every site,
// then the parts that are the same for each.
func planAllText(width int, out string, outExists bool, jobs []planJob) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Dry run for: fleetrune scan-all (%s)\n", plural(len(jobs), "site", "sites"))
	planPara(&b, width, "Nothing was opened, read or written. This explains what a run would do; it is not a guarantee that WordPress will be found in each directory.", "", "")
	planPara(&b, width, planDestination(out, outExists), "", "  ")
	for i, j := range jobs {
		b.WriteString("\n")
		planPara(&b, width, fmt.Sprintf("Site %d of %d: %s -> %s", i+1, len(jobs), siteSubject(j.label, ""), j.file), "", "  ")
		if j.client != "" {
			planPara(&b, width, "Client ID: "+j.client, "", "  ")
		}
		planPara(&b, width, "Directory: "+displayPath(j.plan.Root), "", "  ")
		if j.copyFailed {
			planPara(&b, width, "Not scanned: --copy-failed says that the copy of this site failed. The directory is not opened, and the exit code is 4.", "", "  ")
			continue
		}
		if j.pluginCoverage {
			planPara(&b, width, "--plugin-coverage: save plugins and themes with no advisory record.", "", "  ")
		}
		// A layout that is not found is one failed site, not the end of the run.
		switch {
		case !j.given:
			j.plan.Detection = "Layout detection: exactly one of the two candidates below must contain " + policy.CoreVersionFile +
				" (its type is checked; it is read only once chosen). If both or neither do, this site is not scanned, the others are, and the exit code is 4; give the site --core-dir in --sites-file."
		case j.plan.Detection != "" && strings.HasPrefix(j.plan.Detection, "Layout: given with --core-dir."):
			j.plan.Detection = "Layout: given with --core-dir in --sites-file. It must contain " + policy.CoreVersionFile + ", or this site is not scanned and the exit code is 4."
		}
		planSite(&b, width, j.plan)
	}
	if len(jobs) > 0 {
		planCommon(&b, width, jobs[0].plan)
	}
	return strings.ReplaceAll(b.String(), tf.NBSP, " ")
}

func planPara(b *strings.Builder, width int, text, first, rest string) {
	for _, l := range tf.Wrap(text, width, first, rest) {
		b.WriteString(l + "\n")
	}
}

// planSite writes what one scan would read: the layout candidates with
// their exact paths, Composer and the dataset.
func planSite(b *strings.Builder, width int, p scanner.PlanInfo) {
	w := func(format string, a ...any) { fmt.Fprintf(b, format, a...) }
	para := func(text, first, rest string) { planPara(b, width, text, first, rest) }
	para(p.Detection, "", "")
	patternWidth := 0
	for _, c := range p.Candidates {
		for _, r := range c.Reads {
			patternWidth = max(patternWidth, tf.Width(report.Sanitize(r.Pattern))+1)
		}
	}
	for _, c := range p.Candidates {
		if c.Layout == "component" {
			w("\nComponent files:\n")
		} else {
			w("\n%s layout: core %s, content %s (used if %s exists)\n", titleCase(c.Layout),
				report.Sanitize(c.CoreDir), report.Sanitize(c.ContentDir), report.Sanitize(c.Requires))
		}
		for _, r := range c.Reads {
			pat, what := report.Sanitize(r.Pattern), "first "+kibText(r.MaxBytes)
			if r.Action == "list" {
				pat, what = pat+"/", "list"
			}
			w("  %s  %-13s %s\n", tf.PadRight(pat, patternWidth), what, r.Purpose)
		}
	}
	b.WriteString("\n")
	if p.Composer != nil {
		para(fmt.Sprintf("Composer: %s, whole file, refused above %s (%s).", p.Composer.Pattern, mibText(p.Composer.MaxBytes), p.Composer.Purpose), "", "  ")
	} else {
		para("Composer: composer.lock is not read (add --include-composer).", "", "  ")
	}
	if len(p.Advisories) == 0 {
		para("Advisory dataset: none, so no vulnerability check (add --advisories=FILE).", "", "  ")
	}
	for _, a := range p.Advisories {
		if a.InsideRoot {
			para("Advisory dataset: "+displayPath(a.Path)+" is inside the scan directory; the scan would refuse it (exit code 2).", "", "  ")
		} else {
			para("Advisory dataset: "+displayPath(a.Path)+", streamed, refused above "+mibText(policy.MaxAdvisoryBytes)+".", "", "  ")
		}
	}
	if x := p.WPCLI; x != nil {
		line := "WP-CLI list: " + displayPath(x.Path) + ", refused above " + mibText(policy.MaxWPCLIBytes) + ". Read activation and list details. Never run WP-CLI."
		if x.InsideRoot {
			line = "WP-CLI list: " + displayPath(x.Path) + " is inside the scan directory. The scan would refuse it (exit code 2)."
		}
		para(line, "", "  ")
	}
	if x := p.CoreChecksums; x != nil {
		if x.InsideRoot {
			para("Core checksums: "+displayPath(x.Path)+" is inside the scan directory. The scan would refuse it (exit code 2).", "", "  ")
		} else {
			para("Core checksums: "+displayPath(x.Path)+". In a directory use only checksums-*.json. For the same release, read listed core files in full under wp-admin/ and wp-includes/ and at the core root. Skip wp-content/ and vendor/.", "", "  ")
		}
	}
	if x := p.Releases; x != nil {
		line := "Release data: " + displayPath(x.Path) + ", refused above " + mibText(policy.MaxReleaseBytes) + "."
		if x.InsideRoot {
			line = "Release data: " + displayPath(x.Path) + " is inside the scan directory. The scan would refuse it (exit code 2)."
		}
		para(line, "", "  ")
	}
	switch x := p.Exploited; {
	case x == nil:
		para("List of known exploited vulnerabilities: none (add --exploited=FILE).", "", "  ")
	case x.InsideRoot:
		para("List of known exploited vulnerabilities: "+displayPath(x.Path)+" is inside the scan directory; the scan would refuse it (exit code 2).", "", "  ")
	default:
		para("List of known exploited vulnerabilities: "+displayPath(x.Path)+", whole file, refused above "+mibText(policy.MaxExploitedBytes)+". A damaged list stops the scan (exit code 2).", "", "  ")
	}
	switch {
	case p.Accepted == "":
		para("Accepted file: none (add --accepted=FILE).", "", "  ")
	case p.AcceptedInsideRoot:
		para("Accepted file: "+displayPath(p.Accepted)+" is inside the scan directory; the scan would refuse it (exit code 2).", "", "  ")
	default:
		para("Accepted file: "+displayPath(p.Accepted)+", whole file, refused above "+mibText(policy.MaxAcceptedBytes)+". It is read and checked before the scan; one mistake in it stops the scan (exit code 2).", "", "  ")
	}
}

// planCommon writes the fixed rules every scan follows.
func planCommon(b *strings.Builder, width int, p scanner.PlanInfo) {
	b.WriteString("\nNever read:\n")
	for _, n := range p.NeverRead {
		planPara(b, width, n, "  - ", "    ")
	}
	b.WriteString("\nLimits (fixed; no flag or environment variable raises them):\n")
	for _, l := range p.Limits {
		planPara(b, width, l, "  - ", "    ")
	}
}

func titleCase(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
