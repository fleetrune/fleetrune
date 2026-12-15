# Real-world accuracy test

Checks `fleetrune scan` against real WordPress software instead of the
synthetic fixtures in `testdata/`: real core releases, about 50 real plugins
and 12 real themes from WordPress.org, a hand-assembled Bedrock project and
the leftovers real sites collect. The expected inventory comes from
`groundtruth.py`, an independent Python re-implementation of WordPress's own
discovery rules, written from the WordPress source and not from FleetRune's
Go code.

## Run it

<!-- docs-check: skip (downloads about 350 MB from wordpress.org and github.com) -->
```sh
python3 tests/realworld/run.py --work /path/outside/the/repo
```

Needs Go (to build both binaries), Python 3 (standard library only), network
access to wordpress.org, downloads.wordpress.org and github.com for the first
run, and `php` for the PHP cross-checks. Use PHP 8.4.28 or later
(`--php /path/to/php`): PHP 8.4.14 and earlier do not drop a trailing `.` in
`version_compare()`, and FleetRune follows the newer php-src; with an older
PHP those pairs are reported as "PHP-dependent" instead of failing.

First run: about 350 MB of downloads, a few minutes. Later runs reuse
`WORK/dl` and take about a minute (most of it hashing the 100,000 files of the
site trees before and after scanning). Exit code 0 when every result matches
`EXPECTED` in `run.py`; the full results are in `WORK/report.json`.

`--resolve` re-resolves every "latest" download to today's version and
rewrites `manifest.json`. Without it the run uses the pinned versions and
checks each archive's SHA-256.

## What is downloaded, and what is run

Only https URLs on wordpress.org, downloads.wordpress.org and github.com
(archive links redirect to codeload.github.com) are allowed (`fetch.py`).
`manifest.json` lists every URL, version and SHA-256.

**Nothing downloaded is executed.** Archives are extracted with Python's
`zipfile` after checking each member path (no absolute paths, `..`, symlinks
or special files), each into its own folder under `WORK/extract/`. The
downloaded PHP is only read: by FleetRune, by `groundtruth.py`, and by
`headers_check.php`, a script written for this test that applies WordPress's
header regex with `file_get_contents()` and never includes a downloaded file.
`vercmp.php` only calls `version_compare()` on strings. Composer is never run;
the Bedrock `composer.lock` is written by hand in `build.py`.

## Sites (`sites.py`, assembled by `build.py` under `WORK/sites/`)

| Site | Core | Contents |
| --- | --- | --- |
| `a-modern` | latest (7.2) | 40 popular plugins, 10 themes plus bundled ones, an old WooCommerce in a renamed `woocommerce-old` folder, bundled `hello.php` and the `hello-dolly/` plugin, child themes (one whose parent is missing), copies of twentytwentyfour with CRLF, CR-only and UTF-8 BOM `style.css`, a mu-plugins folder with a loader, a sub-folder plugin it loads, a file without headers, Health Check's real mu-plugin and a "Silence is golden" `index.php` |
| `b-legacy58` | 5.8 | plugin versions from 2020-2023 (Contact Form 7 5.3.1, WooCommerce 5.0.0, Elementor 3.0.0, Yoast 15.0, Akismet 4.1.6, Ultimate Member 2.6.6, ...), Astra 2.0.0, Twenty Seventeen 1.0, the same mu-plugins setup |
| `b-legacy47` | 4.7.1 | Akismet 3.3, Contact Form 7 5.3.2, Elementor 3.6.2, bundled themes |
| `c-bedrock` | latest | Bedrock 1.32.0 skeleton, core in `web/wp` without `wp-content` (as `roots/wordpress-no-content` installs it), plugins and themes in `web/app`, `bedrock-autoloader.php`, a plugin in `mu-plugins/wp-crontrol/`, autoloader in `vendor/`, hand-written `composer.lock` (packages and packages-dev) |
| `d-messy` | 5.8 | Finder and browser duplicate folders (`akismet copy`, `contact-form-7 (1)`), a double-nested upload, macOS `._*` and `__MACOSX` files, a symlink to a plugin outside the site, a non-ASCII folder name, a second plugin header in `hello-dolly/`, a theme group folder, a theme folder without `style.css`, a `style.css` without `Theme Name` |
| `e-custom` | 4.7.1 | core in `wp/`, content in `content/` (scanned with `--core-dir`/`--content-dir`; without them the scan must exit 3) |

No real plugin among about 100 checked has two top-level files with a
`Plugin Name` header, so `d-messy` adds one by hand. No real theme in the
set has a BOM or CRLF `style.css`; three real plugins have CRLF main files
(Classic Editor, WP Fastest Cache, Duplicator 1.3.26).

## Scripts

| File | Part | What it does |
| --- | --- | --- |
| `run.py` | all | builds, downloads, assembles, runs everything, summary and exit code |
| `fetch.py`, `sites.py`, `build.py` | setup | resolve and download, site recipes, assembly |
| `groundtruth.py` | 2 | WordPress's `get_plugins()`, `get_mu_plugins()`, `get_file_data()`, `search_theme_directories()`, `WP_Theme` errors and `$wp_version`, plus the must-use plugins in subfolders that Bedrock's autoloader loads, as JSON: `groundtruth.py SITE [--core-dir= --content-dir=]` |
| `headers_check.php`, `headers_crosscheck.py` | 2 | the same header regex in real PHP over every candidate file; must agree with the Python |
| `compare.py` | 3 | scan vs ground truth: both, missing, extra, field mismatches, recall, precision |
| `behaviour.py` | 4 | exit code, status, time, control characters and table alignment in text and markdown, `fleetrune validate`, byte-identical reruns, tree unchanged (hash, mode, size, mtime, ctime, inode of every entry) |
| `make_feed.py`, `wordfence-realworld-feed.json` | 5 | the hand-made Wordfence-format feed (19 records; real CVEs and bounds where known, "(synthetic bounds)" in the title otherwise) |
| `vulns.py`, `vercmp.php` | 5 | expected findings from the ground truth and PHP `version_compare()`, compared with the scanner; `--fail-on` at every level, with the full feed and a medium/low subset |
| `versions.py`, `versioncompare_test.go` | 6 | every version string in the downloads (headers, Stable tags, changelog headings) and supplementary PHP edge forms; pairs checked with PHP and `advisory.CompareVersions`; strings refused by `advisory.ValidVersion`. The Go test skips unless `FLEETRUNE_REALWORLD_VERSIONS` is set |

## Expected results (pinned manifest, December 2026)

- Recall and precision 1.0 on `a-modern`, `b-legacy58`, `b-legacy47`,
  `c-bedrock` and `e-custom`; no field mismatches (version, requires_php,
  requires_wordpress, parent, origin_hint, slug, core version, Composer).
- `d-messy`: 4 plugins missing by design (names outside `[A-Za-z0-9._-]` and a
  symlink, see `docs/security/data-collection.md`), status partial, exit code 1.
- Must-use plugins in `mu-plugins/<dir>/` (Bedrock's autoloader) are
  eligible components and listed by FleetRune (`a-modern`, `b-legacy58` and
  `c-bedrock` have one each).
- Scan time well under 0.5 s per site; output identical between runs;
  trees unchanged.
- Findings exactly as PHP predicts. Every "fixed in" version is above the
  installed one: the core advisory patched on two branches (CVE-2022-21661,
  5.8.3 and 4.7.22) reports 5.8.3 on WordPress 5.8 (`b-legacy58`,
  `d-messy`) and 4.7.22 on 4.7.1 (`b-legacy47`).
- No version comparison mismatch with PHP 8.4.28; the only refused real
  string is the readme "Stable tag: trunk".
