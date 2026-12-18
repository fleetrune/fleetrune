---
title: "Layouts"
description: "Which directory layouts FleetRune recognises, and which flags to use for WordPress in a subdirectory or a moved content directory."
weight: 20
---

# Layouts

Most sites need no flags. This page is for the ones where `fleetrune scan`
stops with exit code 3, or where plugins are missing.

FleetRune recognises two layouts by looking for one regular file. It never
guesses from folder names, never follows `include` statements in PHP and
never searches deeper.

| Layout | Detected when this file exists | Core dir | Content dir |
| --- | --- | --- | --- |
| `standard` | `DIR/wp-includes/version.php` | `.` | `wp-content` |
| `bedrock` | `DIR/web/wp/wp-includes/version.php` | `web/wp` | `web/app` |
| `custom` | you gave `--core-dir` and/or `--content-dir` | as given | as given, or the default below |

Rules:

- Exactly one of the two candidates must exist. Both: exit 3 ("found two
  WordPress installations"). Neither: exit 3 ("no supported WordPress layout
  found"). `version.php` must be a regular file; a symbolic link there does
  not count.
- With `--core-dir`, that directory must contain `wp-includes/version.php`,
  or the scan exits 3. With `--content-dir` only, the core is detected as
  above and the layout is reported as `custom`.
- Default content directory when only `--core-dir` is given: `web/app` if
  the core dir is `web/wp`, otherwise `<core-dir>/wp-content`.
- Paths are relative to `DIR`, use `/`, and may not start with `/`, contain
  `..`, or contain empty or `.` parts. A lone `.` means `DIR` itself.
- A missing or unreadable content directory is not a layout error: the
  plugins and themes checks become `failed` with `not_found` or `unreadable`
  and their lists are `null` (never "zero plugins").

## Standard

```console
$ fleetrune scan testdata/sites/standard --format=json | jq -c .wordpress
{"layout":"standard","version":"6.7.1"}
```

## Bedrock

Detected automatically. Bedrock's own `web/wp/wp-content/` (bundled themes
and plugins it does not use) is ignored, because content is `web/app`.
Composer packages are listed only with `--include-composer`, and
[checked](../guides/check-composer-packages.md) only with a dataset for them:

```sh
fleetrune scan testdata/sites/bedrock --include-composer
```

If your Bedrock fork moved things, name both directories, for example
`--core-dir=public/wp --content-dir=public/app`.

## WordPress in a subdirectory

The `subdir` fixture has core in `wp/` and content in `content/` (the
"Giving WordPress its own directory" setup with a moved content directory).
Without overrides:

<!-- docs-check: exit 3 -->
```console
$ fleetrune scan testdata/sites/subdir
fleetrune: error: no supported WordPress layout found
  Looked for wp-includes/version.php in . (standard layout) and in web/wp (Bedrock).
  It must be a regular file: a symbolic link there is not followed and does not count.
  A Bedrock or other Composer site has no WordPress until composer install has run: run it (it installs what composer.lock lists), or scan the deployed copy.
  If WordPress lives in a subdirectory, say where core and wp-content are, for example:
    fleetrune scan testdata/sites/subdir --core-dir=wp --content-dir=wp-content
    fleetrune scan testdata/sites/subdir --core-dir=public/wp --content-dir=public/content
  If it is a directory of several sites: fleetrune scan-all --out=DIR testdata/sites/subdir/*/
  FleetRune never searches below the directory you give; see 'fleetrune scan testdata/sites/subdir --dry-run'.
```

The suggested directories are generic examples. Look at the site (the
`WP_CONTENT_DIR` constant in `wp-config.php`, or simply `ls`) and pass the
real ones:

```console
$ fleetrune scan testdata/sites/subdir --core-dir=wp --content-dir=content --format=json | jq -c '{wordpress, checks: [.checks[] | "\(.id)=\(.status)"]}'
{"wordpress":{"layout":"custom","version":"6.5.5"},"checks":["core=ok","plugins=ok","themes=ok","composer=skipped","advisories=skipped"]}
```

With only `--core-dir=wp`, content defaults to `wp/wp-content`, which does not
exist here, so plugins and themes are `failed not_found` and the scan exits 1:

```sh
fleetrune scan testdata/sites/subdir --core-dir=wp
```

## Two installations in one directory

<!-- docs-check: exit 3 -->
```console
$ fleetrune scan testdata/sites/ambiguous
fleetrune: error: found two WordPress installations in this directory; pick one
    .       standard layout: wp-includes/version.php, content in wp-content
    web/wp  Bedrock layout: web/wp/wp-includes/version.php, content in web/app
  Often one of them is a leftover copy; scan the one the web server uses:
    fleetrune scan testdata/sites/ambiguous --core-dir=.
    fleetrune scan testdata/sites/ambiguous --core-dir=web/wp --content-dir=web/app
```

```sh
fleetrune scan testdata/sites/ambiguous --core-dir=web/wp
fleetrune scan testdata/sites/ambiguous --core-dir=.
```

Passing only `--content-dir` does not resolve the ambiguity; the core must
be chosen with `--core-dir`.

## Not WordPress

A directory with `wp-includes/` and `wp-content/` folders but no
`version.php` is not WordPress to FleetRune:

<!-- docs-check: exit 3 -->
```sh
fleetrune scan testdata/sites/not-wordpress
```
