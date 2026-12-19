---
title: "Bedrock and symlinked deploys"
description: "Scan Bedrock and other Composer projects, and sites that a deploy tool publishes through a current symlink."
weight: 140
---

# Bedrock and symlinked deploys

Point FleetRune at the deployed release, or at the `current` link itself.
Bedrock is recognised without flags.

## Bedrock and other Composer projects

Bedrock is detected automatically (`web/wp/wp-includes/version.php`; content
in `web/app`). The plugins and themes reported are the ones on disk in
`web/app`, which is what WordPress loads, whatever `composer.json` says.

`--include-composer` adds the packages from `composer.lock` at the scan
root, with their group (`runtime` for `packages`, `development` for
`packages-dev`):

```sh
fleetrune scan testdata/sites/bedrock --include-composer --format=markdown
```

- The packages are listed, not checked, until you add a dataset for them:
  [check Composer packages](check-composer-packages.md). WordPress plugins installed
  through `wpackagist-plugin/*` are checked as plugins in `web/app`, with the Wordfence
  data.
- Only `name` and `version` are read from each package; URLs, `dist`,
  `source`, `notification-url`, scripts and descriptions are never output.
  `composer.json`, `auth.json` and `vendor/` are never opened.
- Package names can reveal private code (`acme/private-toolkit` in the
  fixture). That is why it is opt-in; review before sharing.
- On a site without `composer.lock`, `--include-composer` reports the
  composer check as `skipped` with reason `not_found`; the scan is not made
  partial by it. For a mixed fleet use `scan-all --include-composer=if-present`.
  Then a missing lockfile gives `optional_not_found` and no coverage gap.
  An unreadable or malformed lockfile still counts as a gap.
- A Bedrock repository checkout has no `web/wp` and no plugins until
  `composer install` has run: scan the deployed release, not the repository.

## Sites deployed with a current symlink

Capistrano, Deployer and Trellis deploy each release into its own directory
and point a `current` symlink at the active one. Shared files (uploads,
`.env`, sometimes `wp-config.php` or cache plugins) are symlinked from a
`shared/` directory into every release.

On Windows give the real release directory. The [Windows scanner](../reference/limits-and-platforms.md#windows)
refuses a `current` link or junction, even on the way to the site.
If your deployment renames a directory above the site, wait for the scan
to finish. NTFS blocks that rename while the site directory is open.

On Linux and macOS scan the `current` link itself. The scan directory may be a symlink: it is
resolved once, at the start, so the whole scan reads one release even if a
deploy switches the link meanwhile. Below that, no symlink is followed.

Try it on a copy of the Bedrock fixture with shared uploads.

```sh
deploy=$(mktemp -d)
mkdir "$deploy/releases" "$deploy/shared"
cp -R testdata/sites/bedrock "$deploy/releases/20261215093000"
cd "$deploy"
ln -s releases/20261215093000 current
mv current/web/app/uploads shared/uploads
ln -s "$deploy/shared/uploads" current/web/app/uploads
```

```console
$ readlink current
releases/20261215093000
$ fleetrune scan current --format=json | jq -c '{layout: .wordpress.layout, plugins: (.plugins|length), checks: [.checks[] | "\(.id)=\(.status)"]}'
{"layout":"bedrock","plugins":6,"checks":["core=ok","plugins=ok","themes=ok","composer=skipped","advisories=skipped"]}
```

The uploads symlink does not matter: uploads are never read. After adding a
plugin that is a symlink into `shared/` (a pattern some teams use for cache
plugins):

```sh
mkdir shared/cache
ln -s "$deploy/shared/cache" current/web/app/plugins/w3-total-cache
```

```console
$ fleetrune scan current --format=json | jq -c '{plugins: [.plugins[].slug], check: .checks[1]}'
fleetrune: warning: plugins check is partial (symlink_skipped): one or more symbolic links were not followed. 1 plugin folder or file was not inspected (1 symbolic link). It is not listed below and was not checked for vulnerabilities. Rename or resolve it and rescan, or check it by hand.
{"plugins":["akismet","query-monitor","wordpress-seo","bedrock-autoloader","disallow-indexing","register-theme-directory"],"check":{"id":"plugins","status":"partial","reason":"symlink_skipped","skipped":[{"reason":"symlink_skipped","count":1}]}}
```

`symlink_skipped` means: there is something where a plugin, must-use plugin
or theme could be, it is a symbolic link, and FleetRune did not follow it, so
whatever it points to is not in the list. The scan is partial (exit 1). The
report does not name the link (names of refused entries are not output); find
it with (run in the deploy root from the test above):

```console
$ find current/web/app/plugins/ current/web/app/mu-plugins/ current/web/app/themes/ -maxdepth 2 -type l
current/web/app/plugins/w3-total-cache
```

Then either scan the link's target as part of a snapshot where it is a real
directory, or accept the partial result knowing exactly what is missing.
Following links would let any site direct the scanner to read anywhere on
the disk, so there is no option to do it.

## Next

- [Layouts](../reference/layouts.md): moved directories, WordPress in a subdirectory, two installations.
- [Scan a snapshot](scan-a-snapshot.md), where a link can be replaced with a real directory.
