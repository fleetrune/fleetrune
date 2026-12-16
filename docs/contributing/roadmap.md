# Roadmap

What 0.1 contains, and what is planned. **Plans are plans:** nothing below
"Planned" exists yet, dates are not promised, and priorities may change.

## 0.1 (released)

Scanner (`fleetrune scan`):

- Standard and Bedrock layout detection; `--core-dir`/`--content-dir`
  overrides; refusal of ambiguous trees.
- WordPress core version, plugins (folder and single-file), must-use
  plugins (including subfolders loaded by Bedrock's autoloader), themes
  (including one level of grouping), with WordPress's own header rules.
- Optional Composer packages from `composer.lock` (`--include-composer`).
- Offline vulnerability matching for core, plugins and themes against a
  local dataset (`--advisories`), PHP-compatible version comparison,
  per-branch "fixed in" versions, confidence labels, `undetermined`,
  staleness (fetch and feed age), informational notices, `--fail-on`.
- Text, JSON (schema 1.0) and Markdown output; `--label`; `--dry-run`,
  `--explain`, `--list-checks`, `--list-data-fields`.
- Confined read-only file access on Linux (`openat2`) and macOS
  (`O_NOFOLLOW_ANY`); fixed limits; partial results with reason codes;
  exit codes 0 to 5.

Fleet and tooling:

- `fleetrune scan-all`: scan a list of sites into one directory of
  inventories and print a fleet summary.
- `fleetrune fleet summary|findings|components|find|diff` over saved
  inventories, in text, Markdown, CSV and JSON.
- `fleetrune validate`, `fleetrune schema`, built-in help topics.
- `fleetrune-advisories fetch|convert|inspect` for the Wordfence
  Intelligence v3 feed (run against the live feed once, see
  [what was checked](../reference/advisory-dataset.md#tested-against-the-live-feed)).
- Dockerfiles for scratch-based scanner and fetcher images; reproducible
  builds (`make repro`); releases with signed archives and images, SBOMs,
  build provenance and a Homebrew cask (complete since 0.1.1).
- Examples: sites file for `scan-all`, safe rsync snapshot, CI templates
  for GitHub Actions and GitLab CI, systemd units.

The problems found in an internal adversarial test pass have been fixed or
explicitly accepted (see [Threat model](../security/threat-model.md)). An external audit
is wanted but not scheduled.

## In the source, not released yet

- `fleetrune-upload`: a separate program that shows what an inventory holds, can
  leave out the label and the Composer packages, and sends only approved reports to
  FleetRune Cloud ([guide](../guides/upload-to-cloud.md)). The hosted service is not
  publicly available yet. The scanner gains no network access.

## Planned

Each item is a plan with no committed date.

| Item | What it would do | Notes |
| --- | --- | --- |
| Accepted vulnerabilities file | A file you pass explicitly that lists vulnerabilities you have reviewed and accepted, each with a reason and an expiry date. Accepted findings stop triggering `--fail-on` but stay visible in every report, in their own section | Aimed at 0.2. Never read from a scanned site; expired entries count again. Until then, use `--fail-on=high` (see [findings without a fix](../reference/matching.md#findings-without-a-fix)) and, in CI, a [list of accepted findings](../guides/ci.md#accept-a-finding-you-have-reviewed) |
| Composer advisories via OSV | Match `composer.lock` packages against OSV advisories (Packagist ecosystem) | Aimed at 0.2. The fetcher would gain an OSV source; the scanner stays offline |
| SSH / snapshot adapter | Agency-controlled collection of snapshots from servers on a schedule, with server-side restrictions | 0.3 or later. Separate process and permissions |
| Windows | Confined scanning on Windows, once there is an implementation with equivalent guarantees (no reparse points followed, handle-relative opens) and tests | Until then `scan` refuses to run on Windows |
| Bounded checksum verification | Optional comparison of core files against published checksums from an explicitly supplied file | 0.2 or later |

## Non-goals

The scanner will not do these, by design:

- run PHP, WP-CLI or any other program;
- read the database, `wp-config.php`, `.env` or other credentials, so it
  will not know which plugins are active;
- access the network, send telemetry or update itself;
- search the disk for WordPress installations;
- change, update or repair a site;
- detect malware or modified files, or prove that a site is secure;
- load plugins, remote configuration or downloaded checks.

Ideas and requests: open an issue (no real site data, see
[CONTRIBUTING.md](../../CONTRIBUTING.md)).
