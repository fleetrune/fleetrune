## WordPress maintenance report: acme-shop (2026-12-15)

Scanned 2026-12-15 10:00 UTC with FleetRune 0.1.0. The scan reads files only; it does not log in to the site or run its code.

**Summary**

- **WordPress:** 6.7.1 (bedrock layout)
- **Plugins:** 2
- **Themes:** 1
- **Composer packages:** 6
- **Possible known vulnerabilities:** 1 in 1 component (1 high)
- **Scan status:** partial (Composer advisory data stale: 44 days)

> **Partial scan.** 1 check is partial, so the results below may be missing items.
>
> - Vulnerability check (partial): More than one kind of problem occurred, such as skipped symlinks, special files or unsafe names, unreadable files, limits or unknown versions.

### Coverage

- Inventory: complete
- Versions: 10 of 10 known
- Vulnerability data: used (partial check) — core/plugins/themes: not used, Composer: used (osv-packagist, download 44 days old, stale).

### Possible known vulnerabilities

> **Not checked:** No advisory dataset for WordPress core, plugins and themes was given, so only Composer packages were checked.

1 possible known vulnerability in 1 component: 1 high.

**Work list**

- Update guzzlehttp/guzzle (composer) 7.4.4 → at least 7.4.5: 1 advisory, highest high

| Component | Installed | Critical | High | Medium | Low | No fix | Update to |
| --- | --- | --- | --- | --- | --- | --- | --- |
| guzzlehttp/guzzle (composer) | 7.4.4 | 0 | 1 | 0 | 0 | 0 | at least 7.4.5 |

Next step: update each component to the version under "Update to", or later, and scan again. That clears every finding here that has a fix. Update Composer packages with Composer, so that composer.lock changes too. Where it says "at least", a later version can be needed: the one named may still have a known vulnerability, one of the findings or another.

| Severity | Component | Installed | Fixed in | Advisory | Title |
| --- | --- | --- | --- | --- | --- |
| High | guzzlehttp/guzzle (composer) | 7.4.4 | 7.4.5 | [CVE-2026-10002](<https://example.test/advisories/GHSA-aaaa-0002-aaaa>) | CURLOPT\_HTTPAUTH option not cleared on change of origin |

Composer advisory data: osv-packagist, 7,376 records, fetched 2026-11-01 05:30 UTC (44 days before this scan).

For data converted without --fetched-at, the fetch time is the modification time (file date).

> **Warning:** The Composer advisory data was older than the allowed age when this scan ran. Advisories published since it was fetched are missing. Refresh it with: fleetrune-advisories fetch --source=osv-packagist --out-dir="$HOME/fleetrune/data"

### Plugins

| Plugin | Version |
| --- | --- |
| akismet | 5.3 |
| woocommerce | 8.8.4 |

### Themes

| Theme | Version |
| --- | --- |
| storefront | 4.1.0 |

### Composer packages

5 runtime, 1 development. Checked by name and locked version.

| Package | Version | Group | Notes |
| --- | --- | --- | --- |
| acme/mailer | 1.0.0 | runtime |  |
| evil/intercom | 5.0.2 | runtime |  |
| guzzlehttp/guzzle | 7.4.4 | runtime | 1 advisory (high) |
| phpunit/phpunit | 9.5.0 | development |  |
| roots/wordpress | 6.7.1 | runtime | not checked here: see WordPress core |
| woocommerce/woocommerce | 8.8.4 | runtime |  |

### About this report

- Activation: whether each plugin or theme is active is not known. Inactive code can still be reachable.
- Versions come from each component's own file headers and are not verified.
- Renamed plugin folders: advisories are matched by folder name, so a plugin installed under another folder name is not matched.
- Composer packages: only those in composer.lock are checked, at the version locked there. WordPress core is never checked as a package, only by its installed version, and code bundled inside plugins is not checked.
- No finding is not proof of security: custom code, premium plugins and recently disclosed issues may be missing from the advisory data.

Attribution required by the Composer advisory data source: Contains data from an example advisory database under an example licence (synthetic test attribution).
