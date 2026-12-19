## WordPress maintenance report: acme-shop (2026-12-15)

Scanned 2026-12-15 10:00 UTC with FleetRune 0.1.0. The scan reads files only; it does not log in to the site or run its code.

**Summary**

- **WordPress:** 6.7.1 (bedrock layout)
- **Plugins:** 2
- **Themes:** 1
- **Composer packages:** 6
- **Possible known vulnerabilities:** 5 in 5 components (2 critical, 1 high, 1 medium, 1 low)
- **Scan status:** partial

> **Partial scan.** 1 check is partial, so the results below may be missing items.
>
> - Vulnerability check (partial): Some installed versions could not be compared with the advisory data.

### Coverage

- Inventory: complete
- Versions: 10 of 10 known
- Vulnerability data: used (partial check) — core/plugins/themes: used (wordfence, download 1 day old, feed 1 day old, current), Composer: used (osv-packagist, download 4 hours old, feed 6 hours old, current).

### Possible known vulnerabilities

5 possible known vulnerabilities in 5 components: 2 critical, 1 high, 1 medium, 1 low.

To check by hand: 1 component without advisory details.

**Work list**

- Remove evil/intercom (composer) 5.0.2 (malicious package): 1 advisory, highest critical
- Update phpunit/phpunit (composer, development) 9.5.0 → at least 9.5.1: 1 advisory, highest critical
- Update guzzlehttp/guzzle (composer) 7.4.4 → at least 7.4.5: 1 advisory, highest high
- Update woocommerce (plugin) 8.8.4 → at least 8.8.5: 1 advisory, highest medium
- Update woocommerce/woocommerce (composer) 8.8.4 → at least 8.9.0: 1 advisory, highest low
- Check by hand composer acme/mailer dev-main (unconfirmed, severity unknown)

| Component | Installed | Critical | High | Medium | Low | No fix | Update to |
| --- | --- | --- | --- | --- | --- | --- | --- |
| evil/intercom (composer) | 5.0.2 | 1 | 0 | 0 | 0 | 0 | remove it |
| phpunit/phpunit (composer, development) | 9.5.0 | 1 | 0 | 0 | 0 | 0 | at least 9.5.1 |
| guzzlehttp/guzzle (composer) | 7.4.4 | 0 | 1 | 0 | 0 | 0 | at least 7.4.5 |
| woocommerce (plugin) | 8.8.4 | 0 | 0 | 1 | 0 | 0 | at least 8.8.5 |
| woocommerce/woocommerce (composer) | 8.8.4 | 0 | 0 | 0 | 1 | 0 | at least 8.9.0 |

First remove the packages marked "remove it": they are malware, and no update makes them safe. Next step: update each component to the version under "Update to", or later, and scan again. That clears every finding here that has a fix. Update Composer packages with Composer, so that composer.lock changes too. Where it says "at least", a later version can be needed: the one named may still have a known vulnerability, one of the findings or another.

| Severity | Component | Installed | Fixed in | Advisory | Related | Title |
| --- | --- | --- | --- | --- | --- | --- |
| Critical | evil/intercom (composer) | 5.0.2 | malicious package: remove it | [MAL-2026-0001](<https://example.test/advisories/MAL-2026-0001>) | The package itself is malware. Remove it, do not update it, and treat what it could reach (files, database, keys) as exposed. | Malicious code in evil/intercom (Packagist) |
| Critical | phpunit/phpunit (composer, development) | 9.5.0 | 9.5.1 | [GHSA-aaaa-0003-aaaa](<https://example.test/advisories/GHSA-aaaa-0003-aaaa>) |  | Remote code execution through a file in the vendor folder |
| High | guzzlehttp/guzzle (composer) | 7.4.4 | 7.4.5 | [CVE-2026-10002](<https://example.test/advisories/GHSA-aaaa-0002-aaaa>) |  | CURLOPT\_HTTPAUTH option not cleared on change of origin |
| Medium | woocommerce (plugin) | 8.8.4 | 8.8.5 | [CVE-2026-10001](<https://example.test/advisories/6c1f0a2e-0101>) | Same vulnerability as GHSA-aaaa-0001-aaaa (medium, osv-packagist) in the Composer package woocommerce/woocommerce 8.8.4, fixed in 8.8.5. Update it with Composer. | WooCommerce 8.8.0 - 8.9.2 - Reflected Cross-Site Scripting |
| Low | woocommerce/woocommerce (composer) | 8.8.4 | 8.9.0 | [GHSA-aaaa-0004-aaaa](<https://example.test/advisories/GHSA-aaaa-0004-aaaa>) | Probably the same software as plugin woocommerce, which is installed too. | Order notes shown to other customers |

Development packages marked "development" count like any other: they reach a server unless Composer installs with --no-dev.

**Could not be checked:** composer acme/mailer dev-main. It is locked to a branch such as dev-main, or its advisory could not be read completely, so it was not found safe; check it by hand.

Advisory data: wordfence, 31,842 records, fetched 2026-12-14 09:30 UTC (1 day before this scan), feed updated 2026-12-14 06:00 UTC.

Composer advisory data: osv-packagist, 7,376 records, fetched 2026-12-15 05:30 UTC (4 hours before this scan), feed updated 2026-12-15 04:00 UTC.

For data converted without --fetched-at, the fetch time is the modification time (file date).

### Plugins

| Plugin | Version | Notes |
| --- | --- | --- |
| akismet | 5.3 |  |
| woocommerce | 8.8.4 | 1 advisory (medium) |

### Themes

| Theme | Version |
| --- | --- |
| storefront | 4.1.0 |

### Composer packages

5 runtime, 1 development. Checked by name and locked version.

| Package | Version | Group | Notes |
| --- | --- | --- | --- |
| acme/mailer | dev-main | runtime | could not be checked |
| evil/intercom | 5.0.2 | runtime | 1 advisory (critical) |
| guzzlehttp/guzzle | 7.4.4 | runtime | 1 advisory (high) |
| phpunit/phpunit | 9.5.0 | development | 1 advisory (critical) |
| roots/wordpress | 6.7.1 | runtime | not checked here: see WordPress core |
| woocommerce/woocommerce | 8.8.4 | runtime | 2 advisories (medium) |

### About this report

- Activation: whether each plugin or theme is active is not known. Inactive code can still be reachable.
- Versions come from each component's own file headers and are not verified.
- Renamed plugin folders: advisories are matched by folder name, so a plugin installed under another folder name is not matched.
- Composer packages: only those in composer.lock are checked, at the version locked there. WordPress core is never checked as a package, only by its installed version, and code bundled inside plugins is not checked.
- No finding is not proof of security: custom code, premium plugins and recently disclosed issues may be missing from the advisory data.

Attribution required by the advisory data source: Contains vulnerability data from Wordfence Intelligence (synthetic test attribution).

Attribution required by the Composer advisory data source: Contains data from an example advisory database under an example licence (synthetic test attribution).
