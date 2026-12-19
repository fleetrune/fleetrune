## WordPress maintenance report: acme-shop (2026-12-15)

Scanned 2026-12-15 10:00 UTC with FleetRune 0.2.1. The scan reads files only; it does not log in to the site or run its code.

**Summary**

- **WordPress:** 6.7.1 (standard layout)
- **Plugins:** 7 (1 must-use)
- **Themes:** 3
- **Possible known vulnerabilities:** 2 in 2 components (1 high, 1 medium), plus 1 informational notice
- **Accepted vulnerabilities:** 2 (1 critical, 1 low)
- **Scan status:** complete

### Coverage

- Inventory: complete
- Versions: 10 of 11 known, unknown: legacy-gallery (plugin)
- Vulnerability data: used — core/plugins/themes: used (wordfence, download 1 day old, feed 1 day old, current), Composer: not used.

### Possible known vulnerabilities

2 possible known vulnerabilities in 2 components: 1 high, 1 medium, plus 1 informational notice (no severity rating); 2 accepted (1 critical, 1 low).

1 finding counts again, as its acceptance has expired. Fix it, or review it again and set a new date.

To check by hand: 1 component without advisory details.

**Work list**

- Update woocommerce (plugin) 8.2.0 → 8.2.1: 1 advisory, highest high
- Update gravityforms (plugin) 2.7.3 → at least 2.7.4: 1 advisory, highest medium — check the plugin's origin first (its Update URI points elsewhere, so the name may match another plugin)
- Check by hand legacy-gallery (plugin) (unconfirmed, severity unknown)

| Component | Installed | Critical | High | Medium | Low | No fix | Update to |
| --- | --- | --- | --- | --- | --- | --- | --- |
| woocommerce (plugin) | 8.2.0 | 0 | 1 | 0 | 0 | 0 | 8.2.1 |
| gravityforms (plugin) | 2.7.3 | 0 | 0 | 1 | 0 | 0 | at least 2.7.4 |

Next step: update each component to the version under "Update to", or later, and scan again. That clears every finding here that has a fix. Where it says "at least", a later version can be needed: the one named may still have a known vulnerability, one of the findings or another.

| Severity | Component | Installed | Fixed in | Advisory | Confidence | Acceptance | Title |
| --- | --- | --- | --- | --- | --- | --- | --- |
| High | woocommerce (plugin) | 8.2.0 | 8.2.1 | [CVE-2023-52222](<https://example.test/advisories/6c1f0a2e-0003>) |  |  | WooCommerce \<= 8.2.0 - Authenticated (Shop Manager+) SQL Injection via order search parameter in the admin dashboard |
| Medium | gravityforms (plugin) | 2.7.3 | 2.7.4 | [6c1f0a2e-0001](<https://example.test/advisories/6c1f0a2e-0001>) | low | expired 2026-12-14 | Gravity Forms \<= 2.7.3 - Unauthenticated PHP Object Injection |
| Informational | storefront (theme) | 4.1.0 | 4.1.1 | [6c1f0a2e-0005](<https://example.test/advisories/6c1f0a2e-0005>) |  |  | Storefront \<= 4.1.0 - Reflected Cross-Site Scripting |

Low confidence: the plugin declares its own update source (Update URI), so it may be a premium or forked plugin that only shares its slug with the one the advisory covers.

Informational notices carry no severity rating (CVSS 0 or rating None in the source). They are listed last, are not counted as vulnerabilities and never trigger --fail-on.

**Could not be checked:** legacy-gallery (plugin). Its installed version is unknown or could not be compared, so it was not found safe; check it by hand.

Advisory data: wordfence, 31,842 records, fetched 2026-12-14 09:30 UTC (1 day before this scan), feed updated 2026-12-14 06:00 UTC.

For data converted without --fetched-at, the fetch time is the modification time (file date).

### Accepted vulnerabilities

These findings were reviewed and accepted for the reasons given. They are not counted above, but the affected code is still installed.

| Severity | Component | Installed | Fixed in | Advisory | Accepted until | Reason | Title |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Critical | contact-form-7 (plugin) | 5.3.1 | 5.3.2 | [CVE-2020-35489](<https://example.test/advisories/6c1f0a2e-0002>) | 2027-01-31 | Uploads are switched off in the form. Checked by the \| web \<b\>team\</b\>. | Contact Form 7 \<= 5.3.1 - Unrestricted File Upload |
| Low | woocommerce (plugin) | 8.2.0 | no fix listed | [6c1f0a2e-0004](<https://example.test/advisories/6c1f0a2e-0004>) | 2026-12-15 | No fix exists. Only administrators see the page. | WooCommerce \<= 8.2.0 - Information Exposure |

### Plugins

| Plugin | Version | Requires | Notes |
| --- | --- | --- | --- |
| akismet | 5.3 |  |  |
| contact-form-7 | 5.3.1 | PHP 7.4+, WP 6.2+ | 1 accepted |
| gravityforms | 2.7.3 |  | 1 advisory (medium); custom update source |
| legacy-gallery | unknown |  |  |
| woocommerce | 8.2.0 |  | 1 advisory (high), 1 accepted |
| wordpress-seo | 21.5 |  |  |
| agency-loader | 1.2.0 |  | must-use |

### Themes

| Theme | Version | Parent | Notes |
| --- | --- | --- | --- |
| storefront | 4.1.0 |  | 1 informational notice |
| storefront-child | 1.0.0 | storefront |  |
| twentytwentyfour | 1.0 |  |  |

### About this report

- Activation: whether each plugin or theme is active is not known. Inactive code can still be reachable.
- Versions come from each component's own file headers and are not verified.
- Renamed plugin folders: advisories are matched by folder name, so a plugin installed under another folder name is not matched.
- No finding is not proof of security: custom code, premium plugins and recently disclosed issues may be missing from the advisory data.

Attribution required by the advisory data source: Contains vulnerability data from Wordfence Intelligence (synthetic test attribution).
