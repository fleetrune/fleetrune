## Possible known vulnerabilities across the fleet

7 possible known vulnerabilities.

2 findings count again, as their acceptance has expired.

To check by hand: 1 component without advisory details.

### Work list

- clinic: Update contact-form-7 (plugin) 5.3.1 → 5.3.2: 1 advisory, highest critical
- events: Update elementor (plugin) 3.6.0 → at least 3.6.3: 1 advisory, highest high
- acme-shop: Update woocommerce (plugin) 8.2.0 → 8.2.1 (some findings have no fix): 2 advisories, highest high
- events: Update WordPress core 6.5.0 → at least 6.5.5: 1 advisory, highest medium
- events: Update astra (theme) 4.1.0 → at least 4.1.1: 1 advisory, highest medium
- events: Update gravityforms (plugin) 2.7.3 → at least 2.7.4: 1 advisory, highest medium — check the plugin's origin first (its Update URI points elsewhere, so the name may match another plugin)
- clinic: Check by hand legacy-booking (plugin) (unconfirmed, severity unknown)

| Severity | Site | Component | Installed | Fixed in | Update to | Advisory | Confidence | Acceptance | Title |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Critical | clinic | contact-form-7 (plugin) | 5.3.1 | 5.3.2 | 5.3.2 | [CVE-2020-35489](<https://example.test/advisories/wf-cf7-0001>) |  | expired 2026-12-14 | Contact Form 7 \<= 5.3.1 - Unrestricted File Upload |
| High | events | elementor (plugin) | 3.6.0 | 3.6.3 | at least 3.6.3 | [CVE-2022-1329](<https://example.test/advisories/wf-elem-0001>) |  |  | Elementor 3.6.0 - 3.6.2 - Authenticated Remote Code Execution |
| High | acme-shop | woocommerce (plugin) | 8.2.0 | 8.2.1 | 8.2.1 (1 unfixed) | [CVE-2023-52222](<https://example.test/advisories/wf-woo-0001>) |  | expired 2026-12-01 | WooCommerce \<= 8.2.0 - Authenticated (Shop Manager+) SQL Injection |
| Medium | events | WordPress core | 6.5.0 | 6.5.5 | at least 6.5.5 | [CVE-2024-6307](<https://example.test/advisories/wf-core-0001>) |  |  | WordPress Core \< 6.5.5 - Authenticated (Contributor+) Stored Cross-Site Scripting via HTML API |
| Medium | events | gravityforms (plugin) | 2.7.3 | 2.7.4 | at least 2.7.4 | [wf-gf-0001](<https://example.test/advisories/wf-gf-0001>) | low |  | Gravity Forms \<= 2.7.3 - Unauthenticated PHP Object Injection |
| Medium | events | astra (theme) | 4.1.0 | 4.1.1 | at least 4.1.1 | [wf-astra-0001](<https://example.test/advisories/wf-astra-0001>) |  |  | Astra \<= 4.1.0 - Reflected Cross-Site Scripting |
| Low | acme-shop | woocommerce (plugin) | 8.2.0 | no fix listed |  | [wf-woo-0002](<https://example.test/advisories/wf-woo-0002>) |  |  | WooCommerce \<= 8.2.0 - Information Exposure |

### Accepted vulnerabilities

Accepted when the sites were scanned, and not counted above. The affected code is still installed.

| Severity | Site | Component | Installed | Fixed in | Update to | Advisory | Accepted until | Reason | Title |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Critical | acme-shop | contact-form-7 (plugin) | 5.3.1 | 5.3.2 | 5.3.2 | [CVE-2020-35489](<https://example.test/advisories/wf-cf7-0001>) | 2027-01-31 | Uploads are off | Contact Form 7 \<= 5.3.1 - Unrestricted File Upload |
| High | bakery | elementor (plugin) | 3.6.0 | 3.6.3 | 3.6.3 | [CVE-2022-1329](<https://example.test/advisories/wf-elem-0001>) | 2027-06-30 | Only admins log in | Elementor 3.6.0 - 3.6.2 - Authenticated Remote Code Execution |
| Informational | bakery | hello-elementor (theme) | 2.8.1 | 2.8.2 |  | [wf-hello-0001](<https://example.test/advisories/wf-hello-0001>) | 2026-12-15 | Headers are set by the proxy | Hello Elementor \<= 2.8.1 - Missing Security Headers (informational) |

Not checked for vulnerabilities: dental.

Composer packages listed but not checked for vulnerabilities: events.

Only partly checked (plugins check: symlink\_skipped; themes check: not\_found): clinic.

_Attribution required by the advisory data source: Contains vulnerability data from Wordfence Intelligence (synthetic test attribution)._
