## Possible known vulnerabilities across the fleet

9 possible known vulnerabilities, plus 1 informational notice.

To check by hand: 1 component without advisory details.

### Work list

- acme-shop: Update contact-form-7 (plugin) 5.3.1 → at least 5.3.2: 1 advisory, highest critical
- clinic: Update contact-form-7 (plugin) 5.3.1 → at least 5.3.2: 1 advisory, highest critical
- Bäckerei Müller: Update elementor (plugin) 3.6.0 → at least 3.6.3: 1 advisory, highest high
- events: Update elementor (plugin) 3.6.0 → at least 3.6.3: 1 advisory, highest high
- acme-shop: Update woocommerce (plugin) 8.2.0 → at least 8.2.1 (some findings have no fix): 2 advisories, highest high
- events: Update WordPress core 6.5.0 → at least 6.5.5: 1 advisory, highest medium
- events: Update astra (theme) 4.1.0 → at least 4.1.1: 1 advisory, highest medium
- events: Update gravityforms (plugin) 2.7.3 → at least 2.7.4: 1 advisory, highest medium — check the plugin's origin first (its Update URI points elsewhere, so the name may match another plugin)
- clinic: Check by hand legacy-booking (plugin) (unconfirmed, severity unknown)

| Severity | Site | Component | Installed | Fixed in | Update to | Advisory | Confidence | Title |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Critical | acme-shop | contact-form-7 (plugin) | 5.3.1 | 5.3.2 | at least 5.3.2 | [CVE-2020-35489](<https://example.test/advisories/wf-cf7-0001>) |  | Contact Form 7 \<= 5.3.1 - Unrestricted File Upload |
| Critical | clinic | contact-form-7 (plugin) | 5.3.1 | 5.3.2 | at least 5.3.2 | [CVE-2020-35489](<https://example.test/advisories/wf-cf7-0001>) |  | Contact Form 7 \<= 5.3.1 - Unrestricted File Upload |
| High | Bäckerei Müller | elementor (plugin) | 3.6.0 | 3.6.3 | at least 3.6.3 | [CVE-2022-1329](<https://example.test/advisories/wf-elem-0001>) |  | Elementor 3.6.0 - 3.6.2 - Authenticated Remote Code Execution |
| High | events | elementor (plugin) | 3.6.0 | 3.6.3 | at least 3.6.3 | [CVE-2022-1329](<https://example.test/advisories/wf-elem-0001>) |  | Elementor 3.6.0 - 3.6.2 - Authenticated Remote Code Execution |
| High | acme-shop | woocommerce (plugin) | 8.2.0 | 8.2.1 | at least 8.2.1 | [CVE-2023-52222](<https://example.test/advisories/wf-woo-0001>) |  | WooCommerce \<= 8.2.0 - Authenticated (Shop Manager+) SQL Injection |
| Medium | events | WordPress core | 6.5.0 | 6.5.5 | at least 6.5.5 | [CVE-2024-6307](<https://example.test/advisories/wf-core-0001>) |  | WordPress Core \< 6.5.5 - Authenticated (Contributor+) Stored Cross-Site Scripting via HTML API |
| Medium | events | gravityforms (plugin) | 2.7.3 | 2.7.4 | at least 2.7.4 | [wf-gf-0001](<https://example.test/advisories/wf-gf-0001>) | low | Gravity Forms \<= 2.7.3 - Unauthenticated PHP Object Injection |
| Medium | events | astra (theme) | 4.1.0 | 4.1.1 | at least 4.1.1 | [wf-astra-0001](<https://example.test/advisories/wf-astra-0001>) |  | Astra \<= 4.1.0 - Reflected Cross-Site Scripting |
| Low | acme-shop | woocommerce (plugin) | 8.2.0 | no fix listed |  | [wf-woo-0002](<https://example.test/advisories/wf-woo-0002>) |  | WooCommerce \<= 8.2.0 - Information Exposure |
| Informational | Bäckerei Müller | hello-elementor (theme) | 2.8.1 | 2.8.2 |  | [wf-hello-0001](<https://example.test/advisories/wf-hello-0001>) |  | Hello Elementor \<= 2.8.1 - Missing Security Headers (informational) |

Not checked for vulnerabilities: dental.

Composer packages listed but not checked for vulnerabilities: events.

Only partly checked (plugins check: symlink\_skipped; themes check: not\_found): clinic.

_Attribution required by the advisory data source: Contains vulnerability data from Wordfence Intelligence (synthetic test attribution)._
