## Possible known vulnerabilities across the fleet

5 possible known vulnerabilities.

### Work list

- acme-shop: Update contact-form-7 (plugin) 5.3.1 → at least 5.3.2: 1 advisory, highest critical
- clinic: Update contact-form-7 (plugin) 5.3.1 → at least 5.3.2: 1 advisory, highest critical
- Bäckerei Müller: Update elementor (plugin) 3.6.0 → at least 3.6.3: 1 advisory, highest high
- events: Update elementor (plugin) 3.6.0 → at least 3.6.3: 1 advisory, highest high
- acme-shop: Update woocommerce (plugin) 8.2.0 → at least 8.2.1: 1 advisory, highest high

| Severity | Site | Component | Installed | Fixed in | Update to | Advisory | Title |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Critical | acme-shop | contact-form-7 (plugin) | 5.3.1 | 5.3.2 | at least 5.3.2 | [CVE-2020-35489](<https://example.test/advisories/wf-cf7-0001>) | Contact Form 7 \<= 5.3.1 - Unrestricted File Upload |
| Critical | clinic | contact-form-7 (plugin) | 5.3.1 | 5.3.2 | at least 5.3.2 | [CVE-2020-35489](<https://example.test/advisories/wf-cf7-0001>) | Contact Form 7 \<= 5.3.1 - Unrestricted File Upload |
| High | Bäckerei Müller | elementor (plugin) | 3.6.0 | 3.6.3 | at least 3.6.3 | [CVE-2022-1329](<https://example.test/advisories/wf-elem-0001>) | Elementor 3.6.0 - 3.6.2 - Authenticated Remote Code Execution |
| High | events | elementor (plugin) | 3.6.0 | 3.6.3 | at least 3.6.3 | [CVE-2022-1329](<https://example.test/advisories/wf-elem-0001>) | Elementor 3.6.0 - 3.6.2 - Authenticated Remote Code Execution |
| High | acme-shop | woocommerce (plugin) | 8.2.0 | 8.2.1 | at least 8.2.1 | [CVE-2023-52222](<https://example.test/advisories/wf-woo-0001>) | WooCommerce \<= 8.2.0 - Authenticated (Shop Manager+) SQL Injection |

4 other open findings are not shown because of --min-severity=high. 1 informational notice is also left out.

Not checked for vulnerabilities: dental.

Composer packages listed but not checked for vulnerabilities: events.

Only partly checked (plugins check: symlink\_skipped; themes check: not\_found): clinic.

_Attribution required by the advisory data source: Contains vulnerability data from Wordfence Intelligence (synthetic test attribution)._
