## Possible known vulnerabilities across the fleet

8 possible known vulnerabilities.

To check by hand: 1 component without advisory details.

### Work list

- bedrock: Remove evil/pack (composer, development) 5.0.2 (malicious package): 1 advisory, highest critical
- acme-shop: Update contact-form-7 (plugin) 5.3.1 → at least 5.3.2: 1 advisory, highest critical
- bedrock: Update twig/twig (composer) 3.14.0 → 3.14.1: 1 advisory, highest high
- packages: Update twig/twig (composer) 3.13.0 → 3.14.1: 1 advisory, highest high
- acme-shop: Update woocommerce (plugin) 8.2.0 → at least 8.2.1 (some findings have no fix): 2 advisories, highest high
- bedrock: Update woocommerce (plugin) 8.2.0 → 8.2.1: 1 advisory, highest high
- packages: Update woocommerce/woocommerce (composer) 8.2.0 → 8.2.1: 1 advisory, highest high
- bedrock: Check by hand composer acme/branch dev-main (unconfirmed, severity unknown)

| Severity | Site | Component | Installed | Fixed in | Update to | Advisory | Related | Title |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Critical | bedrock | evil/pack (composer, development) | 5.0.2 | malicious package: remove it |  | [MAL-2026-0001](<https://example.test/advisories/MAL-2026-0001>) | The package itself is malware. Remove it, do not update it, and treat what it could reach (files, database, keys) as exposed. | Malicious code in evil/pack |
| Critical | acme-shop | contact-form-7 (plugin) | 5.3.1 | 5.3.2 | at least 5.3.2 | [CVE-2020-35489](<https://example.test/advisories/wf-cf7-0001>) |  | Contact Form 7 \<= 5.3.1 - Unrestricted File Upload |
| High | bedrock | twig/twig (composer) | 3.14.0 | 3.14.1 | 3.14.1 | [CVE-2026-20001](<https://example.test/advisories/GHSA-aaaa-0001-aaaa>) |  | Sandbox bypass in an example function |
| High | packages | twig/twig (composer) | 3.13.0 | 3.14.1 | 3.14.1 | [CVE-2026-20001](<https://example.test/advisories/GHSA-aaaa-0001-aaaa>) |  | Sandbox bypass in an example function |
| High | packages | woocommerce/woocommerce (composer) | 8.2.0 | 8.2.1 | 8.2.1 | [CVE-2023-52222](<https://example.test/advisories/GHSA-aaaa-0002-aaaa>) |  | SQL injection by shop managers |
| High | acme-shop | woocommerce (plugin) | 8.2.0 | 8.2.1 | at least 8.2.1 | [CVE-2023-52222](<https://example.test/advisories/wf-woo-0001>) |  | WooCommerce \<= 8.2.0 - Authenticated (Shop Manager+) SQL Injection |
| High | bedrock | woocommerce (plugin) | 8.2.0 | 8.2.1 | 8.2.1 | [CVE-2023-52222](<https://example.test/advisories/wf-woo-0001>) | Same vulnerability as GHSA-aaaa-0002-aaaa (high, osv-packagist) in the Composer package woocommerce/woocommerce 8.2.0, fixed in 8.2.1. Update it with Composer. | WooCommerce \<= 8.2.0 - Authenticated (Shop Manager+) SQL Injection |
| Low | acme-shop | woocommerce (plugin) | 8.2.0 | no fix listed |  | [wf-woo-0002](<https://example.test/advisories/wf-woo-0002>) |  | WooCommerce \<= 8.2.0 - Information Exposure |

Not checked for vulnerabilities: dental.

Only Composer packages checked, not core, plugins and themes: packages.

Only partly checked (acme/branch (Composer package) has a version that cannot be compared (dev-main)): bedrock.

Composer packages not listed or checked: acme-shop.

_Attribution required by the advisory data source: Contains vulnerability data from Wordfence Intelligence (synthetic test attribution)._

_Attribution required by the advisory data source: Contains data from an example advisory database (synthetic test attribution)._
