## Maintenance changes: gallery

Compared scans from 2026-11-15 10:00 UTC and 2026-12-15 10:00 UTC.

> The two scans used different advisory data, so some changes in findings may come from the data rather than from the site.

### Updated

| Component | From | To |
| --- | --- | --- |
| WordPress core | 6.6.2 | 6.7.1 |
| akismet (plugin) | 5.2 | 5.3 |
| contact-form-7 (plugin) | 5.3.1 | 5.3.2 |
| storefront (theme) | 4.1.0 | 4.0.0 (downgrade) |

### Added

| Component | To |
| --- | --- |
| redirection (plugin) | 5.4.2 |

### Removed

| Component | From |
| --- | --- |
| old-slider (plugin) | 1.4.0 |

### Vulnerabilities

1 resolved, 2 new (1 of them accepted), 2 now accepted, 2 no longer accepted (1 expired, 1 withdrawn).

| Change | Severity | Component | Advisory | Acceptance | Title |
| --- | --- | --- | --- | --- | --- |
| Resolved | Critical | contact-form-7 (plugin) | [CVE-2020-35489](<https://example.test/advisories/wf-cf7-0001>) |  | Contact Form 7 \<= 5.3.1 - Unrestricted File Upload |
| New | Low | redirection (plugin) | [wf-redir-0001](<https://example.test/advisories/wf-redir-0001>) |  | Redirection \<= 5.4.2 - Missing Authorization |
| New, accepted | Low | woocommerce (plugin) | [wf-woo-0005](<https://example.test/advisories/wf-woo-0005>) | until 2027-06-30 | WooCommerce \<= 8.2.0 - Synthetic wf-woo-0005 |
| Accepted | Medium | woocommerce (plugin) | [wf-woo-0004](<https://example.test/advisories/wf-woo-0004>) | until 2027-06-30 | WooCommerce \<= 8.2.0 - Synthetic wf-woo-0004 |
| Accepted | Low | woocommerce (plugin) | [wf-woo-0002](<https://example.test/advisories/wf-woo-0002>) | until 2027-06-30 | WooCommerce \<= 8.2.0 - Information Exposure |
| Expired | High | woocommerce (plugin) | [CVE-2023-52222](<https://example.test/advisories/wf-woo-0001>) | expired 2026-11-30 | WooCommerce \<= 8.2.0 - Authenticated (Shop Manager+) SQL Injection |
| Withdrawn | Medium | woocommerce (plugin) | [wf-woo-0003](<https://example.test/advisories/wf-woo-0003>) |  | WooCommerce \<= 8.2.0 - Synthetic wf-woo-0003 |

_Attribution required by the advisory data source: Contains vulnerability data from Wordfence Intelligence (synthetic test attribution)._
