## Maintenance changes: gallery

Compared scans from 2026-11-15 10:00 UTC and 2026-12-15 10:00 UTC.

> The two scans used different advisory data, so some changes in findings may come from the data rather than from the site.

### Updated

| Component | From | To |
| --- | --- | --- |
| WordPress core | 6.6.2 | 6.7.1 |
| plugin akismet | 5.2 | 5.3 |
| plugin contact-form-7 | 5.3.1 | 5.3.2 |
| theme storefront | 4.1.0 | 4.0.0 (downgrade) |

### Added

| Component | To |
| --- | --- |
| plugin redirection | 5.4.2 |

### Removed

| Component | From |
| --- | --- |
| plugin old-slider | 1.4.0 |

### Vulnerabilities

1 resolved, 1 new.

| Change | Severity | Component | Advisory | Title |
| --- | --- | --- | --- | --- |
| Resolved | Critical | plugin contact-form-7 | [CVE-2020-35489](<https://example.test/advisories/wf-cf7-0001>) | Contact Form 7 \<= 5.3.1 - Unrestricted File Upload |
| New | Low | plugin redirection | [wf-redir-0001](<https://example.test/advisories/wf-redir-0001>) | Redirection \<= 5.4.2 - Missing Authorization |

_Attribution required by the advisory data source: Contains vulnerability data from Wordfence Intelligence (synthetic test attribution)._
