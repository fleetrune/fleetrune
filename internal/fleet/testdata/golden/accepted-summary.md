## Fleet summary (2026-12-15)

6 sites: 1 critical and 2 high findings on 3 sites.

Coverage: 5 of 6 inventories complete, 33 of 34 versions known, vulnerability data used on 5 sites, stale on 1, 4 sites with gaps.

- **Sites:** 6
- **With possible known vulnerabilities:** 3
- **Partial scans:** 1
- **Not checked for vulnerabilities:** 1
- **Possible known vulnerabilities:** 7 (1 critical, 2 high, 3 medium, 1 low; 1 without a fix)
- **Composer packages:** listed but not checked for vulnerabilities: events.
- **Accepted vulnerabilities, not counted above:** 3 (1 critical, 1 high, 1 informational)

2 findings count again, as their acceptance has expired: clinic, acme-shop.

1 acceptance expires within 30 days: hello-elementor wf-hello-0001 on 2026-12-15 (1 site).

### Top vulnerable components

| Component | Sites | Worst | Findings | Update to |
| --- | ---: | --- | ---: | --- |
| plugin contact-form-7 | 1 | Critical | 1 | 5.3.2 |
| plugin woocommerce | 1 | High | 2 | 8.2.1 (some unfixed) |
| plugin elementor | 1 | High | 1 | at least 3.6.3 |
| WordPress core | 1 | Medium | 1 | at least 6.5.5 |
| plugin gravityforms | 1 | Medium | 1 | at least 2.7.4 |
| theme astra | 1 | Medium | 1 | at least 4.1.1 |

"At least" means that a later version can be needed: the one named may still have a known vulnerability, one of the findings or another.

### Sites

| Site | WordPress | Plugins | Themes | Critical | High | Medium | Low | Accepted | Status | Scanned | Advisory data |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | --- |
| clinic | 6.7.1 | 3 | - | 1 | 0 | 0 | 0 | 0 | partial | 2026-12-13 (2d) | 25h |
| events | 6.5.0 | 4 | 2 | 0 | 1 | 3 | 0 | 0 | complete | 2026-12-15 (4h) | 22h |
| acme-shop | 6.7.1 | 4 | 1 | 0 | 1 | 0 | 1 | 1 | complete | 2026-12-15 (3h) | 23h |
| dental | 6.4.3 | 2 | 1 | - | - | - | - | - | complete | 2026-12-10 (4d) | none |
| bakery | 6.6.2 | 4 | 1 | 0 | 0 | 0 | 0 | 2 | complete | 2026-12-14 (28h) | 25h |
| florist | 6.7.1 | 2 | 1 | 0 | 0 | 0 | 0 | 0 | complete | 2026-12-12 (3d) | 12d stale |
| **Total** |  | **19** | **6** | **1** | **2** | **3** | **1** | **3** | 1 partial |  |  |

"-" means not available: the list could not be read, or the site was scanned without an advisory dataset.

### WordPress versions

| Version | Sites |
| --- | ---: |
| 6.7.1 | 3 |
| 6.6.2 | 1 |
| 6.5.0 | 1 |
| 6.4.3 | 1 |

_Attribution required by the advisory data source: Contains vulnerability data from Wordfence Intelligence (synthetic test attribution)._
