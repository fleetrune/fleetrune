## Fleet summary (2026-12-15)

4 sites: 2 critical and 5 high findings on 3 sites.

Coverage: 4 of 4 inventories complete, 24 of 24 versions known, vulnerability data used on 3 sites, stale on 0, 3 sites with gaps.

- **Sites:** 4
- **With possible known vulnerabilities:** 3
- **Partial scans:** 2
- **Not checked for vulnerabilities:** 1
- **Possible known vulnerabilities:** 8 (2 critical, 5 high, 1 low; 1 without a fix)
- **Composer packages:** checked on 2 of 4 sites; on 1 of them nothing else was, so plugins, themes and core are unknown there.

### Top vulnerable components

| Component | Sites | Worst | Findings | Update to |
| --- | ---: | --- | ---: | --- |
| composer evil/pack | 1 | Critical | 1 | remove it |
| plugin contact-form-7 | 1 | Critical | 1 | at least 5.3.2 |
| plugin woocommerce | 2 | High | 3 | at least 8.2.1 (some unfixed) |
| composer twig/twig | 2 | High | 2 | 3.14.1 |
| composer woocommerce/woocommerce | 1 | High | 1 | 8.2.1 |

"At least" means that a later version can be needed: the one named may still have a known vulnerability, one of the findings or another.

### Sites

| Site | WordPress | Plugins | Themes | Critical | High | Medium | Low | Status | Scanned | Advisory data |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | --- |
| bedrock | 6.7.1 | 1 | 0 | 1 | 2 | 0 | 0 | partial | 2026-12-15 (3h) | 47h |
| acme-shop | 6.7.1 | 4 | 1 | 1 | 1 | 0 | 1 | complete | 2026-12-15 (3h) | 23h |
| packages | 6.7.1 | 1 | 0 | 0 | 2 | 0 | 0 | partial | 2026-12-15 (3h) | 47h |
| dental | 6.4.3 | 2 | 1 | - | - | - | - | complete | 2026-12-10 (4d) | none |
| **Total** |  | **8** | **2** | **2** | **5** | **0** | **1** | 2 partial |  |  |

"-" means not available: the list could not be read, or the site was scanned without an advisory dataset. With a Composer dataset as well, "Advisory data" is the age of the older one.

### WordPress versions

| Version | Sites |
| --- | ---: |
| 6.7.1 | 3 |
| 6.4.3 | 1 |

_Attribution required by the advisory data source: Contains vulnerability data from Wordfence Intelligence (synthetic test attribution)._

_Attribution required by the advisory data source: Contains data from an example advisory database (synthetic test attribution)._
