## WordPress maintenance report (2026-12-15)

Scanned 2026-12-15 10:00 UTC with FleetRune 0.1.0. The scan reads files only; it does not log in to the site or run its code.

**Summary**

- **WordPress:** 6.7.1 (bedrock layout)
- **Plugins:** 7 (1 must-use)
- **Themes:** 3
- **Composer packages:** 5
- **Possible known vulnerabilities:** not checked (no advisory dataset)
- **Scan status:** complete

### Coverage

- Inventory: complete
- Versions: 15 of 16 known, unknown: legacy-gallery (plugin)
- Vulnerability data: not used — core/plugins/themes: not used, Composer: not used.

### Possible known vulnerabilities

Vulnerability check not run (no advisory dataset). See: fleetrune help advisories

### Plugins

| Plugin | Version | Requires | Notes |
| --- | --- | --- | --- |
| akismet | 5.3 |  |  |
| contact-form-7 | 5.3.1 | PHP 7.4+, WP 6.2+ |  |
| gravityforms | 2.7.3 |  | custom update source |
| legacy-gallery | unknown |  |  |
| woocommerce | 8.2.0 |  |  |
| wordpress-seo | 21.5 |  |  |
| agency-loader | 1.2.0 |  | must-use |

### Themes

| Theme | Version | Parent |
| --- | --- | --- |
| storefront | 4.1.0 |  |
| storefront-child | 1.0.0 | storefront |
| twentytwentyfour | 1.0 |  |

### Composer packages

4 runtime, 1 development. Composer packages are listed but not checked for vulnerabilities.

| Package | Version | Group |
| --- | --- | --- |
| composer/installers | v2.2.0 | runtime |
| roots/wordpress | 6.7.1 | runtime |
| roots/wp-config | 1.0.0 | runtime |
| squizlabs/php\_codesniffer | 3.7.2 | development |
| vlucas/phpdotenv | dev-main | runtime |

### About this report

- Activation: whether each plugin or theme is active is not known. Inactive code can still be reachable.
- Versions come from each component's own file headers and are not verified.
- Renamed plugin folders: advisories are matched by folder name, so a plugin installed under another folder name is not matched.
- No finding is not proof of security: custom code, premium plugins and recently disclosed issues may be missing from the advisory data.
