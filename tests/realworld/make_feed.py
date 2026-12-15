#!/usr/bin/env python3
"""Write wordfence-realworld-feed.json: a hand-made feed in the Wordfence
Intelligence v3 production format (see internal/feed/wordfence.go).

Records 01-08 and 12 model real, public vulnerabilities with their real CVE
IDs and affected/fixed versions. Records whose title says "(synthetic
bounds)" use bounds chosen to exercise inclusive/exclusive edges against
the versions installed in the test sites, or are real issues whose exact
backport bounds we are not sure of. Advisory IDs and reference URLs are
made up (they do not resolve); CVSS scores are NVD's where known.

Usage: make_feed.py OUT.json
"""

import json
import sys

COPYRIGHTS = {
    "message": "This record contains material that is subject to copyright",
    "defiant": {
        "notice": "Copyright 2012-2026 Defiant Inc.",
        "license": "Defiant hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute this software vulnerability information. Any copy of the software vulnerability information you make for such purposes is authorized provided that you, include a hyperlink to this vulnerability record, and reproduce Defiant's copyright designation and this license in any such copy.",
        "license_url": "https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/",
    },
    "mitre": {
        "notice": "Copyright 1999-2026 The MITRE Corporation",
        "license": "CVE Usage: MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute Common Vulnerabilities and Exposures (CVE®). Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy.",
        "license_url": "https://www.cve.org/Legal/TermsOfUse",
    },
}

R = lambda f, fi, t, ti: (f, fi, t, ti)  # noqa: E731  from, from_incl, to, to_incl

# (n, type, slug, name, title, ranges, patched, cve, cvss score, rating)
ADVISORIES = [
    (1, "plugin", "contact-form-7", "Contact Form 7",
     "Contact Form 7 <= 5.3.1 - Unrestricted File Upload",
     [R("*", True, "5.3.1", True)], ["5.3.2"], "CVE-2020-35489", 9.8, "Critical"),
    (2, "plugin", "elementor", "Elementor Website Builder",
     "Elementor 3.6.0 - 3.6.2 - Authenticated (Subscriber+) Remote Code Execution via Onboarding module",
     [R("3.6.0", True, "3.6.2", True)], ["3.6.3"], "CVE-2022-1329", 9.9, "Critical"),
    (3, "plugin", "ultimate-member", "Ultimate Member",
     "Ultimate Member <= 2.6.6 - Unauthenticated Privilege Escalation via User Meta",
     [R("*", True, "2.6.6", True)], ["2.6.7"], "CVE-2023-3460", 9.8, "Critical"),
    (4, "plugin", "essential-addons-for-elementor-lite", "Essential Addons for Elementor",
     "Essential Addons for Elementor 5.4.0 - 5.7.1 - Unauthenticated Privilege Escalation via password reset",
     [R("5.4.0", True, "5.7.1", True)], ["5.7.2"], "CVE-2023-32243", 9.8, "Critical"),
    (5, "plugin", "loginizer", "Loginizer",
     "Loginizer < 1.6.4 - Unauthenticated SQL Injection",
     [R("*", True, "1.6.4", False)], ["1.6.4"], "CVE-2020-27615", 9.8, "Critical"),
    (6, "core", "wordpress", "WordPress",
     "WordPress Core 4.7.0 - 4.7.1 - Unauthenticated Content Injection via REST API",
     [R("4.7.0", True, "4.7.1", True)], ["4.7.2"], "CVE-2017-1001000", 7.5, "High"),
    (7, "core", "wordpress", "WordPress",
     "WordPress Core < 5.8.3 - SQL Injection via WP_Query (synthetic bounds for the 4.7 branch)",
     [R("5.8", True, "5.8.3", False), R("4.7", True, "4.7.22", False)], ["5.8.3", "4.7.22"],
     "CVE-2022-21661", 7.5, "High"),
    (8, "plugin", "wp-super-cache", "WP Super Cache",
     "WP Super Cache <= 1.7.1 - Authenticated (Admin+) Remote Code Execution",
     [R("*", True, "1.7.1", True)], ["1.7.2"], "CVE-2021-24209", 7.2, "High"),
    (9, "plugin", "woocommerce", "WooCommerce",
     "WooCommerce 3.3.0 - 5.5.0 - Unauthenticated SQL Injection (synthetic bounds: backport releases not modelled)",
     [R("3.3.0", True, "5.5.0", True)], ["5.5.1"], "CVE-2021-32790", 7.5, "High"),
    (10, "plugin", "duplicator", "Duplicator",
     "Duplicator <= 1.3.26 - Unauthenticated Arbitrary File Download (synthetic bounds)",
     [R("*", True, "1.3.26", True)], ["1.3.28"], "CVE-2020-11738", 7.5, "High"),
    (11, "plugin", "elementor", "Elementor Website Builder",
     "Elementor - Authenticated Stored Cross-Site Scripting (synthetic bounds: two ranges, 3.0.0 inclusive)",
     [R("*", True, "2.9.14", True), R("3.0.0", True, "3.0.0", True)], ["3.0.1"], None, 6.4, "Medium"),
    (12, "theme", "twentyfifteen", "Twenty Fifteen",
     "Twenty Fifteen < 1.2 - DOM-based Cross-Site Scripting via Genericons example.html",
     [R("*", True, "1.2", False)], ["1.2"], "CVE-2015-3429", 6.1, "Medium"),
    (13, "plugin", "akismet", "Akismet Anti-spam",
     "Akismet < 4.1.6 - Information Exposure (synthetic bounds: exclusive upper edge at 4.1.6)",
     [R("*", True, "4.1.6", False)], ["4.1.6"], None, 5.3, "Medium"),
    (14, "plugin", "wordpress-seo", "Yoast SEO",
     "Yoast SEO > 15.0 - 15.1.1 - Reflected XSS (synthetic bounds: exclusive lower edge at 15.0)",
     [R("15.0", False, "15.1.1", True)], ["15.2"], None, 6.1, "Medium"),
    (15, "theme", "astra", "Astra",
     "Astra <= 2.0.0 - Authenticated (Contributor+) Stored XSS (synthetic bounds)",
     [R("*", True, "2.0.0", True)], ["2.0.1"], None, 3.5, "Low"),
    (16, "theme", "twentyseventeen", "Twenty Seventeen",
     "Twenty Seventeen > 1.0 - 1.1 - Missing Authorization (synthetic bounds: exclusive lower edge)",
     [R("1.0", False, "1.1", True)], ["1.2"], None, 4.3, "Medium"),
    (17, "plugin", "hello-dolly", "Hello Dolly",
     "Hello Dolly - Informational test record, no fix (synthetic bounds, unrated)",
     [R("*", True, "*", True)], [], None, None, None),
    (18, "plugin", "woocommerce", "WooCommerce",
     "WooCommerce <= 5.0.0-beta - Pre-release only issue (synthetic bounds: 5.0.0 > 5.0.0-beta)",
     [R("*", True, "5.0.0-beta", True)], ["5.0.0"], None, 5.0, "Medium"),
    (19, "plugin", "jetpack", "Jetpack",
     "Jetpack 16.5 exactly (synthetic bounds: matches the current release in site a, unrated, no fix)",
     [R("16.5", True, "16.5", True)], [], None, None, None),
]


def record(a):
    n, typ, slug, name, title, ranges, patched, cve, score, rating = a
    uid = "f0000000-0000-4000-8000-%012d" % n
    av = {}
    for f, fi, t, ti in ranges:
        key = "%s%s, %s%s" % ("[" if fi else "(", f, t, "]" if ti else ")")
        av[key] = {"from_version": f, "from_inclusive": fi, "to_version": t, "to_inclusive": ti}
    rec = {
        "id": uid,
        "title": title,
        "software": [{
            "type": typ, "name": name, "slug": slug, "affected_versions": av,
            "patched": bool(patched), "patched_versions": patched,
            "remediation": "Update to version %s, or a newer patched version" % patched[0] if patched else "No known patch available.",
        }],
        "informational": False,
        "description": "Hand-made FleetRune real-world test record. See tests/realworld/make_feed.py.",
        "references": ["https://www.wordfence.com/threat-intel/vulnerabilities/id/%s?source=api-prod" % uid],
        "cwe": {"id": 20, "name": "Improper Input Validation", "description": "Test record."},
        "cvss": {"vector": "", "score": score, "rating": rating} if score is not None else None,
        "cve": cve,
        "cve_link": "https://www.cve.org/CVERecord?id=%s" % cve if cve else "",
        "researchers": [],
        "published": "2026-01-%02d 10:00:00" % n,
        "updated": "2026-11-%02d 10:00:00" % n,
        "copyrights": COPYRIGHTS,
    }
    return uid, rec


def main():
    feed = dict(record(a) for a in ADVISORIES)
    with open(sys.argv[1], "w") as f:
        json.dump(feed, f, indent=2, ensure_ascii=False)
        f.write("\n")


if __name__ == "__main__":
    main()
