---
title: Know what runs on your WordPress sites
description: Documentation for FleetRune, an offline command-line scanner that lists what is installed in WordPress sites and which versions have known vulnerabilities.
lead: FleetRune lists WordPress core, plugins and themes from the site files. Check for known vulnerabilities, find updates and compare core files offline with data you download beforehand.
---

## What it reads

The core version file, the first 8 KiB of plugin files and theme stylesheets, and `composer.lock` if you ask for it. With `--core-checksums` it also reads listed core files. It never opens the site's `wp-config.php` or `.env`, and it does not read the database. The patterns are compiled in. [Every file read and every field reported](../../docs/security/data-collection.md)

## The scanner has no network code

`fleetrune` cannot open a connection, because the code for it is not in the program. Vulnerability data is downloaded by a second program, `fleetrune-advisories`, which never reads a site. [Run it isolated and check this yourself](../../docs/security/isolation.md)

## No external audit yet

FleetRune is new, and no outside party has audited it. The threat model lists the protections, how each is tested and the risks that remain. [Threat model](../../docs/security/threat-model.md)
