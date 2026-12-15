---
title: Know what runs on your WordPress sites
description: Documentation for FleetRune, an offline command-line scanner that lists what is installed in WordPress sites and which versions have known vulnerabilities.
lead: FleetRune is a command-line scanner. It lists the WordPress core, plugins and themes of a site from its files, and compares the versions with vulnerability data you downloaded beforehand.
---

## What it reads

The core version file, the first 8 KiB of plugin files and theme stylesheets, and `composer.lock` if you ask for it. It never opens the site's `wp-config.php` or `.env`, and it does not read the database. The patterns are compiled in. [Every file read and every field reported](../../docs/security/data-collection.md)

## The scanner has no network code

`fleetrune` cannot open a connection, because the code for it is not in the program. Vulnerability data is downloaded by a second program, `fleetrune-advisories`, which never reads a site. [Run it isolated and check this yourself](../../docs/security/isolation.md)

## No external audit yet

FleetRune is pre-release software, and no outside party has audited it. The threat model lists the protections, how each is tested and the risks that remain. [Threat model](../../docs/security/threat-model.md)
