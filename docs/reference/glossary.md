---
title: "Glossary"
description: "The words that FleetRune and these pages use: slug, inventory, dataset, advisory, finding, partial, known exploited and more."
weight: 15
---

# Glossary

Short explanations, with a link to the page that has the details.

## Accepted finding

A [finding](#finding) you have looked at and decided to live with, with a reason and an end
date. It stays in every report but does not count for `--fail-on`.
[Accept findings](../guides/accept-findings.md).

## Advisory

A published note that certain versions of a plugin, theme, package or WordPress itself have a
vulnerability. It often has a [CVE number](#cve). A [dataset](#dataset) is a list of advisories.

## Component

Anything FleetRune lists with a version: WordPress core, a plugin, a must-use plugin, a theme or
a Composer package.

## Composer package

A PHP library that a site installs with the tool Composer. The file `composer.lock` names each
package and its version. Sites built with Bedrock have one; most others do not.
[Check Composer packages](../guides/check-composer-packages.md).

## CVE

A public number for one vulnerability, such as CVE-2020-35489. The same number means the same
vulnerability, whoever writes about it.

## CVSS

A score from 0 to 10 for how bad a vulnerability can be. Above 0 it is rated low, medium, high or
critical. It says nothing about whether attackers use the vulnerability; for that, see
[known exploited](#known-exploited).

## Dataset

A file of vulnerability data that a scan reads without a network. FleetRune contains none:
`fleetrune-advisories` fetches it. [Get vulnerability data](../guides/vulnerability-data.md).

## Exit code

A number a program ends with. Scripts, cron and CI systems act on it, and take every number except
`0` as a failure. In FleetRune `0` means that the command did its work, not that there are no
findings. `1` means [partial](#partial) and `5` means that `--fail-on` found something.
[All exit codes](exit-codes.md).

## Finding

An installed version that an [advisory](#advisory) covers. It is a *possible* known vulnerability,
by version: no proof that the site can be attacked.
[How matching works](matching.md).

## Fleet

All the sites you look after. The commands `fleetrune fleet ...` answer questions about many
saved [inventories](#inventory) at once.

## Inventory

The result of one scan of one site: what is installed, and which findings there are. Saved as a
JSON file, it can be read, compared and searched later without another scan.
[Inventory schema](inventory-schema.md).

## KEV

Short for "known exploited vulnerabilities". See [known exploited](#known-exploited).

## Known exploited

A vulnerability that attackers are known to use. The list is published by CISA, a US government
agency. A vulnerability that is not on it may still be used by attackers.
[See which findings are exploited](../guides/known-exploited.md).

## Label

The name you give a site, with `--label` or in a list of sites. It names the site in every report
and is how two results of the same site are matched.

## Must-use plugin

A plugin in the folder `mu-plugins`. WordPress loads it always, and the admin pages cannot switch
it off. Hosts and agencies put their own code there, often without a version number.

## Partial

A scan that could not check everything: a file could not be read, a plugin has no version, a link
was not followed. The report says what is missing. "Not listed" then does not mean "not there".
[Reason codes](output.md#partial-results-and-reason-codes).

## Slug

The folder name of a plugin or theme: `akismet`, `contact-form-7`. WordPress.org uses the same name
in the address of the plugin's page. FleetRune finds advisories by slug, so a plugin in a renamed
folder cannot be matched.

## Snapshot

A copy of the few files a scan needs, made so that the live site need not be touched. It holds no
passwords, uploads or database. [Scan a snapshot](../guides/scan-a-snapshot.md).

## Stale

Vulnerability data that is too old: more than 7 days, unless you choose another limit. It is still
used, but newer vulnerabilities are missing, and every report says so.
[Staleness](../guides/vulnerability-data.md#staleness).

## Undetermined

A component that has advisories, but whose version is unknown or cannot be compared. Reports say
"could not be checked". It was not found safe: check it by hand.
