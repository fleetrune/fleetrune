---
title: "Privacy"
description: "What this documentation site records about visitors, and what the FleetRune programs send."
weight: 70
---

# Privacy

## This site

This site is a set of static pages. It sets no cookies, uses no analytics and
loads nothing from other sites: styles, scripts and images all come from
this one. There are no accounts.

The web server keeps ordinary access logs, with data such as the IP address,
the time, the page requested, and the referrer and browser name that your
browser sends. The logs are deleted after about 52 days.

Links to GitHub and Wordfence lead to sites with their own policies.

## The programs

The scanner, `fleetrune`, has no network code and sends nothing to anyone. The
fetcher, `fleetrune-advisories`, connects to the sources you ask it for: Wordfence, which
gets your API key, and the public files of OSV and CISA. It sends nothing about your
sites. The project receives no data from either.

A separate program, `fleetrune-upload`, sends inventories to FleetRune Cloud, a hosted
service that is not publicly available yet. It shows what it would send and sends
nothing without `--send`
([what leaves your machine](security/data-collection.md#what-fleetrune-upload-sends)).

Neither program contains AI or connects to an AI service. If you give a
[brief](guides/ai-assistant.md) to an AI assistant, its company receives what is in the file, under the
terms you have with it. The brief has no names of sites, and the page lists what it does have. What
you type into the chat, such as the name of a client, and the output of the commands the assistant
runs go to that company too.

- [What FleetRune reads and reports](security/data-collection.md)
- [What can still be sensitive in a report](security/data-collection.md#what-can-still-be-sensitive)

Questions about privacy or security: security@fleetrune.com.
