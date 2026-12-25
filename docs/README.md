# FleetRune documentation

This is the index for readers on GitHub. Start with
[install](start/install.md).

## Two ways in

- **What is on my sites, and what is vulnerable?**
  [Install](start/install.md), do the [tutorial](start/tutorial.md), then
  [get vulnerability data](guides/vulnerability-data.md).
- **May this run on client servers?** Read the
  [security overview](security/_index.md), then
  [data collection](security/data-collection.md) and the
  [threat model](security/threat-model.md).

## Start

| Page | What it gets you |
| --- | --- |
| [Install](start/install.md) | The scanner and fetcher, with Homebrew, a signed download, Go, Docker or from source |
| [Tutorial](start/tutorial.md) | A first inventory, a vulnerability report and a fleet summary |
| [First night](start/first-night.md) | Run the nightly job twice on local folders and see what changed |
| [Read a report](start/read-a-report.md) | What each part means, for people who did not run the scan |
| [Upgrade](start/upgrade.md) | Replace an older version, what changed in 0.2, 0.3, 0.4, 0.5, 0.6 and 0.7, or remove FleetRune |

## Guides

| Page | The task |
| --- | --- |
| [Vulnerability data](guides/vulnerability-data.md) | Get a key, fetch the data, keep it current |
| [Premium and custom plugins](guides/premium-and-custom-plugins.md) | Check missing slugs and keep local advisories |
| [Scan many sites](guides/scan-many-sites.md) | Scan local and copied sites together and [group them by client](guides/scan-many-sites.md#group-sites-by-client) |
| [Find updates](guides/find-updates.md) | Compare installed versions with public releases offline |
| [Compare core files](guides/core-checksums.md) | Check listed core files with a local file or a directory of responses |
| [Find affected sites](guides/find-affected-sites.md) | Which sites run a vulnerable plugin |
| [Shared hosting](guides/shared-hosting.md) | Client sites on ordinary web hosting, over SSH, SFTP or from a backup |
| [Schedule](guides/schedule.md) | Nightly mail, [webhooks](guides/schedule.md#without-mail) and [what happens after a failed copy](guides/schedule.md#when-a-copy-fails) |
| [Composer packages](guides/check-composer-packages.md) | Check `composer.lock`, with a second dataset that needs no key |
| [Known exploited](guides/known-exploited.md) | Which findings attackers are known to use |
| [Accept findings](guides/accept-findings.md) | Record findings you cannot fix, with a reason and an end date |
| [Client report](guides/client-report.md) | A monthly maintenance report |
| [AI assistant](guides/ai-assistant.md) | Let Claude Code or Codex sort the findings, without the names of your clients, and check its answer |
| [Export data](guides/export-data.md) | CSV and `jq` |
| [CI](guides/ci.md) | Stop a deploy on known vulnerabilities |
| [Collect with a restricted key](guides/collect.md) | Give a machine read access to one site per login and check the restriction |
| [Scan a snapshot](guides/scan-a-snapshot.md) | What to copy and how to add [plugin and theme activation](guides/scan-a-snapshot.md#plugin-and-theme-activation) |
| [Run on a server](guides/run-on-a-server.md) | Scan in place, as the site's user |
| [Bedrock and symlinks](guides/bedrock-and-symlinks.md) | Bedrock, and deploys with a `current` symlink |
| [Upload to FleetRune Cloud](guides/upload-to-cloud.md) | Preview and send reports you approve to the hosted service, also every night |

## Reference

| Page | What is in it |
| --- | --- |
| [Cheat sheet](reference/cheat-sheet.md) | The commands you need most, on one page; for `jq`, the [jq cheat sheet](../examples/jq-cheatsheet.md) |
| [Command line](reference/cli/_index.md) | [scan](reference/cli/scan.md), [scan-all](reference/cli/scan-all.md), [rematch](reference/cli/rematch.md), [report](reference/cli/report.md), [fleet](reference/cli/fleet.md), [validate, schema, version](reference/cli/validate-and-schema.md), [fleetrune-advisories](reference/cli/fleetrune-advisories.md), [fleetrune-upload](reference/cli/fleetrune-upload.md) |
| [Glossary](reference/glossary.md) | Slug, inventory, dataset, advisory and the other words |
| [Layouts](reference/layouts.md) | Which directory layouts are recognised |
| [Output](reference/output.md) | Formats, streams, partial results and reason codes |
| [Exit codes](reference/exit-codes.md) | Every command |
| [Limits and platforms](reference/limits-and-platforms.md) | Fixed limits, supported and tested systems |
| [Performance](reference/performance.md) | Measured time and memory |
| [Inventory schema](reference/inventory-schema.md) | The JSON format |
| [Advisory dataset](reference/advisory-dataset.md) | The dataset format and how the sources are converted |
| [Exploited list](reference/exploited-list.md) | The format of the file for `--exploited` |
| [fleetrune accept](reference/cli/accept.md) | Add, list and remove decisions |
| [Accepted file](reference/accepted-file.md) | The format of the file for `--accepted` |
| [Brief and answer](reference/brief-and-answer.md) | What an AI assistant gets, and every rule of the checker |
| [Matching](reference/matching.md) | How versions are compared, and where the answer can be wrong |

## Security

| Page | What is in it |
| --- | --- |
| [Overview](security/_index.md) | What it reads and writes, the tests, the risks, a 15-minute trial |
| [Data collection](security/data-collection.md) | Every file opened and every field reported |
| [Permissions](security/permissions.md) | What access a scan needs |
| [Isolation](security/isolation.md) | Run it without network, read-only, and check both |
| [Threat model](security/threat-model.md) | Threats, mitigations, tests, residual risk |
| [Verify a release](security/verify-a-release.md) | Check the signature and build provenance of a download or image |
| [Report a vulnerability](security/report-a-vulnerability.md) | Where to write |

## FleetRune Cloud

The hosted service, by invitation during the pilot.

| Page | What is in it |
| --- | --- |
| [Overview](cloud/_index.md) | What Cloud does and does not do, the steps, getting help |
| [Get access](cloud/get-access.md) | Invitation, password, two-step login, recovery codes, a lost phone |
| [Set up a workspace](cloud/set-up.md) | Roles, members, clients, sites, collectors and upload tokens |
| [Uploads](cloud/uploads.md) | Nightly uploads, what Cloud does with a report and what it refuses |
| [Read findings](cloud/findings.md) | Site states, findings, review, accepted findings, history, baselines |
| [Client reports](cloud/client-reports.md) | Make, save and download a report for one client |
| [Audit log, export and deletion](cloud/audit-and-data.md) | The audit log, retention, workspace export, deleting a workspace or an account |
| [What Cloud stores](cloud/what-cloud-stores.md) | What an upload holds, what Cloud keeps and for how long |

## Help

[FAQ](faq.md) · [Troubleshooting](troubleshooting.md) · [Privacy](privacy.md)

## Contributing

Start with [CONTRIBUTING.md](../CONTRIBUTING.md).
[Architecture](contributing/architecture.md) ·
[Building and testing](contributing/build.md) ·
[Adding an advisory source](contributing/adding-a-source.md) ·
[Roadmap](contributing/roadmap.md) ·
[Releasing](contributing/releasing.md)

File paths are the URL paths of the documentation site. Pages link to each other
with relative links, so they work here and there.
