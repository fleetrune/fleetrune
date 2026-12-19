---
title: "Command cheat sheet"
description: "The commands of FleetRune on one page: data, one site, many sites, saved results, the AI brief, and the example scripts."
weight: 12
---

# Command cheat sheet

The commands that you need most, on one page. `DIR` is the folder of a site, `INV` a folder of
saved results, and `$D` the data folder, `"$HOME/fleetrune/data"` in the guides. Each line links to
the page with the details. For `jq` over saved results, see the
[jq cheat sheet](../../examples/jq-cheatsheet.md).

## Vulnerability data

| Task | Command |
| --- | --- |
| [Fetch all three files](../guides/vulnerability-data.md#fetch-the-data) (the key in `WORDFENCE_API_KEY`) | `fleetrune-advisories fetch --source=all --out-dir="$D"` |
| Fetch the two files that need no key | `fleetrune-advisories fetch --source=osv-packagist,cisa-kev --out-dir="$D"` |
| [How old is a file?](../guides/vulnerability-data.md#staleness) | `fleetrune-advisories inspect "$D/wordfence.json" --max-age=7d` |

## One site

| Task | Command |
| --- | --- |
| What is installed | `fleetrune scan DIR` |
| Which paths a scan would read, without reading them | `fleetrune scan DIR --dry-run` |
| [Known vulnerabilities](../start/tutorial.md) | `fleetrune scan DIR --advisories="$D/wordfence.json"` |
| [Also Composer packages](../guides/check-composer-packages.md) and [exploited](../guides/known-exploited.md) | `fleetrune scan DIR --include-composer --advisories="$D/wordfence.json" --advisories="$D/osv-packagist.json" --exploited="$D/cisa-kev.json"` |
| Save the result | `fleetrune scan DIR --label=NAME --advisories="$D/wordfence.json" --format=json > NAME.json` |
| A report in Markdown | `fleetrune scan DIR --advisories="$D/wordfence.json" --format=markdown` |
| [Require complete coverage](../guides/ci.md#require-complete-coverage) (exit 6 on a gap) | `fleetrune scan DIR --advisories=FILE --fail-on=high,incomplete` |
| [Fail a script or CI job](../guides/ci.md) on serious findings (exit code 5) | `fleetrune scan DIR --advisories="$D/wordfence.json" --exploited="$D/cisa-kev.json" --fail-on=high,exploited` |
| With [accepted findings](../guides/accept-findings.md) | `fleetrune scan DIR --advisories="$D/wordfence.json" --accepted=accepted.json` |
| [Compare core files](../guides/core-checksums.md) | `fleetrune scan DIR --core-checksums=FILE --fail-on=checksums` |
| An [unusual layout](layouts.md) | `fleetrune scan DIR --core-dir=web/wp --content-dir=web/app` |
| [Compare saved versions with fresh data](cli/rematch.md) | `fleetrune rematch INV --advisories="$D/wordfence.json" --out-dir=after` |
| A saved result as a report | `fleetrune report NAME.json` (`--format=markdown`) |
| What a scan reads and never reads | `fleetrune scan --explain` |

## Many sites

| Task | Command |
| --- | --- |
| [Scan a list](../guides/scan-many-sites.md) into a folder for today | `fleetrune scan-all --out="$HOME/fleetrune/inventories/$(date +%F)" --sites-file=sites.txt --advisories="$D/wordfence.json"` |
| Which sites on the list have no result in a folder | `fleetrune scan-all --missing --sites-file=sites.txt --out=INV` |
| [Copy and scan](../guides/scan-many-sites.md#sites-on-many-servers) every site in `~/fleetrune` | `~/fleetrune/scripts/check-sites.sh` |
| The same, and say only [what is new](../guides/schedule.md) | `~/fleetrune/scripts/nightly.sh` |
| [Check a restricted login](../guides/collect.md) | `examples/setup-collector.sh verify --port=2222 /keys/read reader@example.com` |
| [Copy one site](../guides/scan-a-snapshot.md) | `snapshot-rsync.sh HOST:PATH/ DEST` or `snapshot-sftp.sh HOST:PATH DEST` |

## Saved results

| Task | Command |
| --- | --- |
| [Every site at a glance](cli/fleet.md) | `fleetrune fleet summary INV` |
| Serious findings on all sites | `fleetrune fleet findings INV --min-severity=high,exploited` |
| [For a spreadsheet](../guides/export-data.md) | `fleetrune fleet findings INV --format=csv > findings.csv` |
| [Which sites run a plugin](../guides/find-affected-sites.md), at which version | `fleetrune fleet find akismet INV --version='<5.4'` |
| Plugins with more than one version in use | `fleetrune fleet components INV --drift` |
| What changed on one site | `fleetrune fleet diff OLD.json NEW.json` |
| [What is new](../guides/scan-many-sites.md#see-what-is-new) on all sites, and fail for it | `fleetrune fleet diff OLD-INV NEW-INV --new-only --min-severity=high,exploited --fail-on=high,exploited` |
| Is a file valid? | `fleetrune validate FILE` (inventories and accepted files) |

## Work with an AI assistant

| Task | Command |
| --- | --- |
| [The findings without names](../guides/ai-assistant.md) | `fleetrune fleet brief INV > brief.json` |
| Check the assistant's answer | `fleetrune fleet check-answer brief.json answer.json` |
| The answer as a list of work, with site numbers | `fleetrune fleet check-answer brief.json answer.json --work-list` |
| Which site is which, in your terminal only | `fleetrune fleet brief INV --names-for=brief.json` |

## Help

| Task | Command |
| --- | --- |
| Commands and topics | `fleetrune help` |
| One command or topic | `fleetrune help scan`, `fleetrune help accepted`, `fleetrune help exit-codes` |
| The JSON Schema of a format | `fleetrune schema inventory` (also `accepted`, `brief`, `answer`) |
| What an exit code means | [exit codes](exit-codes.md) |
| An error message | [troubleshooting](../troubleshooting.md) |
