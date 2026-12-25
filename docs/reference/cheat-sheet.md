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

## Vulnerability and release data

| Task | Command |
| --- | --- |
| [Fetch all three files](../guides/vulnerability-data.md#fetch-the-data) (the key in `WORDFENCE_API_KEY`) | `fleetrune-advisories fetch --source=all --out-dir="$D"` |
| Fetch the two files that need no key | `fleetrune-advisories fetch --source=osv-packagist,cisa-kev --out-dir="$D"` |
| [Fetch releases](../guides/find-updates.md) separately | `fleetrune-advisories fetch --source=releases --out-dir="$D"` |
| Stop on stale data (exit 1) | `fleetrune-advisories inspect "$D/wordfence.json" --fail-if-stale` |
| [How old is a file?](../guides/vulnerability-data.md#staleness) | `fleetrune-advisories inspect "$D/wordfence.json" --max-age=7d` |

## One site

| Task | Command |
| --- | --- |
| What is installed | `fleetrune scan DIR` |
| Which paths a scan would read, without reading them | `fleetrune scan DIR --dry-run` |
| [Known vulnerabilities](../start/tutorial.md) | `fleetrune scan DIR --advisories="$D/wordfence.json"` |
| [Plugin slugs missing from the data](../guides/premium-and-custom-plugins.md) | `fleetrune scan DIR --advisories="$D/wordfence.json" --plugin-coverage` |
| [Use a saved activation list](../guides/scan-a-snapshot.md#plugin-and-theme-activation) | `fleetrune scan DIR --wp-cli=lists/shop.json --advisories="$D/wordfence.json"` |
| [Find updates](../guides/find-updates.md) | `fleetrune scan DIR --releases="$D/releases.json"` |
| List packages if there is a lockfile | `fleetrune scan DIR --include-composer=if-present` |
| [Leave out development packages](../guides/check-composer-packages.md) | `fleetrune scan DIR --include-composer --no-composer-dev` |
| [Also Composer packages](../guides/check-composer-packages.md) and [exploited](../guides/known-exploited.md) | `fleetrune scan DIR --include-composer --advisories="$D/wordfence.json" --advisories="$D/osv-packagist.json" --exploited="$D/cisa-kev.json"` |
| [Set the client ID](../guides/scan-many-sites.md#group-sites-by-client) | `fleetrune scan DIR --label=shop --client=north --format=json > shop.json` |
| Save the result | `fleetrune scan DIR --label=NAME --advisories="$D/wordfence.json" --format=json > NAME.json` |
| A report in Markdown | `fleetrune scan DIR --advisories="$D/wordfence.json" --format=markdown` |
| [Require complete coverage](../guides/ci.md#require-complete-coverage) (exit 6 on a gap) | `fleetrune scan DIR --advisories=FILE --fail-on=high,incomplete` |
| [Fail a script or CI job](../guides/ci.md) on serious findings (exit code 5) | `fleetrune scan DIR --advisories="$D/wordfence.json" --exploited="$D/cisa-kev.json" --fail-on=high,exploited` |
| [Accept one finding](cli/accept.md) | `fleetrune accept --file=accepted.json --from-report=NAME.json --advisory=ID --reason="Form disabled." --expires=YYYY-MM-DD` |
| Review the list | `fleetrune accept --file=accepted.json --list` |
| Withdraw the decision | `fleetrune accept --file=accepted.json --remove --from-report=NAME.json --advisory=ID` |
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
| [Client sections in the mail](../guides/schedule.md#client-sections) | `BY_CLIENT=1 ~/fleetrune/scripts/nightly.sh` |
| [Send a short alert](../guides/schedule.md#without-mail) | `FLEETRUNE_NOTIFY_URL_FILE="$HOME/fleetrune/hook" ~/fleetrune/scripts/nightly.sh --notify=webhook` |
| [Check a restricted login](../guides/collect.md) | `examples/setup-collector.sh verify --port=2222 /keys/read reader@example.com` |
| [Copy one site](../guides/scan-a-snapshot.md) | `snapshot-rsync.sh HOST:PATH/ DEST` or `snapshot-sftp.sh HOST:PATH DEST` |

## Saved results

| Task | Command |
| --- | --- |
| [Every site at a glance](cli/fleet.md) | `fleetrune fleet summary INV` |
| Totals by client | `fleetrune fleet summary INV --by=client` |
| Findings for one client | `fleetrune fleet findings INV --client=north` |
| [Filter by activation](cli/fleet.md#activation) | `fleetrune fleet findings INV --active` or `fleetrune fleet findings INV --inactive` |
| Updates by client | `fleetrune fleet updates INV --by=client` |
| [One report per client](../guides/client-report.md#one-directory-for-all-clients) | `fleetrune report INV --audience=client --out-dir=reports` |
| [Which sites are behind](../guides/find-updates.md#which-sites-to-update-first) | `fleetrune fleet updates INV` |
| [Stop on serious findings or gaps](../guides/ci.md#require-complete-coverage) | `fleetrune fleet findings INV --fail-on=high,incomplete` |
| Serious findings on all sites | `fleetrune fleet findings INV --min-severity=high,exploited` |
| [For a spreadsheet](../guides/export-data.md) | `fleetrune fleet findings INV --format=csv > findings.csv` |
| [Which sites run a plugin](../guides/find-affected-sites.md), at which version | `fleetrune fleet find akismet INV --version='<5.4'` |
| Plugins with more than one version in use | `fleetrune fleet components INV --drift` |
| [Monthly client report](../guides/client-report.md) | `fleetrune fleet diff OLD NEW --audience=client --client=gallery --client-name=Gallery --agency-name="Web team"` |
| Updates for a client | `fleetrune fleet updates INV --audience=client --client=north` |
| What changed on one site | `fleetrune fleet diff OLD.json NEW.json` |
| [What is new](../guides/scan-many-sites.md#see-what-is-new) on all sites, and fail for it | `fleetrune fleet diff OLD-INV NEW-INV --new-only --min-severity=high,exploited --fail-on=high,exploited` |
| Is a file valid? | `fleetrune validate FILE` (inventories and accepted files) |

## Upload to FleetRune Cloud

`fleetrune-upload` is in the release since 0.7.0. FleetRune Cloud is in a
private pilot, by invitation ([get access](../cloud/get-access.md)).

Use original scans and your [site list](../guides/upload-to-cloud.md).
Set `URL` to the service address. Review the preview before sending.

| Task | Command |
| --- | --- |
| Preview | `fleetrune-upload INV --url="$URL" --sites=upload-list.txt` |
| Send approved reports | `fleetrune-upload INV --url="$URL" --sites=upload-list.txt --token-file="$HOME/.config/fleetrune/cloud-token" --send` |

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
| The JSON Schema of a format | `fleetrune schema inventory` (also `advisories`, `exploited`, `accepted`, `brief`, `answer`) |
| What an exit code means | [exit codes](exit-codes.md) |
| An error message | [troubleshooting](../troubleshooting.md) |
