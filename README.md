# FleetRune Scanner

FleetRune is an offline command-line scanner for WordPress. It lists core,
plugins, must-use plugins and themes in local site folders. It can also
list Composer packages. With data you supply, it can check for known
vulnerabilities, find updates and compare core files against checksums.
It runs no site code and never writes to a site. Site files alone cannot tell which plugins are active.
You can supply a [saved WP-CLI list](docs/guides/scan-a-snapshot.md#plugin-and-theme-activation).
FleetRune cannot detect malware or prove that a site is safe.

## Install

On Linux or macOS, use Git and Go 1.26 or newer for the examples below.
Start in a clone of `v0.7.0` for the sample sites, scripts and programs.

<!-- docs-check: skip (clones from the network) -->
```sh
git clone --branch v0.7.0 https://github.com/fleetrune/fleetrune.git
cd fleetrune
```

```sh
CGO_ENABLED=0 go build -trimpath -o bin/ ./cmd/...
export PATH="$PWD/bin:$PATH"
```

This builds the scanner `fleetrune`, the fetcher `fleetrune-advisories` and
the [upload tool](docs/guides/upload-to-cloud.md) `fleetrune-upload` for FleetRune Cloud.
The [install guide](docs/start/install.md)
also covers Homebrew, [signed downloads](docs/security/verify-a-release.md),
containers and [Windows](docs/start/install.md#windows).
See [what changed in 0.7](docs/start/upgrade.md#from-06-to-07).

<a id="try-it-with-sample-sites"></a>

## Scan one site

From the clone, try an inventory and then a vulnerability check with
15 made-up advisories. The sample has fixed dates. Use the long age limit
only for the sample. Leave it out for real sites.

```sh
fleetrune scan testdata/sites/bedrock
```

<!-- docs-check: exit 1 (one plugin has no version header) -->
```sh
fleetrune scan testdata/sites/standard \
  --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d
```

<a id="what-a-report-looks-like"></a>

The second scan exits 1. It found five possible vulnerabilities but could
not check `cache-control` because its version is unknown.
[Read the report](docs/start/read-a-report.md) or follow the
[tutorial](docs/start/tutorial.md) to save and compare inventories.

<a id="scan-a-real-site"></a>
<a id="the-vulnerability-check-in-six-lines"></a>

For your own site, [get vulnerability data](docs/guides/vulnerability-data.md#fetch-the-data)
first. Keep data and reports outside the site. Start with a
[copy](docs/guides/scan-a-snapshot.md). Replace the path below with yours.

<!-- docs-check: skip (your site and dataset) -->
```sh
fleetrune scan /var/www/example.com --advisories="$HOME/fleetrune/data/wordfence.json"
```

Use [`fleetrune scan --component DIR`](docs/guides/ci.md#theme-and-plugin-repositories)
to check a theme or plugin repository without installing WordPress.
Give the installed slug with `--slug` or check the `Text Domain` header.
A guess from the folder name makes the scan partial (exit 1).
Use `--fail-on=incomplete` for exit 6 on a gap.

<a id="fleet-workflow-in-six-lines"></a>

## Scan a fleet nightly

Put a label and a site folder on each line of
[`$HOME/fleetrune/sites.txt`](docs/guides/scan-many-sites.md#make-a-list).
With `$HOME/fleetrune/data/wordfence.json` in place, run the job by hand.

<!-- docs-check: skip (your site list and data) -->
```sh
examples/nightly.sh "$HOME/fleetrune"
```

The first run lists findings at your alert level. Later runs are quiet
when nothing needs attention. [Try two nights with local samples](docs/start/first-night.md),
then [schedule the fetch and scan](docs/guides/schedule.md).

<a id="what-it-reads-and-never-reads"></a>
<a id="security-model-in-short"></a>
<a id="exit-codes-platforms-and-limits"></a>

## Documentation

FleetRune is early software (0.7). It has had no external security audit.
Before running it on a production server, read the [security overview](docs/security/_index.md)
and [threat model](docs/security/threat-model.md).

| Task | Guide |
| --- | --- |
| Check what the scanner can read | [Data collection](docs/security/data-collection.md), [isolation](docs/security/isolation.md), [security tests](tests/security/README.md) |
| Check core files and packages | [Compare core files](docs/guides/core-checksums.md), [check Composer packages](docs/guides/check-composer-packages.md) |
| Plan updates | [Find updates](docs/guides/find-updates.md), [known exploitation](docs/guides/known-exploited.md), [accept findings](docs/guides/accept-findings.md) |
| Check a fleet | [Collect copies](docs/guides/collect.md), [list work by site](docs/guides/scan-many-sites.md#ask-questions), [find sites by advisory](docs/guides/find-affected-sites.md#find-one-advisory), [check saved inventories again](docs/guides/find-affected-sites.md#a-new-advisory-arrived-which-sites-does-it-hit) |
| Share findings | [Client reports](docs/guides/client-report.md), [AI assistant](docs/guides/ai-assistant.md) |
| Automate scans | [CI](docs/guides/ci.md), [exit codes](docs/reference/exit-codes.md), [limits and platforms](docs/reference/limits-and-platforms.md), [performance](docs/reference/performance.md) |
| Look up a command | `fleetrune help`, [cheat sheet](docs/reference/cheat-sheet.md), [reference](docs/reference/cli/_index.md), [examples](examples/), [jq](examples/jq-cheatsheet.md) |
| Get help | [All documentation](docs/README.md), [FAQ](docs/faq.md), [troubleshooting](docs/troubleshooting.md) |
| Contribute | [Contributing](CONTRIBUTING.md), [roadmap](docs/contributing/roadmap.md), [changelog](CHANGELOG.md), [report a vulnerability](SECURITY.md), [code of conduct](CODE_OF_CONDUCT.md) |

[FleetRune Cloud](docs/cloud/_index.md), the hosted service, is in a private pilot, by
invitation ([get access](docs/cloud/get-access.md)). The [upload tool](docs/guides/upload-to-cloud.md)
sends it the reports you approve. Nothing else in FleetRune needs the service.

## Licence

See [LICENSE](LICENSE) and [NOTICE](NOTICE) for the Apache License 2.0. The only
third-party dependency is `golang.org/x/sys` (BSD-3-Clause), used by the
confined file reader and the output writer for inventories, client reports
and accepted findings. This licence covers the code only. The data provider sets the terms for
vulnerability data. See [licence and attribution](docs/guides/vulnerability-data.md#licence-and-attribution).
