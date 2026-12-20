---
title: "Run it in CI"
description: "Stop a deploy on high, critical or known exploited findings, with complete templates for GitHub Actions and GitLab CI."
weight: 110
---

# Run it in CI

A CI job can scan the site in your repository and stop a deploy when it has a possible
vulnerability that is high, critical or [known to be exploited](known-exploited.md).

We tested the scripts locally and ran the GitHub template on GitHub. The GitLab
template has not run on GitLab yet. [What was tested](#what-was-tested).

## Theme and plugin repositories

On `next`, use [component mode](../reference/cli/scan.md#component-repositories)
when the repository has no WordPress core. Try the sample theme first.
The long age limit is only for the sample dates.

```sh
fleetrune scan --component testdata/components/acme-theme \
  --advisories=testdata/advisories/sample-advisories.json \
  --advisories=testdata/advisories/sample-composer-advisories.json \
  --max-advisory-age=3650d --format=json > "$HOME/theme.json"
fleetrune validate "$HOME/theme.json"
```

This finds one advisory for the theme and one for a locked package.
No PHP or Composer install is needed. A private slug can have no public
records. Check [your own notices](premium-and-custom-plugins.md) too.

Copy [the component example](../../examples/github-actions-component.yml)
to `.github/workflows/component.yml`. It runs on `ubuntu-latest`.

1. Set the repository variable `FLEETRUNE_REF` to the full 40-character
   SHA of a reviewed FleetRune commit with `wordpress.slug_source`
   in `scan --list-data-fields` and `slug_guess` in `scan --list-checks`.
   No release has this yet. The job builds both programs at that commit.
2. Add the secret `WORDFENCE_API_KEY` as [below](#github-actions).
3. Set `COMPONENT_SLUG` in the workflow to the installed slug. Leave it
   empty to use `Text Domain` in `style.css` or the main plugin file.
   Check the note if the header differs from the checkout name. Set
   the slug yourself if a pull request could change the header.

The default `FAIL_ON` is `high,exploited,incomplete`. A guess from the
folder name makes the scan partial and fails the default job (exit 6).
With `high,exploited` alone and no finding that counts, the scanner
exits 1 and the workflow passes with a warning. A finding that counts
still fails the job (exit 5). Check the installed slug and scan again.

The daily cache, missing key and
`MAX_DATA_AGE` rules are the same as for a site. The job names old
datasets, puts the report in the job summary and saves the inventory
as `component-inventory`, including on a finding. Keep both private.

## Set it up

Choose a template. Check the settings at the top of the file.

### GitHub Actions

1. Copy [examples/github-actions.yml](../../examples/github-actions.yml) to
   `.github/workflows/fleetrune.yml` in the site's repository.
2. Add the secret `WORDFENCE_API_KEY` (Settings > Secrets and variables > Actions), a
   [free key](vulnerability-data.md#get-a-key).

It runs on pull requests, on pushes to `main`, once a day and by hand.

### GitLab CI

1. Copy the content of [examples/gitlab-ci.yml](../../examples/gitlab-ci.yml) into the
   repository's `.gitlab-ci.yml`. If you have a deploy job, put it in a stage after `scan`.
2. Create the CI/CD variable `WORDFENCE_API_KEY` (Settings > CI/CD > Variables), a
   [free key](vulnerability-data.md#get-a-key): Masked, Protected, with the environment scope
   `advisories`.
3. Add a daily schedule (Build > Pipeline schedules).

It runs on the default branch.

Use the templates in repositories your own organisation administers. The key is
[yours alone](vulnerability-data.md#licence-and-attribution) and must not be in a client's CI.

### Add to an existing GitLab pipeline

Save the template as `.gitlab/fleetrune.yml`. Include it from
`.gitlab-ci.yml`. Keep one list of stages in the main file. It replaces
the template's `stages:`, so add `prepare` and `scan` to your own stages.
For example, with `build`, `test` and `deploy` already in use:

```yaml
include:
  - local: .gitlab/fleetrune.yml

stages: [prepare, build, test, scan, deploy]
```

If deploy uses `needs`, add `fleetrune-scan` to its dependencies on the
default branch. Otherwise deploy can start before the scan finishes.

The template skips merge requests. To enable merge request pipelines,
allow `if: '$CI_PIPELINE_SOURCE == "merge_request_event"'` in the main
file's `workflow: rules` before any rule that stops the pipeline. Add the
same rule to `.fleetrune-rules` in the template. For the separate
`fleetrune-composer` rules, also require `$COMPOSER_INSTALL == "true"`.
Keep the default branch rules. Keep the key protected. Without the key,
the job needs a trusted cache it can read or the check fails.

## The settings

| Setting | Default | What it does |
| --- | --- | --- |
| `FLEETRUNE_REF` | `v0.5.0` | the release to build, or the full SHA of a commit you have reviewed. Go checks a release against its public checksum database. Never a branch name |
| `FAIL_ON` | `high,exploited` | what fails the job: `low`, `medium`, `high`, `critical`, `exploited`, `checksums`, `incomplete` or a combination with one severity |
| `COMPOSER_INSTALL` | `"false"` | `"true"` for Bedrock and other sites whose repository has no WordPress or plugins in it until `composer install` has run |
| `SITE_DIR` | `.` | the folder of the site in the repository |
| `SCAN_OPTIONS` | empty | more options for [`fleetrune scan`](../reference/cli/scan.md), such as `--core-dir=wp`. Add `--no-composer-dev` if your deploy leaves out development packages |
| `MAX_DATA_AGE` | `7d` | vulnerability data older than this fails the job |

With Wordfence data, `medium` fails for every site, also a fully updated one, until you
[accept the finding that has no fix](#accept-a-finding-you-have-reviewed): CVE-2017-14990
(medium) covers every WordPress version
([more](../reference/matching.md#findings-without-a-fix)).

With private Composer packages, also set `COMPOSER_AUTH` to the content of an `auth.json` file:
as a secret on GitHub, as a masked variable on GitLab.

The site templates need FleetRune 0.4.0 or later. They check the age of both
advisory datasets with `inspect --fail-if-stale`.

The job’s own `composer install --no-dev` only puts
the code in place. It says nothing about the server.

To fail on [core differences](core-checksums.md), put trusted responses
outside the checkout. Set `SCAN_OPTIONS` to `--core-checksums=/tmp/core-checksums`
and `FAIL_ON` to `high,exploited,checksums`. A different or missing listed
file gives 5. A missing comparison gives a partial scan (1), which the
templates allow with a warning. Add `incomplete` to fail on that gap too.

## Require complete coverage

Set `FAIL_ON` to `high,exploited,incomplete`.
The templates then use `--include-composer=if-present`. If the site must
have a lockfile, add `--include-composer` to `SCAN_OPTIONS`. An unreadable
lockfile counts either way. So does a plugin or theme found only in the lockfile.

For a job of your own, fail on any nonzero code and save stdout even on
failure. In the sample site, Composer has locked `acme/private-toolkit`
to `dev-main`. The scanner cannot compare that branch with a release.
No finding reaches critical, so the gap gives 6. The long age limit is
only for the fixed dates in the sample files.

<!-- docs-check: exit 6 -->
```sh
fleetrune scan testdata/sites/bedrock --include-composer \
  --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d \
  --advisories=testdata/advisories/sample-composer-advisories.json \
  --format=json --fail-on=critical,incomplete > /tmp/fleetrune-coverage.json
```

A finding or core file that counts still gives 5. Both 5 and 6 leave
an inventory. A partial scan, a skipped vulnerability check, a missing
version, stale data or a requested check that did not run can give 6.
[All conditions and precedence](../reference/exit-codes.md#incomplete-coverage).

For saved results, use `fleetrune fleet findings DIR --fail-on=high,incomplete`.
It uses the age at scan time. Check the scan dates too. Run
`scan-all --missing` with your sites list to find sites without a result.

## What the job says

With the default settings the first line of the job summary (GitHub) or the last line of the log (GitLab) is the result.
The report is next to it, and the [inventory](../reference/glossary.md#inventory) is stored with
the job.

| What happened | The job |
| --- | --- |
| No open finding counts for `FAIL_ON` | passes. Other findings are in the report |
| An open finding counts for `FAIL_ON` | fails |
| The scan is [partial](../reference/output.md#partial-results-and-reason-codes): something could not be checked | passes with a warning |
| No WordPress found, or a wrong option or accepted file | fails: nothing was scanned |
| The fetch failed, and there is data of an earlier run | goes on with that data and a warning |
| That data is older than `MAX_DATA_AGE` | fails, also without findings: newer vulnerabilities were not checked |
| The fetch failed, and there is no earlier data | fails: nothing was checked |

A site without a `composer.lock` and a job without accepted findings need no change: the
templates always look for both.

## How the templates work

- **The scanner never sees the key.** The fetch is a step (GitHub) or job (GitLab) of its own.
- **The data is fetched once a day** and kept in the cache of the CI system.
- **The data, the accepted file and the result are outside the checkout** (`$RUNNER_TEMP`,
  `/tmp`): the scanner refuses the first two inside the directory it scans.
- **The scan has a label**: on GitHub the repository name without the owner (`bakery-site` for
  `acme/bakery-site`), on GitLab `$CI_PROJECT_NAME`.
- **`composer install` runs no scripts** of the packages. Its only purpose is to put WordPress and
  the plugins where the scan finds them. The packages are checked by `composer.lock`, where
  development packages [count too](check-composer-packages.md#what-the-report-means).

For another CI system, use the same test for the pinned release as in the templates.

<!-- docs-check: skip (fragment for a CI job) -->
```sh
mkdir -p /tmp/data
# A step of its own, with the key
fleetrune-advisories fetch --source=all --out-dir=/tmp/data
code=0
fleetrune scan . --label=bakery-site --include-composer \
  --advisories=/tmp/data/wordfence.json --advisories=/tmp/data/osv-packagist.json \
  --exploited=/tmp/data/cisa-kev.json --max-advisory-age=7d \
  --fail-on=high,exploited --format=json > /tmp/inventory.json || code=$?
# 2, 3, 4: no inventory
case "$code" in 0|1|5) ;; *) exit "$code" ;; esac
fleetrune report /tmp/inventory.json
# Findings that count for --fail-on
[ "$code" -ne 5 ] || exit 5
# Data older than 7 days: newer vulnerabilities were not checked
for source in wordfence osv-packagist; do
  if ! fleetrune-advisories inspect "/tmp/data/$source.json" --max-age=7d \
    --fail-if-stale > /dev/null; then
    echo "The vulnerability data is old or wrongly dated: $source" >&2
    exit 1
  fi
done
```

[Exit code](../reference/exit-codes.md) 1 means that the scan is partial, not that something is
vulnerable, but a CI system fails the job on any code except 0. That is why the script handles it.

Without `incomplete`, the scan only warns about old data. The loop
fails the job for it. Keep `--max-advisory-age` and `--max-age` the same.
`inspect --fail-if-stale` gives 1 for valid but
stale data. Check `.advisories.stale`, `.additional_advisories[]?.stale` and
`.composer_advisories.stale` for the files the scan used.

## Accept a finding you have reviewed

A false positive, or a finding you have decided to live with, would fail the job on every run.
Put it on a list of [accepted findings](accept-findings.md), with a reason and an end date. It
stays in the report, the job summary and the saved inventory, and counts again after the end date.

Both templates take the list from a variable named `FLEETRUNE_ACCEPTED`:

- **GitHub:** create a repository **variable** (Settings > Secrets and variables >
  Actions > Variables) and paste the file as its value.
- **GitLab:** create a CI/CD variable of type **File** (Settings > CI/CD > Variables).
  One marked Protected reaches only protected branches.

Check the file before you paste it: `fleetrune validate accepted.json`. A file for one
repository needs no `labels`; if an entry has them, they must be exactly the label above.

If a run does not get the variable, the accepted findings count and the job fails. It never
passes by mistake.

Why not a file in the repository? A pull request could then add its own findings to
the list and pass. If you want the list in the repository, where changes to it are
reviewed and have a history, take it from the default branch and copy it out of the
checkout:

<!-- docs-check: skip (fragment for the scan step of the GitHub template) -->
```sh
git fetch --depth=1 origin main
ACCEPTED=$(git show FETCH_HEAD:.github/fleetrune-accepted.json)
```

These two lines go to the start of the script in the step "Scan". On GitLab the template runs only
on the default branch, so `FLEETRUNE_ACCEPTED=/tmp/accepted.json` and
`cp .gitlab/fleetrune-accepted.json /tmp/accepted.json` before the scan do the same.

Whoever can change the list, or the workflow file, can switch off the gate, so limit
who may change the variable and the branch. Keep the file where the web server does not serve it:
it names vulnerabilities you have not fixed.

## Runs without the key

Some runs do not get `WORDFENCE_API_KEY`. The fetch then fails, and the job goes on only when the
cache has data of an earlier run. Otherwise it fails. It never passes without a check.

| Run | Why there is no key | What to do |
| --- | --- | --- |
| GitHub, pull request from a fork | GitHub gives forks no secrets | Nothing, when the daily run on the default branch works: the job uses its data |
| GitHub, run started by Dependabot | Dependabot has its own secrets | The same, or add the key under Settings > Secrets and variables > Dependabot |
| GitLab, branch that is not protected | a Protected variable reaches only protected branches and tags | No FleetRune jobs: the template runs them only on the default branch |

- **GitHub.** Do not switch to `pull_request_target`: it gives the key to a job that works on
  code from outside.
- **GitLab.** By default the scan runs after the merge. See [merge request
  pipelines](#add-to-an-existing-gitlab-pipeline). Anyone who can change the
  CI file on an unprotected branch could read an unprotected key.

## What was tested

The test suite runs the scripts of both site templates in a shell, with test data and a stand-in for the
fetch: a clean site, findings, accepted findings, a partial scan, a failed fetch with and without
earlier data, old data, with and without `composer.lock`.

The same shell test runs the component template with a clean theme,
a finding, a slug override, a guess, a missing key and old data. It
checks the commit setting.

The component template also ran on GitHub (`ubuntu-latest`) on 20 December
2026, pinned to commit `1adb431`, in a private repository holding a synthetic
theme header and real data from all three sources:

| Case | Result |
| --- | --- |
| Text Domain in `style.css`, vulnerable version | Notes that it uses the Text Domain as the slug, not the folder name; fails with 5. |
| No Text Domain, no `COMPONENT_SLUG` | Warns that the slug is a guess from the folder name; fails with 6. |
| `COMPONENT_SLUG` set | Uses it; fails with 5 on the same findings. |
| Data older than `MAX_DATA_AGE` and findings | Fails with 5 and names the old data. |
| Current version, current data | Passes; the inventory artifact says the slug came from the setting. |

A decoy secret in the repository appeared in no log or artifact.

The GitHub site template was also run on GitHub on 20 December 2026, in a
private repository with a sample site and real data from all three sources,
with `FLEETRUNE_REF: v0.5.0`. The first three rows used the template as
released in 0.5.0. The other rows used this version of the template: in
0.5.0, a job that failed on findings did not also name old data.

| Case | Result |
| --- | --- |
| No `WORDFENCE_API_KEY` secret | Fails before the scan: "Not checked: there is no vulnerability data from wordfence". |
| With the key | Fetches, saves the cache, scans, uploads the inventory; findings at `FAIL_ON` give 5. The key is masked in the log. |
| A second run the same day | Restores the data from the cache and does not fetch. |
| Data older than `MAX_DATA_AGE` and findings | Fails with 5; the message names the old data too. |
| `FAIL_ON: checksums` without `--core-checksums` | Fails with 2 and says what is missing. |
| `FAIL_ON: incomplete` with old data | Fails with 6 and names the old data. |
| `FAIL_ON: incomplete` with current data | Passes. |

The sample site holds decoy secrets; none appeared in any log or artifact.
The GitLab template has not been run on GitLab, so its cache, artifacts,
variables and `rules` are untested. The rules about secrets come from the
documentation of GitHub and GitLab.

## Next

- [Exit codes](../reference/exit-codes.md) of every command.
- [Which findings trigger `--fail-on`](../reference/matching.md#severity-confidence-and-undetermined).
- [Export data](export-data.md) from the stored inventory.
