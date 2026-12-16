---
title: "Run it in CI"
description: "Fail a pipeline on high or critical findings with --fail-on, with templates for GitHub Actions and GitLab CI."
weight: 80
---

# Run it in CI

`--fail-on=high` makes a scan exit with code 5 when it finds a possible
vulnerability rated high or critical, so a pipeline can stop a deploy.

Complete templates. Both build FleetRune with `go install` from a pinned
release:

- GitHub Actions: [examples/github-actions.yml](../../examples/github-actions.yml)
- GitLab CI: [examples/gitlab-ci.yml](../../examples/gitlab-ci.yml)

Both were tested with v0.1.1 and test data in place of the Wordfence fetch. The
GitHub template was run on GitHub: push, pull request and manual runs, the daily
cache, the secret and the stored inventory work. The daily schedule was not
tested. The script steps of the GitLab template were run on a local machine in
the image it names, but not on GitLab, so its artifact, variable, environment
and `rules` settings are untested.

`FLEETRUNE_REF` in the template is the release to use. Go checks it against its
public checksum database, so a tag always gives the same code. You can also
set the full SHA of a commit you have reviewed. Do not use a branch name.

What they do, and why:

- Both keep the API key as a secret of the CI system. Use them in
  repositories your own organisation administers; in a client's CI, supply
  the dataset file instead and leave out the fetch
  ([why](vulnerability-data.md#licence-and-attribution)).
- Fetch the dataset in a separate step or job so `WORDFENCE_API_KEY` is never
  in the scanner's environment. GitHub caches it per day; GitLab passes it as
  a one-day artifact, with the key scoped to an `advisories` environment.
- Keep the dataset outside the checkout (`$RUNNER_TEMP`, `/tmp`): the scanner
  refuses a dataset inside the directory it scans.
- `FAIL_ON` is `high`. With Wordfence data `medium` fails for every site, also a
  fully updated one, until you
  [accept the finding that has no fix](#accept-a-finding-you-have-reviewed):
  CVE-2017-14990 (medium) covers every WordPress version
  ([more](../reference/matching.md#findings-without-a-fix)).
- Exit codes: 5 fails the job; 1 (partial) passes with a warning; 2, 3, 4
  fail the job because there is no inventory.
- Bedrock and other Composer sites have no core or plugins in the checkout
  until `composer install` has run; both templates carry a commented step.

The core of it, for any CI system:

<!-- docs-check: skip (fragment for a CI job) -->
```sh
code=0
fleetrune scan . --advisories=/tmp/advisories.json --fail-on=high --format=json > /tmp/inventory.json || code=$?
case "$code" in 0|1|5) ;; *) exit "$code" ;; esac   # 2, 3, 4: no inventory
fleetrune fleet findings /tmp/inventory.json --min-severity=high
[ "$code" -ne 5 ] || exit 5                          # findings at or above --fail-on
```

Exit code 1 means the scan is partial, not that something is vulnerable, but a
CI system fails the job on any code except 0. That is why the script handles
it. Common causes in CI are a symlinked plugin and a version FleetRune could
not compare with the advisory data ([reason codes](../reference/output.md#partial-results-and-reason-codes)).

## Composer packages and known exploited vulnerabilities

With FleetRune 0.2 or newer, a site with a `composer.lock` can be
[checked completely](check-composer-packages.md), and the job can also stop on
vulnerabilities that attackers are [known to use](known-exploited.md), whatever their
severity. Change two lines of the template, the fetch and the scan:

<!-- docs-check: skip (fragments for the template) -->
```sh
fleetrune-advisories fetch --source=all --out-dir="$RUNNER_TEMP/data"

fleetrune scan . --include-composer \
  --advisories="$RUNNER_TEMP/data/wordfence.json" \
  --advisories="$RUNNER_TEMP/data/osv-packagist.json" \
  --exploited="$RUNNER_TEMP/data/cisa-kev.json" \
  --fail-on=high,exploited --format=json > "$RUNNER_TEMP/inventory.json"
```

- The directory must exist before the fetch (`mkdir`), and the cache or artifact must hold
  the directory instead of the one file.
- Development packages count. The checkout in CI often has them, also when the server does
  not.
- `--fail-on=exploited` alone makes a gate that rarely stops a deploy, and then for a good
  reason.

These lines were not run in the templates on GitHub or GitLab.

## Runs without the key

Some runs do not get `WORDFENCE_API_KEY`. The fetch then stops with exit code 3,
`WORDFENCE_API_KEY is not set`, and the job fails. It never passes without a
scan.

| Run | Why there is no key | What happens |
| --- | --- | --- |
| GitHub, pull request from a fork | GitHub gives forks no secrets | Fails at "Fetch advisories", unless a run on the base branch has already cached the dataset of that day (UTC) |
| GitHub, run started by Dependabot | Dependabot has its own secrets | The same. Add the key under Settings > Secrets and variables > Dependabot |
| GitLab, branch that is not protected | a Protected variable reaches only protected branches and tags | No FleetRune jobs: the template runs them only on the default branch |

- **GitHub.** For a pull request from a fork, run the workflow once on the default
  branch that day (the daily schedule does it), then run the failed job again. Do
  not switch to `pull_request_target`: it gives the key to a job that works on
  code from outside.
- **GitLab.** `rules` in the template limit the jobs to the default branch, also
  for scheduled pipelines. So a merge request gets no FleetRune result; the scan
  runs after the merge and stops a deploy job in a later stage. To scan every
  branch, remove the `rules` and the Protected flag. Anyone who can push a branch
  can then read the key by changing the CI file.

These rules come from the documentation of GitHub and GitLab. Runs without the
key were not tested there.

## Accept a finding you have reviewed

A false positive, or a finding you have decided to live with, makes
`--fail-on=high` fail on every run. From FleetRune 0.2 on, `--accepted=FILE` takes
a list of such findings, each with a reason and an end date. They stay in the
report, the job summary and the saved inventory, and count again after the end
date. How to write the file:
[accept findings you cannot fix](accept-findings.md).

The file must be outside the checkout, as the checkout is the directory that is
scanned. Both templates take it from a CI variable named `FLEETRUNE_ACCEPTED`:

1. Set `FLEETRUNE_REF` in the template to a release that has `--accepted` (0.2 or
   newer). With an older one the scan stops with `unknown flag --accepted`.
2. GitHub: create a repository **variable** (Settings > Secrets and variables >
   Actions > Variables) and paste the file as its value. The scan step writes it to
   `$RUNNER_TEMP`.
   GitLab: create a CI/CD variable of type **File** (Settings > CI/CD >
   Variables). GitLab puts the file in a temporary directory next to the
   project and gives its path.

The templates scan with a label: on GitHub the repository name without the owner
(`bakery-site` for `acme/bakery-site`), on GitLab `$CI_PROJECT_NAME`, the project's
name in its URL. An entry with `labels` must name exactly that. A file for one
repository needs no `labels`; [examples/accepted.json](../../examples/accepted.json)
has none.

Check the file before you paste it: `fleetrune validate accepted.json`.

Without the variable the templates work as before. If a run does not get it, the
accepted findings count and the job fails. It never passes by mistake. On GitLab, a
variable marked Protected reaches only protected branches.

Why not a file in the repository? A pull request could then add its own findings to
the list and pass. If you want the list in the repository, where changes to it are
reviewed and have a history, take it from the default branch and copy it out of the
checkout:

<!-- docs-check: skip (fragment for the scan step of the GitHub template) -->
```sh
git fetch --depth=1 origin main
git show FETCH_HEAD:.github/fleetrune-accepted.json > "$RUNNER_TEMP/accepted.json"
fleetrune scan . --accepted="$RUNNER_TEMP/accepted.json" ...
```

On GitLab the template runs only on the default branch, so there a plain
`cp .gitlab/fleetrune-accepted.json /tmp/accepted.json` before the scan does the
same.

Whoever can change the list, or the workflow file, can switch off the gate, so limit
who may change the variable and the branch. Keep the file where the web server does not serve it: it
names vulnerabilities you have not fixed.

The new lines of the templates were run on a local machine with a source build of
0.2 and test data, not on GitHub or GitLab.

### With FleetRune 0.1: a jq filter

0.1 has no `--accepted`. A small `jq` filter can decide after the scan:
[examples/accepted-gate.jq](../../examples/accepted-gate.jq). It passes only when
every high or critical finding is on your list. With 0.2 use `--accepted`
instead: the filter changes only the result of the job, not the report. Its list
has another format, but can be [converted](#move-the-list-to-fleetrune-02).

The list says which advisory, why, and until when:

```json
[
  {
    "advisory_id": "00000000-0000-4000-8000-000000000010",
    "reason": "Patched in our fork; reviewed by the security lead, ticket 123",
    "until": "2027-03-31"
  }
]
```

All three fields are required. After the `until` date the finding fails the job
again, so somebody has to look at it again. An entry counts for every component
with that advisory. Print the advisory ids of a saved inventory:

```sh
fleetrune scan testdata/sites/standard --advisories=testdata/advisories/sample-advisories.json --fail-on=high --format=json > "$HOME/inventory.json"
jq -r '.findings[] | select(.severity == "high" or .severity == "critical") | [.advisory_id, .severity, .slug, .title] | @tsv' "$HOME/inventory.json"
```

Try it with a list that accepts only the findings of one plugin. The other one
still fails:

```sh
jq '[.findings[] | select(.slug == "agency-tools") | {advisory_id, reason: "demo", until: "2099-12-31"}]' "$HOME/inventory.json" > "$HOME/accepted.json"
```

<!-- docs-check: exit 5 (one critical finding is not on the list) -->
```console
$ jq -e -r --slurpfile accepted "$HOME/accepted.json" -f examples/accepted-gate.jq "$HOME/inventory.json"
jq: error (at inventory.json:275): high or critical findings that are not accepted:
  critical acme-premium 3.1.0 00000000-0000-4000-8000-000000000011
```

With both on the list, the exit code is 0:

```sh
jq '[.findings[] | {advisory_id, reason: "demo", until: "2099-12-31"}]' "$HOME/inventory.json" > "$HOME/accepted.json"
```

```console
$ jq -e -r --slurpfile accepted "$HOME/accepted.json" -f examples/accepted-gate.jq "$HOME/inventory.json"
Every high or critical finding is on the accepted list. Scan status: partial.
```

To use it in the templates, copy the filter and your list into the repository
and replace the `5)` line of the scan step. For GitHub:

<!-- docs-check: skip (fragment for the case block of the template) -->
```sh
5) jq -e -r --slurpfile accepted .github/fleetrune-accepted.json -f .github/accepted-gate.jq "$RUNNER_TEMP/inventory.json" ||
     { echo "::error::Findings at or above $FAIL_ON; see the job summary."; exit 5; } ;;
```

For GitLab, install `jq` first (`apt-get update && apt-get install -y jq` as the
first script line; the image does not have it):

<!-- docs-check: skip (fragment for the case block of the template) -->
```sh
5) jq -e -r --slurpfile accepted .gitlab/fleetrune-accepted.json -f .gitlab/accepted-gate.jq /tmp/inventory.json ||
     { echo "FAILED: findings at or above $FAIL_ON; see the list above."; exit 5; } ;;
```

- **Keep `-e` and the `||`.** Then everything that goes wrong fails the job: a
  missing or broken list, an entry without a reason or date, an empty inventory,
  a scan without advisory data, no `jq`.
- **A partial scan** passes, as in the templates, and the message says `partial`.
  The gate knows only what the scan could see.
- **The filter counts high and critical**, like `FAIL_ON: high`. If you change
  one, change the other.
- **Review changes to the list like code.** Whoever can change it can switch off
  the gate. Keep it where the web server does not serve it: it names
  vulnerabilities you have not fixed.
- Accepted findings stay in every report, in the job summary and in the saved
  inventory, but are not marked there.

### Move the list to FleetRune 0.2

The file for `--accepted` names the component as well. This command takes it from a
saved inventory of the site:

```sh
jq -n --slurpfile old "$HOME/accepted.json" --slurpfile inventory "$HOME/inventory.json" '
  (now + 364 * 86400 | strftime("%Y-%m-%d")) as $latest
  | {format: "fleetrune-accepted", version: "1.0", accepted: ([
      $old[0][] as $entry
      | $inventory[0].findings[]
      | select(.advisory_id == $entry.advisory_id)
      | {advisory_id, component_type, slug, reason: $entry.reason,
         expires: ([$entry.until, $latest] | min)}
    ] | unique_by([.advisory_id, .component_type, .slug]))}' > "$HOME/accepted-0.2.json"
fleetrune validate "$HOME/accepted-0.2.json"
```

- A date more than a year ahead is shortened to 364 days from today, because 0.2
  accepts at most 12 months.
- An entry without a finding in the inventory is left out: it is no longer needed. For
  several sites, convert the list with each site's inventory.
- An advisory for two components becomes two entries.
- 0.2 is stricter about reasons: one line of at most 500 characters. `validate` names
  an entry that needs a shorter one.

## Next

- [Exit codes](../reference/exit-codes.md) of every command.
- [Which findings trigger `--fail-on`](../reference/matching.md#severity-confidence-and-undetermined).
