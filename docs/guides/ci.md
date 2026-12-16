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

Every script step of both was run with v0.1.1 on a local machine, GitLab's in
the image the template names, with test data in place of the Wordfence fetch.
The GitHub file also passes `actionlint`. They have not been run on GitHub or
GitLab, so the cache, artifact, secret and environment settings are untested.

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
- `FAIL_ON` is `high`. Do not lower it to `medium` with Wordfence data:
  CVE-2017-14990 (medium) covers every WordPress version and has no fix, so
  the job would fail for every site, also a fully updated one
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

## Next

- [Exit codes](../reference/exit-codes.md) of every command.
- [Which findings trigger `--fail-on`](../reference/matching.md#severity-confidence-and-undetermined).
