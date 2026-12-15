## What and why

<!-- What changes, and the problem it solves. Link the issue: "Fixes #123". -->

## Checklist

- [ ] The scanner side (`cmd/fleetrune` and everything it imports) gains no network, DNS, TLS, `os/exec`, `plugin` or `internal/feed` import; `make guard` passes.
- [ ] Nothing new is executed, written or uploaded by the scanner; any new file it reads is in the fixed policy (`internal/policy`) with a size bound.
- [ ] Tests added or updated: unit tests, plus a synthetic fixture under `testdata/` and a fuzz seed where input parsing changed. No real customer data, credentials or site archives anywhere in the change.
- [ ] Schema impact considered: `schemas/inventory-v1.json` / `schemas/advisories-v1.json`, golden files and `docs/` updated if the output or collected fields changed (or: no output change).
- [ ] New third-party dependency? Justified in the description and pinned (the standard library is preferred).
- [ ] `make check` passes locally (or explain which target could not run and why).
- [ ] Every commit is signed off (`git commit -s`) under the [Developer Certificate of Origin](https://developercertificate.org/).

## Notes for review

<!-- Edge cases, security implications, anything that needs a careful look. -->
