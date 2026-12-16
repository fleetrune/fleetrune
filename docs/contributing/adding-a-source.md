# Adding an advisory source

FleetRune 0.1 has one advisory source, Wordfence Intelligence. The next release adds two that
need no key: the OSV export for Composer packages, and CISA's list of known exploited
vulnerabilities. There are two ways to use another one.

1. **Produce the dataset format yourself.** Any program that writes JSON
   matching `fleetrune schema advisories` works
   ([the format](../reference/advisory-dataset.md)); `fleetrune-advisories
   inspect` validates it and `fleetrune scan --advisories` uses it. Put your
   source's name in `source`, say with `covers` what the records are about, and put its licence text in `attribution`. Keep
   `fetched_at` honest; staleness depends on it.
2. **Add a converter to `fleetrune-advisories`** (contributions welcome):
   a new file in `internal/feed/` that streams the source into
   `model.AdvisoryDataset`, a `--source` value in
   `cmd/fleetrune-advisories`, fixtures and fuzz tests like
   `FuzzConvertWordfence`, and a section on what is documented and what is
   assumed, like the one in
   [Advisory dataset](../reference/advisory-dataset.md#what-is-documented-and-what-is-assumed).
   Network code stays in the fetcher; the scanner must not change.
   See [architecture](architecture.md) and [CONTRIBUTING.md](../../CONTRIBUTING.md).

A scan takes one dataset for WordPress components and one for Composer packages, and refuses
two for the same. A source that adds to one of them would have to be merged into one dataset
first. `internal/feed/osv.go` and `kev.go` are the shortest examples of a converter.
