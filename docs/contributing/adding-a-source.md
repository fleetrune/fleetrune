# Adding an advisory source

FleetRune 0.1 has one advisory source, Wordfence Intelligence. There are two
ways to use another one.

1. **Produce the dataset format yourself.** Any program that writes JSON
   matching `fleetrune schema advisories` works
   ([the format](../reference/advisory-dataset.md)); `fleetrune-advisories
   inspect` validates it and `fleetrune scan --advisories` uses it. Put your
   source's name in `source` and its licence text in `attribution`. Keep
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

Composer advisories via OSV are planned ([roadmap](roadmap.md)).
