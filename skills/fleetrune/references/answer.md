# The answer file

`answer.json` has exactly these fields. `fleetrune schema answer` prints the schema.

```json
{
  "format": "fleetrune-answer",
  "version": "1.0",
  "brief_id": "b-0123456789ab",
  "totals": { "sites": 3, "findings": 3, "open": 4, "accepted": 1, "known_exploited": 0 },
  "summary": "Update the forms plugin on both sites first. One site was not checked at all.",
  "batches": [
    {
      "title": "Forms plugin",
      "action": "update",
      "findings": ["f-0a1b2c3d", "f-1b2c3d4e"],
      "site_count": 2,
      "text": "Both findings are fixed by one update. Send a test message from each form afterwards."
    },
    {
      "title": "Gallery without a fix",
      "action": "investigate",
      "findings": ["f-2c3d4e5f"],
      "sites": ["site-02"],
      "site_count": 1,
      "text": "No fixed version is listed. Find out whether the gallery is still used."
    }
  ],
  "coverage": [
    { "id": "not_checked", "count": 1 },
    { "id": "partial_scan", "count": 1 }
  ]
}
```

- **`brief_id`** and the five numbers in **`totals`**: copy them from the brief.
- **`batches`**: the most urgent first. Every open finding is in exactly one batch for
  each site where it is open. A finding that has only rows with `accepted_until` is
  in no batch. When nothing is open, write `[]`.
- **`sites`**: leave it out, and the batch is about all sites where its findings are
  open. Use it only to split a finding between batches, for example when one row
  in `installed` has a fix and another does not.
- **`site_count`**: the number of different sites where the findings of the batch are
  open. Count each site once, even if it has several of the findings. Rows with
  `accepted_until` do not count.
- **`action`**: `update`, `remove`, `replace`, `investigate`, `accept` or `wait`.
  `update` is only for findings where every open row has a `fixed_version`, and
  never for a `malicious` package. `accept` is a proposal: the developer decides.
- **`coverage`**: every entry of `coverage.warnings` with its `id` and `count`, and
  nothing else. `[]` when the brief has none.
- **Texts** (`title` up to 120 characters, `text` up to 2,000, `summary` up to 4,000):
  - Name versions exactly as they are in the brief, without wildcards such as "8.x".
    Never write that a version is enough when the brief has no `update_to` for it.
  - A batch may name only its own findings and sites, and their versions, scores and CVE
    numbers. What is about several batches belongs into `summary`.
  - Write dates like 2026-12-31 and whole numbers ("2 hours"), no web address and no
    mail address. A number with a point is refused unless it is from the brief: say "a
    newer PHP" and not which one. No ranges such as site-01 to 04: name each site.
  - Plain text, no Markdown. FleetRune adds the components, versions, links and
    sites by itself, so do not repeat them in a list.

With many findings, let `jq` or a short script read `brief.json`, count, and write the
file. Do not count hundreds of sites by eye. The number of sites of a batch:

<!-- docs-check: skip (needs a brief) -->
```sh
jq --argjson ids '["f-0a1b2c3d", "f-1b2c3d4e"]' '[.findings[] | select(.id | IN($ids[]))
  | .installed[] | select(has("accepted_until") | not) | .sites[]] | unique | length' brief.json
```
