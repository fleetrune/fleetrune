# Writes an answer to the sample brief in docs/reference/brief-and-answer.md, as an AI
# assistant would, so that you can try the checker without one:
#   jq -f examples/sample-answer.jq brief.json > answer.json
def ids(c): [.findings[] | select(.slug == c) | .id];
{
  format: "fleetrune-answer", version: "1.0", brief_id,
  totals: (.totals | {sites, findings, open, accepted, known_exploited}),
  summary: "Two of the problems are known to be used by attackers: update agency-tools (on two sites) and WordPress (on all three) first. Ask whose plugin acme-premium is before you update it.",
  batches: [
    {title: "agency-tools", action: "update", findings: ids("agency-tools"), site_count: 2,
     text: "Known to be exploited, also for ransomware. Afterwards open one page that uses the plugin."},
    {title: "WordPress", action: "update", findings: ids("wordpress"), site_count: 3,
     text: "One of the two findings is known to be exploited. Afterwards log in and save a page."},
    {title: "acme-premium", action: "investigate", findings: ids("acme-premium"), site_count: 2,
     text: "Critical, but it may be another product with the same name. Look at who made it, then update it."},
    {title: "Theme agency-base", action: "update", findings: ids("agency-base"), site_count: 2,
     text: "The least urgent one. Afterwards compare the home page with how it looked before."}
  ],
  coverage: [.coverage.warnings[] | {id, count}]
}
