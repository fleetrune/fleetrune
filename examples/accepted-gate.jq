# accepted-gate.jq: let a CI job pass when every high or critical finding is
# on a list of findings you have reviewed and accepted.
#
# For FleetRune 0.1. From 0.2 on use `fleetrune scan --accepted=FILE` instead: it
# also marks the findings in the report. Its file has another format; see
# docs/guides/accept-findings.md.
#
#   jq -e -r --slurpfile accepted accepted.json -f accepted-gate.jq inventory.json
#
# inventory.json is the output of `fleetrune scan --advisories=... --format=json`.
# accepted.json is a JSON array, one object per accepted advisory:
#
#   [{"advisory_id": "...", "reason": "why, and who decided", "until": "2027-01-31"}]
#
# An entry counts up to and including its "until" day (UTC); after that the
# finding fails the job again. One entry covers every component of the site
# that has this advisory.
#
# Keep the -e. Exit code 0 means that nothing is left to review. Everything
# else must fail the job: a finding that is not accepted (5), a missing file
# (2), an empty inventory (4), broken JSON, an entry without a reason or date,
# or a scan without advisory data.

def entry_ok:
  type == "object"
  and (.advisory_id | type == "string" and . != "")
  and (.reason | type == "string" and . != "")
  and (.until | type == "string" and test("^[0-9]{4}-[0-9]{2}-[0-9]{2}$"));

if type != "object" or (.findings | type) != "array" then
  error("no findings list: not an inventory, or scanned without --advisories")
elif ($accepted | length) != 1 or ($accepted[0] | type) != "array" then
  error("the accepted list must be one JSON array")
elif ($accepted[0] | map(entry_ok) | all | not) then
  error("every accepted entry needs advisory_id, reason and until (YYYY-MM-DD)")
else
  (now | strftime("%Y-%m-%d")) as $today
  | [$accepted[0][] | select(.until >= $today) | .advisory_id] as $ok
  | [.findings[]
      | select(.severity == "high" or .severity == "critical")
      | select(.advisory_id as $id | any($ok[]; . == $id) | not)
      | "\n  \(.severity) \(.slug) \(.installed_version) \(.advisory_id)"] as $left
  | if ($left | length) > 0 then
      error("high or critical findings that are not accepted:" + ($left | add))
    else
      "Every high or critical finding is on the accepted list. Scan status: \(.status)."
    end
end
