# Draft an entry for a file of accepted findings

Accepting means: the developer has looked at a finding and decided to live with it
until a date. It stays in every report, but no longer counts as open. That is a
decision about risk, so it is never yours.

1. Find the finding in the brief. Tell the developer what speaks against accepting it:
   a fix is listed (then update), it is known to be exploited (then an entry does not
   cover it, and that is on purpose), or it is critical.
2. A reason says two things: **what blocks the update**, and **what protects the site until
   then**. That no fix exists is a blocker too. "We cannot update before the end of March" is neither: it is a date. If the
   developer has not said both, ask: "What blocks the update? What protects the
   site until then?"
3. Write the entry now, and leave `reason` empty until they have answered. Do not
   fill it with their request in other words, with a guess, or with something that
   only sounds right, such as "plugin not used". `fleetrune validate` refuses the
   file until somebody writes the reason. Take the end date from them, at most 12
   months ahead:

```json
{
  "format": "fleetrune-accepted",
  "version": "1.0",
  "accepted": [
    {
      "advisory_id": "00000000-0000-4000-8000-000000000010",
      "component_type": "plugin",
      "slug": "agency-tools",
      "reason": "",
      "expires": "2027-06-30"
    }
  ]
}
```

- `advisory_id`, `component_type` and `slug`: copy them from the finding. The brief has
  every `slug` in lower case. When the folder of the plugin has capital letters, a
  scan says that the entry matched nothing, and the developer corrects it.
- An entry counts for **every** site that is scanned with this file. To limit it, the
  developer adds `"labels"` with the names of the sites. You do not know these.
- The reason appears in reports, also in those for clients.
- Show the entry. Do not write it into the developer's own file, and do not read that
  file: its reasons can name clients.

Then the developer checks the file and scans again:

```text
fleetrune validate accepted.json
fleetrune scan SITE-FOLDER --advisories=FILE --accepted=accepted.json
```
