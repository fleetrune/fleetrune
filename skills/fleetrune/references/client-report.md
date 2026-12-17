# Draft a report for one client

A client reads this, not a developer. It needs a brief of that client's site alone.

1. If `brief.json` has more than one site, ask the developer for one of this client's
   file only, and stop until it is there:

   ```text
   fleetrune fleet brief CLIENT-FILE.json > brief.json
   ```

   Do not ask for the name of the client. Write "your website".
2. Write `answer.json` as in [answer.md](answer.md), with the differences below. If you may not
   write files, check it on standard input (`fleetrune fleet check-answer brief.json -`)
   and then show the whole JSON, for the developer to save as `answer.json`:
   step 4 needs the file.
   - `summary`: 3 to 6 sentences for somebody who does not know WordPress: how the
     site stands, what will be done and in which order, what the client has to
     decide. No fear, no promises.
   - batch titles and texts: what is done and what the client notices, such as "the
     contact form is tested after the update".
3. Run `fleetrune fleet check-answer brief.json answer.json` and correct what it finds.
4. Show the developer the result of the check and the summary. Do not write the report a second
   time in the chat: only `answer.json` is checked, and FleetRune makes the draft from it,
   with the versions, links and attribution. Give them the
   command that makes the draft, to run in a terminal of their own:

   ```text
   fleetrune fleet check-answer brief.json answer.json --names-from=CLIENT-FILE.json --format=markdown > draft.md
   ```

5. Say what the developer has to do before sending it: read it, put in the name and
   the greeting, and decide whether the client should read the reasons for accepted
   findings, which are not in it.

Keep the part "Not checked" and the attribution lines at the end. The attribution is
required by the licence of the vulnerability data.

Wording:

- "possible known vulnerability", not "security hole" or "hacked".
- "No known vulnerabilities were found in what was checked", not "the site is safe".
- "known to be used in attacks on other websites" for `exploited: "yes"`. It does not
  say that this site was attacked.
- Nothing about since when: `on_exploited_list_since` is the day on which it came onto a
  public list. "Criminals have used it since 1 December" is wrong.
- Without `update_to`, no version that "fixes everything": write that the plugin is updated
  to a version without known vulnerabilities.
- For updates that were done, the developer has `fleetrune fleet diff`. The brief
  knows only one scan, so do not write what changed since the last report.
