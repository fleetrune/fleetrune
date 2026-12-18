# Draft a report for one client

A client reads this, not a developer. It needs a brief of that client's site alone, in a
folder of its own: the plan for all sites and its `answer.json` stay as they are.

1. If the developer has not named a brief with one site (`totals.sites` is 1), ask for it,
   and stop until it is there. They run this in a terminal of their own:

   ```text
   mkdir -p -m 700 report-1
   fleetrune fleet brief CLIENT-FILE.json > report-1/brief.json
   ```

   Do not ask for the name of the client, and propose no folder with that name. Write
   "your website". Never overwrite a `brief.json` or an `answer.json` of other work.
   The brief has to be made without `--min-severity`: a client must not read less than
   was found. If nothing on the site was checked, there is no report: say so.
2. Write `report-1/answer.json` as in [answer.md](answer.md), with the rules below. If you may
   not write files, check it with the form with `printf` in [SKILL.md](../SKILL.md#commands),
   then show the whole JSON, for the developer to save under that name.
3. Run this, correct what it finds, and read the draft that it prints as the client
   would:

   ```text
   fleetrune fleet check-answer report-1/brief.json report-1/answer.json --for-client
   ```

   FleetRune makes the draft from your answer: the title, the tables with versions and
   links, what was checked and what was not, and the attribution, which the licence of the
   vulnerability data requires. So do not write a second report in the chat: only
   `answer.json` is checked.
4. Show the developer the result of the check and the summary, and give them the
   command for the draft with the name of the site, to run in a terminal of their own:

   ```text
   fleetrune fleet check-answer report-1/brief.json report-1/answer.json --for-client --names-from=CLIENT-FILE.json > report-1/draft.md
   ```

5. Say what they have to do before sending it: read it, and put in the greeting. Name what is
   **not** in the tables and needs their decision: accepted findings
   (`totals.accepted`), and acceptances that expired or are suspended. The draft
   gives only the number of accepted findings, in one line under "What was checked"
   ("assessed separately"). They decide whether that line stays.

## The texts

`summary`: 3 to 6 sentences for somebody who does not know WordPress. How the site stands,
what will be done and in which order, what the client has to decide, and the most
important thing that was not checked. No fear, no promises.

Title and text of a batch: what is done and what the client notices. Good: "Update of the
contact form. We send a test message afterwards." Not: "Batch 1: forms, exploited".

Leave out:

- every number of the brief: `site-01`, `f-...`, `b-...`.
- everything about a finding that is only accepted: its component and its CVE number.
  The draft adds their number itself; do not mention them in the texts.
- words from our own work: brief, batch, finding, triage, scan, inventory, partial, coverage,
  severity codes, names of warnings.
- that something was accepted, that an acceptance expired or is suspended, and why.
- plans for other clients.

`--for-client` refuses some of this, not all: it does not notice other words for it, or the
name of a component of one word ("Menu") without a version or "plugin" next to it. Names of
several parts are refused in any spelling, also as ordinary words ("the contact form" when
`contact-form` is accepted): then write it in other words.

What was not checked, in plain words: "We could not read the themes of your website, so we
do not know whether they have known vulnerabilities", not "themes_check_failed".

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
