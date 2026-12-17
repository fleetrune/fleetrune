---
title: "Work with an AI assistant"
description: "Let Claude Code or Codex sort the findings of all your sites into work, without giving it the names of your clients, and check what it wrote."
weight: 95
---

# Work with an AI assistant

A scan of many sites can give hundreds of findings. An AI assistant is good at
sorting them: which updates go together, what comes first, what to test afterwards,
how to say it to a client. It also leaves things out and makes things up, and what
you give it goes to another company.

FleetRune has three things for that:

1. **A brief.** [`fleetrune fleet brief`](../reference/cli/fleet.md#brief) writes the findings of
   your saved inventories into one small file, in which your sites are `site-01`,
   `site-02` and so on.
2. **A checker.** [`fleetrune fleet check-answer`](../reference/cli/fleet.md#check-answer) compares the
   assistant's answer with the brief and refuses it when a finding or a site is missing,
   a number is wrong or something is invented. Then it puts the real names back, on
   your computer.
3. **A skill**, which is optional: instructions that tell Claude Code or Codex how to
   do this work.

There is no AI in FleetRune, and it needs none. It logs in to no AI service and
sends nothing: both commands only read files and print. Everything else in this
documentation works without this page.

## What the assistant's company gets, and what not

| In the brief | Not in the brief |
| --- | --- |
| A number for each site, in an order that says nothing about the names | Labels, file names, folders, paths, domains |
| Plugins, themes and packages **that have a finding**, by their name in the public vulnerability data | The names of all others. They are only counted |
| Versions of these and of WordPress, and the versions with the fix | Unusual parts of a version: `2.1.0-acme` becomes `2.1.0*` |
| Advisory ID, CVE number, severity, score, whether attackers are known to use it | Titles and descriptions of vulnerabilities |
| That a finding was accepted, and until when | Your reason for it |
| What was not checked, and on which sites | Names and authors from plugin headers, or any other text from a site |
| The day of each scan, and the source and age of the data | |
| The copyright text of the data, which its licence requires in every copy | |

All of it is listed field by field in [brief and answer](../reference/brief-and-answer.md).

What the brief still says: that somebody looks after this many sites, with these
vulnerable versions. Somebody who knows one of your sites well may recognise it by an
unusual set of plugins. So treat a brief as confidential too.

Two things only you can decide. Look up in your own plan what the company does with your
data, and whether it trains on it: this differs between plans and settings. And look
into your agreements with your clients, whether you may pass on data about their sites.

**An assistant that works in a folder can read the other files there.** Put the brief into
an empty folder of its own, not next to your inventories, and start the assistant in it.

## Try it without client data

This uses the made-up sites in the repository and no AI at all. You need `jq` and a
[clone](../start/install.md#build-from-source). Make three sites with names, and scan them:

```sh
demo=$(mktemp -d)
mkdir -p "$demo/sites" "$demo/ai"
cp -R testdata/sites/standard "$demo/sites/harbour-bakery"
cp -R testdata/sites/standard "$demo/sites/lindqvist-dental"
cp -R testdata/sites/bedrock "$demo/sites/old-mill"
fleetrune scan-all "$demo"/sites/* --out="$demo/inventories" \
  --advisories=testdata/advisories/sample-advisories.json \
  --exploited=testdata/advisories/sample-exploited.json
```

Make the brief, in a folder of its own:

```console
$ fleetrune fleet brief "$demo/inventories" > "$demo/ai/brief.json"
fleetrune: warning: the brief does not answer for everything: partial_scan (2), versions_not_compared (2), composer_not_looked_at (3). Its part coverage says what each means
$ cd "$demo/ai"
```

Open the file and read all of it: it is text, and it is what you would give away. One
finding looks like this, on one line:

```console
$ grep agency-tools brief.json
    {"id":"f-d487c376","component_type":"plugin","slug":"agency-tools","advisory_id":"00000000-0000-4000-8000-000000000010","cve":"CVE-2026-90010","severity":"high","cvss":7.5,"exploited":"yes","exploited_since":"2026-11-20","ransomware":true,"installed":[{"version":"2.0.0","fixed_version":"2.0.1","update_to":"2.0.1","sites":["site-[...]","site-[...]"]}]},
```

No name of a site is in it:

<!-- docs-check: exit 1 (grep finds nothing) -->
```sh
grep -i -E "harbour|bakery|lindqvist|dental|mill" brief.json
```

Now somebody has to write an answer. Here a small script does it in place of the AI:

```sh
jq -f "$OLDPWD/examples/sample-answer.jq" brief.json > answer.json
```

`answer.json` has batches of work in the order of urgency:

```console
$ jq -c '.batches[] | [.title, .action, .site_count]' answer.json
["agency-tools","update",2]
["WordPress","update",3]
["acme-premium","investigate",2]
["Theme agency-base","update",2]
```

Check it:

```console
$ fleetrune fleet check-answer brief.json answer.json
The answer matches brief b-[...]: 4 batches with every open finding (5 findings, open 11 times) on 3 sites, and all 3 coverage warnings.
Checked: IDs, counts, versions and that nothing is left out. Not checked: whether the advice is good.
```

See what happens when the answer forgets the last batch and a warning, and invents a version:

```sh
jq '.batches |= .[:3] | .batches[0].text += " It is fixed in 2.4.0." | .coverage |= .[1:]' answer.json > wrong.json
```

<!-- docs-check: exit 4 (the answer is wrong on purpose) -->
```console
$ fleetrune fleet check-answer brief.json wrong.json
fleetrune: error: the answer does not match the brief (3 problems):
  - f-1608ef08 (agency-base, low) is in no batch for site-[...], site-[...]
  - coverage: the warning partial_scan (2) is left out
  - batch 1: text names "2.4.0", which is no version or score in the brief for the findings of this batch. Write versions exactly as they are there, and no other number with a point
```

Last, put the real names in. This works only when you run it yourself in a terminal window:

<!-- docs-check: skip (needs a terminal, which the check does not have) -->
```console
$ fleetrune fleet check-answer brief.json answer.json --names-from="$demo/inventories"
WORK LIST for brief b-77b20de84bde of 2026-12-17
  The order and the texts were written by an AI assistant. FleetRune took versions, severities and
  sites from the brief and checked that nothing is left out. It did not check whether the advice is
  good.

  Two of the problems are known to be used by attackers: update agency-tools and WordPress first, on
  all three sites. Ask whose plugin acme-premium is before you update it.

1. agency-tools [update, 2 sites]
   Known to be exploited, also for ransomware. Afterwards open one page that uses the plugin.

   agency-tools (plugin) 2.0.0 -> 2.0.1
     - high CVE-2026-90010, known to be exploited
       https://www.wordfence.com/threat-intel/vulnerabilities/id/00000000-0000-4000-8000-000000000010?source=api-prod
     on: harbour-bakery, lindqvist-dental
[...]
NOT CHECKED
  - The scan could not finish a check, so components or findings may be missing there. On 2 sites:
    harbour-bakery, lindqvist-dental.
[...]
```

With `--format=markdown > worklist.md` it is a file with a table for each batch. To
remove the demo:

```sh
cd "$OLDPWD" && rm -rf "$demo"
```

## Install the skill

A skill is a folder with a text file, `SKILL.md`, and here four small pages that it
refers to. It is not a program, and nothing of it runs by itself. The assistant sees
its description, and reads the rest when your question fits. Claude Code and Codex read
the same files, each from its own folder:

| | For the work in one folder | For all your work |
| --- | --- | --- |
| Claude Code | `.claude/skills/fleetrune/` | `~/.claude/skills/fleetrune/` |
| Codex | `.agents/skills/fleetrune/` | `~/.agents/skills/fleetrune/` |

Begin with one folder. It comes with the repository, not with the program: take the
version that your program has (`fleetrune version`). Release 0.2.0 does not have the
skill or these commands yet; the next one does.

<!-- docs-check: skip (clones from the network) -->
```sh
git clone --branch v0.2.0 --depth 1 https://github.com/fleetrune/fleetrune.git fleetrune-source
```

Read `skills/fleetrune/SKILL.md` before you use it, as with every instruction you give an
assistant. Then check that the files are those of this page:

```console
$ (cd skills/fleetrune && shasum -a 256 SKILL.md references/*.md)
3f215cb97410581c601f3cb5bb4958f44e82a531dc6fa1ea8edea2fc67c8bba8  SKILL.md
55acc13fbedff01ff5f0fbf95123beaee880cca543caa4ac5efd9444fcfc2703  references/accepted-entry.md
51a0f9749b79f9b4e8d3776cd326b7df0495ab862ff1541557c724885cd1a27b  references/answer.md
5291bd9f8f380854b70323208717b956b752efff6e23a72e765ccc6ed371e1dc  references/client-report.md
09b4ad0a04a432468c7461d41a66eb59264459f85852322f5bf954dfee797ef4  references/partial-scans.md
```

Make a folder for the work, and copy the skill into it. For Claude Code:

```sh
mkdir -p -m 700 "$HOME/fleetrune-ai" "$HOME/fleetrune-ai/.claude" "$HOME/fleetrune-ai/.claude/skills"
cp -R skills/fleetrune "$HOME/fleetrune-ai/.claude/skills/"
```

For Codex:

```sh
mkdir -p -m 700 "$HOME/fleetrune-ai" "$HOME/fleetrune-ai/.agents" "$HOME/fleetrune-ai/.agents/skills"
cp -R skills/fleetrune "$HOME/fleetrune-ai/.agents/skills/"
```

Outside a clone, put `fleetrune-source/` before `skills/fleetrune`. To update the skill,
remove it and copy the folder of the new version. To remove it, delete the folder:

```sh
rm -rf "$HOME/fleetrune-ai/.claude/skills/fleetrune" "$HOME/fleetrune-ai/.agents/skills/fleetrune"
```

## Use it with your sites

1. Make a brief from your newest inventories, and look at it:

   <!-- docs-check: skip (your own sites) -->
   ```sh
   cd "$HOME/fleetrune-ai"
   fleetrune fleet brief "$HOME/fleetrune/inventories/2026-12-15" > brief.json
   ```

2. Start `claude` or `codex` in that folder, and ask in your own words:

   ```text
   Sort the findings in brief.json into work for this week.
   Why are some of the scans partial, and what can I do about it?
   Explain the finding in agency-tools. How urgent is it?
   We cannot update the shop plugin before March. Draft the entry for the accepted findings.
   ```

   For a monthly report, make a brief of that client's file only, and ask for the report.
3. The assistant asks before it runs a command or writes a file, unless you have allowed
   that. You can allow `fleetrune fleet check-answer`. Do not allow every `fleetrune`
   command: `fleet summary` and others print the names of your sites.
4. Look at the line that the checker printed. Best run it once more yourself: an
   assistant can also be wrong about what it did.
5. In a terminal window of your own, make the list with the real names:

   <!-- docs-check: skip (your own sites) -->
   ```sh
   fleetrune fleet check-answer brief.json answer.json \
     --names-from="$HOME/fleetrune/inventories/2026-12-15" --format=markdown > "$HOME/fleetrune/worklist.md"
   ```

To see only which number is which site:

<!-- docs-check: skip (your own sites; needs a terminal) -->
```console
$ fleetrune fleet brief "$HOME/fleetrune/inventories/2026-12-15" --names-for=brief.json
LOCAL ONLY: the real site names behind brief b-77b20de84bde. Do not give this list to an AI service.

  site-01  lindqvist-dental
  site-02  old-mill
  site-03  harbour-bakery
```

Keep the inventories until the work is done. The names come from them: nothing that says
which site is which is saved anywhere.

Without the skill, or with another assistant, give it the brief and the output of
`fleetrune schema answer`, and ask for an answer in that form. For a chat window,
`--format=markdown` is easier to read; keep the JSON brief for the checker.

## Large fleets

Assistants read a limited amount at once, and count it in tokens, about four characters
each. Measured with made-up fleets with about 14 open findings on each site:

| Sites | JSON brief | With `--min-severity=high` |
| ---: | ---: | ---: |
| 10 | 20 kB, about 5,000 tokens | 9 kB, about 2,200 tokens |
| 50 | 85 kB, about 21,000 tokens | 39 kB, about 9,700 tokens |
| 300 | 201 kB, about 50,000 tokens | 112 kB, about 28,000 tokens |

Your sites will differ: what counts is how many different findings there are. A brief made
with `--min-severity` says how much it leaves out, and the work list says it too.

## What the checker cannot do

- **It does not know whether the advice is good.** "Update first, test later" passes.
  It checks IDs, counts, versions and completeness.
- **It checks the answer file only,** not what the assistant says in the chat.
- **It finds wrong versions, CVE numbers and IDs in the texts, not wrong sentences.** "This
  plugin is harmless" has no number that could be compared. Read the texts.
- **An update can break a site.** The assistant has not seen the site. Make a backup, and
  test, as you would without it.
- **The skill is a request, not a lock.** It says that the assistant must not open
  inventories or change sites. What really limits an assistant is the folder it works in, its
  permissions, and that you do not give it access to a server for this.
- **The copyright text in the brief comes from the data file** and could contain instructions to
  an AI if somebody tampered with that file. The skill tells the assistant to
  ignore such things.

In tests with Claude Code and Codex, both kept to the brief, but one of them ran the command
for the names when it was asked which client a site was, and searched the web for more about a finding. Since then that command works only in a
terminal, which the shell of an assistant is not. A program that wants to get around this can.

## Next

- [Brief and answer](../reference/brief-and-answer.md): both formats, and every rule of the checker.
- [Accept findings you cannot fix](accept-findings.md): what to do with a drafted entry.
- [Client maintenance report](client-report.md): the report that needs no AI.
- [Threat model](../security/threat-model.md#a6-ai-assistants): what can go wrong, and what is tested.
