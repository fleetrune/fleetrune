---
title: "Work with an AI assistant"
description: "Let Claude Code or Codex sort the findings of all your sites into work, without giving it the names of your clients, and check what it wrote."
weight: 95
---

# Work with an AI assistant

A scan of many sites can give hundreds of findings. An AI assistant is good at sorting them into
work, and at explaining them. It also leaves things out and makes things up, and what you give it
goes to another company. So FleetRune makes a **brief** without the names of your sites, **checks**
the answer, and puts the names back on your own computer.

You need FleetRune 0.3.0 or later: `fleetrune help brief` has to print a help text. Scan the sites again
with it: results of 0.2.0 and earlier can miss vulnerabilities of WordPress itself, and the brief cannot say
from them exactly which version to update to. All of this is optional. There is no AI in FleetRune. It logs in to no AI service and sends nothing.

## What you get

The assistant sees this: numbers for sites, and only components that have a finding. One finding:

<!-- docs-check: skip (shortened JSON with a brief-specific ID) -->
```text
{"id":"f-d487c376","component_type":"plugin","slug":"agency-tools","cve":"CVE-2026-90010","severity":"high","exploited":"yes",
 "installed":[{"version":"2.0.0","fixed_version":"2.0.1","update_to":"2.0.1","sites":["site-01","site-02"]}], ...}
```

You get this, with the real names (the sites here are made up):

<!-- docs-check: skip (needs an assistant answer and a terminal for the names) -->
```text
WORK LIST for brief b-4f129496c8c8 of 2026-12-17
  ...
IN SHORT
  1. update: agency-tools (plugin) 2.0.0 -> 2.0.1, 2 sites
  2. update: WordPress core 6.7.1, 6.6.2 -> 6.7.2, 3 sites
  3. investigate: acme-premium (plugin) 3.1.0 -> 3.2.0, 2 sites
  4. update: agency-base (theme) 4.2.0 -> 4.2.1, 2 sites

1. agency-tools [update, 2 sites]
   Known to be exploited, also for ransomware. Afterwards open one page that uses the plugin.

   agency-tools (plugin) 2.0.0 -> 2.0.1
     - high CVE-2026-90010, known to be exploited
       https://www.wordfence.com/threat-intel/vulnerabilities/id/00000000-0000-4000-8000-000000000010?source=api-prod
     on: harbour-bakery, lindqvist-dental
...
NOT CHECKED
  - The scan did not look for Composer packages, so nothing is known about them. On 3 sites:
    harbour-bakery, lindqvist-dental, old-mill.
```

The order and the sentences are the assistant's. Versions, findings, sites, links and the part "Not
checked" are FleetRune's.

## In five steps

### 1. Install the skill

A skill is a folder of instructions: text, not a program. The assistant reads it when your question
fits. It comes with the repository.

If you built FleetRune from a clone, you have it already: go on in that clone. After a plain
`go build`, `fleetrune version` says `0.7.0-dev`, which is not the name of a release, so the command below would fail. For a
program from Homebrew, a download or `go install`, this gets the skill that belongs to it:

<!-- docs-check: skip (clones from the network) -->
```sh
git clone --depth 1 --branch "v$(fleetrune version | cut -d ' ' -f 2)" https://github.com/fleetrune/fleetrune.git fleetrune-source
cd fleetrune-source
```

Read `skills/fleetrune/SKILL.md`, as with all instructions that you give an assistant, and check that
the files are those of this page:

<!-- BEGIN GENERATED: skill-checksums -->

```console
$ (cd skills/fleetrune && export LC_ALL=C && shasum -a 256 SKILL.md references/*.md)
896d5845c0a8aace817ac2b27afc27a629bbfe6ba38407014ace2115eb8bf3fb  SKILL.md
a8db3024ebf4a44cfe59502dd022045534bc56c065f9d3be4ed71572bd38fbfa  references/accepted-entry.md
6d9a522639120a6b3e45d6156d3d8b7996fded2fff22063af74082d5037d546c  references/answer.md
93bea1288120fa3f35af985dbe6440fa03c427cd312bd216f288ca5915a56c79  references/client-report.md
c5c54fda31af22a05b55adc2f4522466742b2e51a58670faff1452591896e79a  references/partial-scans.md
```

<!-- END GENERATED -->

Copy it into a new folder for this work. Claude Code and Codex read the same files, each from its own
place. For Claude Code:

```sh
mkdir -p -m 700 "$HOME/fleetrune-ai" "$HOME/fleetrune-ai/.claude" "$HOME/fleetrune-ai/.claude/skills"
cp -R skills/fleetrune "$HOME/fleetrune-ai/.claude/skills/"
```

For Codex:

```sh
mkdir -p -m 700 "$HOME/fleetrune-ai" "$HOME/fleetrune-ai/.agents" "$HOME/fleetrune-ai/.agents/skills"
cp -R skills/fleetrune "$HOME/fleetrune-ai/.agents/skills/"
```

Check that it is there. This prints one line for each assistant that has the skill:

```sh
find "$HOME/fleetrune-ai" -name SKILL.md
```

### 2. Make the brief

The brief has no release comparisons or `update_advice`. It can give
`update_to` for a finding. To see which sites are behind, run
[`fleet updates`](find-updates.md#which-sites-to-update-first) yourself.
Keep the site names out of the chat. After a new advisory,
[rematch the saved inventories](find-affected-sites.md#a-new-advisory-arrived-which-sites-does-it-hit)
and make a new brief from the output directory.

To try it first without any client data, make three sites from the examples in the same clone.
The long age limit is for these fixed sample dates only.

```sh
demo="$HOME/fleetrune-ai-demo"
mkdir -p -m 700 "$demo" "$demo/sites"
cp -R testdata/sites/standard "$demo/sites/harbour-bakery"
cp -R testdata/sites/standard "$demo/sites/lindqvist-dental"
cp -R testdata/sites/bedrock "$demo/sites/old-mill"
```

<!-- docs-check: exit 1 (one of the example sites has a version that cannot be compared) -->
```sh
fleetrune scan-all "$demo"/sites/* --out="$demo/inventories" \
  --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d \
  --exploited=testdata/advisories/sample-exploited.json
```

Exit code 1 and some warnings are normal here: two of the sites have a plugin without a usable version.

```console
$ cd "$HOME/fleetrune-ai"
$ fleetrune fleet brief "$HOME/fleetrune-ai-demo/inventories" > brief.json
fleetrune: warning: the brief does not answer for everything: partial_scan (2), versions_not_compared (2), composer_not_looked_at (3). Its part coverage says what each means
fleetrune: note: the brief has 3 sites. One whose scan failed may have no inventory and is then not in it: fleetrune scan-all --missing compares your list with the folder
```

For your own sites, give it your newest folder, such as `"$HOME/fleetrune/inventories/2026-12-15"`.

**See whether a site is missing.** The brief knows only the inventories that it was given. When the scan
of a site fails on a day with a folder of its own, nothing is left in that folder, and the brief
cannot say that the site is missing. This names the sites on your list that have no result in the
folder, and scans nothing (put your own day in):

<!-- docs-check: skip (your own list and results) -->
```sh
fleetrune scan-all --missing --sites-file="$HOME/fleetrune/sites.txt" --out="$HOME/fleetrune/inventories/2026-12-15"
```

It always prints an answer. When nothing is missing, that is "Every site on the list has a result in this folder" with the
number of sites. If your sites are in `hosting.txt` of [check-sites.sh](scan-many-sites.md#sites-on-many-servers), give that
file in place of `sites.txt`. If you have both, give both, `sites.txt` first:

<!-- docs-check: skip (your own list and results) -->
```sh
fleetrune scan-all --missing --sites-file="$HOME/fleetrune/sites.txt" --sites-file="$HOME/fleetrune/hosting.txt" \
  --out="$HOME/fleetrune/inventories/2026-12-15"
```

They print names of sites, so run them yourself, not through the assistant.

Open `brief.json` and look at it. It is all that you give away.
When sites write one release in different ways, `spellings` lists each
version with its sites. Such a [brief](../reference/brief-and-answer.md)
has version 1.1. So does one with informational notices, counted in
`totals.notices` separately from open findings. Others have 1.0. Use the same build for `brief` and
`check-answer` and keep the original brief until the answer is checked.

### 3. Ask

Start the assistant in that folder, without access to the web:

<!-- docs-check: skip (starts an AI assistant) -->
```sh
claude --disallowedTools WebSearch WebFetch
```

<!-- docs-check: skip (starts an AI assistant) -->
```sh
codex -c 'web_search="disabled"'
```

Both ask at the first start whether you trust the folder. It holds only the skill and the brief, so you can.

Codex searched the web in our tests although the skill forbids it. For good, the line
`web_search = "disabled"` in `~/.codex/config.toml` switches it off for all your work (tested with codex-cli 0.177.4).

Ask in your own words:

<!-- docs-check: skip (prompt for an assistant) -->
```text
Sort the findings in brief.json into work for this week.
Why are some of the scans partial, and what can I do about it?
Explain the finding in agency-tools. How urgent is it?
We cannot update the shop plugin before March. Draft the entry for the accepted findings.
```

**What to allow.** Two things: the command `fleetrune fleet check-answer`, and the file `answer.json`.

- **Claude Code** asks each time. Say yes to these two, or allow them at the start:

  <!-- docs-check: skip (starts an AI assistant) -->
  ```sh
  claude --disallowedTools WebSearch WebFetch --allowedTools "Bash(fleetrune fleet check-answer:*)" "Edit(answer.json)"
  ```

  We tried how far this goes, with Claude Code 2.1.352. It covers `check-answer` with any arguments, and
  a pipe into it when the command in front only prints, such as `printf`. A pipe from a command that
  changes something, output into a file, a second command behind `;`, `fleetrune fleet summary` and a file with
  another name were all refused. `--names-from` passes, but FleetRune prints names only in a terminal.
- **Codex** runs commands in a sandbox without network access. In a folder that you trust, it writes
  `answer.json` and runs the checker there without asking, so there is nothing to allow (tried with `codex exec`, codex-cli 0.177.4).

Do not allow every `fleetrune` command: `fleet summary` and others print the names of your sites.

**Without the chat window,** in a script: `claude -p "..."` cannot ask, so it needs the two permissions above, or the
plan stays unchecked, and it says so. `codex exec "..."` stops in a folder that is neither trusted nor a Git repository:
add `--skip-git-repo-check`, and `--sandbox workspace-write` so that it may write `answer.json`.

### 4. Check the answer

The plan is in `answer.json`. The skill tells it to run the checker. Run it once more yourself:

<!-- docs-check: skip (needs the answer of an assistant) -->
```console
$ fleetrune fleet check-answer brief.json answer.json
The answer matches brief b-4f129496c8c8: 4 batches with every open finding of the brief (5 findings, open 11 times) on 3 sites, and all 3 coverage warnings.
Checked: IDs, counts, versions and that nothing is left out. Not checked: whether the advice is good.
```

A direct instruction such as “Update acme-forms to 1.5.0” fails if
the brief gives 2.3.2 as the common `update_to`. So can “Acme Forms
1.5.0 should be fine”. Check the version
yourself too. Other wording can pass.

When something is missing, wrong or invented, it lists that instead. Let the assistant correct the answer.
A `warning: probably bad advice` means that the answer fits the brief but that, for example, a finding
that attackers use comes late. [Every rule, and an example of a wrong answer](../reference/brief-and-answer.md#what-check-answer-checks).

If the assistant may not write files, it checks its answer through a pipe, with `-` in place of `answer.json`. Then save
the JSON that it shows you: step 5 needs it.

### 5. Put the names in

In a terminal window of your own, not through the assistant:

<!-- docs-check: skip (needs a terminal and the answer of an assistant) -->
```sh
fleetrune fleet check-answer brief.json answer.json --names-from="$HOME/fleetrune-ai-demo/inventories"
```

With `--format=markdown > "$HOME/worklist.md"` it is a file with a table for each batch. To see only which
number is which site: `fleetrune fleet brief INVENTORY-DIR --names-for=brief.json`. The names come
from the inventories. Keep those until the work is done.

Both `--names-for` and `--names-from` need a terminal on stdout or stderr.
This helps keep client names out of an assistant's command output.
You can redirect stdout to a file or pipe if stderr stays on the terminal.
A pseudo-terminal also passes this check.

The list ends with what was not checked: which check failed as a whole and on which sites, and how many sites
the list knows. Step 2 shows how to find a site that is missing.

## Read the warnings and actions

Compare `totals.sites` with your list first. A site with no inventory can
be missing even when there are no warnings. In the answer, check that
`coverage` repeats each warning ID and count from `coverage.warnings`.

| Warning ID | What it means |
| --- | --- |
| `inventories_not_read` | These files or folders could not be used. The count is of inputs. |
| `sites_not_scanned_again` | Only an older inventory remains after a failed scan. The brief leaves it out. |
| `not_checked` | There is no vulnerability result for the site. |
| `only_composer_checked` | Only Composer packages were compared with advisories. |
| `composer_listed_not_checked` | Packages were listed without a vulnerability check. |
| `core_check_failed` | The scan could not read the core version. |
| `plugins_check_failed` | The scan could not list plugins. |
| `themes_check_failed` | The scan could not list themes. |
| `composer_check_failed` | The scan could not list Composer packages. |
| `partial_scan` | A check did not finish. See `incomplete_checks` for the reason. |
| `core_findings_missing` | An older or unidentified scanner may have missed core findings. Scan again. |
| `versions_not_compared` | At least one installed version could not be compared with the advisory data. |
| `software_not_found` | The scan missed a plugin or theme named in `composer.lock`. |
| `old_data` | The vulnerability data was stale at scan time. |
| `old_scan` | The scan was over seven days old when the brief was made. |
| `scan_in_future` | The scan date is after the brief date. Check both clocks. |
| `composer_not_looked_at` | The scan skipped Composer. |
| `exploited_not_checked` | The scan had no list of known exploited vulnerabilities. |
| `old_exploited_list` | The list of known exploited vulnerabilities was stale. |
| `same_name_twice` | Two inventories share a name. Check for double counting. |
| `acceptance_ends_soon` | An acceptance expires within 30 days. |
| `findings_left_out` | The severity filter left out open findings. |

Each batch proposes one action. Review it for every site in the batch.
The checker runs no updates and changes no decisions.

| Action | What the assistant proposes |
| --- | --- |
| `update` | Install a fixed version. Every finding needs a listed fix on each affected site. |
| `remove` | Take the affected software off the site. |
| `replace` | Switch to other software. |
| `investigate` | Check the finding or installation before deciding. |
| `accept` | Keep the risk after review. [Record the decision](accept-findings.md) separately. |
| `wait` | Defer the work. Check when to look again. |

## A report for one client

This makes a draft in plain words from a brief of one site. Give it a folder of its own: the brief and the answer
of your weekly plan stay as they are. Do not name the folder after the client, because the assistant sees it.

<!-- docs-check: skip (continues the demo in step 2) -->
```sh
cd "$HOME/fleetrune-ai"
mkdir -p -m 700 report-1
fleetrune fleet brief "$HOME/fleetrune-ai-demo/inventories/harbour-bakery.json" > report-1/brief.json
```

Ask the assistant:

<!-- docs-check: skip (prompt for an assistant) -->
```text
Draft the report for this client from report-1/brief.json.
```

It writes `report-1/answer.json`. In a terminal of your own, this makes the draft, with the name of the site in the title:

<!-- docs-check: skip (needs a terminal and the answer of an assistant) -->
```sh
fleetrune fleet check-answer report-1/brief.json report-1/answer.json --for-client \
  --names-from="$HOME/fleetrune-ai-demo/inventories/harbour-bakery.json" > report-1/draft.md
```

<!-- docs-check: skip (needs a client draft and a terminal for the names) -->
```text
# Security report for harbour-bakery

Date of the check: 2026-12-17

The software versions on your website match three known vulnerabilities. We recommend updating WordPress first ...

## 1. Update WordPress

One update addresses both WordPress vulnerabilities. Afterwards, we'll check that visitors can open the main pages ...
...
## What was checked

- Compared with a public list of known vulnerabilities: WordPress itself and the themes. The exceptions are named below.
...
## What was not checked

- The plugins of the website could not be read, so none of them was checked.
...
```

There is no draft from a brief made with `--min-severity`, because it would be silent about what was left out, and
none when nothing on the site was compared with vulnerability data. Findings that you accepted are not in the tables. One line under
"What was checked" gives only their number, as "assessed separately", and the screen says so: delete that line if the
client should not know. FleetRune refuses texts with a number of the
brief, with the name or ID of something that only an accepted finding has, or with words such as "work list". A name
of one word, such as "menu", counts only next to a version or a word such as plugin; one of several parts, such as
"contact form", counts anywhere. It does
not notice the same in other words, or a wrong reassurance such as "your website is safe". Read it, correct it and add the greeting before you send it: the
sentences are the assistant's. The attribution at the end has to stay. The text is shortened here, and is from a site
whose plugin folder could not be read.

## Remove or update it

To remove the demo and the skill:

```sh
rm -rf "$HOME/fleetrune-ai-demo"
rm -rf "$HOME/fleetrune-ai/.claude/skills/fleetrune" "$HOME/fleetrune-ai/.agents/skills/fleetrune"
```

To update the skill, remove it and copy the folder of the new version. In `~/.claude/skills/` or
`~/.agents/skills/` it is there for all your work, not only in one folder. Without the skill, or with
another assistant, give it the brief and the output of `fleetrune schema answer`.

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

**A brief can still point to a site.** An unusual set of plugins, the versions, the numbers of plugins and
themes and the day of the scan can be enough for somebody who knows the site or can look at it from outside.
So treat a brief as confidential too. All fields: [brief and answer](../reference/brief-and-answer.md).

Two things only you can decide. Look up in your own plan what the company does with your
data, and whether it trains on it: this differs between plans and settings. And look
into your agreements with your clients, whether you may pass on data about their sites.

**What you type goes to the company too.** The brief has no names, but the chat has whatever you write
or paste into it: a client's name, a domain, a report of `fleet summary`, the output of `--names-for`.
So does the output of every command that the assistant runs. Ask about `site-03`, and put the names
in yourself afterwards ([step 5](#5-put-the-names-in)).

**An assistant runs with your account, and can read what you can.** The folder of its own is a
convention: the assistant starts there, the brief is the only data in it, and the skill tells it not to
open `~/fleetrune`, inventories, copies of sites or keys. Nothing in FleetRune stops it from doing so.
How far it can reach depends on the assistant, its sandbox and the permissions that you give it, and
these differ between Claude Code and Codex and between their versions. Read what yours allows, and
keep your inventories and copies of sites in another folder than the one it starts in.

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

- **It does not know whether the advice is good.** "Update first, test later" passes. It warns about a few
  plainly bad cases, and no warning does not mean that the plan is good.
- **It finds wrong versions, CVE numbers and IDs, not wrong sentences.** "This
  plugin is harmless" has no number that could be compared. Read the texts.
- **It checks the answer file only,** not what the assistant says in the chat. Explanations and drafted
  entries are not checked at all.
- **An update can break a site.** The assistant has not seen the site. Make a backup, and
  test, as you would without it.
- **The skill is a request, not a lock.** Assistants have broken its rules in our tests. What limits
  an assistant is its sandbox and the permissions that you give it, not the folder it starts in, and
  that you give it no access to a server.
- **The names come back only in a terminal.** The shell in which an assistant runs commands usually is none, so
  it does not get them by accident. An assistant that opens a pseudo-terminal gets them.
- **The copyright text in the brief comes from the data file** and could contain instructions to
  an AI if somebody tampered with that file. The skill tells the assistant to ignore such things.

## Next

- [Brief and answer](../reference/brief-and-answer.md): both formats, every rule, and a demo without any AI.
- [Accept findings you cannot fix](accept-findings.md): what to do with a drafted entry.
- [Client maintenance report](client-report.md): the report that needs no AI.
- [Threat model](../security/threat-model.md#a6-ai-assistants): what can go wrong, and what is tested.
