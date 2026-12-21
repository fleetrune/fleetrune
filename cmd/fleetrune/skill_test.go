package main

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/brief"
	"github.com/fleetrune/fleetrune/internal/clock/clocktest"
	"github.com/fleetrune/fleetrune/schemas"
)

// The Agent Skill in skills/fleetrune tells an AI assistant how to use this
// program. These tests keep it true: everything it names exists.

const skillDir = "../../skills/fleetrune"

func skillFiles(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(skillDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		rel, _ := filepath.Rel(skillDir, path)
		files[filepath.ToSlash(rel)] = string(data)
		return err
	})
	if err != nil || files["SKILL.md"] == "" {
		t.Fatal("no skill:", err)
	}
	return files
}

// TestSkillFormat holds the skill to the open format of agentskills.io, without
// what only one product understands.
func TestSkillFormat(t *testing.T) {
	files := skillFiles(t)
	parts := strings.SplitN(files["SKILL.md"], "---\n", 3)
	if len(parts) != 3 || parts[0] != "" {
		t.Fatal("no front matter")
	}
	fields := map[string]string{}
	last := ""
	for _, line := range strings.Split(strings.TrimSpace(parts[1]), "\n") {
		if strings.HasPrefix(line, " ") {
			fields[last] += strings.TrimSpace(line) + " "
			continue
		}
		k, v, _ := strings.Cut(line, ":")
		last, fields[k] = k, strings.TrimPrefix(strings.TrimSpace(v), ">-")
	}
	for k := range fields {
		if !slices.Contains([]string{"name", "description", "license", "compatibility"}, k) {
			t.Errorf("front matter field %q: not every assistant knows it", k)
		}
	}
	if n := len(fields["description"]); fields["name"] != filepath.Base(skillDir) || n < 100 || n > 1024 || len(fields["compatibility"]) > 500 {
		t.Errorf("name %q, %d characters of description", fields["name"], n)
	}
	if n := strings.Count(files["SKILL.md"], "\n"); n > 500 {
		t.Errorf("SKILL.md has %d lines", n)
	}
	linked := map[string]bool{"SKILL.md": true}
	for name, text := range files {
		for _, m := range regexp.MustCompile(`\]\(([^)#]+)(?:#[^)]*)?\)`).FindAllStringSubmatch(text, -1) {
			target := filepath.ToSlash(filepath.Join(filepath.Dir(name), m[1]))
			if files[target] == "" {
				t.Errorf("%s links to %s, which is not in the skill", name, m[1])
			}
			linked[target] = true
		}
		if strings.ContainsFunc(text, func(r rune) bool { return r > 0x7e }) {
			t.Errorf("%s has characters outside ASCII", name)
		}
	}
	for name := range files {
		if !linked[name] {
			t.Errorf("nothing links to %s", name)
		}
	}
}

var (
	skillCode    = regexp.MustCompile("(?s)```[a-z]*\n(.*?)```|`([^`\n]+)`")
	skillCommand = regexp.MustCompile(`(?m)^\s*(fleetrune(?:-advisories)?)((?: [^\n>|]+)?)`)
	skillFlag    = regexp.MustCompile(`--[a-z][a-z-]+`)
)

// TestSkillCommandsExist: every command and flag that the skill names is there.
func TestSkillCommandsExist(t *testing.T) {
	var allHelp strings.Builder
	for _, text := range []string{overview, helpScan, helpScanAll, helpFleet, helpBrief, helpReport, helpValidate, helpSchema} {
		allHelp.WriteString(text)
	}
	seen := 0
	for name, text := range skillFiles(t) {
		for _, m := range skillCode.FindAllStringSubmatch(text, -1) {
			code := m[1] + m[2]
			for _, flag := range skillFlag.FindAllString(code, -1) {
				if !strings.Contains(allHelp.String(), flag) && flag != "--argjson" { // that one is of jq
					t.Errorf("%s: no command has %s", name, flag)
				}
			}
			for _, c := range skillCommand.FindAllStringSubmatch(code, -1) {
				words := strings.Fields(c[2])
				if c[1] != "fleetrune" || len(words) == 0 {
					continue
				}
				seen++
				if !slices.Contains(commands, words[0]) {
					t.Errorf("%s: no command %q", name, strings.TrimSpace(c[0]))
					continue
				}
				help := runCmd("help", words[0]).stdout
				switch {
				case words[0] == "help":
					if len(words) > 1 && runCmd(words...).code != 0 {
						t.Errorf("%s: no help for %q", name, words[1])
					}
					continue
				case words[0] == "schema":
					if runCmd(words...).code != 0 {
						t.Errorf("%s: no schema %q", name, words[1])
					}
					continue
				case words[0] == "version":
					continue
				case words[0] == "fleet" && len(words) > 1:
					if !slices.Contains(fleetCommands, words[1]) {
						t.Errorf("%s: no command %q", name, strings.TrimSpace(c[0]))
					}
					if words[1] == "brief" || words[1] == "check-answer" {
						help = helpBrief
					}
				}
				for _, flag := range skillFlag.FindAllString(c[2], -1) {
					if !strings.Contains(help, flag) {
						t.Errorf("%s: %q has no %s", name, strings.TrimSpace(c[0]), flag)
					}
				}
			}
		}
	}
	if seen < 10 {
		t.Errorf("only %d commands found: does the test still read the skill?", seen)
	}
}

// TestSkillAllowsOnlyCommandsWithoutNames runs what the assistant may run.
func TestSkillAllowsOnlyCommandsWithoutNames(t *testing.T) {
	_, text, ok := strings.Cut(skillFiles(t)["SKILL.md"], "You may run these.")
	m := skillCode.FindStringSubmatch(text)
	if !ok || m == nil {
		t.Fatal("the list of allowed commands is gone")
	}
	file := briefFile(t, fleetDir)
	answer := answerFile(t, file, nil)
	stdin, err := os.ReadFile(answer)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(m[1]), "\n")
	one := briefFile(t, fleetDir+"/acme-shop.json")
	oneAnswer := answerFile(t, one, nil)
	for _, line := range lines {
		args := strings.Fields(strings.NewReplacer("brief.json", file, "answer.json", answer).Replace(line))
		if strings.Contains(line, "--for-client") {
			args = strings.Fields(strings.NewReplacer("brief.json", one, "answer.json", oneAnswer).Replace(line))
		}
		r := runStdin(string(stdin), clocktest.Now(), nil, false, args[1:]...)
		if r.code != 0 {
			t.Errorf("%s: code %d, %s", line, r.code, r.stderr)
		}
		noNames(t, line, r.stdout+r.stderr)
		if strings.Contains(line, "--names") {
			t.Errorf("the assistant may not run %s", line)
		}
	}
	if len(lines) < 5 {
		t.Errorf("only %d commands", len(lines))
	}
}

func skillExample(t *testing.T, file string) string {
	t.Helper()
	m := regexp.MustCompile("(?s)```json\n(.*?)```").FindStringSubmatch(skillFiles(t)[file])
	if m == nil {
		t.Fatal("no example in", file)
	}
	return m[1]
}

func TestSkillExamples(t *testing.T) {
	a, err := brief.DecodeAnswer([]byte(skillExample(t, "references/answer.md")))
	if err != nil || len(a.Batches) != 2 {
		t.Errorf("the example answer: %v", err)
	}
	// The entry without a reason is refused until somebody writes one.
	entry := skillExample(t, "references/accepted-entry.md")
	if r := runCmd("validate", tempFile(t, "accepted.json", entry)); r.code != 4 || !strings.Contains(r.stderr, "reason") {
		t.Errorf("without a reason: code %d, %s", r.code, r.stderr)
	}
	if r := runCmd("validate", tempFile(t, "accepted.json", strings.Replace(entry, `"reason": ""`, `"reason": "Not reachable."`, 1))); r.code != 0 {
		t.Errorf("with a reason: code %d, %s", r.code, r.stderr)
	}
}

// TestSkillKnowsTheCodes: the codes, warnings, fields and actions are those of
// the program.
func TestSkillKnowsTheCodes(t *testing.T) {
	files := skillFiles(t)
	partial := files["references/partial-scans.md"]
	codes := regexp.MustCompile("(?m)^\\| `([a-z_]+)` \\|").FindAllStringSubmatch(partial, -1)
	list := runCmd("scan", "--list-checks").stdout
	for _, c := range codes {
		if !strings.Contains(list, "\n  "+c[1]+" ") {
			t.Errorf("no reason code %s", c[1])
		}
	}
	_, reasons, _ := strings.Cut(list, "Reason codes")
	for _, code := range []string{"stale_collection", "optional_not_found"} {
		if !strings.Contains(reasons, "\n  "+code+" ") {
			t.Errorf("missing reason code %s", code)
		}
	}
	for _, m := range regexp.MustCompile(`(?m)^  ([a-z_]+) +`).FindAllStringSubmatch(reasons, -1) {
		// These two are not problems of a check: it was not asked for.
		if m[1] != "not_enabled" && m[1] != "no_dataset" && !strings.Contains(partial, "| `"+m[1]+"` |") {
			t.Errorf("partial-scans.md does not explain %s", m[1])
		}
	}

	var schema struct {
		Defs map[string]struct {
			Properties map[string]struct {
				Enum []string `json:"enum"`
			} `json:"properties"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(schemas.Brief, &schema); err != nil {
		t.Fatal(err)
	}
	ids := schema.Defs["warning"].Properties["id"].Enum
	_, other, _ := strings.Cut(partial, "Other gaps")
	for _, m := range regexp.MustCompile("(?m)^- `([a-z_]+)`(?:, `([a-z_]+)`)?:").FindAllStringSubmatch(other, -1) {
		for _, id := range m[1:] {
			if id != "" && !slices.Contains(ids, id) {
				t.Errorf("no warning %s", id)
			}
		}
	}
	known := func(field string) bool {
		for _, d := range schema.Defs {
			if _, ok := d.Properties[field]; ok {
				return true
			}
		}
		return strings.Contains(string(schemas.Brief), `"`+field+`"`)
	}
	_, table, _ := strings.Cut(files["SKILL.md"], "What the fields mean:")
	table, _, _ = strings.Cut(table, "\n## ")
	for _, m := range regexp.MustCompile("`([a-z_]+)(?:`|:)").FindAllStringSubmatch(table, -1) {
		if m[1] != "null" && !known(m[1]) {
			t.Errorf("no field %s", m[1])
		}
	}
	if err := json.Unmarshal(schemas.Answer, &schema); err != nil {
		t.Fatal(err)
	}
	for _, action := range schema.Defs["batch"].Properties["action"].Enum {
		if !strings.Contains(files["references/answer.md"], "`"+action+"`") {
			t.Errorf("answer.md does not name the action %s", action)
		}
	}
}

// pastedComment is a comment at a command that people paste. zsh, the shell of macOS, takes
// it for arguments: "rm -r a # b" deletes b too.
var pastedComment = regexp.MustCompile(`(?m)^ +(#|(fleetrune|read|mkdir|cd|unset|export|sudo|out=).*\s#).*`)

func TestHelpHasNoCommentsToPaste(t *testing.T) {
	texts := []string{overview, helpScan, helpScanAll, helpFleet, helpBrief, helpReport, helpValidate, helpSchema}
	for _, text := range append(texts, slices.Collect(maps.Values(topics))...) {
		if bad := pastedComment.FindString(text); bad != "" {
			t.Errorf("put this above the commands: %s", bad)
		}
	}
}
