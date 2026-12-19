package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strings"
)

// generator makes the content of a block from its name.
type generator struct {
	skill  fs.FS
	run    func(bin string, args ...string) (string, error)
	schema func(name string) ([]byte, error)
}

// schemaNames are the arguments of `fleetrune schema`.
var schemaNames = []string{"inventory", "advisories", "exploited", "accepted", "brief", "answer"}

// generate returns the lines between the markers for one block name.
func (g *generator) generate(name string) (string, error) {
	kind, arg, _ := strings.Cut(name, " ")
	switch {
	case name == "skill-checksums":
		return skillChecksums(g.skill)
	case name == "fleet-fields":
		return g.run("fleetfields")
	case name == "advisories-help":
		return g.command("fleetrune-advisories", "--help")
	case name == "upload-help":
		return g.command("fleetrune-upload", "--help")
	case name == "scan --explain", name == "scan --list-checks", name == "scan --list-data-fields":
		return g.command("fleetrune", "scan", arg)
	case kind == "schema-fields" && slices.Contains(schemaNames, arg):
		data, err := g.schema(arg)
		if err != nil {
			return "", err
		}
		out, err := schemaFields(data)
		if err != nil {
			return "", fmt.Errorf("schema %s: %w", arg, err)
		}
		return out, nil
	case kind == "help":
		// The program knows its commands and topics; it refuses any other.
		out, err := g.command("fleetrune", strings.Fields(name)...)
		if err != nil {
			return "", fmt.Errorf("block %q: %w", name, err)
		}
		return out, nil
	}
	return "", fmt.Errorf("unknown block name %q (known: help [COMMAND|TOPIC], advisories-help, upload-help, scan --explain, scan --list-checks, scan --list-data-fields, fleet-fields, skill-checksums, schema-fields %s)", name, strings.Join(schemaNames, "|"))
}

// command returns the output of a program as a fenced text block.
func (g *generator) command(bin string, args ...string) (string, error) {
	out, err := g.run(bin, args...)
	if err != nil {
		return "", err
	}
	what := bin + " " + strings.Join(args, " ")
	switch {
	case strings.TrimSpace(out) == "":
		return "", fmt.Errorf("%s printed nothing", what)
	case strings.Contains(out, docsVersion):
		return "", fmt.Errorf("%s prints the program version, which would make the block change with every release", what)
	case markerLike.MatchString(out):
		return "", fmt.Errorf("%s prints a docsgen marker", what)
	}
	fence := "```"
	for strings.Contains(out, fence) {
		fence += "`"
	}
	return "\n" + fence + "text {class=flow}\n" + strings.TrimRight(out, "\n") + "\n" + fence + "\n\n", nil
}

var (
	commandsLine = regexp.MustCompile(`(?m)^Commands:\s+(.+)$`)
	topicsLine   = regexp.MustCompile(`(?m)^Topics:\s+fleetrune help ((?:.+\|\n +)*.+)$`) // may go on after a "|"
	helpWord     = regexp.MustCompile(`^[a-z][a-z-]*$`)
)

// required lists the blocks that must exist somewhere in docs/. Commands and
// topics come from the program's own overview.
func (g *generator) required() ([]string, error) {
	overview, err := g.run("fleetrune", "help")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, src := range []struct {
		line *regexp.Regexp
		sep  string
	}{{commandsLine, ","}, {topicsLine, "|"}} {
		m := src.line.FindStringSubmatch(overview)
		if m == nil {
			return nil, errors.New("`fleetrune help` no longer lists its commands and topics as docsgen expects (lines starting with Commands: and Topics:)")
		}
		for _, w := range strings.Split(m[1], src.sep) {
			w = strings.TrimSpace(w)
			if !helpWord.MatchString(w) {
				return nil, fmt.Errorf("cannot read %q in the list of commands and topics of `fleetrune help`", w)
			}
			if w == "help" {
				names = append(names, "help") // the overview itself
				continue
			}
			names = append(names, "help "+w)
		}
	}
	names = append(names, "advisories-help", "upload-help")
	for _, s := range schemaNames {
		names = append(names, "schema-fields "+s)
	}
	return append(names, "fleet-fields", "skill-checksums"), nil
}

// skillChecksums follows the order of the command in the installation guide.
func skillChecksums(skill fs.FS) (string, error) {
	refs, err := fs.Glob(skill, "references/*.md")
	if err != nil {
		return "", err
	}
	if len(refs) == 0 {
		return "", errors.New("no skill references found")
	}
	var b strings.Builder
	b.WriteString("\n```console\n$ (cd skills/fleetrune && export LC_ALL=C && shasum -a 256 SKILL.md references/*.md)\n")
	for _, name := range append([]string{"SKILL.md"}, refs...) {
		data, err := fs.ReadFile(skill, name)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "%x  %s\n", sha256.Sum256(data), name)
	}
	b.WriteString("```\n\n")
	return b.String(), nil
}
