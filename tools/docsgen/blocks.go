package main

import (
	"fmt"
	"regexp"
	"strings"
)

const (
	beginMarker = "<!-- BEGIN GENERATED: NAME -->"
	endMarker   = "<!-- END GENERATED -->"
)

var (
	beginLine  = regexp.MustCompile(`^<!-- BEGIN GENERATED: (\S+(?: \S+)*) -->$`)
	markerLike = regexp.MustCompile(`(?i)<!--\s*(BEGIN|END)\s+GENERATED`)
	fenceLine  = regexp.MustCompile("^ {0,3}(`{3,}|~{3,})(.*)$")
	inlineCode = regexp.MustCompile("`+[^`]*`+")
)

// block is one generated block. start and end are byte offsets of its content:
// from just after the BEGIN line up to the END line.
type block struct {
	name       string
	line       int
	start, end int
	content    string
}

type lineError struct {
	line int
	msg  string
}

// findBlocks returns the blocks of a Markdown file and every marker problem.
// Markers shown as an example, in a fenced block or in inline code, do not
// count. Inside a generated block only markers are looked at, so a damaged
// block can still be found and repaired.
func findBlocks(text string) ([]block, []lineError) {
	var (
		blocks []block
		errs   []lineError
		open   *block
		fence  string
		offset int
	)
	for i, raw := range strings.SplitAfter(text, "\n") {
		line, start := strings.TrimSuffix(raw, "\n"), offset
		offset += len(raw)
		if open == nil {
			if m := fenceLine.FindStringSubmatch(line); m != nil {
				switch {
				case fence == "" && (m[1][0] == '~' || !strings.Contains(m[2], "`")):
					fence = m[1]
				case fence != "" && m[1][0] == fence[0] && len(m[1]) >= len(fence) && strings.TrimSpace(m[2]) == "":
					fence = ""
				}
				continue
			}
			if fence != "" {
				continue
			}
		}
		if !markerLike.MatchString(inlineCode.ReplaceAllString(line, "")) {
			continue
		}
		begin := beginLine.FindStringSubmatch(line)
		switch {
		case begin != nil && open != nil:
			errs = append(errs, lineError{i + 1, fmt.Sprintf("nested marker: block %q from line %d is still open", open.name, open.line)})
		case begin != nil:
			open = &block{name: begin[1], line: i + 1, start: offset}
		case line == endMarker && open != nil:
			open.end, open.content = start, text[open.start:start]
			blocks = append(blocks, *open)
			open = nil
		case line == endMarker:
			errs = append(errs, lineError{i + 1, "END marker without a BEGIN marker"})
		default:
			errs = append(errs, lineError{i + 1, fmt.Sprintf("malformed marker; write exactly %q or %q on a line of its own", beginMarker, endMarker)})
		}
	}
	if open != nil {
		errs = append(errs, lineError{open.line, fmt.Sprintf("block %q is not closed", open.name)})
	}
	return blocks, errs
}

// replaceBlocks returns text with the content of each block replaced.
func replaceBlocks(text string, blocks []block, contents []string) string {
	var b strings.Builder
	pos := 0
	for i, bl := range blocks {
		b.WriteString(text[pos:bl.start])
		b.WriteString(contents[i])
		pos = bl.end
	}
	b.WriteString(text[pos:])
	return b.String()
}

// shortDiff shows the lines between the common start and the common end of two
// texts, at most 10 from each side.
func shortDiff(old, updated string) string {
	a, b := splitLines(old), splitLines(updated)
	from := 0
	for from < len(a) && from < len(b) && a[from] == b[from] {
		from++
	}
	for len(a) > from && len(b) > from && a[len(a)-1] == b[len(b)-1] {
		a, b = a[:len(a)-1], b[:len(b)-1]
	}
	var out strings.Builder
	show := func(sign string, lines []string) {
		const limit = 10
		for i, l := range lines {
			if i == limit {
				fmt.Fprintf(&out, "    %s ... %d more lines\n", sign, len(lines)-limit)
				break
			}
			if r := []rune(l); len(r) > 160 {
				l = string(r[:160]) + " ..."
			}
			fmt.Fprintf(&out, "    %s %s\n", sign, l)
		}
	}
	show("-", a[from:])
	show("+", b[from:])
	return out.String()
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}
