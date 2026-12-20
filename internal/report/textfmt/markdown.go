package textfmt

import "strings"

// MarkdownTable builds a GitHub-flavoured markdown table. Cells are escaped by
// the caller with md() or are trusted markup built from escaped parts.
type MarkdownTable struct {
	Headers   []string
	OmitEmpty []bool // per column; nil means keep every column
	Right     []bool // per column right alignment; nil means left
	rows      [][]string
}

// Add appends a row of already-escaped cells.
func (t *MarkdownTable) Add(cells ...string) { t.rows = append(t.rows, cells) }

// Render writes the table.
func (t *MarkdownTable) Render(b *strings.Builder) {
	var cols []int
	for j := range t.Headers {
		if j < len(t.OmitEmpty) && t.OmitEmpty[j] {
			empty := true
			for _, r := range t.rows {
				if j < len(r) && r[j] != "" {
					empty = false
					break
				}
			}
			if empty {
				continue
			}
		}
		cols = append(cols, j)
	}
	row := func(cells []string) {
		b.WriteString("|")
		for _, j := range cols {
			c := ""
			if j < len(cells) {
				c = cells[j]
			}
			b.WriteString(" " + c + " |")
		}
		b.WriteString("\n")
	}
	row(t.Headers)
	b.WriteString("|")
	for _, j := range cols {
		if j < len(t.Right) && t.Right[j] {
			b.WriteString(" ---: |")
		} else {
			b.WriteString(" --- |")
		}
	}
	b.WriteString("\n")
	for _, r := range t.rows {
		row(r)
	}
}

// ValidMarkdownURL checks a destination for an inline link or a reference
// definition. Keep the URL inside <...> and inside one table cell.
func ValidMarkdownURL(url string) bool {
	return strings.HasPrefix(url, "https://") && len(url) <= 2048 &&
		!strings.ContainsAny(url, " <>|\\\"`") && isClean(url)
}

// MarkdownLink renders an escaped link, or only the escaped text when url
// is not a plain https URL.
func MarkdownLink(text, url string) string {
	if !ValidMarkdownURL(url) {
		return EscapeMarkdown(text)
	}
	return "[" + EscapeMarkdown(text) + "](<" + url + ">)"
}

// Capitalize upper-cases the first ASCII letter of s.
func Capitalize(s string) string {
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		return s
	}
	return string(s[0]-32) + s[1:]
}
