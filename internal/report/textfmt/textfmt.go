// Package textfmt holds the terminal and markdown helpers shared by the
// single-site report and the fleet views: sanitizing hostile strings, display
// width, truncation, word wrapping, colour and aligned tables.
//
// Every string that reaches a terminal or a markdown document passes through
// Sanitize here, even when the inventory validator already restricted it: the
// validator guards the data contract, this package guards the terminal.
package textfmt

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Sanitize makes s safe to print on a terminal. It replaces invalid UTF-8 with
// U+FFFD, turns tab, newline, carriage return and the Unicode line and
// paragraph separators into spaces, and removes every other control character
// (C0, DEL, C1, including ESC) and every format character (Unicode category
// Cf: bidi overrides and isolates, zero-width characters, the BOM, tag
// characters). The result is idempotent: Sanitize(Sanitize(s)) == Sanitize(s).
func Sanitize(s string) string {
	if isClean(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		if r == utf8.RuneError && size == 1 {
			b.WriteRune(utf8.RuneError)
			continue
		}
		switch {
		case r == '\t' || r == '\n' || r == '\r' || r == '\u2028' || r == '\u2029':
			b.WriteByte(' ')
		case dropRune(r):
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func dropRune(r rune) bool {
	return r < 0x20 || (r >= 0x7f && r <= 0x9f) || unicode.Is(unicode.Cf, r)
}

// isClean is the fast path: printable ASCII needs no work.
func isClean(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c >= 0x7f {
			return false
		}
	}
	return true
}

// RuneWidth returns the number of terminal cells r occupies. It covers the
// common wide ranges (CJK, Hangul, fullwidth forms, most emoji) and treats
// combining marks as zero width. It is an approximation; columns stay aligned
// for the ASCII identifiers and versions that make up nearly every cell.
func RuneWidth(r rune) int {
	switch {
	case r < 0x20 || (r >= 0x7f && r < 0xa0):
		return 0
	case r < 0x300:
		return 1
	case unicode.In(r, unicode.Mn, unicode.Me, unicode.Cf):
		return 0
	case isWide(r):
		return 2
	}
	return 1
}

func isWide(r rune) bool {
	switch {
	case r >= 0x1100 && r <= 0x115f,
		r >= 0x2e80 && r <= 0x303e,
		r >= 0x3041 && r <= 0x33ff,
		r >= 0x3400 && r <= 0x4dbf,
		r >= 0x4e00 && r <= 0x9fff,
		r >= 0xa000 && r <= 0xa4cf,
		r >= 0xac00 && r <= 0xd7a3,
		r >= 0xf900 && r <= 0xfaff,
		r >= 0xfe30 && r <= 0xfe4f,
		r >= 0xff00 && r <= 0xff60,
		r >= 0xffe0 && r <= 0xffe6,
		r >= 0x1f300 && r <= 0x1f64f,
		r >= 0x1f900 && r <= 0x1f9ff,
		r >= 0x20000 && r <= 0x2fffd,
		r >= 0x30000 && r <= 0x3fffd:
		return true
	}
	return false
}

// Width returns the display width of s in terminal cells.
func Width(s string) int {
	n := 0
	for _, r := range s {
		n += RuneWidth(r)
	}
	return n
}

// Ellipsis marks truncated text.
const Ellipsis = "…"

// Truncate shortens s to at most w cells, ending in an ellipsis when cut.
func Truncate(s string, w int) string {
	if Width(s) <= w {
		return s
	}
	if w <= 0 {
		return ""
	}
	var b strings.Builder
	used := 0
	for _, r := range s {
		rw := RuneWidth(r)
		if used+rw > w-1 {
			break
		}
		b.WriteRune(r)
		used += rw
	}
	return strings.TrimRight(b.String(), " ") + Ellipsis
}

// PadRight pads s with spaces to w cells.
func PadRight(s string, w int) string {
	if d := w - Width(s); d > 0 {
		return s + strings.Repeat(" ", d)
	}
	return s
}

// PadLeft pads s on the left with spaces to w cells.
func PadLeft(s string, w int) string {
	if d := w - Width(s); d > 0 {
		return strings.Repeat(" ", d) + s
	}
	return s
}

// Wrap breaks text into lines of at most width cells. The first line starts
// with first, later lines with rest. Words longer than a line are truncated
// rather than split, so identifiers stay readable.
//
// A no-break space (U+00A0) glues two words: "8\u00a0KiB" is never split
// across lines and is printed with an ordinary space.
func Wrap(text string, width int, first, rest string) []string {
	lines := wrap(text, width, first, rest)
	for i, l := range lines {
		lines[i] = strings.ReplaceAll(l, NBSP, " ")
	}
	return lines
}

// NBSP is the no-break space Wrap and Reflow keep words together with.
const NBSP = "\u00a0"

func isBreak(r rune) bool { return unicode.IsSpace(r) && r != '\u00a0' }

func wrap(text string, width int, first, rest string) []string {
	words := strings.FieldsFunc(Sanitize(text), isBreak)
	var lines []string
	prefix := first
	line := ""
	for _, w := range words {
		avail := width - Width(prefix)
		if avail < 10 {
			avail = 10
		}
		switch {
		case line == "":
			line = Truncate(w, avail)
		case Width(line)+1+Width(w) <= avail:
			line += " " + w
		default:
			lines = append(lines, prefix+line)
			prefix = rest
			avail = width - Width(prefix)
			if avail < 10 {
				avail = 10
			}
			line = Truncate(w, avail)
		}
	}
	if line != "" || len(lines) == 0 {
		lines = append(lines, prefix+line)
	}
	return lines
}

// Reflow fits preformatted text (help pages written for 80 columns) into
// width cells. Lines that fit are kept as they are, so the layout is never
// widened or re-justified. A longer line is broken at spaces; its
// continuation lines are indented to the line's description column (the
// text after the first run of three or more spaces, as in a flag table),
// else to its own indent, plus two for a "- " bullet. The words carried
// over are joined with the next line when that line continues the same
// paragraph (same indent, not blank, not a bullet, flag or literal line),
// so a paragraph is re-filled instead of left ragged.
//
// literal reports lines (trimmed) that must never be broken or joined,
// such as shell commands; nil means none. The line after one ending in
// "\" continues a command and is literal too. A numbered item ("  0  text")
// wraps under its text, like a flag table. A word is never split: a line
// with no space to break at stays long. No-break spaces glue words and are
// printed as ordinary spaces.
func Reflow(text string, width int, literal func(string) bool) string {
	if width < 20 {
		width = 20
	}
	if literal == nil {
		literal = func(string) bool { return false }
	}
	lines := strings.Split(text, "\n")
	var out []string
	carry, carryIndent := "", -1
	continued := false // the previous line ended in "\"
	flush := func() {
		if carry != "" {
			out = append(out, reflowLine(strings.Repeat(" ", carryIndent)+carry, width, carryIndent)...)
		}
		carry, carryIndent = "", -1
	}
	for _, line := range lines {
		t := strings.TrimSpace(line)
		lead := len(line) - len(strings.TrimLeft(line, " "))
		isLiteral := continued || literal(t)
		continued = strings.HasSuffix(t, "\\")
		if carry != "" {
			if t != "" && lead == carryIndent && !isLiteral && !strings.HasPrefix(t, "- ") && !strings.HasPrefix(t, "-") {
				line = strings.Repeat(" ", lead) + carry + " " + t
				carry, carryIndent = "", -1
				// Fall through: the joined line is reflowed below.
			} else {
				flush()
			}
		}
		if Width(line) <= width || isLiteral {
			out = append(out, line)
			continue
		}
		broken := reflowLine(line, width, -1)
		if len(broken) > 1 {
			last := broken[len(broken)-1]
			carryIndent = len(last) - len(strings.TrimLeft(last, " "))
			carry = strings.TrimSpace(last)
			broken = broken[:len(broken)-1]
		}
		out = append(out, broken...)
	}
	flush()
	return strings.ReplaceAll(strings.Join(out, "\n"), NBSP, " ")
}

// reflowLine breaks one line; indent < 0 derives the continuation indent
// from the line itself.
func reflowLine(line string, width, indent int) []string {
	if Width(line) <= width {
		return []string{line}
	}
	lead := len(line) - len(strings.TrimLeft(line, " "))
	if indent >= 0 {
		return breakLine(line, width, indent)
	}
	indent = lead
	if strings.HasPrefix(line[lead:], "- ") {
		indent = lead + 2
	} else if k := strings.Index(line[lead:], ". "); k > 0 && k <= 2 && strings.Trim(line[lead:lead+k], "0123456789") == "" {
		indent = lead + k + 2 // "2. Fetch the dataset": align with the text
	} else if k := strings.Index(line[lead:], "  "); k > 0 && k <= 3 && strings.Trim(line[lead:lead+k], "0123456789") == "" {
		// "0  Scan complete": an exit-code list, aligned with the text.
		j := lead + k
		for j < len(line) && line[j] == ' ' {
			j++
		}
		return breakLine(line, width, min(j, width-16))
	}
	// A description column: "  --flag=X      text".
	if j := strings.Index(line[lead:], "   "); j > 0 {
		k := lead + j
		for k < len(line) && line[k] == ' ' {
			k++
		}
		if col := Width(line[:k]); k < len(line) && col <= width-16 {
			indent = col
		}
	}
	if indent > width-16 {
		indent = min(lead, width-16)
	}
	return breakLine(line, width, indent)
}

func breakLine(line string, width, indent int) []string {
	pad := strings.Repeat(" ", indent)
	var out []string
	for Width(line) > width {
		cut := -1
		// The last breakable space that keeps the line within width.
		for i := len(line) - 1; i > 0; i-- {
			if line[i] == ' ' && i > indent && strings.TrimSpace(line[:i]) != "" && Width(line[:i]) <= width {
				cut = i
				break
			}
		}
		if cut < 0 {
			// Nothing fits: break at the first space after the indent, or
			// keep the line whole.
			cut = strings.IndexByte(line[min(indent+1, len(line)):], ' ')
			if cut < 0 {
				break
			}
			cut += min(indent+1, len(line))
		}
		head := strings.TrimRight(line[:cut], " ")
		tail := strings.TrimLeft(line[cut:], " ")
		if tail == "" || strings.TrimSpace(head) == "" {
			break
		}
		out = append(out, head)
		line = pad + tail
	}
	return append(out, line)
}

// Style is a terminal text style.
type Style int

// Styles. Plain never emits escape codes.
const (
	Plain Style = iota
	Bold
	Dim
	Red
	BoldRed
	Yellow
	BoldYellow
	Cyan
	Green
	Magenta
)

var sgr = map[Style]string{
	Bold:       "1",
	Dim:        "2",
	Red:        "31",
	BoldRed:    "1;31",
	Yellow:     "33",
	BoldYellow: "1;33",
	Cyan:       "36",
	Green:      "32",
	Magenta:    "35",
}

// Paint wraps s in an SGR sequence when color is true. The text itself must
// already be sanitized; Paint adds the only escape bytes in the output.
func Paint(s string, st Style, color bool) string {
	code, ok := sgr[st]
	if !color || !ok || s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

// EscapeMarkdown sanitizes s and backslash-escapes the characters that would
// otherwise start markdown or HTML constructs or break a table cell.
//
// It also keeps GitHub-flavoured markdown from turning hostile text into
// links, without emitting invisible characters:
//
//   - a ':' followed by '/' is escaped ("https\://"), so no scheme autolink
//     (http, https, ftp, ...) can start;
//   - the '.' of "www." is escaped ("www\."), so no www autolink can start;
//   - an '@' followed by a letter or digit is followed by an empty HTML
//     comment ("@<!-- -->name"). The comment splits the text, so neither
//     the email autolink (which works within one text node) nor an
//     @mention (which needs the name right after '@' in the rendered HTML
//     text) can form. It renders as nothing.
func EscapeMarkdown(s string) string {
	s = Sanitize(s)
	rs := []rune(s)
	var b strings.Builder
	b.Grow(len(s) + 8)
	for i, r := range rs {
		next := rune(0)
		if i+1 < len(rs) {
			next = rs[i+1]
		}
		switch r {
		case '\\', '|', '`', '<', '>', '[', ']', '*', '_', '&', '~', '#', '!':
			b.WriteByte('\\')
		case ':':
			if next == '/' {
				b.WriteByte('\\')
			}
		case '.':
			if i >= 3 && strings.EqualFold(string(rs[i-3:i]), "www") {
				b.WriteByte('\\')
			}
		case '@':
			if isAlnum(next) {
				b.WriteString("@<!-- -->")
				continue
			}
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isAlnum(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
}
