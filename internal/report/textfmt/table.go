package textfmt

import (
	"strings"
)

// Align is a column alignment.
type Align int

// Alignments.
const (
	Left Align = iota
	Right
)

// Column describes one table column.
type Column struct {
	Header string
	Align  Align
	// Max caps the column's natural width; 0 means no cap.
	Max int
	// Min is the narrowest the column may be shrunk to when the table is
	// wider than the terminal; 0 means min(natural width, 8). A column is
	// never narrower than the longest word of its header.
	Min int
	// Want is the width the column should have left before Drop columns stay
	// in the table; 0 means Min. For a name that is worth more than a count.
	Want int
	// Flex columns give up width first (typically a free-text title).
	Flex bool
	// Keep columns (identifiers such as a slug or a version) give up width
	// only after every other column is at its minimum.
	Keep bool
	// OmitEmpty drops the column when no row has text in it.
	OmitEmpty bool
	// Drop > 0 marks a column that is left out when the table does not fit
	// the width even with every column at its minimum; the highest Drop
	// goes first. Render records the left-out headers in Table.Dropped.
	Drop int
	// OwnLine puts a cell that is wider than the column on a line of its
	// own above the rest of its row, across the whole width, instead of
	// wrapping it inside the column. For the first column, when it names
	// the row: a long name stays in one piece. Cells wider than Max do not
	// widen the column.
	OwnLine bool
	// List wraps at commas so a version and its count stay together.
	List bool
}

// Cell is one table cell.
type Cell struct {
	Text  string
	Style Style
}

// C is shorthand for a plain cell.
func C(s string) Cell { return Cell{Text: s} }

// S is shorthand for a styled cell.
func S(s string, st Style) Cell { return Cell{Text: s, Style: st} }

// Table renders aligned columns. No cell is ever truncated: text wider than
// its column wraps onto continuation lines of the same row, at spaces where
// possible, else mid-word, or goes on its own line (Column.OwnLine). When not
// even the narrowest columns fit, every row becomes a short paragraph of
// "HEADER value" pairs.
type Table struct {
	Columns []Column
	Indent  int
	// Dropped lists the headers of columns Render left out for width.
	Dropped []string
	rows    [][]Cell // nil row = rule
}

// Add appends a row.
func (t *Table) Add(cells ...Cell) { t.rows = append(t.rows, cells) }

// Rule appends a horizontal rule spanning the table.
func (t *Table) Rule() { t.rows = append(t.rows, nil) }

// Len returns the number of rows added, rules included.
func (t *Table) Len() int { return len(t.rows) }

const gap = 2

// Render writes the table to b, fitting it into width cells where possible.
func (t *Table) Render(b *strings.Builder, width int, color bool) {
	// Sanitize once; every width computation below uses the clean text.
	rows := make([][]Cell, len(t.rows))
	for i, r := range t.rows {
		if r == nil {
			continue
		}
		rows[i] = make([]Cell, len(t.Columns))
		for j := range t.Columns {
			if j < len(r) {
				rows[i][j] = Cell{Text: Sanitize(r[j].Text), Style: r[j].Style}
			}
		}
	}
	var cols []int
	for j, c := range t.Columns {
		if c.OmitEmpty {
			empty := true
			for _, r := range rows {
				if r != nil && r[j].Text != "" {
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
	if len(cols) == 0 {
		return
	}
	all := cols
	cols = t.dropForWidth(cols, rows, width)
	if t.minWidth(cols, rows, Column.minimum) > width {
		t.Dropped = nil
		t.stacked(b, all, rows, width, color)
		return
	}
	widths := make([]int, len(cols))
	mins := make([]int, len(cols))
	for k, j := range cols {
		widths[k], mins[k] = t.natural(j, rows)
	}
	total := func() int {
		n := t.Indent + gap*(len(cols)-1)
		for _, w := range widths {
			n += w
		}
		return n
	}
	excess := total() - width
	for k, j := range cols {
		if excess <= 0 {
			break
		}
		if t.Columns[j].Flex {
			cut := min(excess, widths[k]-mins[k])
			widths[k] -= cut
			excess -= cut
		}
	}
	for _, keep := range []bool{false, true} {
		for excess > 0 {
			best := -1
			for k, j := range cols {
				if t.Columns[j].Keep == keep && widths[k] > mins[k] && (best < 0 || widths[k] > widths[best]) {
					best = k
				}
			}
			if best < 0 {
				break
			}
			widths[best]--
			excess--
		}
	}

	indent := strings.Repeat(" ", t.Indent)
	var oneLine func(cells []Cell, header bool)
	line := func(cells []Cell, header bool) {
		parts := make([][]string, len(cols))
		height := 1
		for k := range cols {
			if t.Columns[cols[k]].List {
				parts[k] = wrapWords(strings.Split(cells[k].Text, ", "), widths[k], ",")
			} else {
				parts[k] = wrapCell(cells[k].Text, widths[k])
			}
			height = max(height, len(parts[k]))
		}
		for i := 0; i < height; i++ {
			sub := make([]Cell, len(cols))
			for k := range cols {
				if i < len(parts[k]) {
					sub[k] = Cell{Text: parts[k][i], Style: cells[k].Style}
				}
			}
			oneLine(sub, header)
		}
	}
	oneLine = func(cells []Cell, header bool) {
		var lb strings.Builder
		lb.WriteString(indent)
		for k, j := range cols {
			c := cells[k]
			txt := c.Text
			last := k == len(cols)-1
			var padded string
			switch {
			case t.Columns[j].Align == Right:
				padded = PadLeft(txt, widths[k])
			case last:
				padded = txt
			default:
				padded = PadRight(txt, widths[k])
			}
			st := c.Style
			if header {
				st = Bold
			}
			if st != Plain && color {
				// Paint the text only, not the padding, so trailing
				// spaces never carry attributes.
				lead := padded[:len(padded)-len(strings.TrimLeft(padded, " "))]
				body := strings.TrimLeft(padded, " ")
				trail := body[len(strings.TrimRight(body, " ")):]
				body = strings.TrimRight(body, " ")
				padded = lead + Paint(body, st, true) + trail
			}
			lb.WriteString(padded)
			if !last {
				lb.WriteString(strings.Repeat(" ", gap))
			}
		}
		b.WriteString(strings.TrimRight(lb.String(), " "))
		b.WriteByte('\n')
	}
	hdr := make([]Cell, len(cols))
	for k, j := range cols {
		hdr[k] = Cell{Text: Sanitize(t.Columns[j].Header)}
	}
	line(hdr, true)
	for _, r := range rows {
		if r == nil {
			rule := strings.Repeat("-", min(total(), width)-t.Indent)
			b.WriteString(indent + Paint(rule, Dim, color) + "\n")
			continue
		}
		cells := make([]Cell, len(cols))
		for k, j := range cols {
			cells[k] = r[j]
			if t.Columns[j].OwnLine && Width(r[j].Text) > widths[k] {
				for i, l := range wrapOwnLine(r[j].Text, width-t.Indent) {
					lead := indent
					if i > 0 {
						lead += "  "
					}
					b.WriteString(lead + Paint(l, r[j].Style, color) + "\n")
				}
				cells[k] = Cell{}
			}
		}
		line(cells, false)
	}
}

// natural returns column j's natural and minimum width.
func (t *Table) natural(j int, rows [][]Cell) (w, m int) {
	c := t.Columns[j]
	w = Width(Sanitize(c.Header))
	for _, r := range rows {
		if r != nil {
			if cw := Width(r[j].Text); cw > w && !(c.OwnLine && c.Max > 0 && cw > c.Max) {
				w = cw
			}
		}
	}
	if c.Max > 0 && w > c.Max {
		w = c.Max
	}
	return w, min(c.minimum(w), w)
}

// minimum is the narrowest width of a column whose natural width is w.
func (c Column) minimum(w int) int {
	m := c.Min
	if m == 0 {
		m = min(w, 8)
	}
	for _, word := range strings.Fields(Sanitize(c.Header)) {
		m = max(m, Width(word))
	}
	return m
}

// wanted is minimum, or Want when that is more.
func (c Column) wanted(w int) int { return max(c.minimum(w), c.Want) }

// minWidth is the width of the table with every column at the width that
// narrowest gives for its natural width.
func (t *Table) minWidth(cols []int, rows [][]Cell, narrowest func(Column, int) int) int {
	n := t.Indent + gap*(len(cols)-1)
	for _, j := range cols {
		w, _ := t.natural(j, rows)
		n += min(narrowest(t.Columns[j], w), w)
	}
	return n
}

// stacked writes each row as its first cell on a line of its own and the
// others below it as "HEADER value" pairs. Empty cells are left out.
func (t *Table) stacked(b *strings.Builder, cols []int, rows [][]Cell, width int, color bool) {
	indent := strings.Repeat(" ", t.Indent)
	for _, r := range rows {
		if r == nil {
			b.WriteString(indent + Paint(strings.Repeat("-", max(width-t.Indent, 1)), Dim, color) + "\n")
			continue
		}
		for i, l := range wrapOwnLine(r[cols[0]].Text, width-t.Indent) {
			lead := indent
			if i > 0 {
				lead += "  "
			}
			b.WriteString(lead + Paint(l, r[cols[0]].Style, color) + "\n")
		}
		used := 0 // cells written on the current line
		for _, j := range cols[1:] {
			c := r[j]
			if c.Text == "" {
				continue
			}
			pair := strings.TrimSpace(Sanitize(t.Columns[j].Header) + " " + c.Text)
			room := max(width-t.Indent-2, 1)
			if used > 0 && used+gap+Width(pair) <= room {
				b.WriteString(strings.Repeat(" ", gap) + Paint(pair, c.Style, color))
				used += gap + Width(pair)
				continue
			}
			for _, l := range wrapCell(pair, room) {
				if used > 0 {
					b.WriteByte('\n')
				}
				b.WriteString(indent + "  " + Paint(l, c.Style, color))
				used = Width(l)
			}
		}
		if used > 0 {
			b.WriteByte('\n')
		}
	}
}

// dropForWidth leaves out Drop columns, highest Drop first, while the table
// is wider than width with every column at the width it wants.
func (t *Table) dropForWidth(cols []int, rows [][]Cell, width int) []int {
	t.Dropped = nil
	for {
		if t.minWidth(cols, rows, Column.wanted) <= width {
			return cols
		}
		best := -1
		for k, j := range cols {
			if d := t.Columns[j].Drop; d > 0 && (best < 0 || d > t.Columns[cols[best]].Drop) {
				best = k
			}
		}
		if best < 0 {
			return cols
		}
		t.Dropped = append(t.Dropped, t.Columns[cols[best]].Header)
		cols = append(cols[:best:best], cols[best+1:]...)
	}
}

// wrapOwnLine breaks an own-line cell into lines for w cells, leaving room to
// indent the lines after the first by two, so that they do not look like
// another row's name.
func wrapOwnLine(s string, w int) []string {
	if Width(s) <= w {
		return []string{s}
	}
	return wrapCell(s, max(w-2, 1))
}

// WrapWords breaks clean text into lines of at most w cells: at spaces where it
// can, and inside a word only when the word alone is wider than w. Unlike Wrap
// it drops nothing.
func WrapWords(s string, w int) []string { return wrapCell(s, max(w, 1)) }

// wrapCell breaks s into lines of at most w cells: at spaces where it can,
// and inside a word only when the word alone is wider than w. Nothing is
// dropped.
func wrapCell(s string, w int) []string {
	if Width(s) <= w || w <= 0 {
		return []string{s}
	}
	return wrapWords(strings.Fields(s), w, "")
}

func wrapWords(words []string, w int, suffix string) []string {
	var out []string
	line := ""
	for i, word := range words {
		if i+1 < len(words) {
			word += suffix
		}
		for Width(word) > w {
			if line != "" {
				out = append(out, line)
				line = ""
			}
			head, rest := splitWidth(word, w)
			out = append(out, head)
			word = rest
		}
		switch {
		case line == "":
			line = word
		case Width(line)+1+Width(word) <= w:
			line += " " + word
		default:
			out = append(out, line)
			line = word
		}
	}
	if line != "" || len(out) == 0 {
		out = append(out, line)
	}
	return out
}

// splitWidth cuts s after at most w cells (at least one rune), preferring
// the position just after a '/' or '-' in the second half of the line, so
// "agency-tools/agency-tools-cli.php" breaks after the slash.
func splitWidth(s string, w int) (string, string) {
	used, soft := 0, -1
	for i, r := range s {
		rw := RuneWidth(r)
		if used+rw > w && i > 0 {
			if soft > 0 {
				return s[:soft], s[soft:]
			}
			return s[:i], s[i:]
		}
		used += rw
		if (r == '/' || r == '-') && used*2 >= w {
			soft = i + 1
		}
	}
	return s, ""
}
