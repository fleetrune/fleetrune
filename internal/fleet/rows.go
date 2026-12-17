package fleet

import (
	"strings"

	tf "github.com/fleetrune/fleetrune/internal/report/textfmt"
)

// rowTable is a table for the diff views that breaks no word that fits on a
// line. A cell that is wider than its column takes the rest of the line, and
// the cells after it go below, in their columns. The text of the last column
// wraps at spaces.
type rowTable struct {
	headers []string
	long    []bool // columns with names, which give up width
	lastID  bool   // the last column has IDs: a long one goes on its own line, so that the others keep their columns
	rows    []rowLine
}

type rowLine struct {
	cells []tf.Cell
	under []tf.Cell // each on a line of its own below the row
}

func (t *rowTable) add(cells []tf.Cell, under ...tf.Cell) {
	t.rows = append(t.rows, rowLine{cells, under})
}

const (
	rowIndent, rowUnder, rowGap = 2, 4, 2
	rowMinLong, rowMinLast      = 14, 20
	rowMinID                    = len("CVE-2026-100001")
)

func (t *rowTable) render(o *textOut) {
	lines := []rowLine{{cells: make([]tf.Cell, len(t.headers))}}
	for i, h := range t.headers {
		lines[0].cells[i] = tf.S(h, tf.Bold)
	}
	for _, r := range t.rows {
		l := rowLine{make([]tf.Cell, len(r.cells)), make([]tf.Cell, len(r.under))}
		for i, c := range r.cells {
			l.cells[i] = tf.S(tf.Sanitize(c.Text), c.Style)
		}
		for i, c := range r.under {
			l.under[i] = tf.S(tf.Sanitize(c.Text), c.Style)
		}
		lines = append(lines, l)
	}
	w := t.widths(lines, o.width)
	spaces := func(n int) string { return strings.Repeat(" ", n) }
	for _, l := range lines {
		at, pos := rowIndent, 0 // of the column, and where the line ends
		for i, c := range l.cells {
			if w[i] == 0 {
				continue // a column without text
			}
			start := at
			at += w[i] + rowGap
			if c.Text == "" {
				continue
			}
			room, last := o.width-start, i == len(l.cells)-1
			if tf.Width(c.Text) > room && !(last && longestWord(c.Text) <= room) {
				start = rowUnder
			}
			if pos > 0 && pos+rowGap > start {
				o.b.WriteByte('\n')
				pos = 0
			}
			for j, s := range tf.WrapWords(c.Text, o.width-start) {
				if j > 0 {
					o.b.WriteByte('\n')
					pos = 0
				}
				o.b.WriteString(spaces(start-pos) + tf.Paint(s, c.Style, o.color))
				pos = start + tf.Width(s)
			}
		}
		o.b.WriteByte('\n')
		for _, c := range l.under {
			for _, s := range tf.WrapWords(c.Text, o.width-rowUnder) {
				o.b.WriteString(spaces(rowUnder) + tf.Paint(s, c.Style, o.color) + "\n")
			}
		}
	}
}

// widths returns the width of each column, 0 for one without text. When the
// table is too wide the last column gives way first, down to its longest word
// or an ID of usual length, then the long ones. The others keep theirs.
func (t *rowTable) widths(lines []rowLine, width int) []int {
	w, word := make([]int, len(t.headers)), make([]int, len(t.headers))
	total := rowIndent - rowGap
	for i, h := range t.headers {
		for _, l := range lines[1:] {
			w[i] = max(w[i], tf.Width(l.cells[i].Text))
			word[i] = max(word[i], longestWord(l.cells[i].Text))
		}
		if w[i] > 0 {
			w[i] = max(w[i], tf.Width(h))
			total += w[i] + rowGap
		}
	}
	cut := func(i, least int) {
		if d := min(total-width, w[i]-least); d > 0 {
			w[i] -= d
			total -= d
		}
	}
	least := max(word[len(w)-1], rowMinLast)
	if t.lastID {
		least = rowMinID
	}
	cut(len(w)-1, least)
	for i, long := range t.long {
		if long {
			cut(i, rowMinLong)
		}
	}
	return w
}

func longestWord(s string) int {
	n := 0
	for _, word := range strings.Fields(s) {
		n = max(n, tf.Width(word))
	}
	return n
}

// findingTable lists changes of findings: a row for what has a column, and
// below it the title or the sites.
func findingTable() *rowTable {
	return &rowTable{headers: []string{"CHANGE", "SEVERITY", "COMPONENT", "ADVISORY"}, long: []bool{false, false, true, false}, lastID: true}
}

// componentTable lists changes of components; last is its last column.
func componentTable(last string) *rowTable {
	return &rowTable{headers: []string{"CHANGE", "COMPONENT", "ENTRY", "FROM", "TO", last}, long: []bool{false, true, true, false, false, false}}
}
