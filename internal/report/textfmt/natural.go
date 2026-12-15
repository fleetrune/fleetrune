package textfmt

import "strings"

// NaturalCompare orders strings for people: runs of ASCII digits compare by
// value, so "plugin-2" sorts before "plugin-10"; everything else compares
// byte by byte. Strings that differ only in leading zeros fall back to the
// byte order, so equal results mean equal strings and the order is total.
//
// Only display output (text and Markdown) uses it. JSON and CSV keep the
// byte order documented in docs/reference/inventory-schema.md.
func NaturalCompare(a, b string) int {
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		if digit(a[i]) && digit(b[j]) {
			x, ni := digits(a, i)
			y, nj := digits(b, j)
			if c := compareNumber(x, y); c != 0 {
				return c
			}
			i, j = ni, nj
			continue
		}
		if a[i] != b[j] {
			return int(a[i]) - int(b[j])
		}
		i++
		j++
	}
	if c := (len(a) - i) - (len(b) - j); c != 0 {
		return c
	}
	return strings.Compare(a, b)
}

func digit(c byte) bool { return c >= '0' && c <= '9' }

// digits returns the run of digits of s starting at i and the index after it.
func digits(s string, i int) (string, int) {
	j := i
	for j < len(s) && digit(s[j]) {
		j++
	}
	return s[i:j], j
}

// compareNumber compares two digit runs by value, of any length.
func compareNumber(x, y string) int {
	x, y = strings.TrimLeft(x, "0"), strings.TrimLeft(y, "0")
	if len(x) != len(y) {
		return len(x) - len(y)
	}
	return strings.Compare(x, y)
}
