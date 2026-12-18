package fleet

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
)

// CompareDisplay orders two version strings for display: sorting version
// lists newest first, labelling a diff as upgrade or downgrade, and the
// optional version filter of Find. It follows the shape of PHP's
// version_compare (numeric parts compared as numbers; dev < alpha < beta <
// RC < release < pl), but a number that is not there is zero and a leading "v"
// does not count: 6.9, v6.9 and 6.9.0 are one release. It is display ordering
// only. Security decisions (whether a version is affected) belong to the
// advisory matcher.
func CompareDisplay(a, b string) int {
	ta, tb := versionTokens(a), versionTokens(b)
	return compareTokens(padded(ta, numbers(tb)), padded(tb, numbers(ta)))
}

// numbers returns how many numbers are at the start of ts.
func numbers(ts []vtoken) int {
	for i, t := range ts {
		if !t.num {
			return i
		}
	}
	return len(ts)
}

// padded returns ts with at least n numbers at the start, if it starts with one.
func padded(ts []vtoken, n int) []vtoken {
	have := numbers(ts)
	if have == 0 || have >= n {
		return ts
	}
	return slices.Insert(slices.Clone(ts), have, slices.Repeat([]vtoken{{true, "0"}}, n-have)...)
}

func compareTokens(ta, tb []vtoken) int {
	for i := 0; i < len(ta) || i < len(tb); i++ {
		switch {
		case i >= len(ta):
			return -tokenVsRelease(tb[i])
		case i >= len(tb):
			return tokenVsRelease(ta[i])
		}
		if c := compareToken(ta[i], tb[i]); c != 0 {
			return c
		}
	}
	return 0
}

type vtoken struct {
	num bool
	s   string
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// versionTokens splits on . - _ + ~ and on digit/letter boundaries, without a "v"
// in front of the first number.
func versionTokens(v string) []vtoken {
	var out []vtoken
	cur := ""
	curNum := false
	flush := func() {
		if cur != "" {
			out = append(out, vtoken{num: curNum, s: cur})
		}
		cur = ""
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c == '.' || c == '-' || c == '_' || c == '+' || c == '~':
			flush()
		case isDigit(c):
			if cur != "" && !curNum {
				flush()
			}
			curNum = true
			cur += string(c)
		default:
			if cur != "" && curNum {
				flush()
			}
			curNum = false
			cur += string(c)
		}
	}
	flush()
	if len(out) > 1 && strings.EqualFold(out[0].s, "v") && out[1].num {
		return out[1:]
	}
	return out
}

// specialRank mirrors PHP's ordering of pre- and post-release words; a
// number ranks as 4. Unrecognised words rank below "dev".
func specialRank(s string) int {
	switch strings.ToLower(s) {
	case "dev":
		return 0
	case "alpha", "a":
		return 1
	case "beta", "b":
		return 2
	case "rc", "c":
		return 3
	case "pl", "p", "patch":
		return 5
	}
	return -1
}

func rank(t vtoken) int {
	if t.num {
		return 4
	}
	return specialRank(t.s)
}

func compareToken(a, b vtoken) int {
	if a.num && b.num {
		x, y := strings.TrimLeft(a.s, "0"), strings.TrimLeft(b.s, "0")
		if len(x) != len(y) {
			return sign(len(x) - len(y))
		}
		return strings.Compare(x, y)
	}
	if ra, rb := rank(a), rank(b); ra != rb {
		return sign(ra - rb)
	}
	return strings.Compare(strings.ToLower(a.s), strings.ToLower(b.s))
}

// tokenVsRelease compares an extra trailing token with "nothing": 1.0.1 >
// 1.0, but 1.0-beta < 1.0.
func tokenVsRelease(t vtoken) int {
	if t.num || rank(t) > 4 {
		return 1
	}
	return -1
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

// Constraint is an optional version filter such as "<8.2.1" or ">=6.0". And,
// when it is set, must hold too: ">=4.0,<5.3.2".
type Constraint struct {
	Op      string      `json:"op"` // "", "<", "<=", ">", ">=", "=", "!="
	Version string      `json:"version"`
	And     *Constraint `json:"and,omitempty"`
}

// maxComparisons bounds the comparisons of one --version.
const maxComparisons = 4

// String renders the constraint as typed ("" when none).
func (c Constraint) String() string {
	if c.And != nil {
		return c.Op + c.Version + "," + c.And.String()
	}
	return c.Op + c.Version
}

// IsZero reports whether no constraint is set.
func (c Constraint) IsZero() bool { return c.Op == "" }

// ParseConstraint parses "<8.2.1", "<=8", ">6", ">=6.0", "=1.2.3", "==1.2.3",
// "!=1.0" or a bare version (meaning "="), or up to four of them joined by
// commas, which must all hold: ">=4.0,<5.3.2". "" means no constraint.
func ParseConstraint(s string) (Constraint, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Constraint{}, nil
	}
	if parts := strings.Split(s, ","); len(parts) > 1 {
		if len(parts) > maxComparisons {
			return Constraint{}, fmt.Errorf("invalid version constraint: at most %d comparisons joined by commas", maxComparisons)
		}
		var out *Constraint
		for i := len(parts) - 1; i >= 0; i-- {
			if strings.TrimSpace(parts[i]) == "" {
				return Constraint{}, errInvalidConstraint
			}
			c, err := ParseConstraint(parts[i])
			if err != nil {
				return Constraint{}, err
			}
			c.And, out = out, &c
		}
		return *out, nil
	}
	var op string
	for _, o := range []string{"<=", ">=", "==", "!=", "<", ">", "="} {
		if strings.HasPrefix(s, o) {
			op = o
			break
		}
	}
	v := strings.TrimSpace(s[len(op):])
	if hint, ok := branchHint(v); ok {
		return Constraint{}, fmt.Errorf("a version cannot hold x or *; %s", hint)
	}
	if op == "" || op == "==" {
		op = "="
	}
	if !validVersion(v) || !constraintVersion(v) {
		return Constraint{}, errInvalidConstraint
	}
	return Constraint{Op: op, Version: v}, nil
}

var errInvalidConstraint = errors.New("invalid version constraint (examples: 8.2, <8.2.1, >=6.0, !=1.2.3, >=4.0,<5.3.2)")

// branchHint recognises a whole branch written as a version, such as 5.x or
// 6.4.*, and says what to ask instead. The hint holds only numbers from v.
func branchHint(v string) (string, bool) {
	parts := strings.Split(strings.TrimLeft(v, "vV"), ".")
	for i, p := range parts {
		if p != "x" && p != "X" && p != "*" {
			continue
		}
		if i == 0 {
			return "leave --version out to find every version", true
		}
		next := slices.Clone(parts[:i])
		for _, n := range next {
			if strings.Trim(n, "0123456789") != "" || n == "" || len(n) > 6 {
				return "compare with one version number, such as --version='<8.2.1'", true
			}
		}
		n, _ := strconv.Atoi(next[i-1])
		next[i-1] = strconv.Itoa(n + 1)
		return "to find everything older than " + strings.Join(next, ".") + ", use --version='<" + strings.Join(next, ".") + "'", true
	}
	return "", false
}

// Match reports whether version v of a component of type typ satisfies the
// constraint, using display ordering. Like the matcher, it takes 2.0 of a plugin or
// theme both for 2.0.0 and for an older version, so that <2.0.0 finds it as well.
func (c Constraint) Match(typ, v string) bool {
	if c.And != nil && !c.And.Match(typ, v) {
		return false
	}
	d := CompareDisplay(v, c.Version)
	if c.holds(d) {
		return true
	}
	return d == 0 && c.Op != "!=" && (typ == model.ComponentPlugin || typ == model.ComponentTheme) &&
		c.holds(compareTokens(versionTokens(v), versionTokens(c.Version)))
}

func (c Constraint) holds(d int) bool {
	switch c.Op {
	case "":
		return true
	case "<":
		return d < 0
	case "<=":
		return d <= 0
	case ">":
		return d > 0
	case ">=":
		return d >= 0
	case "=":
		return d == 0
	case "!=":
		return d != 0
	}
	return false
}

// validVersion is the contract's version grammar.
// constraintVersion is the stricter shape a --version value must have: it
// starts with a digit (or "v" and a digit) and has no empty segment, so a
// typo such as "~8.2", "8..2" or "=>8" is an error rather than a filter that
// silently matches nothing.
func constraintVersion(s string) bool {
	t := strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if t == "" || !isDigit(t[0]) {
		return false
	}
	sep := func(c byte) bool { return c == '.' || c == '-' || c == '+' || c == '_' || c == '~' }
	if sep(t[len(t)-1]) {
		return false
	}
	for i := 1; i < len(t); i++ {
		if sep(t[i]) && sep(t[i-1]) {
			return false
		}
	}
	return true
}

func validVersion(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	digit := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case isDigit(c):
			digit = true
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '.', c == '+', c == '_', c == '~', c == '-':
		default:
			return false
		}
	}
	return digit
}
