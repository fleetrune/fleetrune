package fleet

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/model"
)

// CompareDisplay compares WordPress releases. Unknown versions have no
// direction. Use Key.Compare where that must be distinguished from a tie.
func CompareDisplay(a, b string) int {
	d, _ := advisory.Key(model.ComponentCore, a).Compare(advisory.Key(model.ComponentCore, b))
	return d
}

// Constraint is an optional version filter such as "<8.2.1" or ">=6.0". And,
// when it is set, must hold too: ">=4.0,<5.3.2".
type Constraint struct {
	Op      string      `json:"op"` // "", "<", "<=", ">", ">=", "=", "!="
	Version string      `json:"version"`
	And     *Constraint `json:"and"`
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
	s = advisory.TrimVersion(s)
	if s == "" {
		return Constraint{}, nil
	}
	if parts := strings.Split(s, ","); len(parts) > 1 {
		if len(parts) > maxComparisons {
			return Constraint{}, fmt.Errorf("invalid version constraint: at most %d comparisons joined by commas", maxComparisons)
		}
		var out *Constraint
		for i := len(parts) - 1; i >= 0; i-- {
			if advisory.TrimVersion(parts[i]) == "" {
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
	v := advisory.TrimVersion(s[len(op):])
	if hint, ok := branchHint(v); ok {
		return Constraint{}, fmt.Errorf("a version cannot hold x or *; %s", hint)
	}
	if op == "" || op == "==" {
		op = "="
	}
	if !advisory.ValidVersion(v) || !constraintVersion(v) {
		return Constraint{}, errInvalidConstraint
	}
	return Constraint{Op: op, Version: v}, nil
}

var errInvalidConstraint = errors.New("invalid version constraint (examples: 8.2, <8.2.1, >=6.0, !=1.2.3, >=4.0,<5.3.2)")

// branchHint recognises a whole branch written as a version, such as 5.x or
// 6.4.*, and says what to ask instead. The hint holds only numbers from v.
func branchHint(v string) (string, bool) {
	parts := strings.Split(advisory.WithoutPrefix(v), ".")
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

// Match reports whether v satisfies the filter. Unknowns are shown
// separately, never counted as satisfying a comparison.
func (c Constraint) Match(typ, v string) bool {
	match, ok := c.match(typ, v)
	return ok && match
}

func (c Constraint) match(typ, v string) (match, ok bool) {
	key := advisory.Key(typ, v)
	for part := &c; part != nil && !part.IsZero(); part = part.And {
		d, ok := key.Compare(advisory.Key(typ, part.Version))
		if !ok {
			return false, false
		}
		if part.holds(d) {
			continue
		}
		// Keep the conservative upper bound of a plugin or theme search.
		// A distinct tag tied in release order can still be affected.
		if d == 0 && part.Op == "<" && (typ == model.ComponentPlugin || typ == model.ComponentTheme) &&
			advisory.InRanges(typ, v, []model.AffectedRange{{To: part.Version}}) {
			continue
		}
		return false, true
	}
	return true, true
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

// constraintVersion is the stricter shape a --version value must have: it
// starts with a digit after any version prefix and has no empty segment, so a
// typo such as "~8.2", "8..2" or "=>8" is an error rather than a filter that
// silently matches nothing.
func constraintVersion(s string) bool {
	t := advisory.WithoutPrefix(s)
	if t == "" || t[0] < '0' || t[0] > '9' {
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
