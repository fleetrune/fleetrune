package advisory

import (
	"github.com/fleetrune/fleetrune/internal/model"
)

// UpdateTarget says that updating Component to Version clears every matched
// finding that lists a fix: Version is the highest of their fixed versions
// (in the component type's order) and lies outside the affected ranges of all of them. Only
// confirmed targets are reported; informational notices are left out.
type UpdateTarget struct {
	Component model.ComponentRef
	Installed string // the component's version, which tells two with one name apart
	Version   string
}

// maxKeptRanges bounds the affected ranges kept to confirm update targets.
// A real neglected site needs a few thousand; past the bound no target is
// confirmed and reports say "at least".
const maxKeptRanges = 100000

// fixedRanges collects, per component entry, what confirming a target needs.
type fixedRanges struct {
	ref       model.ComponentRef
	installed string
	max       string
	ranges    [][]model.AffectedRange
}

// updateKey is a component entry in one installed version: plugins/foo.php and
// mu-plugins/foo.php have the same refKey.
type updateKey struct {
	ref       refKey
	installed string
}

// keepForUpdate remembers the ranges of a matched record with a fix.
func (m *matcher) keepForUpdate(ref model.ComponentRef, installed, fixed string, ranges []model.AffectedRange) {
	if !m.wantUpdates || m.keptRanges > maxKeptRanges {
		return
	}
	m.keptRanges += len(ranges)
	if m.keptRanges > maxKeptRanges {
		m.updates = nil
		return
	}
	if m.updates == nil {
		m.updates = map[updateKey]*fixedRanges{}
	}
	k := updateKey{keyOf(ref), installed}
	u := m.updates[k]
	if u == nil {
		u = &fixedRanges{ref: ref, installed: installed, max: fixed}
		m.updates[k] = u
	}
	u.max = HigherVersion(ref.ComponentType, u.max, fixed)
	u.ranges = append(u.ranges, ranges)
}

// confirmedUpdates returns the targets outside all kept ranges, unordered.
func (m *matcher) confirmedUpdates() []UpdateTarget {
	var out []UpdateTarget
next:
	for _, u := range m.updates {
		for _, rs := range u.ranges {
			if affected, ok := inRanges(u.ref.ComponentType, u.max, rs); affected || !ok {
				continue next
			}
		}
		out = append(out, UpdateTarget{Component: u.ref, Installed: u.installed, Version: u.max})
	}
	return out
}

// HigherVersion returns the higher of two versions of a component of type
// typ, a when they are equal or cannot be compared.
func HigherVersion(typ, a, b string) string {
	if c, ok := compareFor(typ)(b, a); ok && c > 0 {
		return b
	}
	return a
}
