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

// Updatable reports whether an update clears f: it has a fix, and it is neither
// an informational notice nor about malware.
func Updatable(f *model.Finding) bool {
	return f.FixedVersion != nil && f.Severity != model.SeverityUnknown && !f.Malicious
}

func findingKey(f *model.Finding) updateKey {
	return updateKey{keyOf(model.ComponentRef{ComponentType: f.ComponentType, Slug: f.Slug, EntryID: f.EntryID}), f.InstalledVersion}
}

// HighestFixes returns, for the component of a finding of fs, the highest fixed
// version of its findings in fs that an update clears, or "".
func HighestFixes(fs []model.Finding) func(*model.Finding) string {
	high := map[updateKey]string{}
	for i := range fs {
		if f := &fs[i]; Updatable(f) {
			k := findingKey(f)
			if v, seen := high[k]; seen {
				high[k] = HigherVersion(f.ComponentType, v, *f.FixedVersion)
			} else {
				high[k] = *f.FixedVersion
			}
		}
	}
	return func(f *model.Finding) string { return high[findingKey(f)] }
}

// ConfirmedUpdates is HighestFixes for the components where that version is a
// confirmed target, and "" for the others. A report about the package behind a
// plugin or theme that lists a later fix speaks against it as well.
func ConfirmedUpdates(fs []model.Finding, targets []UpdateTarget) func(*model.Finding) string {
	high, ok := HighestFixes(fs), map[updateKey]string{}
	for _, t := range targets {
		ok[updateKey{keyOf(t.Component), t.Installed}] = t.Version
	}
	for i := range fs {
		f := &fs[i]
		for _, r := range f.AlsoReported {
			if v := high(f); r.FixedVersion != nil && v != "" && HigherVersion(f.ComponentType, v, *r.FixedVersion) != v {
				delete(ok, findingKey(f))
			}
		}
	}
	return func(f *model.Finding) string {
		if v := high(f); v != "" && ok[findingKey(f)] == v {
			return v
		}
		return ""
	}
}

// SetUpdates fills UpdateTo in the findings of a schema 1.1 inventory.
func SetUpdates(inv *model.Inventory, targets []UpdateTarget) {
	to := ConfirmedUpdates(inv.Findings, targets)
	for i := range inv.Findings {
		f := &inv.Findings[i]
		f.UpdateTo = nil
		if v := to(f); v != "" && Updatable(f) {
			f.UpdateTo = &v
		}
	}
}

// HigherVersion returns the higher of two versions of a component of type
// typ, a when they are equal or cannot be compared.
func HigherVersion(typ, a, b string) string {
	if c, ok := compareFor(typ)(b, a); ok && c > 0 {
		return b
	}
	return a
}
