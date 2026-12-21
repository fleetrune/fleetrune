package advisory

import (
	"cmp"
	"math/bits"
	"slices"
	"strings"
	"time"

	"github.com/fleetrune/fleetrune/internal/clock"
	"github.com/fleetrune/fleetrune/internal/model"
)

// UpdateTarget is the version to update an installed component to. It is
// compared with every record about the component, not only with those that match
// the installed version: an update must not end in a version that the data lists
// as vulnerable. Informational notices do not count, and neither does a finding
// without any fix that the site has already: an update cannot cause or clear it.
type UpdateTarget struct {
	Component model.ComponentRef
	Installed string // the component's version, which tells two with one name apart
	Version   string
	// Instead is the highest fixed version of the component's findings when
	// Version is a later one, because that one is vulnerable itself.
	Instead string
	State   TargetState
}

// TargetState says what is known about UpdateTarget.Version.
type TargetState int

// Only a Clean version may be named as the one to update to.
const (
	// Clean: no record that counts covers Version. It is the highest fixed version of
	// the findings, or the lowest later one that the data names as a fix.
	Clean TargetState = iota
	// Unfixed: Version clears every finding that has a fix, but one without covers it
	// too, whose record names a fix for an older branch or is part of the finding of
	// another dataset, and the data names no later version that is clean.
	Unfixed
	// Uncertain: as Unfixed, but the data does not say of every vulnerability whether
	// it covers Version.
	Uncertain
	// NoneKnown: every version from the findings' highest fix (Version) on that the
	// data names as a fix is vulnerable itself.
	NoneKnown
)

const (
	// maxKeptRanges bounds what is kept of the records about installed
	// components. A real neglected site needs a few thousand; past the bound
	// there is no target and reports say "at least".
	maxKeptRanges = 100000
	// maxTargetWork bounds the version comparisons for the targets of one scan.
	// Past it the remaining components have no target. Findings never depend on it.
	maxTargetWork = 5000000
)

// knownRecords holds the records about installed components, whether they match
// the installed version or not.
type knownRecords struct {
	by   map[compKey]*aboutOne // nil once over maxKeptRanges
	size int
	work int // comparisons left
}

type aboutOne struct {
	records []keptRecord
	fixes   map[string]bool // every fixed version of them
}

// keptRecord is what a target needs of a record.
type keptRecord struct {
	typ        string
	ranges     []model.AffectedRange
	versions   []string
	top        string // the highest fixed version, "" without one
	incomplete bool
	malicious  bool
	id         string
	notice     bool // an informational record
}

func newKnownRecords() *knownRecords {
	return &knownRecords{by: map[compKey]*aboutOne{}, work: maxTargetWork}
}

// keep remembers a record about an installed component.
func (k *knownRecords) keep(r *model.AdvisoryRecord) {
	if k == nil || k.by == nil {
		return
	}
	key := compKey{r.Type, model.LowerASCII(r.Slug)}
	a := k.by[key]
	if a == nil {
		a = &aboutOne{fixes: map[string]bool{}}
		k.by[key] = a
	}
	kept := keptRecord{id: r.ID, typ: r.Type, ranges: r.Affected, versions: r.AffectedVersions, incomplete: r.Incomplete, malicious: r.Malicious}
	if n := len(r.FixedVersions); n > 0 {
		kept.top = r.FixedVersions[n-1] // the reader sorts them
	}
	if r.Severity == model.SeverityUnknown && !r.Malicious {
		kept.notice = true
	} else {
		for _, v := range r.FixedVersions {
			if !a.fixes[v] {
				a.fixes[v] = true
				k.size++
			}
		}
	}
	a.records = append(a.records, kept)
	k.size += 1 + len(kept.ranges) + len(kept.versions)
	if k.size > maxKeptRanges {
		k.by = nil
	}
}

// updateKey is a component entry in one installed version: plugins/foo.php and
// mu-plugins/foo.php have the same refKey.
type updateKey struct {
	ref       refKey
	installed string
}

// targets returns a target for each component of inv with a finding that an update
// clears, in the order of the findings. It stops early at the deadline.
func (k *knownRecords) targets(inv *model.Inventory, index map[compKey][]installed, deadline time.Time) []UpdateTarget {
	if k.by == nil {
		return nil
	}
	sources := k.sameSoftware(inv)
	if k.work < 0 {
		return nil
	}
	for key, comps := range index {
		for _, c := range comps {
			u := updateKey{keyOf(c.ref), c.version}
			if !slices.Contains(sources[u], key) { // a package can be in both groups
				sources[u] = append(sources[u], key)
			}
		}
	}
	unfixed := map[recordKey]bool{}
	high, floors, rated := HighestFixes(inv.Findings), map[updateKey]string{}, map[updateKey]map[string]bool{}
	for i := range inv.Findings {
		f := &inv.Findings[i]
		u := findingKey(f)
		if f.FixedVersion == nil && f.Severity != model.SeverityUnknown {
			for _, slug := range []string{model.MatchSlug(f.ComponentType, f.Slug), model.SoftwareSlug(f.ComponentType, f.Slug, f.EntryID)} {
				unfixed[recordKey{compKey{f.ComponentType, slug}, f.AdvisoryID}] = true
			}
		}
		if len(f.AlsoReported) > 0 && f.Severity != model.SeverityUnknown {
			// Its record can be a notice that the report of the other dataset rates.
			if rated[u] == nil {
				rated[u] = map[string]bool{}
			}
			rated[u][f.AdvisoryID] = true
		}
		if !Updatable(f) {
			continue
		}
		if floors[u] == "" {
			floors[u] = high(f)
		}
		for _, r := range f.AlsoReported {
			if r.FixedVersion != nil { // it can be later
				floors[u] = HigherVersion(f.ComponentType, floors[u], *r.FixedVersion)
			}
		}
	}
	var out []UpdateTarget
	for i := range inv.Findings {
		f := &inv.Findings[i]
		u := findingKey(f)
		floor := floors[u]
		if floor == "" || !Updatable(f) {
			continue
		}
		delete(floors, u) // once for each component
		s := targetSearch{k: k, typ: f.ComponentType, installed: f.InstalledVersion, rated: rated[u], unfixed: unfixed, deadline: deadline}
		for _, key := range sources[u] {
			if a := k.by[key]; a != nil {
				s.about, s.keys = append(s.about, a), append(s.keys, key)
			}
		}
		t, ok := s.find(floor)
		if !ok {
			continue
		}
		t.Component = model.ComponentRef{ComponentType: f.ComponentType, Slug: f.Slug, EntryID: f.EntryID}
		t.Installed = f.InstalledVersion
		if h := high(f); t.State == NoneKnown {
			t.Version = h
		} else if t.Version != h {
			t.Instead = h
		}
		out = append(out, t)
	}
	return out
}

// sameSoftware returns, for plugins, themes and packages, under which other name
// the datasets can have records about the same software: the package that
// provides a plugin or theme, and the other way round. That is known when the two
// have a report in common (see mergeReports), and assumed when the package also has
// the same version. A site can have thousands of plugins and packages with one
// name, so it stops when no work is left; the answer must not be used then.
func (k *knownRecords) sameSoftware(inv *model.Inventory) map[updateKey][]compKey {
	out := map[updateKey][]compKey{}
	link := func(typ, slug string, entry *string, version, pkg, pkgVersion string) {
		add := func(u updateKey, key compKey) {
			k.work -= 1 + len(out[u])
			if !slices.Contains(out[u], key) {
				out[u] = append(out[u], key)
			}
		}
		add(updateKey{keyOf(model.ComponentRef{ComponentType: typ, Slug: slug, EntryID: entry}), version}, compKey{model.ComponentComposer, model.LowerASCII(pkg)})
		add(updateKey{refKey{typ: model.ComponentComposer, slug: pkg}, pkgVersion}, compKey{typ, model.SoftwareSlug(typ, slug, entry)})
	}
	for i := range inv.Findings {
		f := &inv.Findings[i]
		for _, r := range f.AlsoReported {
			if r.ComponentType == model.ComponentComposer {
				link(f.ComponentType, f.Slug, f.EntryID, f.InstalledVersion, r.Slug, r.InstalledVersion)
			}
		}
	}
	packages := map[string][]model.ComposerPackage{}
	for _, p := range inv.Composer {
		_, name, _ := strings.Cut(model.LowerASCII(p.Name), "/")
		packages[name] = append(packages[name], p)
	}
	provided := func(typ, slug string, entry, version *string) {
		for _, p := range packages[model.SoftwareSlug(typ, slug, entry)] {
			if k.work -= 2; version == nil || k.work < 0 {
				return
			}
			vendor, _, _ := strings.Cut(model.LowerASCII(p.Name), "/")
			if !providesType(vendor, typ) {
				continue
			}
			if c, ok := CompareComposer(*version, p.Version); ok && c == 0 {
				link(typ, slug, entry, *version, p.Name, p.Version)
			}
		}
	}
	for i := range inv.Plugins {
		p := &inv.Plugins[i]
		provided(model.ComponentPlugin, p.Slug, &p.EntryID, p.Version)
	}
	for _, t := range inv.Themes {
		provided(model.ComponentTheme, t.Slug, nil, t.Version)
	}
	return out
}

// recordKey names a record: an ID can be used for several components.
type recordKey struct {
	compKey
	id string
}

// targetSearch looks for the target of one installed component.
type targetSearch struct {
	k              *knownRecords
	typ, installed string
	about          []*aboutOne
	keys           []compKey          // of about
	rated          map[string]bool    // notices that count (see targets)
	unfixed        map[recordKey]bool // findings of the site without a fix
	deadline       time.Time
}

// affectedRange is a range in the version order of typ.
type affectedRange struct {
	typ string
	model.AffectedRange
}

func (r *affectedRange) covers(v string) bool {
	return r != nil && InRanges(r.typ, v, []model.AffectedRange{r.AffectedRange})
}

// wider returns the range of the two that ends later.
func (r *affectedRange) wider(b *affectedRange) *affectedRange {
	switch {
	case r == nil:
		return b
	case r.To == "":
		return r
	case b.To == "":
		return b
	}
	if c, ok := compareFor(b.typ)(b.To, r.To); ok && (c > 0 || c == 0 && b.ToInclusive) {
		return b
	}
	return r
}

// verdict is what the records say about one version.
type verdict struct {
	covered   bool // by a record, or it is not certain that none covers it
	uncertain bool
	avoidable bool // covered by more than findings without a fix
	// The ranges with the version in them that end last, of all records and of
	// those that make it avoidable. What lies in them needs no second look.
	any, avoid *affectedRange
}

// find returns the target: floor, or the next of the fixed versions that is
// clean. ok is false when the search was stopped.
func (s *targetSearch) find(floor string) (t UpdateTarget, ok bool) {
	var later []string
	for _, a := range s.about {
		s.k.work -= len(a.fixes)
		for v := range a.fixes {
			if c, ok := compareFor(s.typ)(v, floor); ok && c > 0 {
				later = append(later, v)
			}
		}
	}
	s.k.work -= len(later) * bits.Len(uint(len(later)))
	if s.k.work < 0 {
		return t, false
	}
	// Two spellings of one release are both looked at: a range can end between them.
	slices.SortFunc(later, func(a, b string) int {
		c, _ := compareFor(s.typ)(a, b)
		if c == 0 {
			c, _ = CompareVersions(a, b)
		}
		return cmp.Or(c, strings.Compare(a, b))
	})
	best := UpdateTarget{State: NoneKnown}
	var any, avoid *affectedRange
	for _, v := range append([]string{floor}, later...) {
		if s.k.work -= 2; avoid.covers(v) || best.Version != "" && any.covers(v) {
			continue
		}
		d, ok := s.look(v)
		if !ok {
			return t, false
		}
		if !d.covered {
			return UpdateTarget{Version: v}, true
		}
		if !d.avoidable && best.Version == "" {
			best = UpdateTarget{Version: v, State: Unfixed}
			if d.uncertain {
				best.State = Uncertain
			}
		}
		any, avoid = d.any, d.avoid
	}
	return best, true
}

// look compares v with every record.
func (s *targetSearch) look(v string) (d verdict, ok bool) {
	if clock.Expired(s.deadline) {
		return d, false
	}
	for n, a := range s.about {
		for i := range a.records {
			r := &a.records[i]
			if r.notice && !s.rated[r.id] {
				continue
			}
			if s.k.work -= 1 + 2*len(r.ranges) + len(r.versions); s.k.work < 0 {
				return d, false
			}
			if r.top == "" && s.unfixed[recordKey{s.keys[n], r.id}] && s.withoutFix(r) {
				continue // the site has that finding already and keeps it
			}
			in, known, where := r.covers(v)
			if !in {
				if !known || r.incomplete {
					d.covered, d.uncertain = true, true
				}
				continue
			}
			d.covered = true
			if where != nil {
				d.any = d.any.wider(where)
			}
			if !s.withoutFix(r) {
				d.avoidable = true
				if where != nil {
					d.avoid = d.avoid.wider(where)
				}
			}
		}
	}
	return d, true
}

// covers reports whether v is an affected version, and the range it lies in.
func (r *keptRecord) covers(v string) (in, known bool, where *affectedRange) {
	for i := range r.ranges {
		in, ok := inRanges(r.typ, v, r.ranges[i:i+1])
		if in || !ok {
			return in, ok, &affectedRange{r.typ, r.ranges[i]}
		}
	}
	for _, a := range r.versions {
		c, ok := compareFor(r.typ)(v, a)
		if !ok || c == 0 {
			return ok, ok, nil
		}
	}
	return false, true, nil
}

// withoutFix reports whether r is about the installed version and lists no fix for
// it: the site has that vulnerability already and no update is known to clear it.
// Malware is never put up with.
func (s *targetSearch) withoutFix(r *keptRecord) bool {
	if r.malicious {
		return false
	}
	if r.top != "" && fixFor(r.typ, s.installed, []string{r.top}, nil) != nil {
		return false
	}
	s.k.work -= 2*len(r.ranges) + len(r.versions)
	in, known, _ := r.covers(s.installed)
	return in && known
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
// version of its findings in fs that an update clears, or "". Of several spellings
// of that version it is the one that FormatHighestFixes has.
func HighestFixes(fs []model.Finding) func(*model.Finding) string {
	high, format := highestFixes(fs, HigherVersion), FormatHighestFixes(fs)
	return func(f *model.Finding) string {
		h, v := high(f), format(f)
		if h != "" && v != "" && SameVersion(f.ComponentType, h, v) {
			return v
		}
		return h
	}
}

// FormatHighestFixes is HighestFixes as readers of inventory schema 1.1 count, all
// of them since FleetRune 0.2.0: in the order of version_compare(), except for
// Composer packages. A file with another update_to is not valid.
func FormatHighestFixes(fs []model.Finding) func(*model.Finding) string {
	return highestFixes(fs, func(typ, a, b string) string {
		compare := CompareVersions
		if typ == model.ComponentComposer {
			compare = CompareComposer
		}
		if c, ok := compare(b, a); ok && c > 0 {
			return b
		}
		return a
	})
}

func highestFixes(fs []model.Finding, higher func(typ, a, b string) string) func(*model.Finding) string {
	high := map[updateKey]string{}
	for i := range fs {
		if f := &fs[i]; Updatable(f) {
			k := findingKey(f)
			if v, seen := high[k]; seen {
				high[k] = higher(f.ComponentType, v, *f.FixedVersion)
			} else {
				high[k] = *f.FixedVersion
			}
		}
	}
	return func(f *model.Finding) string { return high[findingKey(f)] }
}

// ConfirmedUpdates is HighestFixes for the components where that version is a
// clean target, and "" for the others. A report about the package behind a
// plugin or theme that lists a later fix speaks against it as well.
func ConfirmedUpdates(fs []model.Finding, targets []UpdateTarget) func(*model.Finding) string {
	high, ok := HighestFixes(fs), map[updateKey]string{}
	for _, t := range targets {
		if t.State == Clean {
			ok[updateKey{keyOf(t.Component), t.Installed}] = t.Version
		}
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
		if v, t := high(f), ok[findingKey(f)]; v != "" && t != "" && SameVersion(f.ComponentType, t, v) {
			return t
		}
		return ""
	}
}

// TargetOf returns the target for the component of a finding, or nil.
func TargetOf(targets []UpdateTarget) func(*model.Finding) *UpdateTarget {
	by := map[updateKey]*UpdateTarget{}
	for i := range targets {
		by[updateKey{keyOf(targets[i].Component), targets[i].Installed}] = &targets[i]
	}
	return func(f *model.Finding) *UpdateTarget { return by[findingKey(f)] }
}

// SetUpdates fills UpdateTo in the findings of a schema 1.1 inventory. It stays
// null where the format counts another version as the highest fix.
//
// When a target is then not in UpdateTo, the inventory becomes one of schema
// 1.2, the oldest that can hold it, and each finding that an update clears gets
// the target of its component as UpdateAdvice, as do those of an inventory that
// is one of 1.2 already. An inventory of schema 1.0 stays one: it has no
// update_to either.
func SetUpdates(inv *model.Inventory, targets []UpdateTarget) {
	to, allowed := ConfirmedUpdates(inv.Findings, targets), FormatHighestFixes(inv.Findings)
	of, more := TargetOf(targets), false
	for i := range inv.Findings {
		f := &inv.Findings[i]
		f.UpdateTo, f.UpdateAdvice = nil, nil
		if v := to(f); v != "" && v == allowed(f) && Updatable(f) {
			f.UpdateTo = &v
		}
		more = more || f.UpdateTo == nil && Updatable(f) && of(f) != nil
	}
	if !inv.Extended() || !more && !inv.Advised() {
		return
	}
	inv.Extend12()
	for i := range inv.Findings {
		if f := &inv.Findings[i]; Updatable(f) {
			f.UpdateAdvice = adviceOf(of(f))
		}
	}
}

// The values of model.UpdateAdvice.State, by TargetState.
var adviceStates = []string{Clean: model.AdviceClean, Unfixed: model.AdviceUnfixed, Uncertain: model.AdviceUncertain, NoneKnown: model.AdviceNoneKnown}

func adviceOf(t *UpdateTarget) *model.UpdateAdvice {
	if t == nil {
		return nil
	}
	a := &model.UpdateAdvice{Version: t.Version, State: adviceStates[t.State]}
	if t.Instead != "" {
		a.InsteadOf = &t.Instead
	}
	return a
}

// SavedTargets returns the targets that the findings of an inventory of schema 1.2
// hold, as the scan found them; nil for any other inventory.
func SavedTargets(fs []model.Finding) []UpdateTarget {
	var out []UpdateTarget
	seen := map[updateKey]bool{}
	for i := range fs {
		f := &fs[i]
		a, k := f.UpdateAdvice, findingKey(f)
		if a == nil || seen[k] {
			continue
		}
		seen[k] = true
		state := TargetState(slices.Index(adviceStates, a.State))
		if state < 0 {
			continue // Validate refuses it
		}
		t := UpdateTarget{Component: model.ComponentRef{ComponentType: f.ComponentType, Slug: f.Slug, EntryID: f.EntryID},
			Installed: f.InstalledVersion, Version: a.Version, State: state}
		if a.InsteadOf != nil {
			t.Instead = *a.InsteadOf
		}
		out = append(out, t)
	}
	return out
}

// HigherVersion returns the higher of two versions of a component of type
// typ, a when they are equal or cannot be compared. Of two spellings of one
// version it is always the same one, except for a package: there it is a, as in
// FormatHighestFixes.
func HigherVersion(typ, a, b string) string {
	c, ok := compareFor(typ)(b, a)
	if ok && c == 0 && typ != model.ComponentComposer {
		c, _ = CompareVersions(b, a)
	}
	if ok && c > 0 {
		return b
	}
	return a
}

// SameVersion tests for a tie in every reading used by the scanner.
// Fleet grouping also checks the words (SameRelease).
func SameVersion(typ, a, b string) bool {
	c, ok := compareFor(typ)(a, b)
	return ok && c == 0
}
