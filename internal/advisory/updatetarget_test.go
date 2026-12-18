package advisory

import (
	"fmt"
	"math/rand"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

// fixedRec is a record with fixes.
func fixedRec(id, typ, slug, fixes string, ranges ...model.AffectedRange) model.AdvisoryRecord {
	r := rec(id, typ, slug, ranges...)
	r.FixedVersions = append(r.FixedVersions, strings.Fields(fixes)...)
	return r
}

// updatesFor matches and fills update_to as a scan does.
func updatesFor(t *testing.T, inv *model.Inventory, paths ...string) []UpdateTarget {
	t.Helper()
	var targets []UpdateTarget
	if _, err := Match(paths, inv, Options{Now: fetched, Updates: &targets}); err != nil {
		t.Fatal(err)
	}
	SetUpdates(inv, targets)
	return targets
}

// FleetRune 0.2.0 told a site with WordPress 6.4.2 to update to 6.7.1, which
// the dataset lists as vulnerable: that record does not match 6.4.2.
func TestTargetIsCheckedAgainstAllRecords(t *testing.T) {
	a := fixedRec("A", model.ComponentCore, "wordpress", "6.7.1", span("", "6.7.1"))
	b := fixedRec("B", model.ComponentCore, "wordpress", "6.7.2", span("6.5", "6.7.2"))
	for _, recs := range [][]model.AdvisoryRecord{{a, b}, {b, a}} {
		inv := inventory(model.Str("6.4.2"), []model.Plugin{}, []model.Theme{})
		updatesFor(t, inv, writeDataset(t, recs))
		if got := ids(inv.Findings); len(got) != 1 || got[0] != "A" {
			t.Fatalf("findings %v", got)
		}
		if to := inv.Findings[0].UpdateTo; to != nil {
			t.Errorf("update_to %s, which B covers", *to)
		}
	}
}

// ---------------------------------------------------------------- property test

// A second, simple implementation: versions are up to four numbers, read as one
// number, and every question is answered by looking at every record.

// verNum is the release: 3, 3.0 and 3.0.0 are the same.
func verNum(v string) int {
	n := strings.Split(strings.TrimPrefix(v, "v")+".0.0.0.0", ".")[:4]
	out := 0
	for _, x := range n {
		i, err := strconv.Atoi(x)
		if err != nil || i > 99 {
			panic("not a version of this test: " + v)
		}
		out = out*100 + i
	}
	return out
}

// phpNum is the version as version_compare() has it: of two spellings of one
// release the longer one is later.
func phpNum(v string) int { return verNum(v)*10 + strings.Count(v, ".") }

// bothNums are the ways to read a version of typ.
func bothNums(typ string) []func(string) int {
	if typ == model.ComponentPlugin {
		return []func(string) int{phpNum, verNum}
	}
	return []func(string) int{verNum}
}

func simplyCovers(r model.AdvisoryRecord, v string) bool {
	for _, num := range bothNums(r.Type) {
		for _, a := range r.Affected {
			low := a.From == "" || num(v) > num(a.From) || a.FromInclusive && num(v) == num(a.From)
			high := a.To == "" || num(v) < num(a.To) || a.ToInclusive && num(v) == num(a.To)
			if low && high {
				return true
			}
		}
	}
	return slices.ContainsFunc(r.AffectedVersions, func(a string) bool { return verNum(a) == verNum(v) })
}

// simplyLater reports whether v is later than installed in one way to read them.
func simplyLater(typ, v, installed string) bool {
	return slices.ContainsFunc(bothNums(typ), func(num func(string) int) bool { return num(v) > num(installed) })
}

// spelled writes a version of two numbers in one of the ways in which people do.
func spelled(r *rand.Rand, v string) string {
	switch r.Intn(10) {
	case 0:
		return "v" + v
	case 1, 2, 3, 4:
		return v
	}
	if whole, ok := strings.CutSuffix(v, ".0"); ok && r.Intn(3) == 0 {
		return whole
	}
	return v + strings.Repeat(".0", 1+r.Intn(2))
}

// randomRecord is a record about typ/slug with versions from 1.0 to 5.3.
func randomRecord(r *rand.Rand, id, typ, slug string) model.AdvisoryRecord {
	version := func() string { return spelled(r, fmt.Sprintf("%d.%d", 1+r.Intn(5), r.Intn(4))) }
	out := rec(id, typ, slug)
	out.Affected = []model.AffectedRange{}
	for n := 1 + r.Intn(3); n > 0; n-- {
		a := model.AffectedRange{}
		if r.Intn(4) > 0 {
			a.From, a.FromInclusive = version(), r.Intn(2) == 0
		}
		if r.Intn(8) > 0 {
			a.To, a.ToInclusive = version(), r.Intn(2) == 0
		}
		out.Affected = append(out.Affected, a)
		if a.To != "" && r.Intn(5) > 0 {
			out.FixedVersions = append(out.FixedVersions, a.To)
		}
	}
	if r.Intn(3) == 0 {
		out.FixedVersions = append(out.FixedVersions, version())
	}
	if r.Intn(6) == 0 {
		out.Severity = model.SeverityUnknown
	}
	if r.Intn(3) == 0 {
		out.CVE = model.Str(fmt.Sprintf("CVE-2026-000%d", r.Intn(4)))
	}
	if typ == model.ComponentComposer {
		out.AffectedVersions = []string{}
		if r.Intn(3) == 0 {
			out.AffectedVersions = append(out.AffectedVersions, version())
		}
		for i, v := range out.FixedVersions { // see simpleTarget
			out.FixedVersions[i] = strings.Join(strings.Split(strings.TrimPrefix(v, "v")+".0", ".")[:2], ".")
		}
		out.Malicious = r.Intn(12) == 0
		out.Incomplete = r.Intn(12) == 0
	}
	return out
}

// simplyStays is the one exception: the record names no fix at all, covers the
// installed version too, and is a finding without a fix on this site. An update
// neither causes nor clears it.
func simplyStays(r model.AdvisoryRecord, installed string, inv *model.Inventory) bool {
	if len(r.FixedVersions) > 0 || r.Malicious || !simplyCovers(r, installed) {
		return false
	}
	for _, f := range inv.Findings {
		if f.AdvisoryID == r.ID && f.FixedVersion == nil {
			return true
		}
	}
	return false
}

// simpleTarget is the answer that say gives for the target, found by trying every
// listed fix. The records are those about the component that count.
func simpleTarget(f *model.Finding, inv *model.Inventory, records []model.AdvisoryRecord) string {
	// Of two spellings of one release the longer one counts as later. Composer
	// keeps the first, and its fixes are all written in one way.
	high, floor := "0", "0"
	for _, g := range inv.Findings {
		if g.ComponentType != f.ComponentType || g.Slug != f.Slug || !Updatable(&g) {
			continue
		}
		if phpNum(*g.FixedVersion) > phpNum(high) {
			high = *g.FixedVersion
		}
		for _, o := range g.AlsoReported {
			if o.FixedVersion != nil && phpNum(*o.FixedVersion) > phpNum(floor) {
				floor = *o.FixedVersion
			}
		}
	}
	if phpNum(high) > phpNum(floor) {
		floor = high
	}
	tries := []string{floor}
	for _, r := range records {
		for _, v := range r.FixedVersions {
			if simplyLater(f.ComponentType, v, floor) && (r.Severity != model.SeverityUnknown || r.Malicious) {
				tries = append(tries, v)
			}
		}
	}
	slices.SortFunc(tries, func(a, b string) int { return phpNum(a) - phpNum(b) })
	second := ""
	records = slices.DeleteFunc(slices.Clone(records), func(r model.AdvisoryRecord) bool { return simplyStays(r, f.InstalledVersion, inv) })
	for _, v := range tries {
		clean, only, unsure := true, true, false
		for _, r := range records {
			switch {
			case simplyCovers(r, v):
				clean = false
				fix := slices.ContainsFunc(r.FixedVersions, func(x string) bool { return simplyLater(r.Type, x, f.InstalledVersion) })
				only = only && !fix && !r.Malicious && simplyCovers(r, f.InstalledVersion)
			case r.Incomplete:
				clean, unsure = false, true
			}
		}
		not := ""
		if v != high {
			not = " not " + high
		}
		switch {
		case clean:
			return v + not
		case only && second == "" && unsure:
			second = v + " uncertain" + not
		case only && second == "":
			second = v + " unfixed" + not
		}
	}
	if second == "" {
		return high + " none"
	}
	return second
}

var trailingZeros = regexp.MustCompile(`(\.0)+\b`)

func said(typ string, t UpdateTarget) string {
	s := strings.ReplaceAll(say(t), "v", "")
	if typ == model.ComponentCore {
		return trailingZeros.ReplaceAllString(s, "")
	}
	return s
}

// TestTargetProperty: whatever the data says, a version that is named as the one to
// update to is not affected by any record that counts about that component, except
// a finding without a fix that the site has already. The target is the one that the simple implementation finds, and the order of the
// records does not matter. The search for it changes no finding.
func TestTargetProperty(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	named, states := 0, [5]int{} // each TargetState, and those with a version that another stands in for
	advised := 0                 // findings of inventories of schema 1.2
	for round := 0; round < 4000 && !t.Failed(); round++ {
		shop, core := fmt.Sprintf("%d.%d", 1+r.Intn(3), r.Intn(4)), spelled(r, []string{"1.1", "2.0"}[r.Intn(2)])
		http, shopPkg := spelled(r, "1.2"), spelled(r, shop)
		shop = spelled(r, shop)
		inv := func() *model.Inventory {
			i := inventory(&core, []model.Plugin{plugin("shop", "shop/shop.php", &shop)}, []model.Theme{})
			i.Composer = []model.ComposerPackage{pkg("acme/http", http), pkg("acme/shop", shopPkg)}
			return i
		}
		var wp, comp []model.AdvisoryRecord
		for i := 1 + r.Intn(7); i > 0; i-- {
			typ, slug := model.ComponentCore, "wordpress"
			if r.Intn(2) == 0 {
				typ, slug = model.ComponentPlugin, "shop"
			}
			wp = append(wp, randomRecord(r, fmt.Sprint("W", i), typ, slug))
		}
		for i := 1 + r.Intn(7); i > 0; i-- {
			comp = append(comp, randomRecord(r, fmt.Sprint("C", i), model.ComponentComposer, []string{"acme/http", "acme/shop"}[r.Intn(2)]))
		}
		paths := []string{writeDataset(t, wp)}
		if round%2 == 0 {
			paths = append(paths, writeComposer(t, comp...))
		} else {
			comp = nil
		}
		// The plugin and the package acme/shop are the same software.
		about := map[string][]model.AdvisoryRecord{}
		for _, x := range append(slices.Clone(wp), comp...) {
			if x.Severity != model.SeverityUnknown || x.Malicious {
				k := strings.TrimPrefix(x.Slug, "acme/")
				about[k] = append(about[k], x)
			}
		}

		plain, first := inv(), inv()
		check, err := Match(paths, plain, Options{Now: fetched})
		if err != nil {
			t.Fatal(err)
		}
		targets := updatesFor(t, first, paths...)
		if len(plain.Findings) != len(first.Findings) || check.Status == model.CheckFailed {
			t.Fatalf("round %d: %d findings without targets, %d with", round, len(plain.Findings), len(first.Findings))
		}
		for _, x := range append(slices.Clone(wp), comp...) {
			installed := map[string]string{"wordpress": core, "shop": shop, "acme/http": http, "acme/shop": shopPkg}[x.Slug]
			there := slices.ContainsFunc(first.Findings, func(f model.Finding) bool {
				return f.AdvisoryID == x.ID || slices.ContainsFunc(f.AlsoReported, func(o model.OtherReport) bool { return o.AdvisoryID == x.ID })
			})
			if want := simplyCovers(x, installed); there != want {
				t.Errorf("round %d: %s %s: finding %v, want %v from %+v", round, x.Slug, installed, there, want, x)
			}
		}
		for i := range first.Findings {
			f, g := first.Findings[i], plain.Findings[i]
			// The advice is the target, in an inventory of schema 1.1 or 1.2 where
			// update_to does not say it.
			if a, want := f.UpdateAdvice, adviceOf(TargetOf(targets)(&f)); first.Advised() && Updatable(&f) && !reflect.DeepEqual(a, want) || !first.Advised() && a != nil {
				t.Errorf("round %d: %s %s: advice %+v, want %+v", round, f.Slug, f.InstalledVersion, a, want)
			}
			if first.Advised() {
				advised++
			}
			f.UpdateTo, f.UpdateAdvice = nil, nil
			if !reflect.DeepEqual(f, g) {
				t.Errorf("round %d: %+v without targets, %+v with", round, g, f)
			}
			if !Updatable(&f) {
				continue
			}
			records := slices.Clone(about[strings.TrimPrefix(f.Slug, "acme/")])
			for _, x := range wp { // a notice that the report about the package rates
				for _, g := range first.Findings {
					if x.Severity == model.SeverityUnknown && g.Severity != model.SeverityUnknown && g.AdvisoryID == x.ID && g.Slug == f.Slug && g.ComponentType == f.ComponentType && len(g.AlsoReported) > 0 {
						records = append(records, x)
					}
				}
			}
			target, want := TargetOf(targets)(&f), simpleTarget(&f, first, records)
			if f.ComponentType == model.ComponentCore { // how a core version is written says nothing
				want = trailingZeros.ReplaceAllString(want, "")
			}
			want = strings.ReplaceAll(want, "v", "") // nor does a "v"
			if target == nil || said(f.ComponentType, *target) != want {
				t.Errorf("round %d: %s %s: target %+v, want %s from %+v", round, f.Slug, f.InstalledVersion, target, want, records)
			}
			if target != nil {
				states[target.State]++
				if target.Instead != "" {
					states[len(states)-1]++
				}
			}
		}
		for _, f := range first.Findings {
			if f.UpdateTo == nil {
				continue
			}
			named++
			for _, x := range about[strings.TrimPrefix(f.Slug, "acme/")] {
				if simplyCovers(x, *f.UpdateTo) && !simplyStays(x, f.InstalledVersion, first) {
					t.Errorf("round %d: %s %s: update_to %s is affected by %+v", round, f.Slug, f.InstalledVersion, *f.UpdateTo, x)
				}
			}
		}

		r.Shuffle(len(wp), func(i, j int) { wp[i], wp[j] = wp[j], wp[i] })
		r.Shuffle(len(comp), func(i, j int) { comp[i], comp[j] = comp[j], comp[i] })
		paths[0] = writeDataset(t, wp)
		if len(paths) > 1 {
			paths[1] = writeComposer(t, comp...)
		}
		second := inv()
		if again := updatesFor(t, second, paths...); say(again...) != say(targets...) {
			t.Errorf("round %d: the order of the records changes the targets: %+v, %+v", round, targets, again)
		}
		for i := range first.Findings {
			if a, b := deref(first.Findings[i].UpdateTo), deref(second.Findings[i].UpdateTo); a != b {
				t.Errorf("round %d: the order of the records changes update_to: %s, %s", round, a, b)
			}
		}
	}
	if named < 300 || slices.Min(states[:]) < 50 || advised < 300 {
		t.Errorf("update_to %d times, states %v, %d findings with advice: this tests too little", named, states, advised)
	}
}
