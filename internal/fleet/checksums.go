package fleet

import (
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report"
	tf "github.com/fleetrune/fleetrune/internal/report/textfmt"
)

// CoreChange counts paths, with a short sample for the fleet view.
type CoreChange struct {
	Site   string   `json:"site"`
	Change string   `json:"change"`
	Count  int      `json:"count"`
	Paths  []string `json:"paths"`
}

func coreExceptions(x *model.CoreChecksums) map[string]string {
	out := map[string]string{}
	if x != nil {
		for _, path := range x.DifferentPaths {
			out[path] = "different"
		}
		for _, path := range x.MissingPaths {
			out[path] = "missing"
		}
		for _, path := range x.TooLargePaths {
			out[path] = "too_large"
		}
		for _, path := range x.NotReadPaths {
			out[path] = "not_read"
		}
	}
	return out
}

func coreChanges(site string, before, after *model.CoreChecksums) []CoreChange {
	if after == nil {
		return nil
	}
	old, now := coreExceptions(before), coreExceptions(after)
	changes := map[string][]string{}
	for p, kind := range now {
		if (kind == "different" || kind == "missing") && kind != old[p] {
			changes[kind] = append(changes[kind], p)
		}
	}
	// A shorter or different list, an unread file or a doubtful release
	// cannot establish that an old exception matches now.
	if before != nil && after.AllExamined && after.Reason == nil && before.PathSet == after.PathSet {
		for p, kind := range old {
			if (kind == "different" || kind == "missing") && now[p] == "" {
				changes["resolved"] = append(changes["resolved"], p)
			}
		}
	}
	out := []CoreChange{}
	for _, kind := range []string{"different", "missing", "resolved"} {
		if paths := changes[kind]; len(paths) > 0 {
			slices.SortFunc(paths, tf.NaturalCompare)
			out = append(out, CoreChange{Site: site, Change: kind, Count: len(paths), Paths: paths[:min(len(paths), policy.MaxChecksumPaths)]})
		}
	}
	return out
}

// incompleteCore reports a gap even when the site had no advisory data.
func incompleteCore(inv *model.Inventory) bool {
	return slices.ContainsFunc(inv.Checks, func(c model.Check) bool {
		return c.ID == model.CheckCoreChecksums && c.Status == model.CheckPartial
	})
}

// CoreFiles is the first run, when all differences count.
func CoreFiles(sites []Site) []CoreChange {
	all := []CoreChange{}
	for _, s := range sites {
		all = append(all, coreChanges(s.Name, nil, s.Inv.CoreChecksums)...)
	}
	return all
}

func (d FleetDiff) coreFiles() []CoreChange {
	var all []CoreChange
	for _, s := range d.Sites {
		all = append(all, s.CoreFiles...)
	}
	return all
}

// CoreCounts is independent of whether either scan had advisory data.
func (d FleetDiff) CoreCounts() (added int, incomplete bool) {
	for _, s := range d.Sites {
		for _, c := range s.CoreFiles {
			if c.Change != "resolved" {
				added += c.Count
			}
		}
		if s.State == StateNotScannedNow || slices.Contains(s.Problems, ProblemDuplicateLabel) || slices.Contains(s.Problems, ProblemOldScanNewer) {
			incomplete = true
		}
		if s.after != nil && incompleteCore(s.after) {
			before := s.before
			if before == nil {
				before = &model.Inventory{}
			}
			for _, g := range report.NewGaps(before, s.after) {
				if strings.HasPrefix(g.Key, model.CheckCoreChecksums+"\x00") {
					incomplete = true
				}
			}
		}
	}
	return
}

func (c CoreChange) text() string {
	s := report.FormatInt(c.Count) + " " + c.Change
	if len(c.Paths) > 0 {
		s += ": " + strings.Join(c.Paths, ", ")
	}
	if n := c.Count - len(c.Paths); n > 0 {
		s += " (" + report.FormatInt(n) + " more not shown)"
	}
	return s
}

func (o *textOut) coreFiles(cs []CoreChange) {
	if len(cs) > 0 {
		o.heading("CORE FILES")
	}
	for _, c := range cs {
		o.para(c.Site+": "+c.text(), "  ", "    ", plain)
	}
}

func mdCoreFiles(b *strings.Builder, cs []CoreChange) {
	if len(cs) == 0 {
		return
	}
	b.WriteString("### Core files\n\n")
	for _, c := range cs {
		b.WriteString("- " + md(c.Site+": "+c.text()) + "\n")
	}
	b.WriteString("\n")
}

func coreCSV(cs []CoreChange, width, offset int, row func(...string)) {
	for _, c := range cs {
		cells := make([]string, width)
		if offset == 1 {
			cells[0] = c.Site
		}
		copy(cells[offset:], []string{"core_" + c.Change, model.ComponentCore, "wordpress", strings.Join(c.Paths, " ")})
		cells[10+2*offset] = c.text()
		row(cells...)
	}
}
