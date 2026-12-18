package fleet

import (
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
	tf "github.com/fleetrune/fleetrune/internal/report/textfmt"
)

// CoreChange counts paths, including those outside the two samples.
type CoreChange struct {
	Site   string   `json:"site"`
	Change string   `json:"change"`
	Count  int      `json:"count"`
	Paths  []string `json:"paths"`
}

func coreChanges(site string, before, after *model.CoreChecksums) []CoreChange {
	if after == nil || before.Changes()+after.Changes() == 0 {
		return nil
	}
	old, names := map[string]string{}, map[string]string{}
	for _, x := range []*model.CoreChecksums{before, after} {
		if x == nil {
			continue
		}
		for _, p := range slices.Concat(x.DifferentPaths, x.MissingPaths) {
			names[model.CorePathID(p)] = p
		}
	}
	if before != nil {
		for _, r := range before.PathResults {
			kind, id, _ := strings.Cut(r, ":")
			old[id] = kind
		}
	}
	changes := map[string]*CoreChange{}
	for _, r := range after.PathResults {
		kind, id, _ := strings.Cut(r, ":")
		if kind == old[id] {
			continue
		}
		if kind == "match" {
			// Disappearance from a sample or a shorter list proves nothing.
			if old[id] == "" {
				continue
			}
			kind = "resolved"
		}
		if changes[kind] == nil {
			changes[kind] = &CoreChange{Site: site, Change: kind, Paths: []string{}}
		}
		c := changes[kind]
		c.Count++
		if p := names[id]; p != "" {
			c.Paths = append(c.Paths, p)
		}
	}
	var out []CoreChange
	for _, kind := range []string{"different", "missing", "resolved"} {
		if c := changes[kind]; c != nil {
			slices.SortFunc(c.Paths, tf.NaturalCompare)
			out = append(out, *c)
		}
	}
	return out
}

// CoreFiles is the first run, when all differences count.
func CoreFiles(sites []Site) []CoreChange {
	var all []CoreChange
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
		if s.after != nil && s.after.CoreChecksums != nil && s.after.Status == model.StatusPartial {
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
		s += " (" + report.FormatInt(n) + " outside the samples)"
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
