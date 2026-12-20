package accepted

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/exploited"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
)

// Edit names one advisory on one component. An empty Label means every site.
type Edit struct {
	AdvisoryID, ComponentType, Slug string
	Label, Reason, Expires          string
	Remove, AcceptExploited         bool
	ExploitationChecked             bool // set by FromInventory or CheckData, never saved
}

// FromInventory fills in one component, even if several files in its
// folder have the finding. Never guess a site from the inventory file name.
func (e *Edit) FromInventory(inv *model.Inventory, all bool) error {
	if !all && inv.Label != nil {
		if e.Label != "" && e.Label != *inv.Label {
			return problem("--site differs from the label in the inventory")
		}
		e.Label = *inv.Label
	}
	var match key
	var spelling string
	var known bool
	e.ExploitationChecked = false
	consider := func(id, typ, slug string, f *model.Finding) error {
		k := keyOf(typ, slug, id)
		if id != e.AdvisoryID || e.ComponentType != "" && keyOf(e.ComponentType, e.Slug, id) != k {
			return nil
		}
		if match != (key{}) && match != k {
			return problem("the advisory affects several components in the inventory", "Give --type and --slug to choose one.")
		}
		match, spelling = k, slug
		known = known || f.KnownExploited != nil
		if inv.KnownExploited != nil && f.CVE != nil {
			e.ExploitationChecked = true
		}
		return nil
	}
	for _, f := range inv.Findings {
		if err := consider(f.AdvisoryID, f.ComponentType, f.Slug, &f); err != nil {
			return err
		}
		for _, r := range f.AlsoReported {
			if err := consider(r.AdvisoryID, r.ComponentType, r.Slug, &f); err != nil {
				return err
			}
		}
	}
	if match == (key{}) {
		const missing = "no finding in the inventory matches that advisory and component"
		if hint := e.cveHint(inv); hint != "" {
			return problem(missing, hint)
		}
		return problem(missing)
	}
	if err := e.checkExploited(known); err != nil {
		return err
	}
	e.ComponentType, e.Slug = match.typ, spelling
	return nil
}

func (e Edit) checkExploited(known bool) error {
	if known && !e.Remove && !e.AcceptExploited {
		return problem("this finding is known to be exploited", "Review the risk. To accept it anyway, add --accept-exploited.")
	}
	return nil
}

// CheckData checks a decision made without an inventory. Never infer
// exploitation from the component name or stop validating at the first hit.
func (e *Edit) CheckData(paths []string, list *exploited.File) error {
	e.ExploitationChecked = false
	var known bool
	lookup := func(cve string) {
		if list != nil && advisory.ValidCVE(cve) {
			e.ExploitationChecked = true
			known = known || list.Contains(cve)
		}
	}
	lookup(strings.ToUpper(e.AdvisoryID))
	slug := model.MatchSlug(e.ComponentType, e.Slug)
	record := func(r *model.AdvisoryRecord) error {
		if r.ID != e.AdvisoryID || r.Type != e.ComponentType || r.CVE == nil {
			return nil
		}
		// A decision for hello can also cover the single file hello.php.
		name := model.MatchSlug(r.Type, r.Slug)
		if name != slug && !(r.Type == model.ComponentPlugin && slug == "hello" && name == model.HelloDollySlug) {
			return nil
		}
		lookup(*r.CVE)
		for _, cve := range r.OtherCVEs {
			lookup(cve)
		}
		return nil
	}
	seen := map[string]bool{}
	header := func(h advisory.Header) error {
		if seen[h.Covers] {
			return problem("two --advisories datasets cover the same components")
		}
		seen[h.Covers] = true
		return nil
	}
	for _, path := range paths {
		resolved, err := advisory.ResolvePath(path)
		if err == nil {
			_, err = advisory.ReadFile(resolved, advisory.Limits{}, header, record)
		}
		if err != nil {
			return problem("--advisories: " + err.Error())
		}
	}
	return e.checkExploited(known)
}

// A CVE can name several records. Never choose one for the user.
func (e Edit) cveHint(inv *model.Inventory) string {
	cve := strings.ToUpper(e.AdvisoryID)
	if !advisory.ValidCVE(cve) {
		return ""
	}
	ids := map[string]bool{}
	add := func(id, typ, slug string) {
		if e.ComponentType == "" || keyOf(typ, slug, id) == keyOf(e.ComponentType, e.Slug, id) {
			ids[id] = true
		}
	}
	for _, f := range inv.Findings {
		if deref(f.CVE) == cve || slices.Contains(f.OtherCVEs, cve) {
			add(f.AdvisoryID, f.ComponentType, f.Slug)
			for _, r := range f.AlsoReported {
				add(r.AdvisoryID, r.ComponentType, r.Slug)
			}
		}
	}
	if len(ids) == 0 {
		return ""
	}
	var options []string
	for _, id := range slices.Sorted(maps.Keys(ids)) {
		if len(options) == maxListed {
			options = append(options, report.FormatInt(len(ids)-maxListed)+" more")
			break
		}
		if strings.Trim(id, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") != "" {
			id = "'" + strings.ReplaceAll(id, "'", "'\\''") + "'"
		}
		options = append(options, "--advisory="+id)
	}
	return "Use an advisory ID for this CVE: " + strings.Join(options, ", ")
}

// Apply validates both the original file and the exact bytes to be saved.
// Only a missing file (nil) may start a new list.
func (e Edit) Apply(data []byte, now time.Time) ([]byte, error) {
	doc := document{Format: Format, Version: Version, Accepted: []entry{}}
	if data != nil {
		f, err := Parse(data, now)
		if err != nil {
			return nil, err
		}
		doc.Accepted = f.entries
	}
	// The JSON encoder would replace invalid UTF-8 with a different label.
	if e.Label != "" && !report.ValidLabel(e.Label) {
		return nil, problem("--site needs a valid site label")
	}
	if e.Remove {
		if !e.remove(&doc) {
			return nil, problem("no entry matches that advisory, component and site")
		}
	} else {
		if report.ValidDate(e.Expires) && e.Expires < now.UTC().Format(time.DateOnly) {
			return nil, problem("--expires is before today in UTC")
		}
		x := entry{AdvisoryID: e.AdvisoryID, ComponentType: e.ComponentType, Slug: e.Slug, Reason: e.Reason, Expires: e.Expires, AcceptExploited: e.AcceptExploited}
		if e.Label != "" {
			x.Labels = []string{e.Label}
		}
		doc.Accepted = append(doc.Accepted, x)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return nil, problem("could not encode the accepted file")
	}
	if _, err := Parse(buf.Bytes(), now); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Removing the last label removes the entry. Leaving labels out would
// accept the finding on every site.
func (e Edit) remove(doc *document) bool {
	k := keyOf(e.ComponentType, e.Slug, e.AdvisoryID)
	for i := range doc.Accepted {
		x := &doc.Accepted[i]
		if keyOf(x.ComponentType, x.Slug, x.AdvisoryID) != k {
			continue
		}
		if e.Label != "" {
			j := slices.Index(x.Labels, e.Label)
			if j < 0 {
				continue
			}
			if len(x.Labels) > 1 {
				x.Labels = slices.Delete(x.Labels, j, j+1)
				return true
			}
		} else if len(x.Labels) > 0 {
			continue
		}
		doc.Accepted = slices.Delete(doc.Accepted, i, i+1)
		return true
	}
	return false
}

// List shows the scope of every decision, including expired ones.
func (f *File) List(now time.Time) string {
	if len(f.entries) == 0 {
		return "No entries.\n"
	}
	var b strings.Builder
	day := now.UTC().Format(time.DateOnly)
	for i, e := range f.entries {
		where := "all sites"
		if len(e.Labels) > 0 {
			where = fmt.Sprintf("labels %q", e.Labels)
		}
		when := "expires"
		if e.Expires < day {
			when = "expired"
		}
		if e.AcceptExploited {
			where += ", also if known to be exploited"
		}
		fmt.Fprintf(&b, "%s, %s, %s, %s %s\n  %s\n", f.name(i), report.Sanitize(e.AdvisoryID), where, when, e.Expires, report.Sanitize(e.Reason))
	}
	return b.String()
}
