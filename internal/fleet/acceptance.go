package fleet

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report"
)

// AsOf returns sites as they stand on the day of now: a finding that was
// accepted when its site was scanned counts again once the last day of the
// acceptance has passed. It never turns a finding into an accepted one, so
// the scan has to be repeated after an acceptance is renewed. Sites are not
// changed; Diff compares scans and must get them as they were loaded.
func AsOf(sites []Site, now time.Time) []Site {
	out := slices.Clone(sites)
	for i := range out {
		out[i].Inv = report.AsOf(out[i].Inv, now)
	}
	return out
}

func addCounts(to *report.SeverityCounts, c report.SeverityCounts) {
	to.Critical += c.Critical
	to.High += c.High
	to.Medium += c.Medium
	to.Low += c.Low
	to.Unknown += c.Unknown
}

// expiredSites says which sites have findings that count again.
func expiredSites(s FleetSummary) string {
	var names []string
	for _, r := range s.Sites {
		if r.ExpiredAcceptances > 0 {
			names = append(names, r.Name)
		}
	}
	if len(names) == 0 {
		return ""
	}
	return report.CountAgain(s.Totals.ExpiredAcceptances) + ": " + someNames(names) + "."
}

// expiring lists the acceptances that count on the day of now and end within
// policy.ExpiresSoonDays. The same one on several sites is one entry.
func expiring(sites []Site, now time.Time) []ExpiringAcceptance {
	day, limit := now.UTC().Format(time.DateOnly), now.UTC().AddDate(0, 0, policy.ExpiresSoonDays).Format(time.DateOnly)
	out := []ExpiringAcceptance{}
	index := map[string]int{}
	for _, s := range sites {
		for _, f := range s.Inv.Findings {
			if f.Accepted == nil || f.Accepted.Expires < day || f.Accepted.Expires > limit {
				continue
			}
			k := strings.Join([]string{f.ComponentType, f.Slug, f.AdvisoryID, f.Accepted.Expires}, "\x00")
			i, seen := index[k]
			if !seen {
				i = len(out)
				index[k] = i
				out = append(out, ExpiringAcceptance{ComponentType: f.ComponentType, Slug: f.Slug, AdvisoryID: f.AdvisoryID, CVE: f.CVE, Expires: f.Accepted.Expires, Sites: []string{}})
			}
			if !slices.Contains(out[i].Sites, s.Name) {
				out[i].Sites = append(out[i].Sites, s.Name)
			}
		}
	}
	for i := range out {
		slices.Sort(out[i].Sites)
	}
	slices.SortFunc(out, func(a, b ExpiringAcceptance) int {
		return cmp.Or(strings.Compare(a.Expires, b.Expires), strings.Compare(a.ComponentType, b.ComponentType),
			strings.Compare(a.Slug, b.Slug), strings.Compare(a.AdvisoryID, b.AdvisoryID))
	})
	return out
}

// expiringText names the acceptances that end soon; "" when none does.
func expiringText(s FleetSummary) string {
	if len(s.Expiring) == 0 {
		return ""
	}
	names := make([]string, len(s.Expiring))
	for i, a := range s.Expiring {
		id := a.AdvisoryID
		if a.CVE != nil {
			id = *a.CVE
		}
		on := a.Slug
		if a.ComponentType == model.ComponentCore {
			on = "WordPress core"
		}
		names[i] = fmt.Sprintf("%s %s on %s (%s)", on, id, a.Expires, plural(len(a.Sites), "site", "sites"))
	}
	what := "1 acceptance expires"
	if len(names) > 1 {
		what = report.FormatInt(len(names)) + " acceptances expire"
	}
	return fmt.Sprintf("%s within %d days: %s.", what, policy.ExpiresSoonDays, someNames(names))
}

const (
	noLongerInData        = "no longer in the advisory data"
	findingNoLongerInData = "finding_no_longer_in_data"
)

// diffHeadline is "1 resolved, 2 new", and what happened to acceptances when
// something did.
func diffHeadline(d DiffResult) string {
	s := fmt.Sprintf("%s resolved, %s new", report.FormatInt(len(d.Resolved)), report.FormatInt(len(d.New)))
	if d.SameCollection || len(d.NoLongerInData) > 0 {
		s = fmt.Sprintf("%s %s, %s new", report.FormatInt(len(d.NoLongerInData)), noLongerInData, report.FormatInt(len(d.New)))
		if len(d.Resolved) > 0 {
			s = report.FormatInt(len(d.Resolved)) + " resolved, " + s
		}
	}
	_, newAccepted := report.SplitAccepted(d.New)
	var of []string
	if n := len(report.WithExploited(d.New)); n > 0 {
		of = append(of, report.FormatInt(n)+" of them known to be exploited")
	}
	if n := len(newAccepted); n > 0 {
		of = append(of, report.FormatInt(n)+" of them accepted")
	}
	if len(of) > 0 {
		s += " (" + strings.Join(of, ", ") + ")"
	}
	if n := len(d.Unconfirmed); n > 0 {
		s += ", " + report.FormatInt(n) + " could not be checked now"
	}
	if n := len(d.Exploited) + len(d.Suspended); n > 0 {
		s += ", " + report.FormatInt(n) + " now known to be exploited"
	}
	if n := len(d.Accepted); n > 0 {
		s += ", " + report.FormatInt(n) + " now accepted"
	}
	if e, w, u := len(d.Expired), len(d.Withdrawn), len(d.Suspended); e+w+u > 0 {
		s += fmt.Sprintf(", %s no longer accepted (%s expired, %s withdrawn", report.FormatInt(e+w+u), report.FormatInt(e), report.FormatInt(w))
		if u > 0 {
			s += ", " + report.FormatInt(u) + " suspended"
		}
		s += ")"
	}
	return s + "."
}

// findingChange is one row of the vulnerability part of a diff.
type findingChange struct {
	what, kind string // for people, and for the CSV
	f          model.Finding
	before     bool // the finding is from the "before" scan
}

func findingChanges(d DiffResult) []findingChange {
	var out []findingChange
	add := func(what, kind string, before bool, fs []model.Finding) {
		for _, f := range fs {
			w := what
			if what == "new" && f.Accepted != nil {
				w = "new, accepted"
			}
			out = append(out, findingChange{w, kind, f, before})
		}
	}
	add("resolved", "finding_resolved", true, d.Resolved)
	add(noLongerInData, findingNoLongerInData, true, d.NoLongerInData)
	add("not checked now", "finding_unconfirmed", true, d.Unconfirmed)
	add("new", "finding_new", false, d.New)
	add("now exploited", "finding_now_exploited", false, d.Exploited)
	add("suspended", "acceptance_suspended", false, d.Suspended)
	add("accepted", "finding_accepted", false, d.Accepted)
	add("expired", "acceptance_expired", false, d.Expired)
	add("withdrawn", "acceptance_withdrawn", false, d.Withdrawn)
	return out
}

// acceptanceText is the state of an acceptance in a table cell: "until
// 2027-01-31", "expired 2026-12-14", "suspended" or "".
func acceptanceText(f model.Finding) string {
	switch {
	case f.Accepted != nil:
		return "until " + f.Accepted.Expires
	case f.ExpiredAcceptance != nil:
		return "expired " + f.ExpiredAcceptance.Expires
	case f.SuspendedAcceptance != nil:
		return "suspended"
	}
	return ""
}

// acceptanceCells are the CSV cells acceptance ("", accepted, expired or
// suspended),
// acceptance_expires and acceptance_reason.
func acceptanceCells(f model.Finding) (state, expires, reason string) {
	switch {
	case f.Accepted != nil:
		return "accepted", f.Accepted.Expires, report.ReasonOf(f.Accepted)
	case f.ExpiredAcceptance != nil:
		return "expired", f.ExpiredAcceptance.Expires, report.ReasonOf(f.ExpiredAcceptance)
	case f.SuspendedAcceptance != nil:
		return "suspended", f.SuspendedAcceptance.Expires, report.ReasonOf(f.SuspendedAcceptance)
	}
	return "", "", ""
}
