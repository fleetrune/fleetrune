package fleet

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
)

// AsOf returns sites as they stand on the day of now: a finding that was
// accepted when its site was scanned counts again once the last day of the
// acceptance has passed. It never turns a finding into an accepted one, so
// the scan has to be repeated after an acceptance is renewed. Sites are not
// changed; Diff compares scans and must get them as they were loaded.
func AsOf(sites []Site, now time.Time) []Site {
	day := now.UTC().Format(time.DateOnly)
	lapsed := func(f model.Finding) bool {
		a := f.Accepted
		if a == nil {
			a = f.SuspendedAcceptance
		}
		return a != nil && a.Expires < day
	}
	out := slices.Clone(sites)
	for i := range out {
		if !slices.ContainsFunc(out[i].Inv.Findings, lapsed) {
			continue
		}
		inv := *out[i].Inv
		inv.Findings = slices.Clone(inv.Findings)
		for j, f := range inv.Findings {
			if lapsed(f) {
				inv.Findings[j].ExpiredAcceptance = cmp.Or(f.Accepted, f.SuspendedAcceptance)
				inv.Findings[j].Accepted, inv.Findings[j].SuspendedAcceptance = nil, nil
			}
		}
		out[i].Inv = &inv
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
	return expiredCount(s.Totals.ExpiredAcceptances) + ": " + strings.Join(names, ", ") + "."
}

func expiredCount(n int) string {
	if n == 1 {
		return "1 acceptance has expired, so its finding counts again"
	}
	return report.FormatInt(n) + " acceptances have expired, so their findings count again"
}

// diffHeadline is "1 resolved, 2 new", and what happened to acceptances when
// something did.
func diffHeadline(d DiffResult) string {
	s := fmt.Sprintf("%s resolved, %s new", report.FormatInt(len(d.Resolved)), report.FormatInt(len(d.New)))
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
	if n := len(d.Exploited) + len(d.Suspended); n > 0 {
		s += ", " + report.FormatInt(n) + " now known to be exploited"
	}
	if n := len(d.Accepted); n > 0 {
		s += ", " + report.FormatInt(n) + " now accepted"
	}
	if n := len(d.Expired); n > 0 {
		s += ", " + plural(n, "acceptance", "acceptances") + " expired"
	}
	if n := len(d.Suspended); n > 0 {
		s += ", " + plural(n, "acceptance", "acceptances") + " suspended"
	}
	if n := len(d.Withdrawn); n > 0 {
		s += ", " + plural(n, "acceptance", "acceptances") + " withdrawn"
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
		return "accepted", f.Accepted.Expires, f.Accepted.Reason
	case f.ExpiredAcceptance != nil:
		return "expired", f.ExpiredAcceptance.Expires, f.ExpiredAcceptance.Reason
	case f.SuspendedAcceptance != nil:
		return "suspended", f.SuspendedAcceptance.Expires, f.SuspendedAcceptance.Reason
	}
	return "", "", ""
}
