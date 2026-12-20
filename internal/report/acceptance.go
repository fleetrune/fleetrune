package report

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/fleetrune/fleetrune/internal/model"
)

// Wording about the accepted file (scan --accepted).
const (
	textAllAccepted = "The accepted findings are listed below; their code is still installed. This is not proof the site is secure."
	textAccepted    = "Reviewed and accepted in the file given with --accepted. These findings are not counted above and never trigger --fail-on, but the affected code is still installed."
	mdAccepted      = "These findings were reviewed and accepted for the reasons given. They are not counted above, but the affected code is still installed."
)

// AsOf returns inv as it stands on the day of now: a finding that was accepted
// when the site was scanned counts again once the last day of the acceptance
// has passed. inv itself is not changed. The result no longer passes Validate,
// which judges acceptances by the day of the scan.
func AsOf(inv *model.Inventory, now time.Time) *model.Inventory {
	day := now.UTC().Format(time.DateOnly)
	lapsed := func(f model.Finding) bool {
		a := cmp.Or(f.Accepted, f.SuspendedAcceptance)
		return a != nil && a.Expires < day
	}
	if !slices.ContainsFunc(inv.Findings, lapsed) {
		return inv
	}
	out := *inv
	out.Findings = slices.Clone(inv.Findings)
	for i, f := range out.Findings {
		if lapsed(f) {
			out.Findings[i].ExpiredAcceptance = cmp.Or(f.Accepted, f.SuspendedAcceptance)
			out.Findings[i].Accepted, out.Findings[i].SuspendedAcceptance = nil, nil
		}
	}
	return &out
}

// SplitAccepted separates the findings that count from the accepted ones. A
// finding whose acceptance has expired counts.
func SplitAccepted(fs []model.Finding) (open, accepted []model.Finding) {
	for _, f := range fs {
		if f.Accepted != nil {
			accepted = append(accepted, f)
		} else {
			open = append(open, f)
		}
	}
	return open, accepted
}

// WithExpired returns the findings that count again because the acceptance
// has expired.
func WithExpired(fs []model.Finding) []model.Finding {
	var out []model.Finding
	for _, f := range fs {
		if f.ExpiredAcceptance != nil {
			out = append(out, f)
		}
	}
	return out
}

// acceptedPhrase renders "2 accepted (1 critical, 1 informational)".
func acceptedPhrase(accepted []model.Finding) string {
	return FormatInt(len(accepted)) + " accepted (" + CountFindings(accepted).FullBreakdown() + ")"
}

// CountAgain says that n findings are no longer accepted. One entry of the
// file can cover several, so every view counts findings, not entries.
func CountAgain(n int) string {
	if n == 1 {
		return "1 finding counts again, as its acceptance has expired"
	}
	return FormatInt(n) + " findings count again, as their acceptance has expired"
}

func expiredText(n int) string {
	if n == 1 {
		return CountAgain(n) + ". Fix it, or review it again and set a new date"
	}
	return CountAgain(n) + ". Fix them, or review them again and set new dates"
}

// AdvisoryIDNote returns the advisory ID when neither the label nor the link
// of f shows it, else "". The accepted file needs the ID, so
// every report has to show it somewhere.
func AdvisoryIDNote(f model.Finding) string {
	if f.CVE == nil || strings.Contains(f.Reference, f.AdvisoryID) {
		return ""
	}
	return f.AdvisoryID
}

// noneOpenText follows a headline without open vulnerabilities.
func noneOpenText(inv *model.Inventory, accepted []model.Finding) string {
	rated, _ := SplitInformational(accepted)
	if !inv.WordPress.Component {
		return pick(len(rated) > 0, textAllAccepted, textNoFindings)
	}
	s := pick(len(rated) > 0, "The accepted findings are listed below.", "No known vulnerabilities matched.")
	return s + " This is not proof the " + Subject(inv) + " is secure."
}
