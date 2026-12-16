package report

import (
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
)

// Wording about the accepted vulnerabilities file (scan --accepted).
const (
	textAllAccepted = "The accepted findings are listed below; their code is still installed. This is not proof the site is secure."
	textAccepted    = "Reviewed and accepted in the file given with --accepted. These findings are not counted above and never trigger --fail-on, but the affected code is still installed."
	mdAccepted      = "These findings were reviewed and accepted for the reasons given. They are not counted above, but the affected code is still installed."
)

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
// of f shows it, else "". The accepted vulnerabilities file needs the ID, so
// every report has to show it somewhere.
func AdvisoryIDNote(f model.Finding) string {
	if f.CVE == nil || strings.Contains(f.Reference, f.AdvisoryID) {
		return ""
	}
	return f.AdvisoryID
}

// noneOpenText follows a headline without open vulnerabilities.
func noneOpenText(accepted []model.Finding) string {
	if rated, _ := SplitInformational(accepted); len(rated) > 0 {
		return textAllAccepted
	}
	return textNoFindings
}
