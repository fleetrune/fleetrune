package fleet

import (
	"bytes"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/report"
)

// TestReasonLeftOut: a report whose reasons were left out still says in every
// format for people that the finding is accepted, and that the reason is not
// there.
func TestReasonLeftOut(t *testing.T) {
	sites := acceptedFleet(t)
	for _, s := range sites {
		for i := range s.Inv.Findings {
			if a := s.Inv.Findings[i].Accepted; a != nil {
				a.Reason = ""
			}
		}
	}
	v := Findings(AsOf(sites, testNow), "")
	for _, f := range []Format{FormatText, FormatMarkdown, FormatCSV} {
		var b bytes.Buffer
		if err := Render(&b, v, f, report.Options{AllFindings: true}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), "(reason not in this report)") {
			t.Errorf("%v:\n%s", f, b.String())
		}
	}
}
