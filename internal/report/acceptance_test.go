package report

import (
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

type acceptanceCase struct {
	name, path string
	codeOnly   bool // a rule the published schema cannot express
	m          func(*model.Inventory)
}

// acceptanceCases are changes to withAcceptances, where finding 0 is
// accepted and finding 1 has an expired acceptance.
func acceptanceCases() []acceptanceCase {
	acc := func(reason, expires string) func(*model.Inventory) {
		return func(i *model.Inventory) { i.Findings[0].Accepted = &model.Acceptance{Reason: reason, Expires: expires} }
	}
	return []acceptanceCase{
		{"1.0 with an acceptance", "findings[0]", false, func(i *model.Inventory) { i.SchemaVersion, i.AcceptedFile = model.SchemaVersion, false }},
		{"1.1 without an accepted file", "findings[0]", true, func(i *model.Inventory) { i.AcceptedFile = false }},
		{"both", "findings[0]", true, func(i *model.Inventory) { i.Findings[0].ExpiredAcceptance = i.Findings[1].ExpiredAcceptance }},
		{"blank reason", "findings[0].accepted.reason", true, acc("   ", "2027-01-31")},
		{"reason of blank-looking letters", "findings[0].accepted.reason", true, acc("\u3164 \u2800", "2027-01-31")},
		{"over 12 months after the scan", "findings[0].accepted.expires", true, acc("ok", "2027-12-16")},
		{"escape in reason", "findings[0].accepted.reason", false, acc("a\x1b[31mb", "2027-01-31")},
		{"newline in reason", "findings[0].accepted.reason", false, acc("a\nb", "2027-01-31")},
		{"bidi in reason", "findings[0].accepted.reason", false, acc("a\u202eb", "2027-01-31")},
		{"long reason", "findings[0].accepted.reason", false, acc(strings.Repeat("ä", policy.MaxReasonLen+1), "2027-01-31")},
		{"date format", "findings[0].accepted.expires", false, acc("ok", "31.1.2027")},
		{"date with time", "findings[0].accepted.expires", false, acc("ok", "2027-01-31T00:00:00Z")},
		{"date not in the calendar", "findings[0].accepted.expires", true, acc("ok", "2027-02-30")},
		{"accepted but lapsed", "findings[0].accepted.expires", true, acc("ok", "2026-12-14")},
		{"expired but current", "findings[1].expired_acceptance.expires", true, func(i *model.Inventory) {
			i.Findings[1].ExpiredAcceptance.Expires = "2026-12-15"
		}},
	}
}

// TestReasonCanBeMissing: a reason that was left out is null, never a sentence
// that could be somebody's own, and the human formats say that there is none.
func TestReasonCanBeMissing(t *testing.T) {
	root := loadSchema(t)
	inv := exploitedSite()
	inv.Findings[0].KnownExploited = nil
	inv.Findings[0].ExpiredAcceptance = &model.Acceptance{Expires: "2026-12-14"}
	inv.Findings[2].SuspendedAcceptance.Reason = ""
	inv.Findings[5].Accepted.Reason = ""
	doc := render(t, inv, FormatJSON, Options{})
	if err := schemaValidate(t, root, doc); err != nil {
		t.Error(err)
	}
	got, err := Decode(strings.NewReader(string(doc)))
	if err != nil {
		t.Fatal(err)
	}
	for i, a := range []*model.Acceptance{got.Findings[0].ExpiredAcceptance, got.Findings[2].SuspendedAcceptance, got.Findings[5].Accepted} {
		if a == nil || a.Reason != "" {
			t.Errorf("%d: %+v", i, a)
		}
	}
	// "reason" stays required, and an empty one is not another way to say null.
	for name, with := range map[string]string{"empty": `"reason": "", "expires"`, "missing": `"expires"`, "number": `"reason": 0, "expires"`} {
		bad := regexp.MustCompile(`"reason": null,\s+"expires"`).ReplaceAllString(string(doc), with)
		if bad == string(doc) {
			t.Fatal("no null reason in the JSON")
		}
		if _, err := Decode(strings.NewReader(bad)); err == nil {
			t.Errorf("%s reason: accepted", name)
		}
		if schemaValidate(t, root, []byte(bad)) == nil {
			t.Errorf("%s reason: accepted by the schema", name)
		}
	}
	for _, f := range []Format{FormatText, FormatMarkdown} {
		if s := strings.Join(strings.Fields(string(render(t, inv, f, Options{AllFindings: true}))), " "); strings.Count(s, "(reason not in this report)") != map[Format]int{FormatText: 3, FormatMarkdown: 1}[f] {
			t.Errorf("%s:\n%s", f, s)
		}
	}
}

// TestAcceptExploited: the JSON says which acceptances cover a known exploited
// vulnerability, and it cannot contradict the state of the finding.
func TestAcceptExploited(t *testing.T) {
	if doc := string(render(t, exploitedSite(), FormatJSON, Options{})); strings.Count(doc, `"accept_exploited": true`) != 1 || strings.Count(doc, `"accept_exploited": false`) != 1 {
		t.Error(doc)
	}
}

func TestValidateAcceptance(t *testing.T) {
	for _, tc := range acceptanceCases() {
		inv := withAcceptances()
		tc.m(inv)
		err := Validate(inv)
		var ve *ValidationError
		if !errors.As(err, &ve) || ve.Path != tc.path {
			t.Errorf("%s: got %v, want an error at %s", tc.name, err, tc.path)
		}
	}
	// The expiry day itself still counts, and the reason may use its limit.
	inv := withAcceptances()
	inv.CollectedAt = "2026-12-15T23:59:59Z"
	inv.Findings[0].Accepted = &model.Acceptance{Reason: "ok", Expires: "2027-12-15"}
	if err := Validate(inv); err != nil {
		t.Error(err)
	}
	inv.Findings[0].Accepted = &model.Acceptance{Reason: strings.Repeat("ä", policy.MaxReasonLen), Expires: "2026-12-15"}
	if err := Validate(inv); err != nil {
		t.Error(err)
	}
}

// TestValidReason: a reason needs at least one character that can be seen.
func TestValidReason(t *testing.T) {
	for _, s := range []string{"x", "ok", " a ", "Päivitys ei onnistu", "修正なし", "설명", "-", "1", "\u3164a", "ไม่มี"} {
		if !ValidReason(s) {
			t.Errorf("%+q is refused", s)
		}
	}
	for _, s := range []string{"", " ", "\u00a0", "\u2003\u3000", "\u3164", "\u2800\u2800", "\u034f", "\u115f\u1160", "\uffa0", "\u17b4\u17b5", "\u180b", "\ufe0f",
		"\U000e0100", "\U0001d159", "\U00013441", " \u3164\u0301\u034f\u00a0"} {
		if ValidReason(s) {
			t.Errorf("%+q is accepted", s)
		}
	}
}
