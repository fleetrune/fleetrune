package report

import (
	"errors"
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
		{"empty reason", "findings[0].accepted.reason", false, acc("", "2027-01-31")},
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
