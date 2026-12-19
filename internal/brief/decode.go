package brief

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report"
)

// MaxAnswerBytes bounds an answer file.
const MaxAnswerBytes = 1 << 20

// ErrChanged: the content of a brief is not what its ID was made from.
var ErrChanged = errors.New("the brief was changed after FleetRune made it (brief_id does not match the content)")

// head checks the format and version first. Check for an explicit zero
// here too: once decoded into Totals it looks like an absent field.
func head(data []byte, format, version string, other error) error {
	var h struct {
		Format, Version any
		Totals          struct{ Notices *int }
	}
	if err := json.Unmarshal(data, &h); err != nil {
		var se *json.SyntaxError
		if errors.As(err, &se) {
			return fmt.Errorf("not valid JSON (line %d)", 1+bytes.Count(data[:min(int(se.Offset), len(data))], []byte("\n")))
		}
		return other
	}
	switch {
	case h.Format != format:
		return other
	case format == Format:
		if h.Totals.Notices != nil && h.Version == Version {
			return errors.New("notices require brief version 1.1")
		}
		if h.Totals.Notices != nil && *h.Totals.Notices <= 0 {
			return errors.New("notices must be positive")
		}
		if h.Version != Version && h.Version != Version11 {
			return fmt.Errorf("made for another version of FleetRune: version must be %q or %q", Version, Version11)
		}
	case h.Version != version:
		return fmt.Errorf("made for another version of FleetRune: version must be %q", version)
	}
	return nil
}

// Decode reads a brief strictly and checks that it is as Build made it: its ID
// matches the content, whatever the whitespace, and its numbers add up.
func Decode(data []byte) (*Brief, error) {
	if len(data) > policy.MaxOutputBytes {
		return nil, ErrTooLarge
	}
	if err := head(data, Format, Version, errNotABrief); err != nil {
		return nil, err
	}
	var b Brief
	if err := report.DecodeStrict(data, &b, "brief"); err != nil {
		return nil, err
	}
	if b.ID != b.makeID() {
		return nil, ErrChanged
	}
	// The ID is no signature. Whoever makes one up must still not crash or
	// mislead the code that relies on the lists.
	known := map[string]bool{}
	for _, s := range b.Sites {
		if known[s.ID] || !reSiteID.MatchString(s.ID) {
			return nil, errors.New("the list of sites is not valid")
		}
		known[s.ID] = true
	}
	findings := map[string]bool{}
	for _, f := range b.Findings {
		if findings[f.ID] || !reFindingID.MatchString(f.ID) || len(f.Installed) == 0 {
			return nil, errors.New("the list of findings is not valid")
		}
		findings[f.ID] = true
		for _, in := range f.Installed {
			if b.Version == Version && in.Spellings != nil {
				return nil, errors.New("spellings require brief version 1.1")
			}
			if len(in.Sites) == 0 || !in.validSpellings(f.ComponentType) {
				return nil, errors.New("the list of findings is not valid")
			}
			for _, s := range in.Sites {
				if !known[s] {
					return nil, errors.New("a finding names a site that is not in the list of sites")
				}
			}
		}
	}
	want := b.count()
	want.LeftOut = b.Totals.LeftOut
	if want != b.Totals {
		return nil, errors.New("the totals do not match the lists")
	}
	return &b, nil
}

// A spelling may neither introduce a different release nor move the
// finding to another site. Only the same narrow version grammar may pass.
func (in Installed) validSpellings(typ string) bool {
	if in.Spellings == nil {
		return true
	}
	if len(in.Spellings) < 2 || !in.spelling().same(in.Spellings[0]) {
		return false
	}
	sites := map[string]bool{}
	for _, id := range in.Sites {
		sites[id] = false
	}
	key := in.spelling().key(typ)
	for _, p := range in.Spellings {
		if len(p.Sites) == 0 || p.Version == "" || key != p.key(typ) {
			return false
		}
		for _, v := range []string{p.Version, p.FixedVersion, p.UpdateTo} {
			if v != "" && safeVersion(v) != v {
				return false
			}
		}
		for _, id := range p.Sites {
			if _, ok := sites[id]; !ok {
				return false
			}
			sites[id] = true
		}
	}
	for _, seen := range sites {
		if !seen {
			return false
		}
	}
	return true
}

// DecodeAnswer reads an answer strictly. What it says is for Check.
func DecodeAnswer(data []byte) (*Answer, error) {
	switch {
	case len(data) > MaxAnswerBytes:
		return nil, fmt.Errorf("larger than the %d MiB limit", MaxAnswerBytes>>20)
	case !utf8.Valid(data):
		return nil, errors.New("not UTF-8 text")
	}
	if err := head(data, AnswerFormat, AnswerVersion, errNotAnAnswer); err != nil {
		return nil, err
	}
	var a Answer
	if err := report.DecodeStrict(data, &a, "answer"); err != nil {
		return nil, err
	}
	return &a, a.validate()
}
