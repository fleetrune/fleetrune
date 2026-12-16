package upload

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"slices"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report"
)

// Removal says what to leave out of a report.
//
// Only what the format can express honestly is here. A report can say that
// it has no label, that Composer packages were not looked at and that the
// reason of an accepted finding is not there. It cannot
// say that plugins or themes were left out: without them, and without their
// findings, the site would look smaller and safer than it is. Renaming them
// is no better, because no advisory would match the new name.
type Removal struct {
	Label    bool
	Composer bool // the list of Composer packages
	Reasons  bool // what you wrote about accepted findings
}

// ReasonRemoved takes the place of a removed reason. The format needs one for
// an accepted finding, and a finding without its acceptance would look open.
const ReasonRemoved = "The reason was left out of this upload."

// knownSchemas are the inventory formats this program sends. Written out here
// and not taken from the model on purpose: a newer format can hold data that
// the preview does not describe, so it is refused until the preview does.
// 1.1 adds the reasons of accepted findings.
var knownSchemas = []string{"1.0", "1.1"}

// Errors of Redact, besides those of report.Decode.
var (
	ErrSchema = errors.New("the report has a newer format than this version of fleetrune-upload can describe")
	errRedact = errors.New("the details could not be removed; this is a bug, please report it")
)

// Redact validates a report and returns the bytes to send and what is in
// them. Only the removed values change; every other byte is as in the file.
// The same input always gives the same output, which is how the service
// recognises a report it already has.
func Redact(data []byte, r Removal) ([]byte, *model.Inventory, error) {
	inv, err := report.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, nil, err
	}
	if !slices.Contains(knownSchemas, inv.SchemaVersion) {
		return nil, nil, ErrSchema
	}
	top, err := members(data)
	if err != nil {
		return nil, nil, errRedact
	}
	want := *inv
	var edits []edit
	if r.Label && inv.Label != nil {
		want.Label = nil
		edits = append(edits, edit{top["label"], "null"})
	}
	if r.Composer && inv.Composer != nil {
		want.Composer = nil
		edits = append(edits, edit{top["composer"], "null"})
		// The check then reads as in a scan without --include-composer. One
		// that had a problem keeps it: the report stays partial.
		for i, c := range inv.Checks {
			if c.ID != model.CheckComposer || c.Status != model.CheckOK {
				continue
			}
			want.Checks = append([]model.Check(nil), inv.Checks...)
			want.Checks[i].Status, want.Checks[i].Reason = model.CheckSkipped, model.Str(model.ReasonNotEnabled)
			places, err := elements(data, top["checks"])
			if err != nil || len(places) != len(inv.Checks) {
				return nil, nil, errRedact
			}
			check, err := membersAt(data, places[i])
			if err != nil {
				return nil, nil, errRedact
			}
			edits = append(edits, edit{check["status"], `"` + model.CheckSkipped + `"`}, edit{check["reason"], `"` + model.ReasonNotEnabled + `"`})
		}
	}
	if r.Reasons && HasReasons(inv) {
		want.Findings = slices.Clone(inv.Findings)
		places, err := elements(data, top["findings"])
		if err != nil || len(places) != len(inv.Findings) {
			return nil, nil, errRedact
		}
		for i := range want.Findings {
			f := &want.Findings[i]
			for _, a := range []struct {
				name string
				at   **model.Acceptance
			}{{"accepted", &f.Accepted}, {"expired_acceptance", &f.ExpiredAcceptance}} {
				if *a.at == nil {
					continue
				}
				*a.at = &model.Acceptance{Reason: ReasonRemoved, Expires: (*a.at).Expires}
				finding, err := membersAt(data, places[i])
				if err != nil {
					return nil, nil, errRedact
				}
				acceptance, err := membersAt(data, finding[a.name])
				if err != nil {
					return nil, nil, errRedact
				}
				edits = append(edits, edit{acceptance["reason"], `"` + ReasonRemoved + `"`})
			}
		}
	}
	out := applyEdits(data, edits)
	if len(out) > policy.MaxOutputBytes {
		return nil, nil, report.ErrTooLarge
	}
	// Trust the result, not the steps: it must be a valid report that
	// differs from the original in exactly the removed values.
	got, err := report.Decode(bytes.NewReader(out))
	if err != nil || !reflect.DeepEqual(got, &want) {
		return nil, nil, errRedact
	}
	return out, got, nil
}

// HasReasons reports whether the report holds what somebody wrote about an
// accepted finding. An acceptance that has expired keeps its reason.
func HasReasons(inv *model.Inventory) bool {
	return slices.ContainsFunc(inv.Findings, func(f model.Finding) bool { return f.Accepted != nil || f.ExpiredAcceptance != nil })
}

// span is the position of one JSON value in the document.
type span struct{ start, end int }

type edit struct {
	at   span
	with string
}

// applyEdits is replaced by a test of the check after it.
var applyEdits = apply

// apply replaces the spans, which do not overlap, in any order.
func apply(data []byte, edits []edit) []byte {
	if len(edits) == 0 {
		return data
	}
	slices.SortFunc(edits, func(a, b edit) int { return a.at.start - b.at.start })
	var out bytes.Buffer
	pos := 0
	for _, e := range edits {
		out.Write(data[pos:e.at.start])
		out.WriteString(e.with)
		pos = e.at.end
	}
	out.Write(data[pos:])
	return out.Bytes()
}

// members returns where the values of a JSON object are, by key.
func members(data []byte) (map[string]span, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, errRedact
	}
	m := map[string]span{}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, err
		}
		k, ok := key.(string)
		if !ok {
			return nil, errRedact
		}
		if m[k], err = next(dec, data); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// membersAt is members for the object at s.
func membersAt(data []byte, s span) (map[string]span, error) {
	m, err := members(data[s.start:s.end])
	for k, v := range m {
		m[k] = span{v.start + s.start, v.end + s.start}
	}
	return m, err
}

// elements returns where the elements of the array at s are.
func elements(data []byte, s span) ([]span, error) {
	arr := data[s.start:s.end]
	dec := json.NewDecoder(bytes.NewReader(arr))
	if t, err := dec.Token(); err != nil || t != json.Delim('[') {
		return nil, errRedact
	}
	var out []span
	for dec.More() {
		at, err := next(dec, arr)
		if err != nil {
			return nil, err
		}
		out = append(out, span{at.start + s.start, at.end + s.start})
	}
	return out, nil
}

// next returns where the decoder's next value is.
func next(dec *json.Decoder, data []byte) (span, error) {
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		return span{}, err
	}
	end := int(dec.InputOffset())
	start := end - len(raw)
	if start < 0 || end > len(data) || !bytes.Equal(data[start:end], raw) {
		return span{}, errRedact
	}
	return span{start, end}, nil
}
