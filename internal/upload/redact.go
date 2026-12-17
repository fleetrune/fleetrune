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
	Label bool
	// Composer is everything that names a Composer package: the list, the
	// findings about packages, what other findings say about them, and the
	// dataset they were compared with.
	Composer bool
	Reasons  bool // what you wrote about accepted findings
}

// ReasonRemoved takes the place of a removed reason. The format needs one for
// an accepted finding, and a finding without its acceptance would look open.
const ReasonRemoved = "The reason was left out of this upload."

// knownSchemas are the inventory formats this program sends. Written out here
// and not taken from the model on purpose: a newer format can hold data that
// the preview does not describe, so it is refused until the preview does.
// 1.1 adds the reasons of accepted findings, findings about Composer packages
// and the marks of known exploited vulnerabilities.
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
	want := *inv
	e := &editor{data: data}
	top := e.object(span{0, len(data)})
	if r.Label && inv.Label != nil {
		want.Label = nil
		e.set(top["label"], "null")
	}
	if r.Composer && inv.Composer != nil {
		e.removeComposer(&want, top)
	} else {
		r.Composer = false // nothing in the report names a package
	}
	if want.Findings != nil {
		e.editFindings(&want, top["findings"], r)
	}
	if e.failed {
		return nil, nil, errRedact
	}
	out := applyEdits(data, e.edits)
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

// removeComposer leaves out the list of packages, their dataset and what the
// checks say about them, so that the report reads as one of a scan without
// --include-composer. The findings are left to editFindings.
func (e *editor) removeComposer(want *model.Inventory, top map[string]span) {
	checks := composerRemoved(want)
	places := e.array(top["checks"], len(checks))
	if e.failed {
		return
	}
	for i, c := range checks {
		if old := want.Checks[i]; c.Status != old.Status || !reflect.DeepEqual(c.Reason, old.Reason) {
			check := e.object(places[i])
			e.set(check["status"], `"`+c.Status+`"`)
			reason := "null"
			if c.Reason != nil {
				reason = `"` + *c.Reason + `"`
			}
			e.set(check["reason"], reason)
		}
	}
	want.Checks = checks
	// A report is partial exactly when a check is; Validate holds it to that.
	status := model.StatusComplete
	if slices.ContainsFunc(checks, func(c model.Check) bool { return c.Status == model.CheckPartial || c.Status == model.CheckFailed }) {
		status = model.StatusPartial
	}
	if want.Status != status {
		want.Status = status
		e.set(top["status"], `"`+status+`"`)
	}
	want.Composer = nil
	e.set(top["composer"], "null")
	if want.ComposerAdvisories != nil {
		want.ComposerAdvisories = nil
		e.set(top["composer_advisories"], "null")
		if want.Advisories == nil {
			// Nothing else was compared with anything. [] would say that the
			// site was checked and is clear.
			want.Findings = nil
			e.set(top["findings"], "null")
		}
	}
}

// composerRemoved returns the checks of inv without its Composer packages.
//
// The Composer check reads as in a scan without --include-composer. One that
// had a problem keeps it: the report stays partial.
//
// The advisories check says what it says about the other components. Match in
// internal/advisory has the rules. A reason that the report does not explain
// stays: something is missing, and it may be about a plugin.
func composerRemoved(inv *model.Inventory) []model.Check {
	checks := slices.Clone(inv.Checks)
	for i := range checks {
		c := &checks[i]
		switch {
		case c.ID == model.CheckComposer && c.Status == model.CheckOK:
			c.Status, c.Reason = model.CheckSkipped, model.Str(model.ReasonNotEnabled)
		case c.ID == model.CheckAdvisories && inv.ComposerAdvisories != nil:
			*c = advisoriesWithoutComposer(inv, *c)
		}
	}
	return checks
}

func advisoriesWithoutComposer(inv *model.Inventory, c model.Check) model.Check {
	if inv.Advisories == nil {
		c.Status, c.Reason = model.CheckSkipped, model.Str(model.ReasonNoDataset)
		return c
	}
	if c.Reason == nil {
		return c // ok
	}
	cut := false // whether findings are missing beyond the limit
	switch *c.Reason {
	case model.ReasonStaleDataset, model.ReasonUndetermined:
	case model.ReasonLimitReached:
		cut = true
	case model.ReasonMultipleReasons:
		n := len(inv.Findings)
		for _, f := range inv.Findings {
			n += len(f.AlsoReported)
		}
		cut = n >= policy.MaxFindings
	default:
		return c
	}
	var reasons []string
	if inv.Advisories.Stale {
		reasons = append(reasons, model.ReasonStaleDataset)
	}
	if len(inv.Advisories.Undetermined) > 0 || inv.Plugins == nil || inv.Themes == nil {
		reasons = append(reasons, model.ReasonUndetermined)
	}
	if cut {
		reasons = append(reasons, model.ReasonLimitReached)
	}
	switch {
	case len(reasons) == 0:
		c.Status, c.Reason = model.CheckOK, nil
	case len(reasons) > 1:
		c.Status, c.Reason = model.CheckPartial, model.Str(model.ReasonMultipleReasons)
	case inv.Advisories.Stale:
		c.Status, c.Reason = model.CheckStale, model.Str(reasons[0])
	default:
		c.Status, c.Reason = model.CheckPartial, model.Str(reasons[0])
	}
	return c
}

// editFindings leaves out the findings about packages, what other findings say
// about packages, and the reasons.
//
// A finding that a package's report was merged into keeps its severity, fixed
// version, CVE numbers and exploited mark. Some may have come from that report,
// and the file does not say which. They name no package, they are about the
// plugin or theme itself, and without them the site would look safer than it is.
func (e *editor) editFindings(want *model.Inventory, at span, r Removal) {
	gone := func(f *model.Finding) bool { return r.Composer && f.ComponentType == model.ComponentComposer }
	touched := func(f *model.Finding) bool {
		return gone(f) || r.Composer && len(f.AlsoReported) > 0 || r.Reasons && hasReason(f)
	}
	if !slices.ContainsFunc(want.Findings, func(f model.Finding) bool { return touched(&f) }) {
		return
	}
	places := e.array(at, len(want.Findings))
	if e.failed {
		return
	}
	kept := []model.Finding{}
	last := -1 // the last finding that stays, so far
	for i := range want.Findings {
		f := want.Findings[i]
		if gone(&f) {
			continue
		}
		// What lies between two findings that stay goes with one of its commas.
		switch {
		case last < 0 && i > 0:
			e.set(span{places[0].start, places[i].start}, "")
		case last >= 0 && last < i-1:
			e.set(span{places[last].end, places[i-1].end}, "")
		}
		last = i
		if touched(&f) {
			finding := e.object(places[i])
			if r.Composer && len(f.AlsoReported) > 0 {
				f.AlsoReported = []model.OtherReport{}
				e.set(finding["also_reported"], "[]")
			}
			if r.Reasons {
				for _, a := range []struct {
					name string
					at   **model.Acceptance
				}{{"accepted", &f.Accepted}, {"expired_acceptance", &f.ExpiredAcceptance}, {"suspended_acceptance", &f.SuspendedAcceptance}} {
					if *a.at != nil {
						*a.at = &model.Acceptance{Reason: ReasonRemoved, Expires: (*a.at).Expires}
						e.set(e.object(finding[a.name])["reason"], `"`+ReasonRemoved+`"`)
					}
				}
			}
		}
		kept = append(kept, f)
	}
	switch n := len(places); {
	case last < 0:
		e.set(at, "[]")
	case last < n-1:
		e.set(span{places[last].end, places[n-1].end}, "")
	}
	want.Findings = kept
}

func hasReason(f *model.Finding) bool {
	return f.Accepted != nil || f.ExpiredAcceptance != nil || f.SuspendedAcceptance != nil
}

// HasReasons reports whether the report holds what somebody wrote about an
// accepted finding. An acceptance that has expired, or does not cover a known
// exploited vulnerability, keeps its reason.
func HasReasons(inv *model.Inventory) bool {
	return slices.ContainsFunc(inv.Findings, func(f model.Finding) bool { return hasReason(&f) })
}

// editor collects the edits of one report. Places that cannot be found make
// it fail, and the report is not sent.
type editor struct {
	data   []byte
	edits  []edit
	failed bool
}

func (e *editor) set(at span, with string) { e.edits = append(e.edits, edit{at, with}) }

// object returns where the members of the object at s are.
func (e *editor) object(s span) map[string]span {
	m, err := membersAt(e.data, s)
	e.failed = e.failed || err != nil
	return m
}

// array returns where the n elements of the array at s are.
func (e *editor) array(s span, n int) []span {
	places, err := elements(e.data, s)
	e.failed = e.failed || err != nil || len(places) != n
	return places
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
