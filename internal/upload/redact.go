package upload

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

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
//
// No option changes update_to or update_advice (format 1.2): they hold version
// numbers and a state, and say what to update the component of their finding
// to. A finding about a Composer package goes with them, and a finding about a
// plugin or theme keeps them, also when a package's report was merged into it.
// No option changes the core comparison of 1.2 either (core_checksums,
// mismatched_checksum_version and the sixth check): it holds counts, a digest
// and paths that only a checksum file can list, under wp-admin/, wp-includes/
// and the named files at the core root. Without it the site could look safer.
//
// The client ID, activation states, list metadata, coverage and branch reviews stay local.
// Cloud gets one WordPress summary and no extra WordPress reports in also_reported.
// Nothing else changes, and nothing unknown is sent: the report is decoded
// strictly, every field of the format is known, and the bytes that are sent
// must decode to the original with exactly the removed values changed.
type Removal struct {
	Label bool
	// Composer is everything that names a Composer package: the list, the
	// findings about packages, what other findings say about them, and the
	// dataset they were compared with.
	Composer bool
	Reasons  bool // what you wrote about accepted findings
}

// knownSchemas are the inventory formats this program reads. Written out here
// and not taken from the model on purpose: a newer format can hold data that
// the preview does not describe, so it is refused until the preview does.
// 1.1 adds the reasons of accepted findings, findings about Composer packages
// and the marks of known exploited vulnerabilities. 1.2 adds update_advice:
// version numbers and a state, which the preview counts; the core comparison,
// which it sums up in one line; and composer_development_left_out, which it
// names. It also counts advisory records to check by hand. Removing Composer
// removes these records with the rest of composer_advisories. Format 1.3
// adds a client ID and activation. Format 1.4 adds coverage, activation
// list details, branches checked by hand, component scans and additional
// WordPress datasets. Only the combined summary goes to Cloud in place
// of the separate WordPress datasets. Oldest first.
var knownSchemas = []string{"1.0", "1.1", "1.2", "1.3", "1.4"}

// Errors of Redact, besides those of report.Decode.
var (
	ErrComponent = errors.New("a component scan has no site in FleetRune Cloud: upload a WordPress site scan instead")
	ErrSchema    = errors.New("the report has a newer format than this version of fleetrune-upload can describe")
	errRedact    = errors.New("the details could not be removed; this is a bug, please report it")
)

// Decode checks the original report before any fields are removed.
func Decode(data []byte) (*model.Inventory, error) {
	inv, err := report.Decode(bytes.NewReader(data))
	if err != nil {
		// A newer format fails on its first field that the decoder does not
		// know. Say why.
		if !errors.Is(err, report.ErrTooLarge) && newer(data) {
			return nil, ErrSchema
		}
		return nil, err
	}
	if !slices.Contains(knownSchemas, inv.SchemaVersion) {
		return nil, ErrSchema
	}
	return inv, nil
}

// Redact validates a report and returns the bytes to send and what is in
// them. Outside the removed values and the format number every byte stays.
// The same input always gives the same output, which is how the service
// recognises a report it already has.
func Redact(data []byte, r Removal) ([]byte, *model.Inventory, error) {
	inv, err := Decode(data)
	if err != nil {
		return nil, nil, err
	}
	if inv.WordPress.Component {
		return nil, nil, ErrComponent
	}
	want := *inv
	e := &editor{data: data}
	top := e.object(span{0, len(data)})
	if model.HasFieldsOf(inv.SchemaVersion, model.SchemaVersionSite) {
		// Cloud reads through 1.2. Keep all six checks and the advice.
		want.SchemaVersion = model.SchemaVersionAdvice
		e.set(top["schema_version"], `"`+want.SchemaVersion+`"`)
		if len(inv.Plugins) > 0 {
			e.clearActivation(top["plugins"], len(inv.Plugins), func(i int) **bool { return &want.Plugins[i].Active })
		}
		if len(inv.Themes) > 0 {
			e.clearActivation(top["themes"], len(inv.Themes), func(i int) **bool { return &want.Themes[i].Active })
		}
	}
	if len(inv.AdditionalAdvisories) > 0 {
		a, err := combinedAdvisories(inv)
		if err != nil {
			return nil, nil, err
		}
		want.Advisories, want.AdditionalAdvisories = a, nil
		b, err := json.Marshal(a)
		if err != nil {
			return nil, nil, errRedact
		}
		e.set(top["advisories"], string(b))
	}
	if inv.Client != "" || inv.WPCLI != nil || inv.PluginCoverage != nil || len(inv.AdditionalAdvisories) > 0 {
		want.Client, want.WPCLI, want.PluginCoverage = "", nil, nil
		e.removeLocal(0, top)
	}
	if r.Label && inv.Label != nil {
		want.Label = nil
		e.set(top["label"], "null")
	}
	if r.Composer && inv.Composer != nil {
		e.removeComposer(&want, top)
	} else {
		r.Composer = false // nothing to remove
		if inv.HasBranchReview() {
			e.removeBranchReviews(&want, top)
		}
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

// Cloud has one WordPress data object. Use the oldest dates, keep every
// warning and notice, and join the records to check for each installation.
// Never cut a licence or drop an unchecked component to fit the old limits.
func combinedAdvisories(inv *model.Inventory) (*model.AdvisoryMeta, error) {
	a := &model.AdvisoryMeta{Source: "combined", Undetermined: []model.ComponentRef{}}
	older := func(x, y string) bool {
		tx, _ := report.ParseTime(x)
		ty, _ := report.ParseTime(y)
		return y == "" || tx.Before(ty)
	}
	var notices []string
	type key struct{ typ, slug, entry string }
	positions := map[key]int{}
	for _, d := range report.Datasets(inv) {
		if d.Composer {
			continue
		}
		a.Records += d.Records
		a.Stale = a.Stale || d.Stale
		if older(d.FetchedAt, a.FetchedAt) {
			a.FetchedAt = d.FetchedAt
		}
		if d.FeedUpdatedAt != nil && older(*d.FeedUpdatedAt, deref(a.FeedUpdatedAt)) {
			a.FeedUpdatedAt = d.FeedUpdatedAt
		}
		if d.Attribution != "" && !slices.Contains(notices, d.Attribution) {
			notices = append(notices, d.Attribution)
		}
		for _, u := range d.Undetermined {
			k := key{u.ComponentType, u.Slug, deref(u.EntryID)}
			if i, ok := positions[k]; ok {
				r := &a.Undetermined[i]
				r.Details = append(r.Details, u.Details...)
			} else {
				positions[k] = len(a.Undetermined)
				a.Undetermined = append(a.Undetermined, u)
			}
		}
	}
	a.Attribution = strings.Join(notices, " ")
	if a.Records > policy.MaxAdvisoryRecords || utf8.RuneCountInString(a.Attribution) > policy.MaxAttributionLen {
		return nil, errors.New("the combined WordPress data exceeds the limits of inventory 1.2")
	}
	return a, nil
}

// removeLocal cuts each run of adjacent local fields in one edit, with
// the preceding comma or, at the beginning, the following comma. Keys
// have already been decoded, including escaped spellings.
func (e *editor) removeLocal(startObject int, top map[string]span) {
	var keys []string
	for key := range top {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b string) int { return top[a].start - top[b].start })
	previous, end := 0, 0
	for _, key := range keys {
		switch key {
		case "client", "additional_advisories", "plugin_coverage", "wp_cli", "checked_by_hand", "until":
			end = top[key].end
			continue
		}
		if end != 0 {
			start := previous
			if start == 0 {
				start = startObject + bytes.IndexByte(e.data[startObject:], '{') + 1
				end += bytes.IndexByte(e.data[end:], ',') + 1
			}
			e.set(span{start, end}, "")
			end = 0
		}
		previous = top[key].end
	}
	if end != 0 {
		e.set(span{previous, end}, "")
	}
}

// clearActivation restores the required null in each entry with a known state.
func (e *editor) clearActivation(at span, n int, active func(int) **bool) {
	places := e.array(at, n)
	if e.failed {
		return
	}
	for i, place := range places {
		if state := active(i); *state != nil {
			*state = nil
			e.set(e.object(place)["active"], "null")
		}
	}
}

// schemaNumber is a format version: major and minor, without leading zeros.
var schemaNumber = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)

// newer reports whether data is a JSON object whose schema_version is a version
// above every known one.
func newer(data []byte) bool {
	var head struct {
		SchemaVersion string `json:"schema_version"`
	}
	if json.Unmarshal(data, &head) != nil {
		return false
	}
	v, last := parseSchema(head.SchemaVersion), parseSchema(knownSchemas[len(knownSchemas)-1])
	return v != nil && last != nil && (v[0] > last[0] || v[0] == last[0] && v[1] > last[1])
}

// parseSchema returns the major and minor number of a format version, or nil.
func parseSchema(s string) []int {
	m := schemaNumber.FindStringSubmatch(s)
	if m == nil {
		return nil
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	return []int{major, minor}
}

// removeBranchReviews keeps the advisory records. Without the mark the
// branch makes the advisory check partial again, as on a scan without it.
func (e *editor) removeBranchReviews(want *model.Inventory, top map[string]span) {
	refs := want.ComposerAdvisories.Undetermined
	meta := e.object(top["composer_advisories"])
	places := e.array(meta["undetermined"], len(refs))
	if e.failed {
		return
	}
	for i, at := range places {
		if refs[i].CheckedByHand {
			e.removeLocal(at.start, e.object(at))
			refs[i].CheckedByHand = false
			refs[i].Until = ""
		}
	}
	checks := slices.Clone(want.Checks)
	for i, c := range checks {
		if c.ID != model.CheckAdvisories || c.Status == model.CheckFailed {
			continue
		}
		reason := model.ReasonUndetermined
		if c.Reason != nil && *c.Reason != reason {
			reason = model.ReasonMultipleReasons
		}
		checks[i].Status, checks[i].Reason = model.CheckPartial, model.Str(reason)
	}
	e.replaceChecks(want, top, checks)
}

func (e *editor) replaceChecks(want *model.Inventory, top map[string]span, checks []model.Check) {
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
}

// removeComposer leaves out the list of packages, their dataset and what the
// checks say about them, so that the report reads as one of a scan without
// --include-composer. The findings are left to editFindings.
func (e *editor) removeComposer(want *model.Inventory, top map[string]span) {
	checks := composerRemoved(want)
	e.replaceChecks(want, top, checks)
	// composer_development_left_out (1.2) goes with the Composer check. A
	// scan without --include-composer has false; a check that had a problem
	// stays, and the field still says how it ran.
	if want.ComposerDevelopmentLeftOut && slices.ContainsFunc(checks, func(c model.Check) bool {
		return c.ID == model.CheckComposer && c.Status == model.CheckSkipped && deref(c.Reason) == model.ReasonNotEnabled
	}) {
		want.ComposerDevelopmentLeftOut = false
		e.set(top["composer_development_left_out"], "false")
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
	if inv.CollectionStale {
		reasons = append(reasons, model.ReasonStaleCollection)
	}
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
// version, CVE numbers and exploited mark, and severity_source when the severity
// is from that report. They name no package, they are about the
// plugin or theme itself, and without them the site would look safer than it is.
func (e *editor) editFindings(want *model.Inventory, at span, r Removal) {
	gone := func(f *model.Finding) bool { return r.Composer && f.ComponentType == model.ComponentComposer }
	touched := func(f *model.Finding) bool {
		return gone(f) || r.Reasons && hasReason(f) || slices.ContainsFunc(f.AlsoReported, func(other model.OtherReport) bool {
			return r.Composer || other.ComponentType != model.ComponentComposer
		})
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
			if len(f.AlsoReported) > 0 {
				// In 1.2 only a package can be in also_reported. Keep the
				// higher rating even when its source cannot be represented.
				kept := slices.DeleteFunc(slices.Clone(f.AlsoReported), func(other model.OtherReport) bool {
					return r.Composer || other.ComponentType != model.ComponentComposer
				})
				if len(kept) != len(f.AlsoReported) {
					f.AlsoReported = kept
					b, err := json.Marshal(kept)
					if err != nil {
						e.failed = true
						return
					}
					e.set(finding["also_reported"], string(b))
					if f.SeveritySource != nil && (f.ComponentType == model.ComponentCore || len(kept) > 0 && !slices.ContainsFunc(kept, func(other model.OtherReport) bool {
						return other.Source == *f.SeveritySource && other.Severity == f.Severity
					})) {
						f.SeveritySource = nil
						e.set(finding["severity_source"], "null")
					}
				}
			}
			if r.Reasons {
				for _, a := range []struct {
					name string
					at   **model.Acceptance
				}{{"accepted", &f.Accepted}, {"expired_acceptance", &f.ExpiredAcceptance}, {"suspended_acceptance", &f.SuspendedAcceptance}} {
					if *a.at != nil {
						// Without its acceptance the finding would look open.
						left := **a.at
						left.Reason = ""
						*a.at = &left
						e.set(e.object(finding[a.name])["reason"], "null")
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

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func hasReason(f *model.Finding) bool {
	for _, a := range []*model.Acceptance{f.Accepted, f.ExpiredAcceptance, f.SuspendedAcceptance} {
		if a != nil && a.Reason != "" {
			return true
		}
	}
	return false
}

// HasReasons reports whether the report holds what somebody wrote about an
// accepted finding. An acceptance that has expired, or does not cover a known
// exploited vulnerability, keeps its reason. One that is null holds nothing.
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
