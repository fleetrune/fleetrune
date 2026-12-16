// Package accepted reads the accepted vulnerabilities file (scan and scan-all
// --accepted) and marks the findings it covers. Its format is
// schemas/accepted-v1.json.
//
// The file is untrusted input. It is bounded and decoded strictly, and any
// doubt about it is an error: a scan never runs with a file that was only
// partly understood. Marking adds to a finding and changes nothing else: no
// finding, check, undetermined component or dataset field.
//
// The errors are fixed text. They name an entry by its number, counted from
// 1, and by its component once that passed the format's rules, but never
// repeat anything else from the file.
package accepted

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/optionfile"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report"
	"github.com/fleetrune/fleetrune/internal/safeopen"
)

// Format and Version identify the file.
const (
	Format  = "fleetrune-accepted"
	Version = "1.0"
)

// coreSlug is the slug of WordPress core in findings.
const coreSlug = "wordpress"

// document is the file as written. schema_test.go keeps it in step with the
// published schema.
type document struct {
	Format   string  `json:"format"`
	Version  string  `json:"version"`
	Accepted []entry `json:"accepted"`
}

type entry struct {
	AdvisoryID    string   `json:"advisory_id"`
	ComponentType string   `json:"component_type"`
	Slug          string   `json:"slug"`
	Reason        string   `json:"reason"`
	Expires       string   `json:"expires"`
	Labels        []string `json:"labels" optional:"true"`
	// AcceptExploited says that the entry was written knowing that the
	// vulnerability is exploited. Without it the entry does not cover one
	// that is, or later becomes, known to be.
	AcceptExploited bool `json:"accept_exploited" optional:"true"`
}

// Error is a problem with the file. Its texts are safe to print.
type Error struct {
	Reason string
	Hints  []string
}

func (e *Error) Error() string { return e.Reason }

func problem(reason string, hints ...string) error { return &Error{Reason: reason, Hints: hints} }

// InsideError says that the file lies inside a directory to be scanned.
type InsideError struct{ Root int } // index into the roots given to Load

func (*InsideError) Error() string { return "the accepted file must be outside the scan directory" }

// key is what an entry is matched by. Versions and severity are left out on
// purpose: see docs/guides/accept-findings.md.
type key struct{ typ, slug, advisoryID string }

// keyOf makes a key. The names of Composer packages are case-insensitive.
func keyOf(typ, slug, advisoryID string) key {
	if typ == model.ComponentComposer {
		slug = strings.ToLower(slug)
	}
	return key{typ, slug, advisoryID}
}

// scope holds the entries for one key: one for every site, or one per label.
type scope struct {
	all     int            // index of the entry without labels, or -1
	byLabel map[string]int // label -> index
}

// File is a valid accepted vulnerabilities file, and what Apply has seen of
// it so far. It is not safe for concurrent use.
type File struct {
	path    string // resolved; "" when made by Parse
	entries []entry
	scopes  map[key]*scope

	matched []bool          // a finding was marked by this entry
	missed  []bool          // an entry's finding was seen on a site with another label, or none
	idForCV map[int]string  // entry that names a CVE -> the advisory ID it should have
	labels  map[string]bool // labels of the sites seen
	partial bool            // some site was not, or not fully, looked at
}

// Load reads the file at path. It first checks that the file lies outside
// every root, by file identity and for the file at the end of any symbolic
// links, like the advisory dataset. Errors are *Error or *InsideError.
func Load(path string, roots []string, now time.Time) (*File, error) {
	data, resolved, err := optionfile.Read(path, roots, policy.MaxAcceptedBytes)
	if err != nil {
		var ie *optionfile.InsideError
		if errors.As(err, &ie) {
			return nil, &InsideError{Root: ie.Root}
		}
		return nil, openError(err)
	}
	file, err := Parse(data, now)
	if err != nil {
		return nil, err
	}
	file.path = resolved
	return file, nil
}

// CheckOutside reports an *InsideError when the file that was read lies
// inside root. The scanner repeats the check for the root it scans.
func (f *File) CheckOutside(root string) error {
	if f.path == "" {
		return nil
	}
	if optionfile.CheckOutside(f.path, []string{root}) != nil {
		return &InsideError{}
	}
	return nil
}

func openError(err error) error {
	switch {
	case errors.Is(err, safeopen.ErrNotExist):
		return problem("the accepted file was not found", "Check the --accepted path.")
	case errors.Is(err, safeopen.ErrNotRegular):
		return problem("the accepted file is not a regular file")
	case errors.Is(err, safeopen.ErrTooLarge):
		return problem(fmt.Sprintf("the accepted file is larger than %d MiB", policy.MaxAcceptedBytes>>20))
	case errors.Is(err, safeopen.ErrTooManyLinks):
		return problem(fmt.Sprintf("the accepted file path leads through more than %d symbolic links, or they form a loop", safeopen.MaxLinks))
	}
	return problem("the accepted file could not be read (check its permissions)")
}

// Parse decodes and checks a file. now decides how far ahead an expiry date
// may lie. Every error is an *Error.
func Parse(data []byte, now time.Time) (*File, error) {
	if len(data) > policy.MaxAcceptedBytes {
		return nil, openError(safeopen.ErrTooLarge)
	}
	switch {
	case bytes.HasPrefix(data, []byte("\xef\xbb\xbf")):
		return nil, problem("the accepted file starts with a byte order mark", "Save it as UTF-8 without BOM.")
	case !utf8.Valid(data):
		return nil, problem("the accepted file is not UTF-8 text", "Save it as UTF-8 without BOM.")
	}
	if err := checkHead(data); err != nil {
		return nil, err
	}
	var doc document
	if err := report.DecodeStrict(data, &doc, "accepted file's JSON document"); err != nil {
		return nil, decodeError(err)
	}
	if doc.Accepted == nil {
		return nil, problem("the accepted file is invalid: accepted: must be a list of entries ([] when there are none)")
	}
	if len(doc.Accepted) > policy.MaxAcceptedEntries {
		return nil, problem("the accepted file has more than " + report.FormatInt(policy.MaxAcceptedEntries) + " entries")
	}
	f := &File{
		entries: doc.Accepted, scopes: make(map[key]*scope, len(doc.Accepted)),
		matched: make([]bool, len(doc.Accepted)), missed: make([]bool, len(doc.Accepted)),
		idForCV: map[int]string{}, labels: map[string]bool{},
	}
	latest := now.UTC().AddDate(0, policy.MaxAcceptedMonths, 0).Format(time.DateOnly)
	for i := range f.entries {
		if err := f.add(i, latest); err != nil {
			return nil, err
		}
	}
	return f, nil
}

// checkHead recognises other files and other versions before the strict
// decoder complains about their fields, and finds the line of a JSON error.
// It accepts nothing: the strict decoder still reads the whole document.
func checkHead(data []byte) error {
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		where := ""
		var se *json.SyntaxError
		if errors.As(err, &se) && se.Offset > 0 && se.Offset <= int64(len(data)) {
			where = " (line " + strconv.Itoa(1+bytes.Count(data[:se.Offset-1], []byte("\n"))) + ")"
		}
		return problem("the accepted file is not valid JSON"+where,
			"JSON allows no comments and no comma after the last item of a list or object.")
	}
	const convert = "The file is an object with format, version and accepted. Print its schema with: fleetrune schema accepted"
	doc, ok := v.(map[string]any)
	if !ok {
		hints := []string{convert}
		if _, list := v.([]any); list {
			hints = append(hints, "A list made for the accepted-gate.jq example has to be converted; see the guide \"Accept findings you cannot fix\".")
		}
		return problem("the accepted file is invalid: it must be a JSON object", hints...)
	}
	if doc["format"] != Format {
		return problem(`this is not an accepted vulnerabilities file: format must be "`+Format+`"`, convert)
	}
	if ver, ok := doc["version"].(string); ok && ver != Version {
		return problem(`the accepted file has a version this FleetRune cannot read: version must be "` + Version + `"`)
	}
	return nil
}

// renamed explains field names people are likely to try.
var renamed = map[string]string{
	"until":     "The expiry date goes into expires.",
	"expiry":    "The expiry date goes into expires.",
	"cve":       "An entry names the advisory with advisory_id, not with the CVE number.",
	"type":      "The kind of component goes into component_type.",
	"plugin":    "Write component_type and slug.",
	"theme":     "Write component_type and slug.",
	"label":     `Limit an entry to sites with labels, a list: "labels": ["acme"].`,
	"exploited": "To accept a finding that is known to be exploited, write \"accept_exploited\": true.",
	"severity":  "There are no rules by severity: write one entry per finding.",
	"version":   "An entry covers every installed version the advisory applies to; leave the version out.",
}

// decodeError turns the decoder's error, which names accepted[2].slug, into
// one that names entry 3.
func decodeError(err error) error {
	var ve *report.ValidationError
	if !errors.As(err, &ve) {
		return problem("the accepted file is not valid JSON")
	}
	where := ve.Path
	if rest, ok := strings.CutPrefix(where, "accepted["); ok {
		if n, field, ok := strings.Cut(rest, "]"); ok {
			if i, err := strconv.Atoi(n); err == nil {
				where = "entry " + strconv.Itoa(i+1)
				if field = strings.TrimPrefix(field, "."); field != "" {
					where += ": " + field
				}
			}
		}
	}
	if where != "" {
		where += ": "
	}
	var hints []string
	if name, ok := strings.CutPrefix(ve.Reason, `unknown field "`); ok {
		if h := renamed[strings.ToLower(strings.TrimSuffix(name, `"`))]; h != "" {
			hints = append(hints, h)
		}
	}
	return problem("the accepted file is invalid: "+where+ve.Reason, hints...)
}

// add checks entry i and files it under its key.
func (f *File) add(i int, latest string) error {
	e := &f.entries[i]
	name := "entry " + strconv.Itoa(i+1)
	fail := func(field, reason string, hints ...string) error {
		return problem("the accepted file is invalid: "+name+": "+field+": "+reason, hints...)
	}
	const once = "Write one entry per advisory and component."
	switch e.ComponentType {
	case model.ComponentCore, model.ComponentPlugin, model.ComponentTheme, model.ComponentComposer:
	default:
		return fail("component_type", "must be core, plugin, theme or composer")
	}
	switch {
	case strings.Contains(e.Slug, "*"):
		return fail("slug", "wildcards are not supported", once)
	case e.ComponentType == model.ComponentCore && e.Slug != coreSlug:
		return fail("slug", `must be "`+coreSlug+`" for component_type core`)
	case report.ValidComponent(e.ComponentType, e.Slug) != nil:
		return fail("slug", "is not a valid slug", "Copy slug from the finding; see 'fleetrune help accepted'.")
	}
	name = f.name(i)
	switch {
	case strings.Contains(e.AdvisoryID, "*"):
		return fail("advisory_id", "wildcards are not supported", once)
	case !report.ValidAdvisoryID(e.AdvisoryID):
		return fail("advisory_id", "is not a valid advisory ID", "Copy advisory_id from the finding; see 'fleetrune help accepted'.")
	case !report.ValidReason(e.Reason):
		return fail("reason", fmt.Sprintf("must be 1 to %d characters on one line, without control or invisible characters", policy.MaxReasonLen))
	case !report.ValidDate(e.Expires):
		return fail("expires", "must be a calendar date written YYYY-MM-DD")
	case e.Expires > latest:
		return fail("expires", fmt.Sprintf("is more than %d months ahead; today the latest date is %s", policy.MaxAcceptedMonths, latest))
	case e.Labels != nil && len(e.Labels) == 0:
		return fail("labels", "is empty", "Name at least one site label, or leave labels out to accept the finding on every site.")
	case len(e.Labels) > policy.MaxAcceptedEntries:
		return fail("labels", "has more than "+report.FormatInt(policy.MaxAcceptedEntries)+" labels")
	}
	for n, l := range e.Labels {
		if !report.ValidLabel(l) {
			return fail("labels", fmt.Sprintf("label %d must be 1 to %d printable characters", n+1, policy.MaxLabelLen))
		}
	}

	// Two entries that could both apply to one scan would leave open whose
	// reason and date count.
	twice := func(other int) error {
		if other == i {
			return fail("labels", "names the same label twice")
		}
		return problem(fmt.Sprintf("the accepted file is invalid: entries %d and %d are for the same advisory and component (%s) and can apply to the same site",
			other+1, i+1, report.ComponentLabel(e.ComponentType, e.Slug)),
			"Keep one of them, or limit both to different labels.")
	}
	k := keyOf(e.ComponentType, e.Slug, e.AdvisoryID)
	s := f.scopes[k]
	if s == nil {
		s = &scope{all: -1, byLabel: map[string]int{}}
		f.scopes[k] = s
	}
	if s.all >= 0 {
		return twice(s.all)
	}
	if e.Labels == nil {
		other := -1
		for _, j := range s.byLabel {
			if other < 0 || j < other {
				other = j
			}
		}
		if other >= 0 {
			return twice(other)
		}
		s.all = i
		return nil
	}
	for _, l := range e.Labels {
		if j, ok := s.byLabel[l]; ok {
			return twice(j)
		}
		s.byLabel[l] = i
	}
	return nil
}

// name is how messages name entry i: "entry 3 (plugin contact-form-7)".
func (f *File) name(i int) string {
	e := f.entries[i]
	return fmt.Sprintf("entry %d (%s)", i+1, report.ComponentLabel(e.ComponentType, e.Slug))
}

// Len returns the number of entries.
func (f *File) Len() int { return len(f.entries) }

// Apply marks the findings of inv that an entry covers: accepted through the
// entry's last day, judged by the day of the scan in UTC, and as expired
// after it. The acceptance of a finding marked as known to be exploited is
// suspended unless the entry says accept_exploited, so package exploited has
// to run first. It sets the schema version that carries the marks, also when
// nothing matched, and remembers which entries were used.
func (f *File) Apply(inv *model.Inventory) {
	inv.Extend()
	inv.AcceptedFile = true
	if inv.Findings == nil || inv.Status != model.StatusComplete {
		f.partial = true
	}
	day := report.FormatDate(inv.CollectedAt)
	if inv.Label != nil {
		f.labels[*inv.Label] = true
	}
	for n := range inv.Findings {
		fd := &inv.Findings[n]
		// A finding two datasets report can be accepted under either name. An
		// acceptance that still counts wins over one that has expired, and
		// else the finding's own name comes first.
		keys := []key{keyOf(fd.ComponentType, fd.Slug, fd.AdvisoryID)}
		for _, r := range fd.AlsoReported {
			keys = append(keys, keyOf(r.ComponentType, r.Slug, r.AdvisoryID))
		}
		if fd.CVE != nil && *fd.CVE != fd.AdvisoryID {
			// An entry with the CVE number where the advisory ID belongs
			// accepts nothing; remember what it should say.
			if s := f.scopes[keyOf(fd.ComponentType, fd.Slug, *fd.CVE)]; s != nil {
				for _, i := range s.entries() {
					f.idForCV[i] = fd.AdvisoryID
				}
			}
		}
		for _, k := range keys {
			i := f.entryFor(k, inv.Label)
			if i < 0 {
				continue
			}
			f.matched[i] = true
			a := &model.Acceptance{Reason: f.entries[i].Reason, Expires: f.entries[i].Expires}
			switch {
			case a.Expires < day:
				if fd.Accepted == nil && fd.SuspendedAcceptance == nil && fd.ExpiredAcceptance == nil {
					fd.ExpiredAcceptance = a
				}
			case fd.KnownExploited != nil && !f.entries[i].AcceptExploited:
				if fd.Accepted == nil && fd.SuspendedAcceptance == nil {
					fd.SuspendedAcceptance, fd.ExpiredAcceptance = a, nil
				}
			case fd.Accepted == nil:
				fd.Accepted, fd.SuspendedAcceptance, fd.ExpiredAcceptance = a, nil, nil
			}
		}
	}
}

// entryFor returns the entry for k that applies to a site with label, or -1.
func (f *File) entryFor(k key, label *string) int {
	s := f.scopes[k]
	if s == nil {
		return -1
	}
	if s.all >= 0 {
		return s.all
	}
	if label != nil {
		if i, ok := s.byLabel[*label]; ok {
			return i
		}
	}
	for _, i := range s.byLabel {
		f.missed[i] = true
	}
	return -1
}

func (s *scope) entries() []int {
	var out []int
	if s.all >= 0 {
		out = append(out, s.all)
	}
	for _, i := range s.byLabel {
		out = append(out, i)
	}
	return out
}

// Incomplete records that a site of the run was not scanned, so that an
// entry without a match is not proof that it can go.
func (f *File) Incomplete() { f.partial = true }

// maxListed bounds the entries one warning lists.
const maxListed = 20

// Warnings says, after the last Apply, which entries matched nothing and
// why. single is true for a scan of one site: an entry limited to other
// labels is then no news, because one file can serve many sites. Each
// string is one message, safe to print.
func (f *File) Warnings(single bool) []string {
	var unused, unlabelled, elsewhere []int
	for i, e := range f.entries {
		switch {
		case f.matched[i]:
		case single && e.Labels != nil && len(f.labels) == 0:
			unlabelled = append(unlabelled, i)
		case single && e.Labels != nil && !slices.ContainsFunc(e.Labels, func(l string) bool { return f.labels[l] }):
			if f.missed[i] {
				elsewhere = append(elsewhere, i)
			}
		default:
			unused = append(unused, i)
		}
	}
	var out []string
	if len(unlabelled) > 0 {
		out = append(out, "accepted file: "+f.list(unlabelled, nil)+" not used: limited to site labels, and this scan has no --label")
	}
	if len(elsewhere) > 0 {
		out = append(out, "accepted file: "+f.list(elsewhere, nil)+" not used: for a finding of this site, but limited to other site labels")
	}
	if len(unused) > 0 {
		s := "accepted file: matched nothing: " + f.list(unused, f.why)
		if f.partial {
			s += ". Something could not be checked, so do not remove an entry for that reason alone"
		}
		out = append(out, s)
	}
	return out
}

// why explains an unused entry where the reason is known.
func (f *File) why(i int) string {
	if id := f.idForCV[i]; id != "" {
		return "use advisory_id " + report.Sanitize(id) + " instead of the CVE number"
	}
	if e := f.entries[i]; e.Labels != nil && !slices.ContainsFunc(e.Labels, func(l string) bool { return f.labels[l] }) {
		return "no site here has its label"
	}
	return ""
}

func (f *File) list(idx []int, why func(int) string) string {
	var parts []string
	for n, i := range idx {
		if n == maxListed {
			parts = append(parts, report.FormatInt(len(idx)-maxListed)+" more")
			break
		}
		e := f.entries[i]
		s := fmt.Sprintf("entry %d (%s, %s", i+1, report.ComponentLabel(e.ComponentType, e.Slug), report.Sanitize(e.AdvisoryID))
		if why != nil {
			if w := why(i); w != "" {
				s += "; " + w
			}
		}
		parts = append(parts, s+")")
	}
	return strings.Join(parts, ", ")
}
