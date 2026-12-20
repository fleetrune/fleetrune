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
	"io"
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
	Labels        []string `json:"labels,omitempty" optional:"true"`
	// AcceptExploited says that the entry was written knowing that the
	// vulnerability is exploited. Without it the entry does not cover one
	// that is, or later becomes, known to be.
	AcceptExploited bool `json:"accept_exploited,omitempty" optional:"true"`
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

	matched   []bool          // a finding was marked by this entry
	missed    []bool          // an entry's finding was seen on a site with another label, or none
	idForCV   map[int]string  // entry that names a CVE -> the advisory ID it should have
	labels    map[string]bool // labels of the sites seen
	byLabel   map[string]bool // labels that made an entry accept a finding
	rematched bool            // the run used saved inventories
	partial   bool            // some site was not, or not fully, looked at
	// packages: a site of the run had its Composer packages checked, so an
	// entry about one that matched nothing may really be unused.
	packages bool
	several  []string // entries that cover several components of the last site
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
		idForCV: map[int]string{}, labels: map[string]bool{}, byLabel: map[string]bool{},
	}
	latest := report.LatestExpiry(now)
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
	const convert = "The file is an object with format, version and accepted. Print its schema with: fleetrune schema accepted"
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		where := ""
		var se *json.SyntaxError
		if errors.As(err, &se) && se.Offset > 0 && se.Offset <= int64(len(data)) {
			where = lineOf(data, se.Offset-1)
		}
		if tooDeep(data) {
			return problem("the accepted file is not valid JSON: it is nested too deeply", convert)
		}
		if end, ok := documentEnd(data); ok {
			return problem("the accepted file is not valid JSON: there is more text after the end of the document"+lineOf(data, end),
				"The file is one object with one accepted list. Put all entries into that list.")
		}
		return problem("the accepted file is not valid JSON"+where,
			"JSON allows no comments and no comma after the last item of a list or object.")
	}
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

func lineOf(data []byte, offset int64) string {
	return " (line " + strconv.Itoa(1+bytes.Count(data[:offset], []byte("\n"))) + ")"
}

// documentEnd returns where the text after a first complete JSON document
// starts.
func documentEnd(data []byte) (int64, bool) {
	dec := json.NewDecoder(bytes.NewReader(data))
	var first json.RawMessage
	if dec.Decode(&first) != nil {
		return 0, false
	}
	rest := data[dec.InputOffset():]
	after := bytes.TrimLeft(rest, " \t\r\n")
	return int64(len(data) - len(after)), len(after) > 0
}

// tooDeep reports nesting far beyond the four levels of this format. Only
// for choosing the message of an error.
func tooDeep(data []byte) bool {
	depth, inString := 0, false
	for i := 0; i < len(data); i++ {
		switch c := data[i]; {
		case inString && c == '\\':
			i++
		case c == '"':
			inString = !inString
		case inString:
		case c == '[' || c == '{':
			if depth++; depth > 100 {
				return true
			}
		case c == ']' || c == '}':
			depth--
		}
	}
	return false
}

// Recognise reports whether the file at path is meant to be an accepted
// vulnerabilities file: a JSON object whose format says so. It may still be
// broken or invalid, which Load finds.
func Recognise(path string) bool {
	resolved, err := safeopen.Resolve(path)
	if err != nil {
		return false
	}
	f, _, err := safeopen.Open(resolved, policy.MaxOutputBytes)
	if err != nil {
		return false
	}
	defer f.Close()
	dec := json.NewDecoder(io.LimitReader(f, policy.MaxOutputBytes))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	for dec.More() {
		name, err := dec.Token()
		if err != nil {
			return false
		}
		var value json.RawMessage
		if dec.Decode(&value) != nil {
			return false
		}
		if name == "format" {
			return string(value) == `"`+Format+`"`
		}
	}
	return false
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
		return fail("reason", fmt.Sprintf("must be 1 to %d characters on one line, not blank, and without control or invisible characters", policy.MaxReasonLen))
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

// SoonDays is how near the last day of an entry is when Count calls it soon.
const SoonDays = policy.ExpiresSoonDays

// Count returns how many entries still count on the UTC day of now, how many
// of those end within SoonDays, and how many have expired.
func (f *File) Count(now time.Time) (current, soon, expired int) {
	day, limit := now.UTC().Format(time.DateOnly), now.UTC().AddDate(0, 0, SoonDays).Format(time.DateOnly)
	for _, e := range f.entries {
		switch {
		case e.Expires < day:
			expired++
			continue
		case e.Expires <= limit:
			soon++
		}
		current++
	}
	return current, soon, expired
}

// Names returns the first entry limited to the site label, as messages name
// it, or "".
func (f *File) Names(label string) string {
	for i, e := range f.entries {
		if slices.Contains(e.Labels, label) {
			return f.name(i)
		}
	}
	return ""
}

// UsedLabel reports whether an entry accepted a finding of a site because it
// names the site's label.
func (f *File) UsedLabel(label string) bool { return f.byLabel[label] }

// Apply marks the findings of inv that an entry covers: accepted through the
// entry's last day, judged by the day of the comparison in UTC, and as expired
// after it. The acceptance of a finding marked as known to be exploited is
// suspended unless the entry says accept_exploited, so package exploited has
// to run first. It sets the schema version that carries the marks, also when
// nothing matched, and remembers which entries were used.
func (f *File) Apply(inv *model.Inventory) {
	inv.Extend()
	inv.AcceptedFile = true
	f.rematched = inv.Rematched
	if inv.Findings == nil || inv.Status != model.StatusComplete {
		f.partial = true
	}
	f.packages = f.packages || inv.ComposerAdvisories != nil
	day := report.FormatDate(inv.ComparisonTime())
	if inv.Label != nil {
		f.labels[*inv.Label] = true
	}
	covered := map[installed][]int{}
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
			a := &model.Acceptance{Reason: f.entries[i].Reason, Expires: f.entries[i].Expires, AcceptExploited: f.entries[i].AcceptExploited}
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
				if len(f.entries[i].Labels) > 0 {
					f.byLabel[*inv.Label] = true
				}
				c := installed{fd.ComponentType, fd.Slug, deref(fd.EntryID), fd.InstalledVersion}
				covered[c] = append(covered[c], i)
			}
		}
	}
	f.several = f.severalOf(inv, covered)
}

// installed identifies a component of an inventory, except that a must-use
// plugin can have the same values as a normal one.
type installed struct{ typ, slug, entryID, version string }

// severalOf describes the entries that cover more than one installed
// component: several plugin files in one folder, a must-use plugin with the
// name of a folder, a package in two versions, or a plugin and a theme that one
// package provides. The package behind a plugin or theme is the same software
// and does not count by itself.
func (f *File) severalOf(inv *model.Inventory, covered map[installed][]int) []string {
	names := map[int][]string{}
	// A plugin entry intentionally accepts every main file in the folder.
	// Keep warnings for separate installations and for package decisions
	// that also cover WordPress components.
	first := map[int]report.ComponentKey{}
	separate := map[int]bool{}
	add := func(typ, slug, entryID string, version *string, name, note string, plugin *model.Plugin) {
		if version == nil {
			return
		}
		c := installed{typ, slug, entryID, *version}
		name = report.Sanitize(name+" "+*version) + note
		for _, i := range covered[c] {
			if plugin != nil && f.entries[i].ComponentType == model.ComponentPlugin {
				k := report.PluginKey(plugin)
				if prev, ok := first[i]; ok && prev != k {
					separate[i] = true
				}
				first[i] = k
			} else {
				separate[i] = true
			}
			if !slices.Contains(names[i], name) {
				names[i] = append(names[i], name)
			}
		}
	}
	for _, p := range inv.Plugins {
		note := ""
		if p.Kind == model.PluginMustUse {
			note = " (must-use)"
		}
		add(model.ComponentPlugin, p.Slug, p.EntryID, p.Version, p.EntryID, note, &p)
	}
	for _, t := range inv.Themes {
		add(model.ComponentTheme, t.Slug, "", t.Version, report.ComponentLabel(model.ComponentTheme, t.Slug), "", nil)
	}
	for _, p := range inv.Composer {
		add(model.ComponentComposer, p.Name, "", &p.Version, report.ComponentLabel(model.ComponentComposer, p.Name), "", nil)
	}
	var out []string
	for i := range f.entries {
		n := names[i]
		if len(n) < 2 || !separate[i] {
			continue
		}
		s := f.list([]int{i}, nil) + " covers " + report.FormatInt(len(n)) + " installed components: "
		if more := len(n) - maxListed; more > 0 {
			n = append(n[:maxListed], report.FormatInt(more)+" more")
		}
		out = append(out, s+strings.Join(n, ", "))
	}
	return out
}

// Several says which entries cover more than one installed component of the
// site of the last Apply; "" for none. An entry names a type and a slug, so
// whoever wrote it may have had only one of them in mind.
func (f *File) Several() string {
	s := f.several
	if len(s) == 0 {
		return ""
	}
	if more := len(s) - maxListed; more > 0 {
		s = append(s[:maxListed:maxListed], report.FormatInt(more)+" more entries")
	}
	return "accepted file: " + strings.Join(s, "; ")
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
		why := "this scan has no --label"
		if f.rematched {
			why = "this inventory has no label"
		}
		out = append(out, "accepted file: "+f.list(unlabelled, nil)+" not used: limited to site labels, and "+why)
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
	if f.entries[i].ComponentType == model.ComponentComposer && !f.packages {
		return "Composer packages were not checked: scan with --include-composer and a Composer dataset"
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

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
