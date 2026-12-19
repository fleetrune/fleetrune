package brief

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report"
	"github.com/fleetrune/fleetrune/internal/report/textfmt"
)

// AnswerFormat and AnswerVersion identify an answer.
const (
	AnswerFormat  = "fleetrune-answer"
	AnswerVersion = "1.0"
)

// Limits of an answer, in characters and entries.
const (
	maxTitle   = 120
	maxText    = 2000
	maxSummary = 4000
	maxBatches = 1000
)

// Actions are what a batch can propose.
const (
	ActionUpdate      = "update"
	ActionRemove      = "remove"
	ActionReplace     = "replace"
	ActionInvestigate = "investigate"
	ActionAccept      = "accept"
	ActionWait        = "wait"
)

var actions = []string{ActionUpdate, ActionRemove, ActionReplace, ActionInvestigate, ActionAccept, ActionWait}

// Answer is what an assistant writes about a brief: the open findings sorted
// into batches of work, in the order in which to do them. Facts such as
// versions and names of components are not repeated in it, because FleetRune has
// them in the brief.
type Answer struct {
	Format   string       `json:"format"`
	Version  string       `json:"version"`
	BriefID  string       `json:"brief_id"`
	Totals   AnswerTotals `json:"totals"`
	Summary  string       `json:"summary"`
	Batches  []Batch      `json:"batches"`
	Coverage []Covered    `json:"coverage"`
}

// AnswerTotals repeats numbers of Totals.
type AnswerTotals struct {
	Sites          int `json:"sites"`
	Findings       int `json:"findings"`
	Open           int `json:"open"`
	Accepted       int `json:"accepted"`
	KnownExploited int `json:"known_exploited"`
}

// Batch is work that belongs together. Without Sites it is about every site
// where its findings are open.
type Batch struct {
	Title     string   `json:"title"`
	Action    string   `json:"action"`
	Findings  []string `json:"findings"`
	Sites     []string `json:"sites,omitempty" optional:"true"`
	SiteCount int      `json:"site_count"`
	Text      string   `json:"text"`
}

// Covered repeats a warning of the brief's coverage.
type Covered struct {
	ID    string `json:"id"`
	Count int    `json:"count"`
}

var (
	errNotAnAnswer = errors.New(`not an answer to a brief: format must be "` + AnswerFormat + `"`)

	reSiteID    = regexp.MustCompile(`^site-[0-9]{2,5}$`)
	reFindingID = regexp.MustCompile(`^f-[0-9a-f]{8}([0-9a-f]{8})?$`)
)

// validate checks what can be told without the brief.
func (a *Answer) validate() error {
	text := func(where, s string, limit int) error {
		switch n := utf8.RuneCountInString(s); {
		case !strings.ContainsFunc(textfmt.Sanitize(s), visible):
			return fmt.Errorf("%s is empty", where)
		case n > limit:
			return fmt.Errorf("%s has %s characters; the limit is %s", where, report.FormatInt(n), report.FormatInt(limit))
		}
		return nil
	}
	switch {
	case a.Batches == nil || a.Coverage == nil:
		return errors.New("batches and coverage must be lists ([] when there is nothing to put into them)")
	case len(a.Batches) > maxBatches:
		return fmt.Errorf("more than %s batches", report.FormatInt(maxBatches))
	}
	if err := text("summary", a.Summary, maxSummary); err != nil {
		return err
	}
	for i, b := range a.Batches {
		where := fmt.Sprintf("batch %d: ", i+1)
		if err := text(where+"title", b.Title, maxTitle); err != nil {
			return err
		}
		if err := text(where+"text", b.Text, maxText); err != nil {
			return err
		}
		if !slices.Contains(actions, b.Action) {
			return errors.New(where + "action must be one of " + strings.Join(actions, ", "))
		}
		if len(b.Findings) == 0 {
			return errors.New(where + "findings is empty")
		}
		if b.Sites != nil && len(b.Sites) == 0 {
			return errors.New(where + "sites is empty: leave it out for all sites where the findings are open")
		}
	}
	return nil
}

// visible reports whether r is a letter or a number that can be seen: a few
// letters of Hangul are blank.
func visible(r rune) bool {
	return (unicode.IsLetter(r) || unicode.IsNumber(r)) && !strings.ContainsRune("\u115f\u1160\u3164\uffa0", r)
}

// Check compares an answer with the brief it is about and returns every
// difference; none means that all IDs exist, every open finding is in exactly one
// batch for each of its sites, the numbers are right and no gap in the coverage
// is left out. It cannot tell whether the advice is good.
func Check(b *Brief, a *Answer) []string {
	if a.BriefID != b.ID {
		return []string{"brief_id is " + shown(a.BriefID) + ", but this brief is " + b.ID + ": the answer is about another brief"}
	}
	c := checker{brief: b, findings: map[string]*Finding{}, open: map[string][]string{}, sites: map[string]*Site{}}
	for i := range b.Findings {
		f := &b.Findings[i]
		c.findings[f.ID], c.open[f.ID] = f, f.openSites()
	}
	for i := range b.Sites {
		c.sites[b.Sites[i].ID] = &b.Sites[i]
	}
	t := b.Totals
	for _, x := range []struct {
		name      string
		said, has int
	}{
		{"sites", a.Totals.Sites, t.Sites}, {"findings", a.Totals.Findings, t.Findings}, {"open", a.Totals.Open, t.Open},
		{"accepted", a.Totals.Accepted, t.Accepted}, {"known_exploited", a.Totals.KnownExploited, t.KnownExploited},
	} {
		if x.said != x.has {
			c.add("totals.%s is %d, but the brief has %d", x.name, x.said, x.has)
		}
	}
	c.batches(a.Batches)
	c.coverage(a.Coverage)
	all := Batch{}
	for id := range c.findings {
		all.Findings = append(all.Findings, id)
	}
	anywhere := c.wordsOf(all, true)
	c.text("summary", a.Summary, anywhere, anywhere)
	for i, batch := range a.Batches {
		words := c.wordsOf(batch, false)
		c.text(fmt.Sprintf("batch %d: title", i+1), batch.Title, words, anywhere)
		c.text(fmt.Sprintf("batch %d: text", i+1), batch.Text, words, anywhere)
	}
	return c.problems
}

type checker struct {
	brief    *Brief
	findings map[string]*Finding
	open     map[string][]string // sites where a finding is open
	sites    map[string]*Site
	problems []string
}

func (c *checker) add(format string, args ...any) {
	c.problems = append(c.problems, fmt.Sprintf(format, args...))
}

// shown quotes a value of the answer for a message: cleaned and short.
func shown(s string) string {
	s = textfmt.Sanitize(s)
	if r := []rune(s); len(r) > 40 {
		s = string(r[:40]) + "..."
	}
	return strconv.Quote(s)
}

// name says what a finding is about.
func (f *Finding) name() string {
	return f.ID + " (" + f.Slug + ", " + report.SeverityLabel(f.Severity) + ")"
}

func listed(ids []string) string {
	const most = 5
	if more := len(ids) - most; more > 0 {
		return strings.Join(ids[:most], ", ") + " and " + report.FormatInt(more) + " more"
	}
	return strings.Join(ids, ", ")
}

func (c *checker) batches(batches []Batch) {
	in := map[string]map[string]int{} // finding -> site -> number of the batch
	for i, batch := range batches {
		where := fmt.Sprintf("batch %d", i+1)
		chosen := map[string]bool{}
		for _, id := range batch.Sites {
			switch {
			case c.sites[id] == nil:
				c.add("%s: site %s is not in the brief", where, shown(id))
			case chosen[id]:
				c.add("%s: %s is listed twice", where, id)
			}
			chosen[id] = true
		}
		used, seen := map[string]bool{}, map[string]bool{}
		for _, id := range batch.Findings {
			f := c.findings[id]
			switch {
			case f == nil:
				c.add("%s: finding %s is not in the brief", where, shown(id))
				continue
			case seen[id]:
				c.add("%s: finding %s is listed twice", where, id)
				continue
			}
			seen[id] = true
			open := c.open[id]
			if len(open) == 0 {
				c.add("%s: %s is accepted on every site, so it does not belong into a batch", where, f.name())
				continue
			}
			if batch.Sites != nil {
				open = slices.DeleteFunc(slices.Clone(open), func(s string) bool { return !chosen[s] })
				if len(open) == 0 {
					c.add("%s: %s is not open on any of the sites of this batch", where, f.name())
					continue
				}
			}
			c.action(where, batch.Action, f, open)
			if in[id] == nil {
				in[id] = map[string]int{}
			}
			var twice []string
			other := 0
			for _, s := range open {
				used[s] = true
				if n := in[id][s]; n > 0 {
					twice, other = append(twice, s), n
					continue
				}
				in[id][s] = i + 1
			}
			if len(twice) > 0 {
				c.add("%s: %s is already in batch %d for %s", where, f.name(), other, listed(twice))
			}
		}
		for _, id := range batch.Sites {
			if c.sites[id] != nil && !used[id] {
				c.add("%s: none of its findings is open on %s", where, id)
			}
		}
		if batch.SiteCount != len(used) {
			c.add("%s: site_count is %d, but its findings are open on %s", where, batch.SiteCount, plural(len(used), "site", "sites"))
		}
	}
	for i := range c.brief.Findings {
		f := &c.brief.Findings[i]
		var missing []string
		for _, s := range c.open[f.ID] {
			if in[f.ID][s] == 0 {
				missing = append(missing, s)
			}
		}
		if len(missing) > 0 {
			c.add("%s is in no batch for %s", f.name(), listed(missing))
		}
	}
}

// action refuses advice that the data contradicts.
func (c *checker) action(where, action string, f *Finding, sites []string) {
	if action != ActionUpdate {
		return
	}
	if f.Malicious {
		c.add("%s: %s is itself malware, so updating it is wrong: remove it", where, f.name())
		return
	}
	here := map[string]bool{}
	for _, s := range sites {
		here[s] = true
	}
	var noFix []string
	for _, in := range f.Installed {
		if in.FixedVersion != nil || in.AcceptedUntil != "" {
			continue
		}
		for _, s := range in.Sites {
			if here[s] {
				noFix = append(noFix, s)
				here[s] = false
			}
		}
	}
	if len(noFix) > 0 {
		slices.Sort(noFix)
		c.add("%s: no fixed version is listed for %s on %s, so an update is not known to help: put it into a batch with another action", where, f.name(), listed(noFix))
	}
}

func (c *checker) coverage(said []Covered) {
	has := map[string]int{}
	for _, w := range c.brief.Coverage.Warnings {
		has[w.ID] = w.Count
	}
	seen := map[string]bool{}
	for _, x := range said {
		n, ok := has[x.ID]
		switch {
		case !ok:
			c.add("coverage: %s is not a warning of this brief", shown(x.ID))
			continue
		case seen[x.ID]:
			c.add("coverage: %s is listed twice", x.ID)
		case n != x.Count:
			c.add("coverage: the count of %s is %d, but the brief has %d", x.ID, x.Count, n)
		}
		seen[x.ID] = true
	}
	for _, w := range c.brief.Coverage.Warnings {
		if !seen[w.ID] {
			c.add("coverage: the warning %s (%d) is left out", w.ID, w.Count)
		}
	}
}

// words are what a text may name.
type words struct {
	ids, versions map[string]bool
	names         []string // components whose names look like a version or an ID
	targets       map[string]updateTarget
	server        bool // a component has PHP or a database in its name
}

// wordsOf returns what the text of a batch may name: its findings, the sites
// where they are open, and the versions there. With all it is the whole brief.
func (c *checker) wordsOf(batch Batch, all bool) words {
	w := words{targets: map[string]updateTarget{}, ids: map[string]bool{strings.ToLower(c.brief.ID): true}, versions: map[string]bool{}}
	version := func(s string, core bool) {
		s = advisory.WithoutPrefix(strings.ToLower(strings.TrimSuffix(s, LeftOut)))
		s = strings.TrimRight(s, "-+._~")
		w.versions[s] = true
		// WordPress 6.9 and 6.9.0 are one release. Of a plugin they may be two.
		numbers := reNumbers.FindString(s)
		if core && strings.Count(numbers, ".") == 1 {
			w.versions[numbers+".0"+s[len(numbers):]] = true
		} else if short, ok := strings.CutSuffix(numbers, ".0"); core && ok && strings.Count(numbers, ".") == 2 {
			w.versions[short+s[len(numbers):]] = true
		}
	}
	here := map[string]bool{}
	for _, id := range batch.Findings {
		for _, s := range c.open[id] {
			here[s] = here[s] || batch.Sites == nil || slices.Contains(batch.Sites, s)
		}
	}
	for id, s := range c.sites {
		if !all && !here[id] {
			continue
		}
		w.ids[id] = true
		if s.WordPress != nil {
			version(*s.WordPress, true)
		}
	}
	for _, id := range batch.Findings {
		f := c.findings[id]
		if f == nil {
			continue
		}
		w.ids[id] = true
		if looksNamed(f.Slug) {
			w.names = append(w.names, f.Slug)
		}
		w.server = w.server || reServerName.MatchString(f.Slug)
		core := f.ComponentType == model.ComponentCore
		for _, id := range append([]*string{f.CVE, f.AdvisoryID}, pointers(f.OtherCVEs)...) {
			if id != nil {
				w.ids[strings.ToLower(*id)] = true
			}
		}
		if f.CVSS != nil {
			w.versions[strconv.FormatFloat(*f.CVSS, 'f', 1, 64)] = true
		}
		for _, in := range f.Installed {
			if !all && !slices.ContainsFunc(in.Sites, func(s string) bool { return here[s] }) {
				continue
			}
			for _, p := range in.written() {
				if !all && !slices.ContainsFunc(p.Sites, func(s string) bool { return here[s] }) {
					continue
				}
				if in.AcceptedUntil == "" && f.Severity != model.SeverityUnknown {
					w.addTarget(f, p.UpdateTo)
				}
				version(p.Version, core)
				if p.FixedVersion != "" {
					version(p.FixedVersion, core)
				}
				if p.UpdateTo != "" {
					version(p.UpdateTo, core)
				}
			}
		}
	}
	return w
}

func pointers(list []string) []*string {
	out := make([]*string, len(list))
	for i := range list {
		out[i] = &list[i]
	}
	return out
}

// Only use a target shared by all open installations in scope. An
// unnamed update must also refer to just one component.
type updateTarget struct{ typ, slug, version string }

func (w words) addTarget(f *Finding, version string) {
	target := updateTarget{f.ComponentType, f.Slug, version}
	slug := strings.ToLower(f.Slug)
	spaced := strings.ReplaceAll(strings.ReplaceAll(slug, "-", " "), "_", " ")
	for _, name := range []string{"", slug, spaced} {
		if old, ok := w.targets[name]; ok && old != target {
			w.targets[name] = updateTarget{}
		} else {
			w.targets[name] = target
		}
	}
}

// Match a direct instruction at the start of a sentence. Leave comparisons,
// ranges, qualified versions and negated advice to the reader.
var (
	sentenceEnd       = regexp.MustCompile(`[.!?](?:\s+|$)`)
	updateInstruction = regexp.MustCompile(`(?i)^(?:update|upgrade)\s+(?:([a-z0-9._/-]+)\s+)?to\s+v?([0-9]+(?:\.[0-9]+)+)(?:,\s+(?:that|which)\s+is\s+(?:enough|sufficient))?$`)
	sufficientVersion = regexp.MustCompile(`(?i)^(?:([a-z0-9._/-]+)\s+)?v?([0-9]+(?:\.[0-9]+)+)\s+is\s+(?:enough|sufficient)$`)
)

// Look for a single dotted version. Do not guess which version a
// comparison, a qualification or a negation refers to.
var (
	claimVersion = regexp.MustCompile(`(?i)\bv?([0-9]+(?:\.[0-9]+)+)\b`)
	claimWord    = regexp.MustCompile(`(?i)\b(fix|fixes|fixed|fine|enough|safe|resolve|resolves|resolved)\b`)
	qualified    = regexp.MustCompile(`(?i)\b(no|not|never|cannot|without|only|unless|if|from|before|below|above|after|until|installed|currently|instead|requires?|needs?)\b|n['’]t\b|[<>]`)
	nameWord     = regexp.MustCompile(`[a-z0-9._/-]+`)
)

// A brief has slugs, never the display names from a site. Also recognise
// a slug written as words. A second component makes the claim ambiguous.
func (w words) claim(sentence string) (updateTarget, string) {
	if !claimWord.MatchString(sentence) || qualified.MatchString(sentence) {
		return updateTarget{}, ""
	}
	matches := claimVersion.FindAllStringSubmatchIndex(sentence, 2)
	if len(matches) != 1 {
		return updateTarget{}, ""
	}
	m := matches[0]
	if m[0] > 0 && strings.ContainsRune(".+-~", rune(sentence[m[0]-1])) ||
		m[1] < len(sentence) && strings.ContainsRune(".+-~", rune(sentence[m[1]])) {
		return updateTarget{}, ""
	}
	version := sentence[m[2]:m[3]]
	lower := strings.ToLower(sentence)
	var target updateTarget
	found := false
	spans := nameWord.FindAllStringIndex(lower, -1)
	for i, span := range spans {
		for _, end := range spans[i:] {
			if end[1]-span[0] > policy.MaxIdentifierLen {
				break
			}
			next, ok := w.targets[lower[span[0]:end[1]]]
			if !ok {
				continue
			}
			if found && next != target {
				return updateTarget{}, ""
			}
			target, found = next, true
		}
	}
	if !found && (strings.HasPrefix(lower, "version ") || m[0] == 0) {
		target = w.targets[""]
	}
	return target, version
}

// text checks what a text names against w, the words that it may use. Those of the
// whole brief are only for the message.
func (c *checker) text(where, s string, w, anywhere words) {
	s = fold(textfmt.Sanitize(s))
	if hasAddress(s) {
		c.add("%s has a web address. Leave it out: FleetRune adds the links of the advisories itself", where)
	}
	said := map[string]bool{}
	once := func(x string) bool {
		first := !said[x]
		said[x] = true
		return first
	}
	for _, sentence := range sentenceEnd.Split(s, -1) {
		sentence = strings.TrimSpace(sentence)
		m := updateInstruction.FindStringSubmatch(sentence)
		if m == nil {
			m = sufficientVersion.FindStringSubmatch(sentence)
		}
		var target updateTarget
		var version string
		if m != nil {
			target, version = w.targets[strings.ToLower(m[1])], m[2]
		} else {
			target, version = w.claim(sentence)
		}
		if target.version == "" || strings.Contains(target.version, LeftOut) {
			continue
		}
		if order, ok := advisory.Key(target.typ, version).Compare(advisory.Key(target.typ, target.version)); ok && order < 0 {
			c.add("%s recommends %s for %s, below update_to %s in the brief", where, shown(version), shown(target.slug), shown(target.version))
		}
	}
	s = withoutNames(s, anywhere)
	ids := idsIn(s)
	for _, at := range ids {
		if id := at.id; !w.ids[strings.ToLower(id)] && once(id) {
			if anywhere.ids[strings.ToLower(id)] {
				c.add("%s names %s, which does not belong to the findings and sites of this batch. Write about it in the summary", where, shown(id))
			} else {
				c.add("%s names %s, which is not in the brief", where, shown(id))
			}
		}
	}
	for i := len(ids) - 1; i >= 0; i-- {
		s = s[:ids[i].from] + " " + s[ids[i].to:]
	}
	for _, v := range otherVersions(s, w.versions, anywhere.server) {
		if once(v) {
			if anywhere.versions[strings.ToLower(v)] {
				c.add("%s names %s, which is no version or score of the findings and sites of this batch", where, shown(v))
			} else {
				c.add("%s names %s, which is no version or score in the brief. Write versions exactly as they are there, dates like 2026-12-31, and no other number with a point", where, shown(v))
			}
		}
	}
}

// Doubts returns what is probably bad advice in an answer that passed Check. It
// knows three plain cases only, so no doubt does not mean that the advice is good.
func Doubts(b *Brief, a *Answer) []string {
	var out []string
	calm := 0 // the first batch without anything urgent
	for i, batch := range a.Batches {
		where := fmt.Sprintf("batch %d: ", i+1)
		urgent, exploited := false, false
		for j := range b.Findings {
			f := &b.Findings[j]
			if !slices.Contains(batch.Findings, f.ID) {
				continue
			}
			urgent = urgent || f.Exploited == ExploitedYes || f.Malicious
			exploited = exploited || f.Exploited == ExploitedYes
			switch {
			case f.ComponentType == model.ComponentCore && (batch.Action == ActionRemove || batch.Action == ActionReplace):
				out = append(out, where+"WordPress core cannot be removed or replaced. "+f.ID+" needs another action")
			case f.Exploited == ExploitedYes && (batch.Action == ActionWait || batch.Action == ActionAccept):
				out = append(out, where+f.name()+" is known to be exploited, and the action is to "+batch.Action)
			case f.Malicious && (batch.Action == ActionWait || batch.Action == ActionAccept):
				out = append(out, where+f.name()+" is itself malware, and the action is to "+batch.Action)
			}
		}
		if exploited && calm > 0 {
			out = append(out, fmt.Sprintf("%sit has a finding that is known to be exploited, but comes after batch %d, which has none", where, calm))
		}
		if !urgent && calm == 0 {
			calm = i + 1
		}
	}
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return report.FormatInt(n) + " " + many
}
