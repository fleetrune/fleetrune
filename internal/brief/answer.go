package brief

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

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
		case strings.TrimSpace(textfmt.Sanitize(s)) == "":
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
	all := c.wordsOf(b.Findings)
	c.text("summary", a.Summary, all)
	for i, batch := range a.Batches {
		var fs []Finding
		for _, id := range batch.Findings {
			if f := c.findings[id]; f != nil {
				fs = append(fs, *f)
			}
		}
		words := c.wordsOf(fs)
		c.text(fmt.Sprintf("batch %d: title", i+1), batch.Title, words)
		c.text(fmt.Sprintf("batch %d: text", i+1), batch.Text, words)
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

// What a text can claim that the brief can confirm or not.
var (
	reTextID = regexp.MustCompile(`(?i)CVE-[0-9]+-[0-9]+|GHSA(-[0-9a-z]+)+|\b(site-[0-9]+|[fb]-[0-9a-f]{6,})`)
	// Numbers with a point in them, with the usual word after a version.
	reTextVersion = regexp.MustCompile(`[0-9]+(\.[0-9]+)+([-+._~]?(alpha|beta|rc|dev|pl|patch)[-._]?[0-9]*)?`)
	reTextLink    = regexp.MustCompile(`(?i)://|\bwww\.`)
	reTextDay     = regexp.MustCompile(`^[0-3]?[0-9]\.[01]?[0-9]\.(19|20)[0-9]{2}$`)
)

// words are the identifiers and versions that a text may name.
type words struct{ ids, versions map[string]bool }

func (c *checker) wordsOf(fs []Finding) words {
	w := words{ids: map[string]bool{strings.ToLower(c.brief.ID): true}, versions: map[string]bool{}}
	version := func(s string) {
		s = strings.TrimLeft(strings.ToLower(strings.TrimSuffix(s, LeftOut)), "v")
		w.versions[s] = true
		w.versions[strings.TrimLeft(reNumbers.FindString(s), "v")] = true
	}
	for id, s := range c.sites {
		w.ids[id] = true
		if s.WordPress != nil {
			version(*s.WordPress)
		}
	}
	for id := range c.findings {
		w.ids[id] = true
	}
	for _, f := range fs {
		for _, id := range append([]*string{f.CVE, f.AdvisoryID}, pointers(f.OtherCVEs)...) {
			if id != nil {
				w.ids[strings.ToLower(*id)] = true
			}
		}
		if f.CVSS != nil {
			w.versions[strconv.FormatFloat(*f.CVSS, 'f', 1, 64)] = true
		}
		for _, in := range f.Installed {
			version(in.Version)
			if in.FixedVersion != nil {
				version(*in.FixedVersion)
			}
			if in.UpdateTo != "" {
				version(in.UpdateTo)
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

func (c *checker) text(where, s string, w words) {
	s = textfmt.Sanitize(s)
	if reTextLink.MatchString(s) {
		c.add("%s has a web address. Leave it out: FleetRune adds the links of the advisories itself", where)
	}
	said := map[string]bool{}
	once := func(x string) bool {
		first := !said[x]
		said[x] = true
		return first
	}
	for _, id := range reTextID.FindAllString(s, -1) {
		if !w.ids[strings.ToLower(id)] && once(id) {
			c.add("%s names %s, which is not in the brief%s", where, shown(id), hereOnly(where))
		}
	}
	for _, v := range reTextVersion.FindAllString(reTextID.ReplaceAllString(s, " "), -1) {
		if !w.versions[strings.ToLower(v)] && !reTextDay.MatchString(v) && once(v) {
			c.add("%s names %s, which is no version or score in the brief%s. Write versions exactly as they are there, and no other number with a point", where, shown(v), hereOnly(where))
		}
	}
}

func hereOnly(where string) string {
	if strings.HasPrefix(where, "batch") {
		return " for the findings of this batch"
	}
	return ""
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return report.FormatInt(n) + " " + many
}
