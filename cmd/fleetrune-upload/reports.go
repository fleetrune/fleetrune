package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report"
	"github.com/fleetrune/fleetrune/internal/safeopen"
	"github.com/fleetrune/fleetrune/internal/upload"
)

// maxReports bounds one run, like a scan-all run.
const maxReports = policy.MaxSitesFileLines

// item is one report of the run. The report itself is read again when it is
// sent, so that a large fleet does not have to fit in memory.
type item struct {
	name        string // file name for messages, sanitized
	path        string
	siteID      string // "" = not known
	placeholder bool
	skip        bool
	problem     string // why the report cannot be sent; "" = ready
	hint        string
	listed      string           // the label in the sites file
	note        string           // worth knowing, but no reason to stop
	inv         *model.Inventory // what would be sent; nil if unreadable
	label       string           // before any removal
	client      string           // before any removal
	scanner     string           // version that wrote the report
	hadList     bool             // of Composer packages, before any removal
	// How many findings were about a Composer package, and how many others
	// named one, before any removal.
	aboutPackages, namePackages int
	unchecked                   []string // packages that could not be checked, before any removal
	branches                    []string // Composer branches checked by hand, before any removal
	active, inactive            int
	wasPartial                  bool   // before any removal
	because                     string // why the report has format 1.1 or 1.2; "" = 1.0
	advised                     int    // components with update_advice in what would be sent
	reasons                     reasonState
	sum                         [sha256.Size]byte // of the bytes that would be sent
	size                        int
}

// reasonState says what happens to what you wrote about accepted findings.
type reasonState int

const (
	noReasons reasonState = iota
	reasonsUndecided
	reasonsSent
	reasonsRemoved
)

func (it *item) refuse(problem, hint string) {
	if it.problem == "" {
		it.problem, it.hint = problem, hint
	}
}

// loaded is a report as read from disk and as it would be sent.
type loaded struct {
	body     []byte
	inv      *model.Inventory // what body holds
	label    string           // the label before any removal; "" = none
	client   string           // the client ID before any removal; "" = none
	composer bool             // there was a list of Composer packages
	reasons  bool             // there were reasons of accepted findings
	// As in item.
	aboutPackages, namePackages int
	unchecked, branches         []string
	active, inactive            int
	wasPartial                  bool
	because                     string
	advised                     int
}

// load reads a report and leaves out what r says.
func load(path string, r upload.Removal) (loaded, error) {
	f, _, err := safeopen.Open(path, policy.MaxOutputBytes)
	if err != nil {
		return loaded{}, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, policy.MaxOutputBytes+1))
	if err != nil {
		return loaded{}, safeopen.ErrUnreadable
	}
	before, err := upload.Decode(data)
	if err != nil {
		return loaded{}, err
	}
	l := loaded{composer: before.Composer != nil, reasons: upload.HasReasons(before), client: before.Client}
	if before.Label != nil {
		l.label = *before.Label
	}
	if before.WordPress.Component {
		l.inv = before
		return l, upload.ErrComponent
	}
	if before.Rematched {
		// Keep the identity for the duplicate label checks, even for a skipped report.
		l.inv = before
		return l, fmt.Errorf("this report was rematched locally on %s from a collection made on %s; upload the original scan instead (Cloud does not yet store rematched reports)",
			report.FormatDate(before.MatchedAt), report.FormatDate(before.CollectedAt))
	}
	for item := range before.Installations() {
		if item.Active != nil {
			if *item.Active {
				l.active++
			} else {
				l.inactive++
			}
		}
	}
	l.aboutPackages, l.namePackages = packageFindings(before)
	l.unchecked, l.branches, l.wasPartial = uncheckedPackages(before), checkedBranches(before), before.Status == model.StatusPartial
	_, more := updateAdvice(data)
	l.because = whyExtended(before, more)
	if l.body, l.inv, err = upload.Redact(data, r); err == nil {
		l.advised, _ = updateAdvice(l.body)
	}
	return l, err
}

// updateAdvice counts the components that have update_advice in a valid report, and
// those of them whose update_to is null. It reads the bytes: report.Decode
// leaves the advice out of a file from a build without a version,
// and the preview describes what is sent.
func updateAdvice(body []byte) (all, more int) {
	var doc struct {
		Findings []struct {
			ComponentType    string          `json:"component_type"`
			Slug             string          `json:"slug"`
			EntryID          *string         `json:"entry_id"`
			InstalledVersion string          `json:"installed_version"`
			UpdateTo         *string         `json:"update_to"`
			UpdateAdvice     json.RawMessage `json:"update_advice"`
		} `json:"findings"`
	}
	if json.Unmarshal(body, &doc) != nil {
		return 0, 0
	}
	type key struct {
		typ, slug, entry, version string
		missing                   bool
	}
	seen, beyond := map[key]bool{}, map[key]bool{}
	for _, f := range doc.Findings {
		if len(f.UpdateAdvice) == 0 || string(f.UpdateAdvice) == "null" {
			continue
		}
		k := key{typ: f.ComponentType, slug: f.Slug, version: f.InstalledVersion, missing: f.EntryID == nil}
		if f.EntryID != nil {
			k.entry = *f.EntryID
		}
		seen[k] = true
		if f.UpdateTo == nil {
			beyond[k] = true
		}
	}
	return len(seen), len(beyond)
}

// packageFindings counts the findings about Composer packages, and those about
// a plugin or theme that name the package it came from.
func packageFindings(inv *model.Inventory) (about, name int) {
	for _, f := range inv.Findings {
		if f.ComponentType == model.ComponentComposer {
			about++
		} else if f.ReportedByComposer() {
			name++
		}
	}
	return about, name
}

// uncheckedPackages names the Composer packages that could not be compared with
// the vulnerability data.
func uncheckedPackages(inv *model.Inventory) []string {
	if inv.ComposerAdvisories == nil {
		return nil
	}
	var out []string
	for _, r := range inv.ComposerAdvisories.Undetermined {
		name := r.Slug
		if r.InstalledVersion != nil {
			name += " " + *r.InstalledVersion
		}
		out = append(out, report.Sanitize(name))
	}
	return out
}

// checkedBranches names the Composer branches checked by hand (format 1.4),
// with the last day of each review.
func checkedBranches(inv *model.Inventory) []string {
	if !inv.HasBranchReview() {
		return nil
	}
	var out []string
	for _, r := range inv.ComposerAdvisories.Undetermined {
		if !r.CheckedByHand {
			continue
		}
		name := r.Slug
		if r.InstalledVersion != nil {
			name += " " + *r.InstalledVersion
		}
		until := "no end date"
		if r.Until != "" {
			until = "until " + r.Until
		}
		out = append(out, report.Sanitize(name)+" ("+until+")")
	}
	return out
}

func optionalLockMissing(inv *model.Inventory) bool {
	return slices.ContainsFunc(inv.Checks, func(c model.Check) bool {
		return c.NoLockfile() && *c.Reason == model.ReasonOptionalNotFound
	})
}

func uncheckedRecords(inv *model.Inventory) int {
	n := 0
	for _, d := range report.Datasets(inv) {
		for _, r := range d.Undetermined {
			n += len(r.Details)
		}
	}
	return n
}

// whyExtended says which options of the scan gave the report format 1.1 or 1.2,
// and for 1.2 that update_to cannot say which version to update more
// components to. --core-checksums and --no-composer-dev always give 1.2.
func whyExtended(inv *model.Inventory, more int) string {
	if inv.Rematched {
		return "it records a new comparison of a saved inventory"
	}
	if model.HasFieldsOf(inv.SchemaVersion, model.SchemaVersionSite) {
		return whySite(inv)
	}
	var with []string
	if inv.AcceptedFile {
		with = append(with, "--accepted")
	}
	if inv.KnownExploited != nil {
		with = append(with, "--exploited")
	}
	formatOptions := 0 // options that need at least 1.2
	if inv.ReleaseData != nil {
		with, formatOptions = append(with, "--releases"), formatOptions+1
	}
	if inv.ChecksumsRequested() {
		with, formatOptions = append(with, "--core-checksums"), formatOptions+1
	}
	if optionalLockMissing(inv) {
		with, formatOptions = append(with, "--include-composer=if-present"), formatOptions+1
	}
	if inv.ComposerDevelopmentLeftOut {
		with, formatOptions = append(with, "--no-composer-dev"), formatOptions+1
	}
	if inv.ComposerAdvisories != nil {
		with = append(with, "a dataset for Composer packages")
	}
	why := ""
	switch n := len(with); {
	case !inv.Extended():
		return ""
	case n == 0:
		why = "its findings hold details that format 1.0 does not have"
	case n == 1:
		why = "it was scanned with " + with[0]
	default:
		why = "it was scanned with " + strings.Join(with[:n-1], ", ") + " and " + with[n-1]
	}
	switch {
	case !inv.Advised():
		return why
	case uncheckedRecords(inv) > 0:
		return "it lists advisories to check by hand"
	case more > 0:
		return why + ", and update_to cannot say which version to update " + plural(more, "component") + " to"
	case formatOptions > 0:
		return why
	default:
		return why + ", and its findings have update_advice, which format 1.1 does not have"
	}
}

// whySite says which options of the scan gave the report format 1.3 or 1.4.
func whySite(inv *model.Inventory) string {
	var with []string
	if inv.Client != "" {
		with = append(with, "--client")
	}
	if inv.WPCLI != nil || slices.ContainsFunc(inv.Plugins, func(p model.Plugin) bool { return p.Active != nil }) ||
		slices.ContainsFunc(inv.Themes, func(t model.Theme) bool { return t.Active != nil }) {
		with = append(with, "--wp-cli")
	}
	if inv.PluginCoverage != nil {
		with = append(with, "--plugin-coverage")
	}
	if len(inv.AdditionalAdvisories) > 0 {
		with = append(with, "several WordPress datasets")
	}
	if inv.HasBranchReview() {
		with = append(with, "a Composer branch checked by hand")
	}
	switch n := len(with); n {
	case 0:
		previous := model.SchemaVersions[slices.Index(model.SchemaVersions, inv.SchemaVersion)-1]
		return "it holds details that format " + previous + " does not have"
	case 1:
		return "it was scanned with " + with[0]
	default:
		return "it was scanned with " + strings.Join(with[:n-1], ", ") + " and " + with[n-1]
	}
}

// loadError words an error of load.
func loadError(err error) string {
	var ve *report.ValidationError
	switch {
	case errors.As(err, &ve), errors.Is(err, report.ErrInvalidJSON):
		return "not a valid report: " + err.Error()
	case errors.Is(err, safeopen.ErrTooLarge):
		return report.ErrTooLarge.Error()
	}
	return err.Error()
}

// listReports returns the names of the *.json files in dir, sorted.
func listReports(dir string) ([]string, error) {
	d, err := os.Open(dir)
	if err != nil {
		return nil, errors.New("the directory could not be read")
	}
	defer d.Close()
	var names []string
	for {
		entries, err := d.ReadDir(256)
		for _, de := range entries {
			if n := de.Name(); strings.HasSuffix(n, ".json") && !strings.HasPrefix(n, ".") && !de.IsDir() {
				names = append(names, n)
			}
		}
		if len(names) > maxReports {
			return nil, fmt.Errorf("more than %s reports in the directory", report.FormatInt(maxReports))
		}
		if err == io.EOF {
			sort.Strings(names)
			return names, nil
		}
		if err != nil {
			return nil, errors.New("the directory could not be read")
		}
	}
}

// prepare reads every report and decides which ones can be sent.
func prepare(req request) ([]*item, error) {
	names, dir := []string{filepath.Base(req.path)}, filepath.Dir(req.path)
	if req.isDir {
		var err error
		if names, err = listReports(req.path); err != nil {
			return nil, err
		}
		dir = req.path
	}
	lines := map[string]upload.Site{}
	for _, s := range req.sites {
		lines[s.File] = s
	}
	var items []*item
	for _, n := range names {
		line, listed := lines[n]
		delete(lines, n)
		// --site and --sites exclude each other.
		it := &item{name: displayName(n), path: filepath.Join(dir, n), siteID: req.site + line.ID, skip: line.Skip}
		items = append(items, it)
		if it.skip {
			// Only its label matters, for the two checks below.
			if l, _ := load(it.path, upload.Removal{}); l.inv != nil {
				it.label, it.scanner = l.label, l.inv.ScannerVersion
			}
			continue
		}
		it.read(req)
		it.listed = line.Label
		switch {
		case req.hasSites && !listed:
			it.refuse("not in the sites file", "Add a line for it, or mark it skip.")
		case listed && line.ID == "" && !req.send:
			it.placeholder = true
		case it.siteID == "":
			it.refuse("no site id", "")
		}
		if it.inv == nil || !listed {
			continue
		}
		switch {
		case line.Label == "" && it.label != "":
			it.refuse("the sites file names no label for it, so a mixed-up file would not be noticed", "Add the label to its line, after the site id.")
		case line.Label == "":
			it.note = "the report has no label, so a mixed-up file would not be noticed; scan with a label"
		case line.Label != "" && line.Label != strings.TrimSpace(it.label):
			it.refuse("has another label than the sites file says", "Does this report belong to this site? If it does, correct the label in the sites file.")
		}
	}
	if req.isDir {
		for _, s := range req.sites {
			if _, left := lines[s.File]; left && !s.Skip {
				items = append(items, &item{name: displayName(s.File), siteID: s.ID, placeholder: s.ID == "", listed: s.Label, problem: "in the sites file, but not in the directory",
					hint: "Was this site scanned? Letter case matters in file names."})
			}
		}
		refuseSameLabel(items)
	}
	refuseNumberedLabels(items, req.sites)
	if len(items) == 0 {
		return nil, errors.New("there are no reports (*.json) in the directory")
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].name < items[j].name })
	return items, nil
}

// refuseSameLabel refuses reports that share a label. scan-all numbers the
// files of such sites in the order it scans them (shop.json, shop-2.json), so
// a name can mean another site after the list of sites has changed. Marking
// one of them skip does not help: next time it may be the other one.
func refuseSameLabel(items []*item) {
	count := map[string]int{}
	for _, it := range items {
		count[it.label]++
	}
	for _, it := range items {
		if !it.skip && it.label != "" && count[it.label] > 1 {
			it.refuse("another report has the same label, so it is not certain which site this is", "Give every site a label of its own and scan again.")
		}
	}
}

// refuseNumberedLabels refuses a report labelled wordpress-2 and the ones
// labelled wordpress and wordpress-3, if there is a wordpress. Up to FleetRune
// 0.1, scan-all made such labels from folder names, in the order of its
// arguments: after a site is added or removed, they mean other sites. The
// labels in the sites file count too, because a site may be missing today.
//
// Newer versions never number a label. So if every label of the family is here
// in a report of such a version, they are names of their own. One that is
// missing proves nothing: the list may be from the time of the numbers, and
// then the other label can be another site's.
func refuseNumberedLabels(items []*item, sites []upload.Site) {
	certain := map[string]bool{} // label -> read here, and only from new versions
	for _, s := range sites {
		if s.Label != "" {
			certain[s.Label] = false
		}
	}
	read := map[string]bool{}
	for _, it := range items {
		if l := strings.TrimSpace(it.label); l != "" {
			certain[l] = !numbersLabels(it.scanner) && (certain[l] || !read[l])
			read[l] = true
		}
	}
	firsts, numbers := map[string][]string{}, map[string][]string{} // "wordpress" -> labels
	for l := range certain {
		stem := strings.ToLower(strings.Trim(notInStem.ReplaceAllString(l, "-"), ".-"))
		firsts[stem] = append(firsts[stem], l)
		if m := numbered.FindStringSubmatch(l); m != nil {
			numbers[strings.ToLower(m[1])] = append(numbers[strings.ToLower(m[1])], l)
		}
	}
	doubtful := map[string]bool{}
	for stem, family := range numbers {
		if len(firsts[stem]) == 0 {
			continue
		}
		family = append(family, firsts[stem]...)
		if slices.ContainsFunc(family, func(l string) bool { return !certain[l] }) {
			for _, l := range family {
				doubtful[l] = true
			}
		}
	}
	for _, it := range items {
		if !it.skip && (doubtful[strings.TrimSpace(it.label)] || doubtful[it.listed]) {
			it.refuse("has a label that scan-all may have numbered (such as wordpress and wordpress-2), so it is not certain which site this is",
				"Give each of these sites a label of its own in the --sites-file of scan-all, or scan them all with FleetRune 0.2 or newer, which never numbers a label. Then correct the sites file here.")
		}
	}
}

// numbersLabels reports whether scan-all of this version may have numbered a
// label: before 0.2, or not known.
func numbersLabels(version string) bool {
	m := release.FindStringSubmatch(version)
	return m == nil || m[1] == "0" && (m[2] == "0" || m[2] == "1")
}

var (
	// notInStem is what scan-all replaces in a file name.
	notInStem = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
	// numbered is the form of a label that scan-all has numbered.
	numbered = regexp.MustCompile(`^([A-Za-z0-9._-]+)-(?:[2-9]|[1-9][0-9]+)$`)
	release  = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.[0-9]`)
)

// read fills in what would be sent.
func (it *item) read(req request) {
	l, err := load(it.path, req.remove)
	if l.inv != nil {
		it.label, it.client, it.scanner = l.label, l.client, l.inv.ScannerVersion
	}
	if err != nil {
		it.refuse(loadError(err), "")
		return
	}
	it.inv, it.hadList = l.inv, l.composer
	it.aboutPackages, it.namePackages, it.because, it.advised = l.aboutPackages, l.namePackages, l.because, l.advised
	it.unchecked, it.branches, it.wasPartial = l.unchecked, l.branches, l.wasPartial
	it.active, it.inactive = l.active, l.inactive
	it.sum, it.size = sha256.Sum256(l.body), len(l.body)
	switch {
	case !l.reasons:
	case req.remove.Reasons:
		it.reasons = reasonsRemoved
	case req.reasons:
		it.reasons = reasonsSent
	default:
		it.reasons = reasonsUndecided
	}
	composer := l.composer && !req.composer && !req.remove.Composer
	const addComposer, addReasons = "--include-composer or --remove-composer", "--include-reasons or --remove-reasons"
	switch undecided := it.reasons == reasonsUndecided; {
	case composer && undecided:
		it.refuse("has a list of Composer packages and reasons of accepted findings, and nobody has decided whether to send them", "Add "+addComposer+", and "+addReasons+".")
	case composer:
		it.refuse("has a list of Composer packages, and nobody has decided whether to send it", "Add "+addComposer+".")
	case undecided:
		it.refuse("has reasons of accepted findings, and nobody has decided whether to send them", "Add "+addReasons+".")
	}
}

// displayName makes a file name safe to print.
func displayName(n string) string { return report.DisplayPath(filepath.Base(n)) }
