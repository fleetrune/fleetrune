package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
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
	name    string // file name for messages, sanitized
	path    string
	siteID  string // "" = not known
	skip    bool
	problem string // why the report cannot be sent; "" = ready
	hint    string
	note    string            // worth knowing, but no reason to stop
	inv     *model.Inventory  // what would be sent; nil if unreadable
	label   string            // before any removal
	hadList bool              // of Composer packages, before any removal
	sum     [sha256.Size]byte // of the bytes that would be sent
	size    int
}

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
	composer bool             // there was a list of Composer packages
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
	_, before, err := upload.Redact(data, upload.Removal{})
	if err != nil {
		return loaded{}, err
	}
	l := loaded{composer: before.Composer != nil}
	if before.Label != nil {
		l.label = *before.Label
	}
	l.body, l.inv, err = upload.Redact(data, r)
	return l, err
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
			// Only its label matters, for refuseSameLabel.
			if l, err := load(it.path, upload.Removal{}); err == nil {
				it.label = l.label
			}
			continue
		}
		it.read(req)
		switch {
		case req.hasSites && !listed:
			it.refuse("not in the sites file", "Add a line for it, or mark it skip.")
		case it.siteID == "":
			it.refuse("no site id", "")
		}
		if it.inv == nil || !listed {
			continue
		}
		switch {
		case line.Label == "" && it.label != "":
			it.note = "the sites file names no label for it, so a mixed-up file would not be noticed"
		case line.Label != "" && line.Label != strings.TrimSpace(it.label):
			it.refuse("has another label than the sites file says", "Does this report belong to this site? If it does, correct the label in the sites file.")
		}
	}
	if req.isDir {
		for _, s := range req.sites {
			if _, left := lines[s.File]; left && !s.Skip {
				items = append(items, &item{name: displayName(s.File), siteID: s.ID, problem: "in the sites file, but not in the directory",
					hint: "Was this site scanned? Letter case matters in file names."})
			}
		}
		refuseSameLabel(items)
	}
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
			it.refuse("another report has the same label, so it is not certain which site this is", "Give every site its own label and scan again.")
		}
	}
}

// read fills in what would be sent.
func (it *item) read(req request) {
	l, err := load(it.path, req.remove)
	if err != nil {
		it.refuse(loadError(err), "")
		return
	}
	it.inv, it.label, it.hadList = l.inv, l.label, l.composer
	it.sum, it.size = sha256.Sum256(l.body), len(l.body)
	if l.composer && !req.composer && !req.remove.Composer {
		it.refuse("has a list of Composer packages, and nobody has decided whether to send it", "Add --include-composer or --remove-composer.")
	}
}

// displayName makes a file name safe to print.
func displayName(n string) string { return report.DisplayPath(filepath.Base(n)) }
