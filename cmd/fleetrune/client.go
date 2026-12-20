package main

import (
	"errors"
	"flag"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/fleet"
	"github.com/fleetrune/fleetrune/internal/optionfile"
	"github.com/fleetrune/fleetrune/internal/outdir"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report"
)

// clientFlag refuses an empty or repeated selection. Neither may silently
// turn a report for one client into a report for another.
func clientFlag(fs *flag.FlagSet, dest *string) {
	fs.Func("client", "", func(s string) error {
		if *dest != "" || !report.ValidClient(s) {
			return errors.New("invalid or repeated client ID")
		}
		*dest = s
		return nil
	})
}

type clientFlags struct {
	name, outDir, namesFile string
	audience                string
	sitesFile               string
	expected                []siteArg
	labels                  []siteName
	header                  fleet.ClientHeader
}

func (c *clientFlags) register(fs *flag.FlagSet) {
	c.registerSites(fs)
	clientFlag(fs, &c.name)
	fs.Func("client-names", "", func(s string) error {
		if c.namesFile != "" || strings.TrimSpace(s) == "" || strings.HasPrefix(s, "-") {
			return errors.New("invalid or repeated display name file")
		}
		c.namesFile = s
		return nil
	})
	fs.StringVar(&c.outDir, "out-dir", "", "")
	fs.StringVar(&c.audience, "audience", "", "")
	fs.StringVar(&c.header.Client, "client-name", "", "")
	fs.StringVar(&c.header.Agency, "agency-name", "", "")
}

func (c clientFlags) enabled() bool { return c.audience == "client" }

func (c *clientFlags) registerSites(fs *flag.FlagSet) {
	fs.Func("sites", "", func(path string) error {
		if c.sitesFile != "" || strings.TrimSpace(path) == "" || strings.HasPrefix(path, "-") {
			return errors.New("invalid or repeated sites file")
		}
		c.sitesFile = path
		return nil
	})
}

func (c *clientFlags) check(fs *flag.FlagSet, format *string) string {
	if c.sitesFile != "" {
		if fs.Name() == "report" && !c.enabled() {
			return "--sites needs --audience=client with report"
		}
		sites, err := readSitesFile(c.sitesFile, "--sites", false)
		if err != nil {
			return err.Error()
		}
		if len(sites) == 0 {
			return "--sites needs at least one site"
		}
		labels, _, problem := nameSites(sites)
		if problem != "" {
			return problem
		}
		c.expected, c.labels = sites, labels
	}
	if c.namesFile != "" && !flagSet(fs, "out-dir") {
		return "--client-names needs --out-dir"
	}
	if !flagSet(fs, "audience") {
		if flagSet(fs, "out-dir") {
			return "--out-dir needs --audience=client"
		}
		if c.name != "" && (fs.Name() == "report" || fs.Name() == "fleet diff") {
			return "--client needs --audience=client"
		}
		if flagSet(fs, "client-name") || flagSet(fs, "agency-name") {
			return "--client-name and --agency-name need --audience=client"
		}
		return ""
	}
	if !c.enabled() {
		return "--audience must be client"
	}
	if flagSet(fs, "by") {
		return "leave out --by for a client report"
	}
	if flagSet(fs, "out-dir") {
		if strings.TrimSpace(c.outDir) == "" || strings.HasPrefix(c.outDir, "-") {
			return "--out-dir needs a directory"
		}
		if c.name != "" || c.header.Client != "" {
			return "leave out --client and --client-name with --out-dir"
		}
	}
	if !flagSet(fs, "format") {
		*format = "markdown"
	}
	if *format != "markdown" && *format != "md" {
		return "--audience=client needs Markdown output"
	}
	for _, name := range []string{"client-name", "agency-name"} {
		if flagSet(fs, name) {
			s := fs.Lookup(name).Value.String()
			if !report.ValidLabel(s) || !report.ValidReason(s) {
				return "--" + name + " needs 1 to 100 printable characters on one line"
			}
		}
	}
	return ""
}

// missing matches only the current scans. A label in another client's
// inventory cannot stand in for this one. Count duplicate labels separately.
func (c clientFlags) missing(sites []fleet.Site) map[string][]string {
	if c.expected == nil {
		return nil
	}
	type key struct{ client, label string }
	counts := map[key]int{}
	for _, s := range sites {
		if s.Inv.Label != nil {
			counts[key{s.Inv.Client, *s.Inv.Label}]++
		}
	}
	missing := map[string][]string{}
	for i, s := range c.expected {
		if c.name != "" && c.name != s.client {
			continue
		}
		label := c.labels[i].label
		k := key{s.client, label}
		if counts[k] > 0 && !s.copyFailed {
			counts[k]--
			continue
		}
		missing[s.client] = append(missing[s.client], fleet.SafeName(label))
	}
	for _, labels := range missing {
		slices.Sort(labels)
	}
	return missing
}

const missingHint = "Use --sites=FILE for expected sites. " + scanMissingHint
const scanMissingHint = "Check the list with fleetrune scan-all --missing --sites-file=FILE --out=DIR."

func warnMissing(e env, name string, labels []string) {
	if name != "" {
		name = "client ID " + name
	}
	warn(e, name, "not scanned: "+firstFew(labels)+". "+scanMissingHint)
}

// Grouped views include missing labels in their own rows. Other JSON
// and CSV formats keep their columns and give the warning on stderr.
func (c clientFlags) showMissing(e env, missing map[string][]string, f fleet.Format, grouped bool) int {
	machine := f == fleet.FormatCSV || f == fleet.FormatJSON
	if !grouped || c.name != "" || machine {
		for _, name := range slices.Sorted(maps.Keys(missing)) {
			warnMissing(e, name, missing[name])
		}
	}
	if !grouped && !machine {
		return e.write(fleet.NotScanned(missing, f))
	}
	return exitOK
}

// clientInputs checks the whole input before selecting a client. A file
// that could not be read could belong to any of them.
func clientInputs(e env, paths []string, allowEmpty bool) ([]fleet.Site, int) {
	var files []string
	for _, path := range paths {
		names, _, problem := collectionPaths(path, allowEmpty)
		if problem != "" {
			return nil, fail(e, exitFatal, problem)
		}
		if len(files)+len(names) > fleet.MaxFiles {
			return nil, fail(e, exitFatal, fleet.ErrTooManyFiles.Error())
		}
		files = append(files, names...)
	}
	sites, errs := fleet.Load(files)
	if len(errs) > 0 {
		return nil, fail(e, exitFatal, "could not load every inventory for the client report: "+loadReason(errs[0].Err))
	}
	return sites, exitOK
}

func unknownClient[V any](e env, groups map[string]V) int {
	names := slices.Sorted(maps.Keys(groups))
	if len(names) > 0 && names[0] == "" {
		names = names[1:]
	}
	if len(names) == 0 {
		return fail(e, exitFatal, "no inventory has a client ID", missingHint)
	}
	hint := "Known client IDs: " + strings.Join(names[:min(len(names), 10)], ", ")
	if len(names) > 10 {
		hint += fmt.Sprintf(", %d more", len(names)-10)
	}
	return fail(e, exitFatal, "no inventory matches --client", hint, missingHint)
}

func parseClientNames(data []byte) (map[string]string, error) {
	names := map[string]string{}
	line := 0
	for row := range strings.SplitSeq(strings.TrimSuffix(string(data), "\n"), "\n") {
		line++
		id, display, ok := strings.Cut(strings.TrimSuffix(row, "\r"), "\t")
		switch {
		case line > fleet.MaxFiles:
			return nil, errors.New("more than 5,000 display names")
		case !ok || !report.ValidClient(id):
			return nil, fmt.Errorf("line %d: expected a client ID, a tab and a display name", line)
		case names[id] != "":
			return nil, fmt.Errorf("line %d: duplicate client ID", line)
		case !report.ValidLabel(display) || !report.ValidReason(display):
			return nil, fmt.Errorf("line %d: expected 1 to 100 printable characters for the display name", line)
		}
		names[id] = display
	}
	return names, nil
}

type clientRenderer func(fleet.ClientHeader, []fleet.Site, []fleet.Site) ([]byte, error)

// write separates both months before matching sites. A label that changed
// hands must never bring the earlier client's findings into the new report.
func (c clientFlags) write(e env, before, after []fleet.Site, render clientRenderer) int {
	old, now := fleet.Clients(before), fleet.Clients(after)
	missing := c.missing(after)
	names := map[string]bool{}
	for name := range missing {
		names[name] = true
	}
	for name := range old {
		names[name] = true
	}
	for name := range now {
		names[name] = true
	}
	if c.name != "" {
		if !names[c.name] {
			return unknownClient(e, names)
		}
		names = map[string]bool{c.name: true}
	}
	code := exitOK
	var display map[string]string
	var dest *outdir.Dir
	if c.outDir == "" {
		if len(names) != 1 {
			return fail(e, exitUsage, "mixed client IDs: use --client=ID or --out-dir=DIR")
		}
	} else {
		if names[""] {
			delete(names, "")
			warn(e, "", "skipped inventories without a client ID")
			if len(missing[""]) > 0 {
				warnMissing(e, "", missing[""])
				code = exitPartial
			}
		}
		if len(names) == 0 {
			return fail(e, exitFatal, "no inventory has a client ID")
		}
		if c.namesFile != "" {
			data, _, _, err := optionfile.ReadNoFollow(c.namesFile, nil, policy.MaxClientNamesBytes)
			if err != nil {
				return fail(e, exitUsage, "--client-names: "+err.Error(), "Use a regular file up to 1 MiB.")
			}
			display, err = parseClientNames(data)
			if err != nil {
				return fail(e, exitUsage, "--client-names: "+err.Error())
			}
		}
		var roots []string
		for _, site := range c.expected {
			roots = append(roots, site.dir)
		}
		dir, err := outdir.OpenReports(c.outDir, roots)
		if err != nil {
			return fail(e, exitFatal, "--out-dir: "+err.Error())
		}
		defer dir.Close()
		dest = dir
	}
	for i, name := range slices.Sorted(maps.Keys(names)) {
		h := c.header
		h.NotScanned = missing[name]
		if len(h.NotScanned) > 0 {
			warnMissing(e, name, h.NotScanned)
			code = exitPartial
		}
		if display[name] != "" {
			h.Client = display[name]
		} else if h.Client == "" {
			h.Client = name
		}
		data, err := render(h, old[name], now[name])
		if err != nil {
			return fail(e, exitFatal, err.Error())
		}
		if len(data) > policy.MaxOutputBytes {
			return fail(e, exitFatal, "the client report exceeds the output limit")
		}
		if dest == nil {
			if rc := e.write(data); rc != exitOK {
				return rc
			}
			return code
		}
		// The number also distinguishes names on a case-insensitive disk.
		file := fmt.Sprintf("%04d-%s.md", i+1, name)
		if err := dest.WriteReport(file, data); err != nil {
			return fail(e, exitFatal, "--out-dir: "+err.Error())
		}
		if code := e.write([]byte("Wrote " + file + "\n")); code != exitOK {
			return code
		}
	}
	return code
}
