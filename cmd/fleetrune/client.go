package main

import (
	"errors"
	"flag"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/fleet"
	"github.com/fleetrune/fleetrune/internal/outdir"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report"
)

// clientFlag refuses an empty or repeated selection. Neither may silently
// turn a report for one client into a report for another.
func clientFlag(fs *flag.FlagSet, dest *string) {
	fs.Func("client", "", func(s string) error {
		if *dest != "" || !report.ValidClient(s) {
			return errors.New("invalid or repeated client")
		}
		*dest = s
		return nil
	})
}

type clientFlags struct {
	name, outDir string
	audience     string
	header       fleet.ClientHeader
}

func (c *clientFlags) register(fs *flag.FlagSet) {
	clientFlag(fs, &c.name)
	fs.StringVar(&c.outDir, "out-dir", "", "")
	fs.StringVar(&c.audience, "audience", "", "")
	fs.StringVar(&c.header.Client, "client-name", "", "")
	fs.StringVar(&c.header.Agency, "agency-name", "", "")
}

func (c clientFlags) enabled() bool { return c.audience == "client" }

func (c clientFlags) check(fs *flag.FlagSet, format *string) string {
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

// clientInputs checks the whole input before selecting a client. A file
// that could not be read could belong to any of them.
func clientInputs(e env, paths []string) ([]fleet.Site, int) {
	var files []string
	for _, path := range paths {
		names, _, problem := collectionPaths(path)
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

type clientRenderer func(fleet.ClientHeader, []fleet.Site, []fleet.Site) ([]byte, error)

// write separates both months before matching sites. A label that changed
// hands must never bring the earlier client's findings into the new report.
func (c clientFlags) write(e env, before, after []fleet.Site, render clientRenderer) int {
	old, now := fleet.Clients(before), fleet.Clients(after)
	names := map[string]bool{}
	for name := range old {
		names[name] = true
	}
	for name := range now {
		names[name] = true
	}
	if c.name != "" {
		if !names[c.name] {
			return fail(e, exitFatal, "no inventory matches --client")
		}
		names = map[string]bool{c.name: true}
	}
	var dest *outdir.Dir
	if c.outDir == "" {
		if len(names) != 1 {
			return fail(e, exitUsage, "mixed client names: use --client=NAME or --out-dir=DIR")
		}
	} else {
		if names[""] {
			delete(names, "")
			warn(e, "", "skipped inventories without a client")
		}
		if len(names) == 0 {
			return fail(e, exitFatal, "no inventory has a client name")
		}
		dir, err := outdir.OpenReports(c.outDir)
		if err != nil {
			return fail(e, exitFatal, "--out-dir: "+err.Error())
		}
		defer dir.Close()
		dest = dir
	}
	for i, name := range slices.Sorted(maps.Keys(names)) {
		h := c.header
		if h.Client == "" {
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
			return e.write(data)
		}
		// The number also distinguishes names on a case-insensitive disk.
		file := fmt.Sprintf("%04d-%s.md", i+1, name)
		if err := dest.WriteReport(file, data); err != nil {
			return fail(e, exitFatal, "--out-dir: "+err.Error())
		}
	}
	return exitOK
}
