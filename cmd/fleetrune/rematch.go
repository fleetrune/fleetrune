package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fleetrune/fleetrune/internal/accepted"
	"github.com/fleetrune/fleetrune/internal/clock"
	"github.com/fleetrune/fleetrune/internal/exploited"
	"github.com/fleetrune/fleetrune/internal/fleet"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/outdir"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report"
	"github.com/fleetrune/fleetrune/internal/scanner"
)

func cmdRematch(args []string, e env) int {
	fs := newFlags("rematch")
	var data, packages, ages listFlag
	fs.Var(&ages, "advisory-age", "")
	fs.Var(&data, "advisories", "")
	fs.Var(&packages, "composer-advisories", "")
	var opts scanner.Options
	fs.BoolVar(&opts.ReplaceAdvisories, "replace-advisories", false, "")
	fs.StringVar(&opts.ExploitedPath, "exploited", "", "")
	fs.StringVar(&opts.AcceptedPath, "accepted", "", "")
	out := fs.String("out-dir", "", "")
	format := fs.String("format", "text", "")
	age := fs.String("max-collection-age", "", "")
	advisoryAge := fs.String("max-advisory-age", "7d", "")
	pos, err := parseArgs(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		return e.text(helpRematch)
	}
	if err != nil {
		return usageErr(e, flagError(err), "rematch")
	}
	f, err := report.ParseFormat(*format)
	switch {
	case len(pos) != 1 || pos[0] == "":
		return usageErr(e, "rematch needs one inventory file or directory", "rematch")
	case err != nil || *format == "":
		return usageErr(e, "--format must be text, json or markdown", "rematch")
	case len(data) < 1 || len(data) > policy.MaxWordPressDatasets || data.blank() || len(packages) > 1 || packages.blank():
		return usageErr(e, "give --advisories=FILE one to eight times and --composer-advisories=FILE at most once", "rematch")
	}
	opts.ComposerLast = len(packages) > 0
	opts.AdvisoryPaths = append(data, packages...)
	for _, name := range []string{"accepted", "exploited", "out-dir"} {
		value := fs.Lookup(name).Value.String()
		if flagSet(fs, name) && (strings.TrimSpace(value) == "" || strings.HasPrefix(value, "-")) {
			return usageErr(e, "--"+name+" needs a path", "rematch")
		}
	}
	if opts.MaxAdvisoryAge, err = parseAge(*advisoryAge); err != nil {
		return usageErr(e, "--max-advisory-age must be a positive duration such as 7d, 36h or 90m", "rematch")
	}
	if opts.AdvisoryAges, err = advisoryAges(ages); err != nil {
		return usageErr(e, err.Error(), "rematch")
	}
	maxAge := policy.DefaultMaxCollectionAge
	if flagSet(fs, "max-collection-age") {
		if maxAge, err = parseAge(*age); err != nil {
			return usageErr(e, "--max-collection-age must be a positive duration such as 7d, 36h or 90m", "rematch")
		}
	}
	paths, dir, problem := collectionPaths(pos[0], false)
	if problem != "" {
		return fail(e, exitFatal, problem)
	}
	// Check the whole set before writing. Keep only the names between
	// passes. At the fleet limit even the inputs can add up to 40 GiB.
	opts.Now = e.now()
	var single fleet.Site
	code := exitOK
	sites := make([]siteArg, 0, len(paths))
	usable := paths[:0]
	for _, path := range paths {
		s, err := loadCollection(path, opts.Now)
		if dir && errors.Is(err, report.ErrFutureCollection) {
			code = fail(e, exitFatal, displayPath(path)+": skipped: "+err.Error())
			continue
		}
		if err != nil {
			return fail(e, exitFatal, displayPath(path)+": "+loadReason(err))
		}
		if len(usable) == 0 {
			if err := opts.PrepareRematch(); err != nil {
				return scanFailure(e, scanRequest{opts: opts}, err)
			}
		}
		if _, err := opts.RematchOrder(s.Inv); err != nil {
			return fail(e, exitUsage, displayPath(path)+": "+err.Error())
		}
		if len(paths) == 1 {
			single = s
		}
		usable = append(usable, path)
		sites = append(sites, siteArg{label: collectionName(s), where: displayPath(path)})
	}
	if len(usable) == 0 {
		return code
	}
	const labelHint = "Give each site a distinct label when collecting the inventories."
	if opts.AcceptedPath != "" {
		if opts.Accepted, err = accepted.Load(opts.AcceptedPath, nil, opts.Now); err != nil {
			return acceptedFailure(e, err, opts.AcceptedPath, "")
		}
		if code := checkGivenLabels(e, opts.Accepted, sites, labelHint); code != exitOK {
			return code
		}
	}
	if opts.ExploitedPath != "" {
		if opts.Exploited, err = exploited.Load(opts.ExploitedPath, nil); err != nil {
			return exploitedFailure(e, err, opts.ExploitedPath, "")
		}
	}
	names, warnings, problem := nameSitesWithHint(sites, labelHint)
	if problem != "" {
		return fail(e, exitFatal, problem)
	}
	for _, msg := range warnings {
		warn(e, "", msg)
	}
	render := report.Options{RefreshDirs: refreshDirs(opts), Color: useColor(e.stdoutTTY, false, e.getenv), ShownAttribution: map[string]bool{}}
	var dest *outdir.Dir
	for i, path := range usable {
		s := single
		if len(paths) > 1 {
			s, err = loadCollection(path, opts.Now)
			if err != nil {
				return fail(e, exitFatal, displayPath(path)+": "+loadReason(err))
			}
		}
		if collectionName(s) != names[i].label {
			return fail(e, exitFatal, fleet.ErrChanged.Error())
		}
		start := clock.Start()
		inv, err := scanner.Rematch(s.Inv, opts, maxAge)
		if err != nil {
			var se *scanner.Error
			if errors.As(err, &se) && se.Kind == scanner.KindDataset && opts.ComposerLast && se.Dataset == len(opts.AdvisoryPaths) {
				return fail(e, exitUsage, "--composer-advisories: "+se.Reason+": "+displayPath(packages[0]), se.Hints...)
			}
			return scanFailure(e, scanRequest{opts: opts}, err)
		}
		if i == 0 && *out != "" {
			dest, err = outdir.OpenEmpty(*out)
			if err != nil {
				switch {
				case errors.Is(err, errors.ErrUnsupported):
					return fail(e, exitFatal, "--out-dir is unavailable on this platform")
				case errors.Is(err, outdir.ErrNotWritable):
					return fail(e, exitFatal, "--out-dir: "+err.Error()+": "+displayPath(*out))
				case errors.Is(err, outdir.ErrNotEmpty):
					return fail(e, exitUsage, "--out-dir must be new or empty")
				}
				return fail(e, exitUsage, "--out-dir: "+err.Error()+": "+displayPath(*out))
			}
			defer dest.Close()
		}
		if rc := writeRematch(e, inv, f, render, dest, names[i].file, sites[i].where, dir, i, len(usable)); rc != exitOK {
			return rc
		}
		subject := siteSubject(s.Name, "")
		if f != report.FormatText || dest != nil {
			scanNotes(e, inv, clock.Since(start), subject, render.RefreshDirs)
		} else {
			staleWarnings(e, inv, subject, render.RefreshDirs)
		}
		if inv.CollectionStale {
			warn(e, subject, report.CollectionWarning(inv))
		}
		if opts.Accepted != nil {
			warnSeveral(e, subject, opts.Accepted)
		}
		code = max(code, scanExit(inv))
	}
	if opts.Accepted != nil {
		if code == exitFatal {
			opts.Accepted.Incomplete()
		}
		for _, w := range opts.Accepted.Warnings(len(paths) == 1) {
			warn(e, "", w)
		}
	}
	return code
}

func collectionPaths(path string, allowEmpty bool) ([]string, bool, string) {
	name := strings.TrimRightFunc(path, func(r rune) bool {
		return r < 128 && os.IsPathSeparator(uint8(r))
	})
	if name == "" || name == filepath.VolumeName(path) {
		name = path
	}
	st, err := os.Lstat(name)
	if err == nil && st.Mode()&os.ModeSymlink != 0 {
		return nil, false, "the inventory path is a symbolic link"
	}
	if err != nil || !st.IsDir() {
		return []string{path}, false, ""
	}
	list, ok := listJSON(path, fleet.MaxFiles, maxOdd)
	switch {
	case !ok:
		return nil, true, "the inventory directory could not be read"
	case len(list.odd) > 0:
		return nil, true, "could not load every inventory: " + firstFew(list.odd)
	case len(list.names) == 0 && !allowEmpty:
		return nil, true, "no inventory files in the directory"
	case len(list.names) > fleet.MaxFiles:
		return nil, true, fleet.ErrTooManyFiles.Error()
	}
	for i, name := range list.names {
		list.names[i] = filepath.Join(path, name)
	}
	return list.names, true, ""
}

func loadCollection(path string, now time.Time) (fleet.Site, error) {
	sites, errs := fleet.Load([]string{path})
	if len(errs) > 0 {
		return fleet.Site{}, errs[0].Err
	}
	s := sites[0]
	return s, report.ValidateCollection(s.Inv, now)
}

func collectionName(s fleet.Site) string {
	if s.Inv.Label != nil {
		return *s.Inv.Label
	}
	return s.Name
}

// Finish rendering before saving the file or starting the next array element.
// A later inventory can exceed the limit even when its input was small.
func writeRematch(e env, inv *model.Inventory, f report.Format, render report.Options, dest *outdir.Dir, name, input string, dir bool, i, n int) int {
	data, err := report.MarshalJSON(inv) // already validated by scanner.Rematch
	if err != nil {
		if dir && f == report.FormatJSON && i > 0 {
			if e.write([]byte("\n]\n")) != exitOK {
				return exitFatal
			}
		}
		problem := "could not render the report"
		if errors.Is(err, report.ErrOutputTooLarge) {
			problem = fmt.Sprintf("the inventory is larger than the %d MiB output limit", policy.MaxOutputBytes>>20)
		}
		written := plural(i, "inventory", "inventories") + " written to stdout"
		if dest != nil {
			written += " and --out-dir"
		}
		return fail(e, exitFatal, input+": "+problem+". Stopped after "+written+".")
	}
	output := data
	brief := dest != nil && f == report.FormatText
	if brief {
		output = []byte(name + ": " + siteLine(inv) + "\n")
	} else if f != report.FormatJSON {
		var rc int
		output, rc = renderScan(e, inv, f, render)
		if rc != exitOK {
			return rc
		}
	}
	if dest != nil {
		if err := dest.Write(name, data); err != nil {
			return fail(e, exitFatal, fmt.Sprintf("could not write %s into --out-dir", name))
		}
	}
	if f == report.FormatJSON && dir {
		separator := ",\n"
		if i == 0 {
			separator = "[\n"
		}
		if e.write([]byte(separator)) != exitOK {
			return exitFatal
		}
		if i+1 < n {
			output = bytes.TrimSuffix(data, []byte("\n"))
		} else {
			output = append(data, ']', '\n')
		}
	} else if !brief && i > 0 && e.write([]byte("\n")) != exitOK {
		return exitFatal
	}
	return e.write(output)
}
