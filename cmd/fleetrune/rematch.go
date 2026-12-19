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
	var data, packages listFlag
	fs.Var(&data, "advisories", "")
	fs.Var(&packages, "composer-advisories", "")
	var opts scanner.Options
	fs.StringVar(&opts.ExploitedPath, "exploited", "", "")
	fs.StringVar(&opts.AcceptedPath, "accepted", "", "")
	out := fs.String("out-dir", "", "")
	format := fs.String("format", "text", "")
	age := fs.String("max-collection-age", "", "")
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
	case len(data) != 1 || data.blank() || len(packages) > 1 || packages.blank():
		return usageErr(e, "give --advisories=FILE once and --composer-advisories=FILE at most once", "rematch")
	}
	opts.AdvisoryPaths = append(data, packages...)
	for _, name := range []string{"accepted", "exploited", "out-dir"} {
		value := fs.Lookup(name).Value.String()
		if flagSet(fs, name) && (strings.TrimSpace(value) == "" || strings.HasPrefix(value, "-")) {
			return usageErr(e, "--"+name+" needs a path", "rematch")
		}
	}
	maxAge := policy.DefaultMaxCollectionAge
	if flagSet(fs, "max-collection-age") {
		if maxAge, err = parseAge(*age); err != nil {
			return usageErr(e, "--max-collection-age must be a positive duration such as 7d, 36h or 90m", "rematch")
		}
	}
	paths, dir, problem := collectionPaths(pos[0])
	if problem != "" {
		return fail(e, exitFatal, problem)
	}
	// Check the whole set before writing. Keep only the names between
	// passes. At the fleet limit even the inputs can add up to 40 GiB.
	opts.Now = e.now()
	var single fleet.Site
	sites := make([]siteArg, len(paths))
	for i, path := range paths {
		s, err := loadCollection(path, opts.Now)
		if err != nil {
			return fail(e, exitFatal, displayPath(path)+": "+loadReason(err))
		}
		if len(paths) == 1 {
			single = s
		}
		sites[i] = siteArg{label: collectionName(s), where: displayPath(path)}
	}
	if opts.AcceptedPath != "" {
		if opts.Accepted, err = accepted.Load(opts.AcceptedPath, nil, opts.Now); err != nil {
			return acceptedFailure(e, err, "")
		}
		if code := checkGivenLabels(e, opts.Accepted, sites); code != exitOK {
			return code
		}
	}
	if opts.ExploitedPath != "" {
		if opts.Exploited, err = exploited.Load(opts.ExploitedPath, nil); err != nil {
			return exploitedFailure(e, err, "")
		}
	}
	names, warnings, problem := nameSites(sites)
	if problem != "" {
		return fail(e, exitFatal, problem)
	}
	for _, msg := range warnings {
		warn(e, "", msg)
	}
	var dest *outdir.Dir
	code := exitOK
	for i, path := range paths {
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
		start := time.Now()
		inv, err := scanner.Rematch(s.Inv, opts, maxAge)
		if err != nil {
			var se *scanner.Error
			if errors.As(err, &se) && se.Kind == scanner.KindDataset && se.Dataset == 2 {
				return fail(e, exitUsage, "--composer-advisories: "+se.Reason, se.Hints...)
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
					return fail(e, exitFatal, "--out-dir: "+err.Error())
				case errors.Is(err, outdir.ErrNotEmpty):
					return fail(e, exitUsage, "--out-dir must be new or empty")
				}
				return fail(e, exitUsage, "--out-dir: "+err.Error())
			}
			defer dest.Close()
		}
		if rc := writeRematch(e, inv, f, dest, names[i].file, dir, i, len(paths)); rc != exitOK {
			return rc
		}
		subject := siteSubject(s.Name, "")
		if f != report.FormatText {
			scanNotes(e, inv, time.Since(start), subject)
		}
		if inv.CollectionStale {
			warn(e, subject, report.CollectionWarning(inv))
		}
		if len(packages) > 0 && len(inv.Composer) == 0 {
			warn(e, subject, "Composer packages were not checked because the inventory lists none")
		}
		if opts.Accepted != nil {
			warnSeveral(e, subject, opts.Accepted)
		}
		code = max(code, scanExit(inv))
	}
	if opts.Accepted != nil {
		for _, w := range opts.Accepted.Warnings(len(paths) == 1) {
			warn(e, "", w)
		}
	}
	return code
}

func collectionPaths(path string) ([]string, bool, string) {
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
	case len(list.names) == 0:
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

func writeRematch(e env, inv *model.Inventory, f report.Format, dest *outdir.Dir, name string, dir bool, i, n int) int {
	data, rc := renderScan(e, inv, report.FormatJSON, report.Options{})
	if rc != exitOK {
		return rc
	}
	if dest != nil {
		if err := dest.Write(name, data); err != nil {
			return fail(e, exitFatal, fmt.Sprintf("could not write %s into --out-dir", name))
		}
	}
	if f != report.FormatJSON {
		data, rc = renderScan(e, inv, f, report.Options{Color: useColor(e.stdoutTTY, false, e.getenv)})
		if rc != exitOK {
			return rc
		}
		if i > 0 && e.write([]byte("\n")) != exitOK {
			return exitFatal
		}
	} else if dir {
		if i == 0 && e.write([]byte("[\n")) != exitOK {
			return exitFatal
		}
		if i+1 < n {
			data = append(bytes.TrimSuffix(data, []byte("\n")), ',', '\n')
		} else {
			data = append(data, ']', '\n')
		}
	}
	return e.write(data)
}
