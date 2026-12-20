package main

import (
	"errors"
	"flag"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/fleetrune/fleetrune/internal/accepted"
	"github.com/fleetrune/fleetrune/internal/fleet"
	"github.com/fleetrune/fleetrune/internal/report"
)

// cmdReport shows a saved inventory as the report scan prints.
func cmdReport(args []string, e env) int {
	fs := newFlags("report")
	var client clientFlags
	client.register(fs)
	format := fs.String("format", "text", "")
	width := fs.Int("width", 0, "")
	color := fs.Bool("color", false, "")
	noColor := fs.Bool("no-color", false, "")
	all := fs.Bool("all-findings", false, "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return e.text(helpReport)
		}
		return usageErr(e, flagError(err), "report")
	}
	if msg := client.check(fs, format); msg != "" {
		return usageErr(e, msg, "report")
	}
	f, err := report.ParseFormat(*format)
	switch {
	case err != nil || *format == "":
		return usageErr(e, "--format must be text or markdown", "report")
	case f == report.FormatJSON:
		return usageErr(e, "--format must be text or markdown; the inventory file itself is the JSON", "report")
	case flagSet(fs, "width") && (*width < minWidth || *width > maxWidth):
		return usageErr(e, fmt.Sprintf("--width must be a number from %d to %d", minWidth, maxWidth), "report")
	case *color && *noColor:
		return usageErr(e, "use one of --color and --no-color", "report")
	case len(pos) == 0:
		return usageErr(e, "report needs the inventory file of one site: fleetrune report FILE.json", "report")
	case len(pos) > 1:
		return usageErr(e, fmt.Sprintf("report shows exactly one inventory, got %d arguments; for several sites use: fleetrune fleet summary", len(pos)), "report")
	}
	path := pos[0]
	if client.enabled() {
		sites, code := clientInputs(e, pos, client.expected != nil)
		if code != exitOK {
			return code
		}
		return client.write(e, nil, fleet.AsOf(sites, e.now()), func(h fleet.ClientHeader, _, group []fleet.Site) ([]byte, error) {
			return h.Reports(group), nil
		})
	}
	if isDir(path) {
		return fail(e, exitFatal, displayPath(path)+" is a directory; report shows one inventory file",
			"For every site in it: fleetrune fleet summary "+shellArg(path))
	}
	sites, errs := fleet.Load([]string{path})
	if len(errs) > 0 || len(sites) != 1 {
		reason, hints := "could not be loaded", []string(nil)
		if len(errs) > 0 {
			reason = loadReason(errs[0].Err)
			switch {
			case accepted.Recognise(path):
				reason, hints = "is an accepted vulnerabilities file, not an inventory", []string{"Check it with: fleetrune validate " + fileArg(path)}
			case !errors.Is(errs[0].Err, fleet.ErrNotFound):
				hints = []string{"An inventory is what fleetrune scan DIR --format=json and fleetrune scan-all write."}
			}
		}
		return fail(e, exitFatal, displayPath(path)+": "+reason, hints...)
	}
	opts := report.Options{AllFindings: *all, AsOf: e.now()}
	vars := e
	if *width > 0 {
		vars.getenv = func(k string) string {
			if k == "COLUMNS" {
				return fmt.Sprint(*width)
			}
			return e.getenv(k)
		}
	}
	if f == report.FormatText {
		opts.Color = *color || useColor(e.stdoutTTY, *noColor, e.getenv)
	}
	out, code := renderScan(vars, sites[0].Inv, f, opts)
	if code != exitOK {
		return code
	}
	if f == report.FormatText {
		staleWarnings(e, sites[0].Inv, siteSubject(deref(sites[0].Inv.Label), ""), nil)
	}
	return e.write(out)
}

// fileArg is shellArg with the placeholder FILE.
func fileArg(p string) string {
	if s := shellArg(p); s != "DIR" || strings.HasSuffix(filepath.Base(p), "DIR") {
		return s
	}
	return "FILE"
}
