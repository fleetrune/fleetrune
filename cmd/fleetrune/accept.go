package main

import (
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/fleetrune/fleetrune/internal/accepted"
	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/exploited"
	"github.com/fleetrune/fleetrune/internal/fleet"
	"github.com/fleetrune/fleetrune/internal/outdir"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report"
)

func cmdAccept(args []string, e env) int {
	fs := newFlags("accept")
	var change accepted.Edit
	var path, from, by, listPath string
	var datasets listFlag
	// A repeated flag must not silently change a decision or its destination.
	value := func(name string, dest *string) {
		fs.Func(name, "", func(s string) error {
			if *dest != "" || strings.TrimSpace(s) == "" || strings.HasPrefix(s, "--") {
				return errors.New("invalid or repeated value")
			}
			*dest = s
			return nil
		})
	}
	value("file", &path)
	value("from-report", &from)
	value("exploited", &listPath)
	fs.Var(&datasets, "advisories", "")
	value("advisory", &change.AdvisoryID)
	value("type", &change.ComponentType)
	value("slug", &change.Slug)
	value("site", &change.Label)
	value("reason", &change.Reason)
	value("expires", &change.Expires)
	value("by", &by)
	list := fs.Bool("list", false, "")
	all := fs.Bool("all-sites", false, "")
	fs.BoolVar(&change.AcceptExploited, "accept-exploited", false, "")
	fs.BoolVar(&change.Remove, "remove", false, "")
	usage := func(msg string) int { return usageErr(e, msg, "accept") }
	pos, err := parseArgs(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		return e.text(helpAccept)
	}
	if err != nil {
		return usage(flagError(err))
	}
	if len(pos) > 0 {
		return usage("accept takes flags only")
	}
	now := e.now()
	if tilde(path) || tilde(from) {
		return usage("use paths without a leading ~")
	}
	if *list {
		if fs.NFlag() > 2 || fs.NFlag() == 2 && path == "" {
			return usage("use --list with --file only")
		}
		if path == "" {
			path = "accepted.json"
		}
		f, err := accepted.Load(path, nil, now)
		if err != nil {
			return fail(e, exitFatal, err.Error())
		}
		return e.write([]byte(f.List(now)))
	}
	switch {
	case path == "":
		return usage("give --file with the path of the accepted file")
	case change.AdvisoryID == "":
		return usage("give --advisory with the advisory ID")
	case *all && change.Label != "":
		return usage("use one of --site and --all-sites")
	case (change.ComponentType == "") != (change.Slug == ""):
		return usage("give --type and --slug together")
	case (from != "" || change.Remove) && (listPath != "" || len(datasets) > 0):
		return usage("use --exploited and --advisories only when adding without --from-report")
	case datasets.blank() || len(datasets) > policy.MaxWordPressDatasets+1:
		return usage("give --advisories=FILE once per dataset, up to eight for WordPress and one for Composer")
	case change.Remove && change.AcceptExploited:
		return usage("leave out --accept-exploited with --remove")
	case change.Remove && (change.Reason != "" || change.Expires != "" || by != ""):
		return usage("leave out --reason, --expires and --by with --remove")
	case !change.Remove && (!report.ValidReason(change.Reason) || change.Expires == ""):
		return usage("give a reason on one line with --reason and a last day with --expires=YYYY-MM-DD")
	case by != "" && !report.ValidReason(by):
		return usage("--by needs a name on one line")
	}
	if by != "" {
		change.Reason += " Reviewed by " + by + "."
	}
	if from != "" {
		sites, errs := fleet.Load([]string{from})
		if len(errs) > 0 {
			return fail(e, exitFatal, "--from-report: "+loadReason(errs[0].Err))
		}
		if err := change.FromInventory(sites[0].Inv, *all); err != nil {
			return acceptError(e, err)
		}
	}
	if change.ComponentType == "" {
		return usage("give --type and --slug or use --from-report")
	}
	if !*all && change.Label == "" {
		return usage("give --site or --all-sites, or use an inventory with a label")
	}
	if from == "" && !change.Remove {
		var list *exploited.File
		if listPath != "" {
			list, err = exploited.Load(listPath, nil)
			if err != nil {
				return fail(e, exitUsage, err.Error())
			}
		}
		if err := change.CheckData(datasets, list); err != nil {
			var file *advisory.FileError
			if errors.As(err, &file) {
				return fail(e, exitUsage, "--advisories="+displayPath(datasets[file.Index])+": "+file.Error())
			}
			return acceptError(e, err)
		}
	}
	if !change.Remove && !change.ExploitationChecked {
		fmt.Fprintln(e.stderr, "fleetrune: note: could not check for known exploitation. Use --from-report with an inventory made with --exploited.")
	}
	err = outdir.EditJSON(path, policy.MaxAcceptedBytes, func(data []byte) ([]byte, error) { return change.Apply(data, now) })
	if err != nil {
		return acceptError(e, err)
	}
	if change.Remove {
		return e.write([]byte("Removed the acceptance.\n"))
	}
	return e.write([]byte("Added the acceptance.\n"))
}

func acceptError(e env, err error) int {
	var ae *accepted.Error
	switch {
	case errors.As(err, &ae):
		return fail(e, exitUsage, ae.Reason, ae.Hints...)
	case errors.Is(err, errors.ErrUnsupported):
		return fail(e, exitFatal, "editing an accepted file needs Linux or macOS")
	case errors.Is(err, outdir.ErrBadName):
		return usageErr(e, "--file needs a simple name ending in .json", "accept")
	}
	return fail(e, exitFatal, "could not save the accepted file: "+err.Error())
}
