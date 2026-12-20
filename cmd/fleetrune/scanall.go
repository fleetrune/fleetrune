package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/fleetrune/fleetrune/internal/accepted"
	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/buildinfo"
	"github.com/fleetrune/fleetrune/internal/checksums"
	"github.com/fleetrune/fleetrune/internal/exploited"
	"github.com/fleetrune/fleetrune/internal/fleet"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/optionfile"
	"github.com/fleetrune/fleetrune/internal/outdir"
	"github.com/fleetrune/fleetrune/internal/pathid"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/releases"
	"github.com/fleetrune/fleetrune/internal/report"
	"github.com/fleetrune/fleetrune/internal/safeopen"
	"github.com/fleetrune/fleetrune/internal/scanner"
	"github.com/fleetrune/fleetrune/internal/wpcli"
)

// siteArg is one site of a scan-all run.
type siteArg struct {
	advisories  []string
	unversioned []string
	label       string // as given, or "" for the default
	dir         string
	where       string // "argument 2" or "line 7", for messages
	// Options of this site only, from --sites-file: see siteOptions.
	client, coreDir, contentDir, checksumsPath, wpCLIPath string
	copyFailed, pluginCoverage                            bool
}

// scanAllRequest is a validated scan-all command line.
type scanAllRequest struct {
	out            string
	sites          []siteArg
	failOn         threshold
	opts           scanner.Options // shared options; site options are set for each job
	composer       bool
	dryRun         bool
	verbose        bool
	missing        bool
	pluginCoverage bool
}

func parseScanAll(args []string) (scanAllRequest, bool, error) {
	var req scanAllRequest
	fs := newFlags("scan-all")
	out := fs.String("out", "", "")
	var advisories, unversioned, ages listFlag
	fs.Var(&ages, "advisory-age", "")
	fs.Var(&unversioned, "composer-unversioned", "")
	fs.Var(&advisories, "advisories", "")
	fs.BoolVar(&req.pluginCoverage, "plugin-coverage", false, "")
	acceptedPath := fs.String("accepted", "", "")
	checksumPath := fs.String("core-checksums", "", "")
	releasePath := fs.String("releases", "", "")
	releaseLimit := fs.String("max-release-age", "7d", "")
	exploitedPath := fs.String("exploited", "", "")
	failOn := fs.String("fail-on", "", "")
	wpLimit := fs.String("max-wp-cli-age", "7d", "")
	maxAge := fs.String("max-advisory-age", "7d", "")
	var sitesFiles listFlag
	fs.Var(&sitesFiles, "sites-file", "")
	var composer, optional bool
	composerFlag(fs, &composer, &optional)
	noDev := fs.Bool("no-composer-dev", false, "")
	dryRun := fs.Bool("dry-run", false, "")
	fs.BoolVar(&req.verbose, "verbose", false, "")
	missing := fs.Bool("missing", false, "")
	fs.Bool("offline", false, "")
	fs.Bool("no-color", false, "") // accepted for symmetry with scan; scan-all output is never coloured
	pos, err := parseArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return req, true, nil
		}
		return req, false, errors.New(flagError(err))
	}
	// Stop before looking up any site, list or output path.
	if runtime.GOOS == "windows" {
		return req, false, errors.ErrUnsupported
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	for name, v := range map[string]string{"releases": *releasePath, "max-release-age": *releaseLimit, "out": *out, "core-checksums": *checksumPath, "accepted": *acceptedPath, "exploited": *exploitedPath, "fail-on": *failOn, "max-advisory-age": *maxAge, "max-wp-cli-age": *wpLimit} {
		if set[name] && strings.TrimSpace(v) == "" {
			return req, false, fmt.Errorf("--%s needs a value (--%s=VALUE)", name, name)
		}
	}
	if strings.HasPrefix(*checksumPath, "-") {
		return req, false, errors.New("--core-checksums needs a file or directory (--core-checksums=FILE or DIR)")
	}
	if sitesFiles.blank() {
		return req, false, errors.New("--sites-file needs a value (--sites-file=VALUE)")
	}
	if advisories.blank() {
		return req, false, errors.New("--advisories needs a value (--advisories=FILE)")
	}
	if _, ok := advisory.BranchReviews(unversioned); !ok {
		return req, false, errors.New("--composer-unversioned needs vendor/package or vendor/package@YYYY-MM-DD")
	}
	if req.verbose && !*dryRun {
		return req, false, errors.New("--verbose needs --dry-run")
	}
	if *missing {
		for name := range set {
			if !slices.Contains([]string{"missing", "out", "sites-file", "offline", "no-color"}, name) {
				return req, false, fmt.Errorf("--missing scans nothing: it takes only --out, --sites-file and site directories, not --%s", name)
			}
		}
	}
	if *out == "" {
		return req, false, errors.New("scan-all needs --out=DIR, the directory the inventories are written to (outside every site)")
	}
	if *failOn != "" {
		var ok bool
		if req.failOn, ok = parseThreshold(*failOn); !ok {
			return req, false, errors.New(failOnValues)
		}
	}
	if *noDev && !composer {
		return req, false, errors.New(noDevNeedsComposer)
	}
	releaseAge, err := releaseOptions(*releasePath, *releaseLimit)
	if err != nil {
		return req, false, err
	}
	wpAge, err := parseAge(*wpLimit)
	if err != nil {
		return req, false, errors.New(wpCLIAgeError)
	}
	age, err := parseAge(*maxAge)
	if err != nil {
		return req, false, errors.New("--max-advisory-age must be a positive duration such as 7d, 36h or 90m")
	}
	for i, p := range pos {
		if p == "" {
			return req, false, fmt.Errorf("argument %d: the site directory must not be empty", i+1)
		}
		req.sites = append(req.sites, siteArg{dir: p, where: fmt.Sprintf("argument %d", i+1)})
	}
	var seen []os.FileInfo
	for i, path := range sitesFiles {
		name := "--sites-file"
		if len(sitesFiles) > 1 {
			name = fmt.Sprintf("--sites-file number %d", i+1)
			// The same list twice would scan each of its sites twice, to two files.
			if fi, err := os.Stat(path); err == nil {
				if j := slices.IndexFunc(seen, func(o os.FileInfo) bool { return o != nil && os.SameFile(o, fi) }); j >= 0 {
					return req, false, fmt.Errorf("%s is the same file as number %d: give each list once", name, j+1)
				}
				seen = append(seen, fi)
			} else {
				seen = append(seen, nil)
			}
		}
		more, err := readSitesFile(path, name, *missing)
		if err != nil {
			return req, false, err
		}
		req.sites = append(req.sites, more...)
	}
	if len(req.sites) == 0 {
		return req, false, errors.New("scan-all needs at least one site directory (arguments or --sites-file=FILE); it never searches for sites")
	}
	if len(req.sites) > policy.MaxSitesFileLines {
		return req, false, fmt.Errorf("too many sites: at most %s per run", report.FormatInt(policy.MaxSitesFileLines))
	}
	for i := range req.sites {
		n := len(advisories) + len(req.sites[i].advisories)
		if n > policy.MaxWordPressDatasets+1 {
			return req, false, errors.New("give at most eight WordPress datasets and one Composer dataset per site")
		}
		if !*missing && n == 0 {
			switch {
			case req.failOn.findings():
				return req, false, errors.New(failOnNeedsDataset)
			case req.pluginCoverage:
				return req, false, errors.New("--plugin-coverage needs --advisories")
			case *acceptedPath != "":
				return req, false, errors.New(acceptedNeedsDataset)
			case *exploitedPath != "":
				return req, false, errors.New(exploitedNeedsDataset)
			case req.sites[i].pluginCoverage:
				return req, false, fmt.Errorf("%s: --plugin-coverage needs --advisories", req.sites[i].where)
			}
		}
		if (len(unversioned) > 0 || len(req.sites[i].unversioned) > 0) && !*missing && (!composer || n == 0) {
			return req, false, fmt.Errorf("%s: --composer-unversioned needs --include-composer and --advisories", req.sites[i].where)
		}
		if req.sites[i].checksumsPath == "" {
			req.sites[i].checksumsPath = *checksumPath
		}
	}
	if req.failOn.exploited && *exploitedPath == "" {
		return req, false, errors.New(failOnNeedsList)
	}
	if req.failOn.checksums && !slices.ContainsFunc(req.sites, func(s siteArg) bool { return s.checksumsPath != "" }) {
		return req, false, errors.New(failOnNeedsChecksums)
	}
	req.out, req.composer, req.dryRun, req.missing = *out, composer, *dryRun, *missing
	req.opts = scanner.Options{
		ComposerUnversioned: unversioned, MaxWPCLIAge: wpAge, ReleasesPath: *releasePath, MaxReleaseAge: releaseAge,
		IncludeComposer: composer, ComposerIfPresent: optional, NoComposerDev: *noDev,
		AdvisoryPaths: advisories, AcceptedPath: *acceptedPath, ExploitedPath: *exploitedPath,
		MaxAdvisoryAge: age, Version: buildinfo.Version,
	}
	if req.opts.AdvisoryAges, err = advisoryAges(ages); err != nil {
		return req, false, err
	}
	return req, false, nil
}

// readSitesFile reads "label<TAB>dir", "label dir" or "dir" lines. With a
// tab, the label may contain spaces; without one, the first space ends the
// label, so a directory with spaces needs a label before it. Blank lines
// and lines starting with '#' are ignored. Bounded by policy.MaxSitesFileBytes
// and policy.MaxSitesFileLines; errors name a line number, never content.
//
// With hosting (scan-all --missing), a list of which every line is "LABEL rsync
// FROM" or "LABEL sftp FROM" is read as examples/check-sites.sh reads its
// hosting.txt: the label is the first word, whatever spaces and tabs follow it.
// tests/integration has a test of both.
func readSitesFile(path, name string, hosting bool) ([]siteArg, error) {
	f, _, err := safeopen.Open(path, policy.MaxSitesFileBytes)
	if err != nil {
		switch {
		case errors.Is(err, safeopen.ErrTooLarge):
			return nil, fmt.Errorf("%s is larger than %d MiB", name, policy.MaxSitesFileBytes>>20)
		case errors.Is(err, safeopen.ErrNotExist):
			return nil, errors.New(name + " not found: " + displayPath(path))
		case errors.Is(err, safeopen.ErrNotRegular):
			return nil, errors.New(name + " is not a regular file: " + displayPath(path))
		}
		return nil, errors.New(name + " could not be read: " + displayPath(path))
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, policy.MaxSitesFileBytes+1))
	if err != nil {
		return nil, errors.New(name + " could not be read: " + displayPath(path))
	}
	if len(data) > policy.MaxSitesFileBytes {
		return nil, fmt.Errorf("%s is larger than %d MiB", name, policy.MaxSitesFileBytes>>20)
	}
	var out, copied []siteArg
	var optionErr error
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 4096), policy.MaxSitesFileBytes+1)
	n := 0
	for sc.Scan() {
		n++
		if n > policy.MaxSitesFileLines {
			return nil, fmt.Errorf("%s has more than %s lines", name, report.FormatInt(policy.MaxSitesFileLines))
		}
		line := strings.TrimSuffix(sc.Text(), "\r")
		where := fmt.Sprintf("%s line %d", name, n)
		if !utf8.ValidString(line) || strings.ContainsFunc(line, func(r rune) bool { return r < 0x20 && r != '\t' || r == 0x7f }) {
			return nil, fmt.Errorf("%s: invalid characters", where)
		}
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		var label, dir, options string
		if l, d, ok := strings.Cut(t, "\t"); ok {
			label, dir = strings.TrimSpace(l), strings.TrimSpace(d)
			// Options start at the first further tab that "--" follows.
			for i := 0; i < len(d); i++ {
				if d[i] == '\t' && strings.HasPrefix(strings.TrimLeft(d[i:], " \t"), "--") {
					dir, options = strings.TrimSpace(d[:i]), d[i:]
					break
				}
			}
		} else if l, d, ok := strings.Cut(t, " "); ok {
			label, dir = l, strings.TrimSpace(d)
		} else {
			dir = t
		}
		if dir == "" {
			return nil, fmt.Errorf("%s: no directory after the label", where)
		}
		if tilde(dir) {
			return nil, fmt.Errorf("%s: the directory starts with ~, which is not replaced in a file; write the whole path", where)
		}
		if label != "" && !scanner.ValidLabel(label) {
			return nil, fmt.Errorf("%s: invalid label (at most %d characters, no control or invisible characters)", where, policy.MaxLabelLen)
		}
		s := siteArg{label: label, dir: dir, where: where}
		// hosting.txt of check-sites.sh gives options to the copy, and is read
		// below: a mistake here counts only for a list of directories.
		if err := s.siteOptions(options); err != nil && optionErr == nil {
			optionErr = err
		}
		out = append(out, s)
		if w := strings.Fields(t); hosting && len(w) >= 3 && (w[1] == "rsync" || w[1] == "sftp") && scanner.ValidLabel(w[0]) {
			from := w[2:]
			for len(from) > 1 && strings.HasPrefix(from[0], "--") {
				from = from[1:]
			}
			copied = append(copied, siteArg{label: w[0], dir: strings.Join(from, " "), where: where})
		}
	}
	if err := sc.Err(); err != nil {
		return nil, errors.New(name + " could not be read: " + displayPath(path))
	}
	if len(copied) > 0 && len(copied) == len(out) {
		return copied, nil
	}
	if optionErr != nil {
		return nil, optionErr
	}
	return out, nil
}

// siteOptions sets the options of one site of --sites-file, the words after
// LABEL<TAB>DIR<TAB>: --client=ID, --core-dir=PATH and --content-dir=PATH as for scan, and
// --core-checksums=FILE, --wp-cli=FILE, --plugin-coverage or --copy-failed.
// --advisories and --composer-unversioned may repeat. Errors name the line, never content.
func (s *siteArg) siteOptions(text string) error {
	seen := map[string]bool{}
	for _, w := range strings.Fields(text) {
		name, value, hasValue := strings.Cut(w, "=")
		if name == "--advisories" {
			if value == "" || strings.HasPrefix(value, "-") || tilde(value) {
				return fmt.Errorf("%s: --advisories needs a file (--advisories=FILE)", s.where)
			}
			s.advisories = append(s.advisories, value)
			continue
		}
		if name == "--composer-unversioned" {
			if _, ok := advisory.BranchReviews([]string{value}); !ok {
				return fmt.Errorf("%s: --composer-unversioned needs vendor/package or vendor/package@YYYY-MM-DD", s.where)
			}
			s.unversioned = append(s.unversioned, value)
			continue
		}
		if seen[name] {
			return fmt.Errorf("%s: %s is there twice", s.where, name)
		}
		seen[name] = true
		switch {
		case name == "--client":
			if !report.ValidClient(value) {
				return fmt.Errorf("%s: --client needs a client ID of 1 to 100 letters A-Z or a-z, digits, dots, underscores or hyphens, starting with a letter, digit or underscore", s.where)
			}
			s.client = value
		case name == "--plugin-coverage" && !hasValue:
			s.pluginCoverage = true
		case name == "--wp-cli":
			if value == "" || strings.HasPrefix(value, "-") || tilde(value) {
				return fmt.Errorf("%s: --wp-cli needs a file (--wp-cli=FILE)", s.where)
			}
			s.wpCLIPath = value
		case name == "--core-checksums":
			if value == "" || strings.HasPrefix(value, "-") || tilde(value) {
				return fmt.Errorf("%s: --core-checksums needs a file or directory (--core-checksums=FILE or DIR)", s.where)
			}
			s.checksumsPath = value
		case name == "--copy-failed" && !hasValue:
			s.copyFailed = true
		case name == "--core-dir" || name == "--content-dir":
			if !hasValue || !scanner.ValidOverride(value) || strings.HasPrefix(value, "-") {
				return fmt.Errorf("%s: %s must be a relative path inside the site directory, using '/' (no leading '/', no '..', no empty or '.' parts except a lone '.')", s.where, name)
			}
			if name == "--core-dir" {
				s.coreDir = value
			} else {
				s.contentDir = value
			}
		default:
			return fmt.Errorf("%s: unknown option after the directory; a site takes only --advisories=FILE, --client=ID, --core-dir=PATH, --content-dir=PATH, --core-checksums=FILE, --wp-cli=FILE, --composer-unversioned=PACKAGE, --plugin-coverage and --copy-failed", s.where)
		}
	}
	return nil
}

// optionAfterSpace reports whether a directory of --sites-file ends in what
// looks like a site option after a space, as in "/srv/a --core-dir=wp". Such a
// directory may exist, so this is only a hint when it does not.
func optionAfterSpace(dir string) bool {
	words := strings.Split(dir, " ")
	for _, w := range words[1:] {
		name, _, _ := strings.Cut(w, "=")
		if name == "--advisories" || name == "--composer-unversioned" || name == "--client" || name == "--core-dir" || name == "--content-dir" || name == "--core-checksums" || name == "--wp-cli" || name == "--plugin-coverage" || name == "--copy-failed" {
			return true
		}
	}
	return false
}

// fileStem turns a label into the output file name stem: letters, digits,
// '.', '_' and '-' kept, every other run replaced by one '-', no leading
// '.' or '-', at most 100 characters; "site" when nothing is left.
func fileStem(label string) string {
	var b strings.Builder
	dash := false
	for _, r := range label {
		ok := r < utf8.RuneSelf && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-')
		switch {
		case ok:
			b.WriteRune(r)
			dash = false
		case !dash:
			b.WriteByte('-')
			dash = true
		}
	}
	s := strings.TrimLeft(b.String(), ".-")
	s = strings.TrimRight(s, ".-")
	if len(s) > 100 {
		s = strings.TrimRight(s[:100], ".-")
	}
	if s == "" {
		return "site"
	}
	return s
}

// outDirFailure reports why the --out directory was refused.
func outDirFailure(e env, out string, err error) int {
	switch {
	case errors.Is(err, outdir.ErrParentMissing):
		// mkdir -m sets the mode only of the folders it is given.
		missing := "FOLDER FOLDER/SUBFOLDER"
		if p := filepath.Dir(filepath.Clean(out)); shellArg(p) == p {
			missing = p
			for up := filepath.Dir(p); up != "." && !exists(up); up = filepath.Dir(up) {
				missing = up + " " + missing
			}
		}
		return fail(e, exitUsage, "--out: "+err.Error()+": "+displayPath(out),
			"Create every missing folder above it first, so that only you can read them: mkdir -p -m 700 "+missing)
	case errors.Is(err, outdir.ErrInsideRoot):
		return fail(e, exitUsage, "--out is inside a site directory that would be scanned",
			"scan-all never writes into a site. Pick a directory outside every site, e.g. --out=\"$HOME/fleetrune/inventories/$(date +%F)\"")
	case errors.Is(err, outdir.ErrNotDir), errors.Is(err, outdir.ErrEmpty):
		return usageErr(e, "--out: "+err.Error()+": "+displayPath(out), "scan-all")
	case errors.Is(err, outdir.ErrNotOwned), errors.Is(err, outdir.ErrWritableByOthers), errors.Is(err, outdir.ErrAncestorUnsafe):
		return fail(e, exitUsage, "--out: "+err.Error()+": "+displayPath(out),
			"Other users on this computer could then change or replace the inventories.",
			"Use a directory only you can write to, e.g. --out=\"$HOME/fleetrune/inventories/$(date +%F)\", or fix the permissions (chmod go-w).")
	}
	return fail(e, exitFatal, "--out: "+err.Error()+": "+displayPath(out), "Check the directory's permissions, or choose another --out.")
}

func insideSite(s siteArg, what string) string {
	return siteSubject(s.label, s.dir) + ": " + what + " is inside this site directory"
}

// checkGivenLabels refuses a run in which an entry of the accepted file names
// a label that was given to two sites: it could apply to the wrong one.
func checkGivenLabels(e env, f *accepted.File, sites []siteArg, hint string) int {
	where := map[string][]string{}
	for _, s := range sites {
		if s.label != "" {
			where[s.label] = append(where[s.label], s.where)
		}
	}
	for _, s := range sites {
		if w := where[s.label]; len(w) > 1 {
			if name := f.Names(s.label); name != "" {
				return fail(e, exitUsage, "accepted file: "+name+" is limited to the label "+siteSubject(s.label, "")+", which more than one site has ("+firstFew(w)+")",
					hint)
			}
		}
	}
	return exitOK
}

func firstFew(s []string) string {
	if more := len(s) - maxWarned; more > 0 {
		s = append(s[:maxWarned:maxWarned], report.FormatInt(more)+" more")
	}
	return strings.Join(s, ", ")
}

func cmdScanAll(args []string, e env) int {
	req, help, err := parseScanAll(args)
	if help {
		return e.text(helpScanAll)
	}
	if errors.Is(err, errors.ErrUnsupported) {
		return fail(e, exitFatal, "scan-all cannot check the owner and permissions of --out on Windows",
			"Use fleetrune scan DIR --format=json for one site at a time. Save the output outside every site.")
	}
	if err != nil {
		return usageErr(e, err.Error(), "scan-all")
	}
	if req.missing {
		return listMissing(req, e)
	}
	now := e.now()
	if err := scanner.CheckReviewExpiry(req.opts.ComposerUnversioned, now); err != nil {
		return usageErr(e, "--composer-unversioned "+err.Error(), "scan-all")
	}
	roots := make([]string, len(req.sites))
	paths := slices.Clone(req.opts.AdvisoryPaths)
	for i, s := range req.sites {
		if err := scanner.CheckReviewExpiry(s.unversioned, now); err != nil {
			return usageErr(e, s.where+": --composer-unversioned "+err.Error(), "scan-all")
		}
		roots[i] = s.dir
		paths = append(paths, s.advisories...)
	}
	// Check each file against every root, including sites on other lines.
	if len(paths) > 0 {
		req.opts.SiteRoots = pathid.Roots(roots)
	}
	seen := map[string]bool{}
	for _, path := range paths {
		if seen[path] {
			continue
		}
		seen[path] = true
		if !req.dryRun {
			if resolved, err := advisory.ResolvePath(path); err == nil {
				path = resolved
			}
		}
		if i := req.opts.SiteRoots.Containing(path); i >= 0 {
			s := req.sites[i]
			return fail(e, exitUsage, siteSubject(s.label, s.dir)+": the advisory dataset is inside this site directory",
				"Keep the dataset outside every site tree, e.g. ~/fleetrune/data/wordfence.json, so a site can never supply its own advisory data.")
		}
	}
	// The accepted file and the list of known exploited vulnerabilities are read
	// once, before anything is created: a mistake in one must not leave half a
	// run behind. A dry run only checks their place.
	if req.opts.AcceptedPath != "" {
		if req.dryRun {
			for i, r := range roots {
				if in, ok := pathid.Inside(req.opts.AcceptedPath, r); ok && in {
					return acceptedFailure(e, &accepted.InsideError{Root: i}, req.opts.AcceptedPath, insideSite(req.sites[i], "the accepted file"))
				}
			}
		} else if req.opts.Accepted, err = accepted.Load(req.opts.AcceptedPath, roots, e.now()); err != nil {
			inside := ""
			var ie *accepted.InsideError
			if errors.As(err, &ie) {
				inside = insideSite(req.sites[ie.Root], "the accepted file")
			}
			return acceptedFailure(e, err, req.opts.AcceptedPath, inside)
		}
	}
	if path := req.opts.ReleasesPath; path != "" {
		if req.dryRun {
			err = optionfile.CheckOutside(path, roots)
		} else {
			req.opts.Releases, err = releases.Load(path, roots, e.now())
		}
		if err != nil {
			return releaseFailure(e, err, path)
		}
	}
	if path := req.opts.ExploitedPath; path != "" {
		if req.dryRun {
			err = optionfile.CheckOutside(path, roots)
		} else {
			req.opts.Exploited, err = exploited.Load(path, roots)
		}
		if err != nil {
			inside := ""
			var ie *optionfile.InsideError
			if errors.As(err, &ie) {
				inside = insideSite(req.sites[ie.Root], "the list of known exploited vulnerabilities")
			}
			return exploitedFailure(e, err, req.opts.ExploitedPath, inside)
		}
	}
	// A list must be outside every site, including the other sites.
	var listsBudget wpcli.Budget
	lists := map[string]*wpcli.File{}
	for _, s := range req.sites {
		path := s.wpCLIPath
		if _, seen := lists[path]; path == "" || seen || s.copyFailed {
			continue
		}
		if req.dryRun {
			lists[path] = nil
			err = optionfile.CheckOutside(path, roots)
		} else {
			lists[path], err = listsBudget.Load(path, roots)
		}
		if err != nil {
			return wpCLIFailure(e, err, s.where)
		}
	}
	// Validate each distinct checksum file once, before creating --out.
	var budget checksums.Budget
	files := map[string]*checksums.Source{}
	for _, s := range req.sites {
		path := s.checksumsPath
		if _, seen := files[path]; path == "" || seen {
			continue
		}
		if len(files) >= policy.MaxChecksumFiles {
			return usageErr(e, fmt.Sprintf("%q: give at most %d different --core-checksums files per run", report.Sanitize(filepath.Base(path)), policy.MaxChecksumFiles), "scan-all")
		}
		if req.dryRun {
			files[path] = nil
			if err = optionfile.CheckOutside(path, roots); err != nil {
				err = fmt.Errorf("%q: %w", report.Sanitize(filepath.Base(path)), err)
			}
		} else {
			files[path], err = budget.Load(path, roots)
		}
		if err != nil {
			return checksumFailure(e, err, s.where, path)
		}
	}
	names, labelWarnings, problem := nameSites(req.sites)
	if problem != "" {
		return fail(e, exitUsage, problem, "Give each site a label of its own in --sites-file; a line is the label, a tab and the directory.")
	}
	if f := req.opts.Accepted; f != nil {
		if rc := checkGivenLabels(e, f, req.sites, "Give each site a label of its own in --sites-file, and name the right one in labels."); rc != exitOK {
			return rc
		}
	}
	var dir *outdir.Dir
	outExists := false
	if req.dryRun {
		// The same rules as a run, without creating or writing anything.
		if outExists, err = outdir.Check(req.out, roots); err != nil {
			return outDirFailure(e, req.out, err)
		}
	} else {
		if dir, err = outdir.Open(req.out, roots); err != nil {
			return outDirFailure(e, req.out, err)
		}
		defer dir.Close()
	}

	for _, w := range labelWarnings {
		warn(e, "", w)
	}
	type job struct {
		siteArg
		label, file string
	}
	jobs := make([]job, len(req.sites))
	for i, s := range req.sites {
		jobs[i] = job{siteArg: s, label: names[i].label, file: names[i].file}
	}

	if req.dryRun {
		if !req.verbose {
			return e.write([]byte(req.planTable(outExists, names)))
		}
		plans := make([]planJob, len(jobs))
		for i, j := range jobs {
			opts := req.opts
			opts.AdvisoryPaths = slices.Concat(req.opts.AdvisoryPaths, j.advisories)
			opts.Client = j.client
			opts.ComposerUnversioned = slices.Concat(req.opts.ComposerUnversioned, j.unversioned)
			opts.Root, opts.Label, opts.CoreDir, opts.ContentDir = j.dir, j.label, j.coreDir, j.contentDir
			opts.WPCLIPath, opts.WPCLI = j.wpCLIPath, lists[j.wpCLIPath]
			opts.CoreChecksumsPath, opts.CoreChecksums = j.checksumsPath, files[j.checksumsPath]
			plans[i] = planJob{label: j.label, client: j.client, file: j.file, plan: scanner.Plan(opts), given: j.coreDir != "" || j.contentDir != "", copyFailed: j.copyFailed, pluginCoverage: req.pluginCoverage || j.pluginCoverage}
		}
		return e.write([]byte(planAllText(termWidth(e.getenv), req.out, outExists, plans)))
	}

	code := exitOK
	worse := func(c int) {
		rank := map[int]int{exitOK: 0, exitPartial: 1, exitIncomplete: 2, exitFatal: 3, exitThreshold: 4}
		if rank[c] > rank[code] {
			code = c
		}
	}
	var sites []fleet.Site
	// However the run ends, the inventory that an earlier run left for a site
	// must not pass as the result of this one.
	written := map[string]bool{}
	defer func() {
		var renamed, left []string
		for _, j := range jobs {
			if written[j.file] {
				continue
			}
			if done, err := dir.Retire(j.file); err != nil {
				left = append(left, j.file)
			} else if done {
				renamed = append(renamed, j.file)
			}
		}
		if len(renamed) > 0 {
			warn(e, "", "not scanned or not written now, so their earlier inventories were renamed to NAME.json.old, which the fleet views do not read: "+firstFew(renamed))
		}
		if len(left) > 0 {
			warn(e, "", "not scanned or not written now, and what is there from an earlier run could not be renamed: "+firstFew(left)+
				". Delete it: the fleet views can take it for a new inventory")
		}
	}()
	// Status lines are written as each site finishes, so a long run shows
	// progress; a failed stdout write ends the run (exit code 4).
	say := func(format string, args ...any) bool {
		return e.write([]byte(fmt.Sprintf(format, args...))) == exitOK
	}
	for _, j := range jobs {
		subject := siteSubject(j.label, j.dir)
		if j.copyFailed {
			fail(e, exitFatal, subject+": not scanned, because the copy of this site failed",
				"Why it failed is in the error of the copy, above the scan. An older copy is never scanned in its place.",
				"See https://docs.fleetrune.com/troubleshooting/")
			worse(exitFatal)
			if !say("%s: not scanned (see the error above)\n", subject) {
				return exitFatal
			}
			continue
		}
		opts := req.opts
		opts.AdvisoryPaths = slices.Concat(req.opts.AdvisoryPaths, j.advisories)
		opts.Client = j.client
		opts.ComposerUnversioned = slices.Concat(req.opts.ComposerUnversioned, j.unversioned)
		opts.Root, opts.Label, opts.CoreDir, opts.ContentDir = j.dir, j.label, j.coreDir, j.contentDir
		opts.WPCLIPath, opts.WPCLI = j.wpCLIPath, lists[j.wpCLIPath]
		opts.CoreChecksumsPath, opts.CoreChecksums = j.checksumsPath, files[j.checksumsPath]
		opts.Now = e.now()
		opts.PluginCoverage = req.pluginCoverage || j.pluginCoverage
		inv, err := scanner.Run(opts)
		if err != nil {
			var se *scanner.Error
			if errors.As(err, &se) && (se.Kind == scanner.KindDataset || se.Kind == scanner.KindDatasets) {
				// A dataset error stops the run, including for a site option.
				scanFailureFor(e, scanRequest{dir: j.dir, opts: opts}, err, "")
				if len(sites) > 0 {
					fmt.Fprintf(e.stderr, "fleetrune: %s written before the dataset error are still in the output directory\n",
						plural(len(sites), "inventory", "inventories"))
				}
				return exitUsage
			}
			scanFailureFor(e, scanRequest{dir: j.dir, opts: opts, where: j.where}, err, subject)
			worse(exitFatal)
			if !say("%s: not scanned (see the error above)\n", subject) {
				return exitFatal
			}
			continue
		}
		data, rc := renderScan(e, inv, report.FormatJSON, report.Options{})
		if rc != exitOK {
			worse(exitFatal)
			if !say("%s: not written\n", subject) {
				return exitFatal
			}
			continue
		}
		if err := dir.Write(j.file, data); err != nil {
			fail(e, exitFatal, subject+": could not write "+j.file+" into the output directory")
			worse(exitFatal)
			if !say("%s: scanned, but %s could not be written\n", subject, j.file) {
				return exitFatal
			}
			continue
		}
		written[j.file] = true
		warnWPCLI(e, subject, opts.WPCLI, inv)
		warnReviews(e, subject, opts.ComposerUnversioned, inv)
		scanNotes(env{stdout: io.Discard, stderr: e.stderr, getenv: e.getenv}, inv, 0, subject, refreshDirs(opts))
		if opts.Accepted != nil {
			warnSeveral(e, subject, opts.Accepted)
		}
		sc := scanExit(inv)
		sc = failOnExit(e, inv, req.failOn, sc, subject)
		worse(sc)
		sites = append(sites, fleet.Site{Path: j.file, Name: fleet.SafeName(j.label), Inv: inv})
		if !say("%s: %s -> %s\n", subject, siteLine(inv), j.file) {
			return exitFatal
		}
		for _, line := range report.PluginCoverage(inv) {
			if !say("  %s\n", line) {
				return exitFatal
			}
		}
	}

	if f := req.opts.Accepted; f != nil {
		if len(sites) < len(jobs) {
			f.Incomplete()
		}
		for _, w := range f.Warnings(false) {
			warn(e, "", w)
		}
		// A default label never equals a given one, so the label is enough.
		var made []string
		for _, j := range jobs {
			if j.siteArg.label == "" && f.UsedLabel(j.label) {
				made = append(made, siteSubject(j.label, ""))
			}
		}
		if len(made) > 0 {
			warn(e, "", "accepted file: entries were used for site labels made by scan-all and not given by you: "+firstFew(made)+
				". Another site can get such a label when the list changes; set them in --sites-file")
		}
	}

	var status bytes.Buffer
	fmt.Fprintf(&status, "\nWrote %s to the output directory", plural(len(sites), "inventory", "inventories"))
	if n := len(jobs) - len(sites); n > 0 {
		fmt.Fprintf(&status, "; %s not scanned or not written", plural(n, "site was", "sites were"))
	}
	status.WriteString(".\n")
	if len(sites) > 0 {
		status.WriteString("\n")
		ropts := report.Options{Width: termWidth(e.getenv), Now: e.now()}
		if err := fleet.Render(&status, fleet.Summary(sites, e.now()), fleet.FormatText, ropts); err != nil {
			return fail(e, exitFatal, "could not render the fleet summary")
		}
	}
	if rc := e.write(status.Bytes()); rc != exitOK {
		return rc
	}
	return code
}

// siteLine is the one-line status of a scanned site.
func siteLine(inv *model.Inventory) string {
	wp := "unknown"
	if inv.WordPress.Version != nil {
		wp = report.Sanitize(*inv.WordPress.Version)
	}
	s := inv.Status + report.StaleStatus(inv) + ", WordPress " + wp + ", " + countText(len(inv.Plugins), inv.Plugins == nil, "plugin", "plugins") +
		", " + countText(len(inv.Themes), inv.Themes == nil, "theme", "themes")
	if x := inv.CoreChecksums; x != nil {
		s += fmt.Sprintf(", core checksums %s (%d compared, %d different, %d missing)", inv.Checks[len(inv.Checks)-1].Status, x.Compared, x.Different, x.Missing)
		if x.Reason != nil {
			s += ", " + *x.Reason
		}
	} else if inv.Advised() && deref(inv.Checks[5].Reason) != model.ReasonNotEnabled {
		s += ", core checksums partial (" + deref(inv.Checks[5].Reason) + ")"
	}
	if inv.Findings == nil {
		return s + ", no vulnerability check"
	}
	open, acc := report.CountedFindings(inv)
	rated, info := report.SplitInformational(open)
	s += ", " + plural(len(rated), "possible known vulnerability", "possible known vulnerabilities")
	if len(info) > 0 {
		s += " (+" + plural(len(info), "informational notice", "informational notices") + ")"
	}
	if inv.Advisories == nil {
		s += " (only Composer packages checked)"
	}
	s += exploitedCount(inv, open)
	if len(acc) > 0 {
		s += ", " + report.FormatInt(len(acc)) + " accepted"
	}
	return s
}
