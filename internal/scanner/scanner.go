// Package scanner runs one scan: it opens the scan root through fsread,
// inventories WordPress and (when asked) Composer, matches the result against
// a local advisory dataset, and returns an inventory that passes
// report.Validate.
//
// It does no I/O of its own beyond fsread, advisory.Match, resolving a
// symbolic link in the dataset path (advisory.ResolvePath: lstat and
// readlink only) and the file-identity location check of the dataset, the
// accepted file, the list of known exploited ones and
// the release, core checksums and WP-CLI files
// (internal/pathid, which only stats the path, its ancestors and the root).
// It also reads the start of a file given as a dataset that is not one, to say
// what it is (rawFeedHint).
// The caller reads the last five (internal/accepted, internal/exploited,
// internal/releases, internal/checksums, internal/wpcli). The scanner never writes and has no network or
// subprocess code.
package scanner

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	acceptedfile "github.com/fleetrune/fleetrune/internal/accepted"
	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/buildinfo"
	"github.com/fleetrune/fleetrune/internal/checksums"
	"github.com/fleetrune/fleetrune/internal/clock"
	"github.com/fleetrune/fleetrune/internal/composer"
	"github.com/fleetrune/fleetrune/internal/exploited"
	"github.com/fleetrune/fleetrune/internal/fsread"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/pathid"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/releases"
	"github.com/fleetrune/fleetrune/internal/report"
	"github.com/fleetrune/fleetrune/internal/safeopen"
	"github.com/fleetrune/fleetrune/internal/wordpress"
	"github.com/fleetrune/fleetrune/internal/wpcli"
)

// Options selects what one scan does.
type Options struct {
	Root, CoreDir, ContentDir string
	Component                 bool
	Slug                      string
	ComposerUnversioned       []string
	IncludeComposer           bool
	ComposerIfPresent         bool // enable the check only where composer.lock exists
	// NoComposerDev leaves the development packages of composer.lock out,
	// for a site deployed with composer install --no-dev. Needs
	// IncludeComposer.
	NoComposerDev bool
	// SiteRoots lets scan-all check the resolved path again before
	// opening it, in case a link changed since the initial checks.
	SiteRoots pathid.Directories
	// AdvisoryPaths are the datasets to match against, in argument order.
	// A rematch takes any Composer dataset last.
	AdvisoryPaths     []string
	ComposerLast      bool
	ReplaceAdvisories bool     // rematch with all the given WordPress files
	wordPressSources  []string // in argument order, set by PrepareRematch
	ReleasesPath      string
	Releases          *releases.File
	MaxReleaseAge     time.Duration
	AdvisoryAges      map[string]time.Duration // by dataset source
	MaxAdvisoryAge    time.Duration            // 0 = policy default
	Client            string                   // "" = no client
	Label             string                   // "" = no label
	Version           string                   // scanner version; "" = buildinfo.Version
	Now               time.Time                // collection time; zero = clock.Now()
	// Updates, when set, receives the confirmed update targets for the
	// report's action table (see advisory.Options.Updates).
	Updates        *[]advisory.UpdateTarget
	PluginCoverage bool
	MaxWPCLIAge    time.Duration
	// AcceptedPath is the accepted file as given, "" for
	// none, and Accepted is what accepted.Load read from it. Both or neither:
	// the caller reads the file once for all its scans, and Run refuses a
	// path that was not read.
	AcceptedPath string
	Accepted     *acceptedfile.File
	// ExploitedPath and Exploited are the same for the list of known exploited
	// vulnerabilities, read by exploited.Load.
	ExploitedPath string
	Exploited     *exploited.File
	// CoreChecksumsPath and CoreChecksums name a file or directory, read once
	// by checksums.Budget.Load and shared by sites that use the same file.
	CoreChecksumsPath string
	CoreChecksums     *checksums.Source
	// WPCLI is a saved list for this site only.
	WPCLIPath string
	WPCLI     *wpcli.File
}

// Kind classifies a scan error. The CLI maps kinds to exit codes; the
// error text never contains paths, OS errors or file content.
type Kind int

// Error kinds.
const (
	KindUsage          Kind = iota + 1 // invalid option: label, override, location of a file outside the site, age
	KindRootNotFound                   // the scan directory does not exist or is not a directory
	KindDataset                        // the advisory dataset is unreadable, invalid or over limits
	KindUnsupported                    // no supported WordPress layout found
	KindAmbiguous                      // more than one WordPress layout found
	KindUnsafeRoot                     // the filesystem root, the home directory or above it
	KindRootUnreadable                 // the scan directory could not be opened
	KindPlatform                       // confined reads are not supported on this OS
	KindDatasets                       // the datasets do not fit together, or not the options
	KindFatal                          // no usable result (internal error)
)

// Fields named in usage errors.
const (
	FieldClient     = "client"
	FieldLabel      = "label"
	FieldCoreDir    = "core-dir"
	FieldContentDir = "content-dir"
	FieldAdvisories = "advisories"
	FieldMaxAge     = "max-advisory-age"
	FieldAccepted   = "accepted"
	FieldExploited  = "exploited"
	// FieldNoComposerDev is --no-composer-dev.
	FieldNoComposerDev = "no-composer-dev"
	FieldRoot          = "root"
)

// Error is the only error type Run returns.
type Error struct {
	Kind  Kind
	Field string // for KindUsage: which option (Field* constants)
	// Reason is a fixed, controlled description safe to print.
	Reason string
	// Dataset is, for an error about one of several datasets, its number in
	// Options.AdvisoryPaths counted from 1; else 0.
	Dataset int
	// Hints are fixed follow-up lines safe to print; may be empty.
	Hints []string
	// Cause is the underlying sentinel (fsread, wordpress or advisory
	// errors), for errors.Is. Its text is not meant for display.
	Cause error
}

func (e *Error) Error() string { return e.Reason }
func (e *Error) Unwrap() error { return e.Cause }

func usage(field, reason string) *Error {
	return &Error{Kind: KindUsage, Field: field, Reason: reason}
}

// CheckReviewExpiry checks every date, including an entry overridden later.
func CheckReviewExpiry(values []string, now time.Time) error {
	if len(values) == 0 {
		return nil
	}
	if now.IsZero() {
		now = clock.Now()
	}
	latest := report.LatestExpiry(now)
	for _, v := range values {
		if _, until, _ := strings.Cut(v, "@"); until > latest {
			return usage("composer-unversioned", report.ExpiryLimitMessage(latest))
		}
	}
	return nil
}

// ValidateOptions checks everything about opts that can be checked without
// touching the filesystem. Run calls it first; the CLI also calls it for
// --dry-run.
func ValidateOptions(opts Options) error {
	if len(opts.AdvisoryPaths) > policy.MaxWordPressDatasets+1 {
		return usage(FieldAdvisories, "give at most eight WordPress datasets and one Composer dataset per site")
	}
	if opts.Root == "" || strings.IndexByte(opts.Root, 0) >= 0 {
		return usage(FieldRoot, "a scan directory is required")
	}
	if opts.Component {
		if opts.CoreDir != "" || opts.ContentDir != "" || opts.CoreChecksumsPath != "" || opts.WPCLIPath != "" || opts.ReleasesPath != "" {
			return usage("component", "cannot be combined with --core-dir, --content-dir, --core-checksums, --wp-cli or --releases")
		}
		if opts.Slug != "" && !advisory.ValidIdentifier(opts.Slug) {
			return usage("slug", "needs a plugin or theme slug. Give --slug=NAME if the directory name is unsuitable")
		}
	} else if opts.Slug != "" {
		return usage("slug", "needs --component")
	}
	if len(opts.ComposerUnversioned) > 0 {
		if _, ok := advisory.BranchReviews(opts.ComposerUnversioned); !ok {
			return usage("composer-unversioned", "needs vendor/package or vendor/package@YYYY-MM-DD")
		}
		if err := CheckReviewExpiry(opts.ComposerUnversioned, opts.Now); err != nil {
			return err
		}
		if !opts.IncludeComposer || len(opts.AdvisoryPaths) == 0 {
			return usage("composer-unversioned", "needs --include-composer and --advisories")
		}
	}
	if opts.Client != "" && !report.ValidClient(opts.Client) {
		return usage(FieldClient, "use 1 to 100 letters A-Z or a-z, digits, dots, underscores or hyphens, starting with a letter, digit or underscore")
	}
	if opts.Label != "" && !ValidLabel(opts.Label) {
		return usage(FieldLabel, "must be 1 to 100 printable characters (no control or invisible formatting characters)")
	}
	for _, o := range []struct{ field, v string }{{FieldCoreDir, opts.CoreDir}, {FieldContentDir, opts.ContentDir}} {
		if o.v == "" {
			continue
		}
		if !ValidOverride(o.v) {
			return usage(o.field, "must be a relative path inside the scan directory, using '/' (no leading '/', no '..', no empty or '.' parts except a lone '.')")
		}
	}
	if opts.MaxReleaseAge < 0 {
		return usage("max-release-age", "must not be negative")
	}
	if opts.MaxAdvisoryAge < 0 {
		return usage(FieldMaxAge, "must not be negative")
	}
	if opts.NoComposerDev && !opts.IncludeComposer {
		return usage(FieldNoComposerDev, "needs --include-composer: without it composer.lock is not read")
	}
	if (opts.AcceptedPath != "" || opts.Accepted != nil) && len(opts.AdvisoryPaths) == 0 {
		return usage(FieldAccepted, "needs --advisories=FILE: without a dataset there are no findings to accept")
	}
	if (opts.ExploitedPath != "" || opts.Exploited != nil) && len(opts.AdvisoryPaths) == 0 {
		return usage(FieldExploited, "needs --advisories=FILE: without a dataset there are no findings to mark")
	}
	return nil
}

// ComponentFolder gives the checkout name even when the argument is ".".
func (opts Options) ComponentFolder() string {
	path, err := filepath.Abs(opts.Root)
	if err != nil {
		return ""
	}
	return filepath.Base(path)
}

// ValidOverride reports whether a --core-dir or --content-dir value is an
// acceptable root-relative path.
func ValidOverride(p string) bool {
	return fsread.ValidRel(p) && !filepath.IsAbs(p) && !strings.Contains(p, "\\")
}

// ValidLabel reports whether s passes the inventory's label rule.
func ValidLabel(s string) bool {
	if s == "" || !utf8.ValidString(s) || utf8.RuneCountInString(s) > policy.MaxLabelLen {
		return false
	}
	// Reuse report.Validate so the CLI and the schema can never disagree.
	inv := minimalInventory()
	inv.Label = &s
	return report.Validate(inv) == nil
}

func minimalInventory() *model.Inventory {
	checks := []model.Check{}
	for _, id := range []string{model.CheckCore, model.CheckPlugins, model.CheckThemes, model.CheckComposer, model.CheckAdvisories} {
		checks = append(checks, model.Check{ID: id, Status: model.CheckOK, Skipped: []model.SkippedCount{}})
	}
	return &model.Inventory{
		SchemaVersion: model.SchemaVersion, ScannerVersion: "0.0.0", CollectedAt: "2026-01-01T00:00:00Z",
		Status: model.StatusComplete, WordPress: model.WordPress{Layout: model.LayoutStandard},
		Plugins: []model.Plugin{}, Themes: []model.Theme{},
		Checks: checks,
	}
}

// deadline is the scan deadline from the real clock (opts.Now may be fixed
// for reproducible output). Tests shorten it.
var deadline = func() time.Time { return clock.Deadline(policy.ScanDeadline) }

// checkMarkFiles refuses to skip a requested list. For a scan we also
// know the site root and can check the location of each file.
func checkMarkFiles(opts Options, root string) error {
	if (opts.AcceptedPath != "") != (opts.Accepted != nil) {
		return &Error{Kind: KindFatal, Reason: "internal error: the accepted file was not read; please report this"}
	}
	if root != "" && opts.Accepted != nil {
		if err := opts.Accepted.CheckOutside(root); err != nil {
			return &Error{Kind: KindUsage, Field: FieldAccepted, Reason: err.Error(), Cause: err}
		}
	}
	if (opts.ExploitedPath != "") != (opts.Exploited != nil) {
		return &Error{Kind: KindFatal, Reason: "internal error: the list of known exploited vulnerabilities was not read; please report this"}
	}
	if root != "" && opts.Exploited != nil {
		if err := opts.Exploited.CheckOutside(root); err != nil {
			return &Error{Kind: KindUsage, Field: FieldExploited, Reason: "the list of known exploited vulnerabilities must be outside the scan directory", Cause: err}
		}
	}
	return nil
}

// Run performs one scan. Every error is a *Error.
func Run(opts Options) (*model.Inventory, error) {
	if err := ValidateOptions(opts); err != nil {
		return nil, err
	}
	if (opts.WPCLIPath != "") != (opts.WPCLI != nil) {
		return nil, &Error{Kind: KindFatal, Reason: "internal error: the WP-CLI list was not read"}
	}
	if opts.WPCLI != nil && opts.WPCLI.CheckOutside(opts.Root) != nil {
		return nil, usage("wp-cli", "must be outside the scan directory")
	}
	if (opts.ReleasesPath != "") != (opts.Releases != nil) {
		return nil, &Error{Kind: KindFatal, Reason: "internal error: the release file was not read"}
	}
	if opts.Releases != nil && opts.Releases.CheckOutside(opts.Root) != nil {
		return nil, usage("releases", "must be outside the scan directory")
	}
	if err := checkMarkFiles(opts, opts.Root); err != nil {
		return nil, err
	}
	if (opts.CoreChecksumsPath != "") != (opts.CoreChecksums != nil) {
		return nil, &Error{Kind: KindFatal, Reason: "internal error: the core checksums file was not read"}
	}
	if opts.CoreChecksums != nil {
		if err := opts.CoreChecksums.CheckOutside(opts.Root); err != nil {
			return nil, usage("core-checksums", "must be outside the scan directory")
		}
	}
	now := opts.Now
	if now.IsZero() {
		now = clock.Now()
	}
	version := opts.Version
	if version == "" {
		version = buildinfo.Version
	}
	opts.AdvisoryPaths = slices.Clone(opts.AdvisoryPaths)
	for i, path := range opts.AdvisoryPaths {
		// The path may be a symbolic link; the location rule applies to the
		// file it names, and Match opens exactly that file (a link swapped in
		// later is refused, not followed).
		resolved, err := advisory.ResolvePath(path)
		if err != nil {
			// A path that cannot be resolved may still be inside the root by
			// its directory; say that first, as before.
			if lerr := checkDatasetLocation(opts.Root, path); lerr != nil {
				return nil, lerr
			}
			return nil, datasetErrorOf(opts, i, err)
		}
		if err := checkDatasetLocation(opts.Root, resolved); err != nil {
			return nil, err
		}
		if opts.SiteRoots.Containing(resolved) >= 0 {
			return nil, &Error{Kind: KindDatasets, Reason: "the advisory dataset is inside this site directory"}
		}
		opts.AdvisoryPaths[i] = resolved
	}
	if err := checkCoverage(opts); err != nil {
		return nil, err
	}

	dl := deadline()
	root, err := fsread.Open(opts.Root, fsread.Options{Deadline: dl})
	if err != nil {
		return nil, rootError(err)
	}
	defer root.Close()

	var wp wordpress.Result
	if opts.Component {
		wp, err = wordpress.ScanComponent(root, opts.ComponentFolder(), opts.Slug)
		if errors.Is(err, wordpress.ErrComponentSlug) {
			return nil, usage("slug", "needs a usable plugin or theme slug. Give --slug=NAME")
		}
		if err != nil {
			return nil, &Error{Kind: KindUnsupported, Reason: "could not identify a single plugin or theme", Cause: err}
		}
	} else {
		wp, err = wordpress.Scan(root, wordpress.Options{CoreDir: opts.CoreDir, ContentDir: opts.ContentDir})
	}
	if err != nil {
		problem := layoutError(err, opts)
		if problem.Kind == KindUnsupported && opts.CoreDir == "" && opts.ContentDir == "" {
			problem.Hints = wordpress.LayoutHints(root)
		}
		return nil, problem
	}

	inv := &model.Inventory{
		SchemaVersion:  model.SchemaVersion,
		ScannerVersion: version,
		CollectedAt:    now.UTC().Truncate(time.Second).Format(time.RFC3339),
		Client:         opts.Client,
		WordPress:      wp.WordPress,
		Plugins:        wp.Plugins,
		Themes:         wp.Themes,
		Checks:         append([]model.Check{}, wp.Checks...),
	}
	if opts.Label != "" {
		inv.Label = model.Str(opts.Label)
	}

	composerCheck := model.Check{ID: model.CheckComposer, Status: model.CheckSkipped, Reason: model.Str(model.ReasonNotEnabled), Skipped: []model.SkippedCount{}}
	if opts.IncludeComposer {
		inv.Composer, composerCheck = composer.Scan(root)
		// Only absence disables the optional check. A refused lockfile
		// still fails it. A saved inventory keeps the distinction.
		if opts.ComposerIfPresent && composerCheck.NoLockfile() {
			composerCheck.Reason = model.Str(model.ReasonOptionalNotFound)
		}
		if opts.NoComposerDev {
			inv.ComposerDevelopmentLeftOut = true
			if inv.Composer != nil {
				inv.Composer = slices.DeleteFunc(inv.Composer, func(p model.ComposerPackage) bool { return p.Group == model.ComposerDevelopment })
			}
		}
		inv.Composer, composerCheck = capComponents(inv, inv.Composer, composerCheck)
	}
	inv.Checks = append(inv.Checks, composerCheck)

	check, updates, err := matchAdvisories(inv, opts, now, dl, nil)
	if err != nil {
		return nil, err
	}
	inv.Checks = append(inv.Checks, check)

	if opts.WPCLI != nil {
		opts.WPCLI.Apply(inv)
		inv.WPCLI = opts.WPCLI.Metadata(inv, opts.MaxWPCLIAge)
	}
	if opts.CoreChecksums != nil {
		inv.Extend12()
		result, check := wordpress.VerifyChecksums(root, wp, opts.CoreChecksums)
		inv.CoreChecksums, inv.Checks[len(inv.Checks)-1] = result, check
		if check.Reason != nil && *check.Reason == model.ReasonVersionMismatch {
			inv.MismatchedChecksumVersion = model.Str(opts.CoreChecksums.Files[0].Version)
		}
	}
	return finish(inv, opts, now, updates, &wp.ReleaseHints)
}

func matchAdvisories(inv *model.Inventory, opts Options, now, dl time.Time, order []int) (model.Check, []advisory.UpdateTarget, error) {
	var updates []advisory.UpdateTarget
	if len(opts.AdvisoryPaths) == 0 {
		return model.Check{ID: model.CheckAdvisories, Status: model.CheckSkipped, Reason: model.Str(model.ReasonNoDataset), Skipped: []model.SkippedCount{}}, nil, nil
	}
	// Matching shares the scan's deadline: a hostile site and
	// dataset cannot make it run unbounded after the reads finished.
	c, err := advisory.Match(opts.AdvisoryPaths, inv, advisory.Options{
		WordPressSources: opts.wordPressSources, WordPressOrder: order,
		ComposerLast: opts.ComposerLast, Now: now, MaxAge: opts.MaxAdvisoryAge, Ages: opts.AdvisoryAges, Deadline: dl, Updates: &updates,
		PluginCoverage: opts.PluginCoverage, ComposerUnversioned: opts.ComposerUnversioned,
	})
	if err != nil {
		i := 0
		var fe *advisory.FileError
		if errors.As(err, &fe) {
			i = fe.Index
		}
		if errors.Is(err, advisory.ErrSourceChanged) || errors.Is(err, advisory.ErrSameCoverage) || errors.Is(err, advisory.ErrTooManyDatasets) {
			return model.Check{}, nil, &Error{Kind: KindDatasets, Reason: err.Error()}
		}
		if errors.Is(err, advisory.ErrWrongCoverage) {
			reason := "--advisories must cover core, plugins and themes"
			if opts.ComposerLast && i == len(opts.AdvisoryPaths)-1 {
				reason = "--composer-advisories must cover Composer packages"
			}
			return model.Check{}, nil, &Error{Kind: KindDatasets, Reason: reason}
		}
		return model.Check{}, nil, datasetErrorOf(opts, i, err)
	}
	return c, updates, nil
}

// A scan cannot use 1.2 with a dataset dated more than a day after
// collection. Keep the existing stale warning and partial result in an
// older format when the only new information would be optional details.
// If anything else needs 1.2, Validate still refuses the inconsistent dates.
func includeUncheckedRecords(inv *model.Inventory) bool {
	datasets := report.Datasets(inv)
	collected, _ := report.ParseTime(inv.CollectedAt)
	hasDetails := false
	for _, d := range datasets {
		fetched, _ := report.ParseTime(d.FetchedAt)
		if !inv.Rematched && fetched.Sub(collected) > policy.MaxClockSkew {
			for _, a := range datasets {
				for i := range a.Undetermined {
					a.Undetermined[i].Details = nil
				}
			}
			return false
		}
		for _, r := range d.Undetermined {
			hasDetails = hasDetails || len(r.Details) > 0
		}
	}
	return hasDetails
}

// finish applies marks and update advice in the same order for scans and
// comparisons of saved inventories. Only a scan has release hints: a
// rematch keeps the release comparison of the collection unchanged.
func finish(inv *model.Inventory, opts Options, now time.Time, updates []advisory.UpdateTarget, hints *model.ReleaseHints) (*model.Inventory, error) {
	inv.Status = statusOf(inv.Checks)
	if opts.Exploited != nil {
		opts.Exploited.Apply(inv, now, opts.MaxAdvisoryAge)
	}
	if opts.Accepted != nil {
		// Last, so that nothing above can depend on what is accepted, and an
		// acceptance can depend on what is known to be exploited.
		opts.Accepted.Apply(inv)
	}
	if inv.Client != "" {
		inv.Extend13()
	}
	if inv.ComposerDevelopmentLeftOut || needsCheckDetail(inv) || includeUncheckedRecords(inv) {
		// Without --core-checksums its sixth check is skipped.
		// A rematch keeps the stored reason.
		inv.Extend12()
	}
	if opts.Releases != nil && hints != nil {
		opts.Releases.Apply(inv, *hints, opts.MaxReleaseAge)
	}
	if inv.PluginCoverage != nil {
		inv.PluginCoverage.NotListed = inv.MissingFromDirectory()
	}
	if len(inv.AdditionalAdvisories) > 0 || inv.WordPress.Component || inv.HasBranchReview() || inv.PluginCoverage != nil || inv.WPCLI != nil {
		inv.Extend14()
	}
	if inv.Extended() {
		advisory.SetUpdates(inv, updates)
	}
	if opts.Updates != nil {
		*opts.Updates = updates
	}
	if err := report.Validate(inv); err != nil {
		var ve *report.ValidationError
		if errors.As(err, &ve) && (ve.Path == "advisories.fetched_at" || ve.Path == "composer_advisories.fetched_at" || strings.HasPrefix(ve.Path, "additional_advisories[") && strings.HasSuffix(ve.Path, ".fetched_at")) {
			return nil, &Error{Kind: KindDatasets, Reason: ve.Error(), Hints: []string{"Check the clocks and fetch the data again."}, Cause: err}
		}
		// Every part above produces schema-valid data; reaching this is a
		// bug, and an invalid inventory is no usable result.
		return nil, &Error{Kind: KindFatal, Reason: "internal error: the inventory failed validation (" + err.Error() + "); please report this", Cause: err}
	}
	return inv, nil
}

// needsCheckDetail reports a check that needs at least format 1.2.
func needsCheckDetail(inv *model.Inventory) bool {
	for _, c := range inv.Checks {
		if c.ReasonDetail != nil || c.NoLockfile() && *c.Reason == model.ReasonOptionalNotFound {
			return true
		}
	}
	return false
}

// capComponents enforces policy.MaxComponents over plugins, themes and
// Composer packages together. The WordPress parser shares the budget between
// plugins and themes only and the Composer parser has its own, so Composer,
// read last, is trimmed here.
func capComponents(inv *model.Inventory, pkgs []model.ComposerPackage, c model.Check) ([]model.ComposerPackage, model.Check) {
	room := policy.MaxComponents - len(inv.Plugins) - len(inv.Themes)
	if room < 0 {
		room = 0
	}
	if pkgs == nil || len(pkgs) <= room {
		return pkgs, c
	}
	pkgs = pkgs[:room:room]
	switch {
	case c.Reason == nil:
		c.Status, c.Reason = model.CheckPartial, model.Str(model.ReasonLimitReached)
	case *c.Reason != model.ReasonLimitReached:
		c.Status, c.Reason = model.CheckPartial, model.Str(model.ReasonMultipleReasons)
	}
	return pkgs, c
}

// statusOf applies the contract: partial if any check is partial or failed;
// skipped and stale checks do not make the inventory partial.
func statusOf(checks []model.Check) string {
	for _, c := range checks {
		if c.Status == model.CheckPartial || c.Status == model.CheckFailed {
			return model.StatusPartial
		}
	}
	return model.StatusComplete
}

// checkDatasetLocation refuses a dataset inside the scan root. The dataset
// is the one input read from outside the root (docs/reference/matching.md); keeping it
// out of the tree also keeps a site from supplying its own advisories.
// Run calls it with the path of the file at the end of any symbolic links.
//
// The test is by file identity (pathid.Inside: device and inode of the
// dataset's directory chain against the root), so another letter case on a
// case-insensitive filesystem, a symlink or a bind mount cannot get around
// it.
func checkDatasetLocation(root, dataset string) error {
	if inside, ok := pathid.Inside(dataset, root); ok && inside {
		return usage(FieldAdvisories, "the advisory dataset must be outside the scan directory")
	}
	return nil
}

// Check the source names and coverage before opening the site.
func checkCoverage(opts Options) error {
	var seen advisory.Sources
	for i, path := range opts.AdvisoryPaths {
		h, err := advisory.ReadHeader(path)
		if err != nil {
			return datasetErrorOf(opts, i, err)
		}
		if err := seen.Add(h); err != nil {
			switch {
			case errors.Is(err, advisory.ErrTooManyDatasets):
				return &Error{Kind: KindDatasets, Reason: err.Error()}
			case h.Covers == model.CoversComposer:
				return &Error{Kind: KindDatasets, Reason: "two --advisories datasets cover Composer packages"}
			default:
				return &Error{Kind: KindDatasets, Reason: "two --advisories datasets for core, plugins and themes have the same source",
					Hints: []string{"Give each WordPress dataset a different source."}}
			}
		}
		if h.Covers == model.CoversComposer && !opts.IncludeComposer {
			return &Error{Kind: KindDatasets, Reason: "an --advisories dataset covers Composer packages, but the scan does not read them",
				Hints: []string{"Add --include-composer, so that the scan reads composer.lock."}}
		}
	}
	if len(opts.ComposerUnversioned) > 0 && !seen.Composer {
		return usage("composer-unversioned", "needs a Composer advisory dataset")
	}
	return nil
}

func rootError(err error) *Error {
	switch {
	case errors.Is(err, errors.ErrUnsupported):
		return &Error{Kind: KindPlatform, Reason: "confined, read-only file access is not supported on this operating system", Cause: err}
	case errors.Is(err, fsread.ErrNotExist):
		return &Error{Kind: KindRootNotFound, Reason: "the scan directory does not exist", Cause: err}
	case errors.Is(err, fsread.ErrSpecial):
		return &Error{Kind: KindRootNotFound, Reason: "the scan path is not a directory", Cause: err}
	case errors.Is(err, fsread.ErrNameTooLong):
		return &Error{Kind: KindRootUnreadable, Reason: "the scan directory path is longer than the operating system accepts", Cause: err}
	case errors.Is(err, fsread.ErrUnsafePath):
		return &Error{Kind: KindUnsafeRoot, Reason: "refusing to scan the filesystem root, your home directory or a directory above it", Cause: err}
	case errors.Is(err, fsread.ErrPermission):
		return &Error{Kind: KindRootUnreadable, Reason: "the scan directory could not be opened (permission denied)", Cause: err}
	}
	return &Error{Kind: KindRootUnreadable, Reason: "the scan directory could not be opened", Cause: err}
}

func layoutError(err error, opts Options) *Error {
	switch {
	case errors.Is(err, wordpress.ErrAmbiguousLayout):
		return &Error{Kind: KindAmbiguous, Reason: "more than one WordPress installation found", Cause: err}
	case errors.Is(err, wordpress.ErrInvalidOverride):
		return &Error{Kind: KindUsage, Field: FieldCoreDir, Reason: "invalid --core-dir or --content-dir", Cause: err}
	}
	reason := "no supported WordPress layout found"
	if opts.CoreDir != "" {
		reason = "the --core-dir directory does not contain wp-includes/version.php"
	}
	return &Error{Kind: KindUnsupported, Reason: reason, Cause: err}
}

// recreateHint tells how to get a good dataset again.
var recreateHint = []string{
	"Copy the whole file again, or recreate it with fleetrune-advisories fetch (or convert).",
}

// datasetErrorOf is datasetError for dataset i, which it names when the scan
// was given several.
func datasetErrorOf(opts Options, i int, err error) *Error {
	e := datasetError(err)
	if errors.Is(err, advisory.ErrDatasetInvalid) && !advisory.IsTruncated(err) {
		if releases.Recognise(opts.AdvisoryPaths[i]) {
			e.Hints = []string{"Use --releases=FILE for a release file."}
		} else if hint := rawFeedHint(opts.AdvisoryPaths[i]); hint != "" {
			e.Hints = []string{hint}
		}
	}
	if len(opts.AdvisoryPaths) > 1 {
		e.Dataset = i + 1
	}
	return e
}

// rawFeedHint recognises a feed as its publisher offers it, by the start of the
// file, and says how to make a dataset of it; "" for any other file.
func rawFeedHint(path string) string {
	f, _, err := safeopen.Open(path, 0)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil || bytes.Contains(b, []byte(`"fleetrune-`)) {
		return ""
	}
	has := func(keys ...string) bool {
		for _, k := range keys {
			if !bytes.Contains(b, []byte(`"`+k+`"`)) {
				return false
			}
		}
		return true
	}
	switch {
	case bytes.HasPrefix(b, []byte("PK\x03\x04")):
		return "It is a zip file. If it is OSV's all.zip for Packagist, make a dataset of it first: fleetrune-advisories convert --source=osv-packagist --in=FILE --out=osv-packagist.json"
	case has("catalogVersion", "vulnerabilities"):
		return "It looks like CISA's own file. Make a list of it first: fleetrune-advisories convert --source=cisa-kev --in=FILE --out=cisa-kev.json; then give that with --exploited=FILE."
	case has("software", "affected_versions"):
		return "It looks like the feed as Wordfence publishes it. Make a dataset of it first: fleetrune-advisories convert --source=wordfence --in=FILE --out=wordfence.json"
	}
	return ""
}

func datasetError(err error) *Error {
	reason := "the advisory dataset is not a valid FleetRune dataset"
	hints := recreateHint
	switch {
	case errors.Is(err, advisory.ErrDatasetUnreadable):
		reason = "the advisory dataset could not be read (missing, not a regular file, or no permission)"
		hints = []string{"Check the --advisories path (ls -lL it); it must name a regular file, directly or through a symbolic link, not a directory or FIFO."}
	case errors.Is(err, advisory.ErrDatasetLinks):
		reason = fmt.Sprintf("the advisory dataset path leads through more than %d symbolic links, or they form a loop", safeopen.MaxLinks)
		hints = []string{"Point --advisories at the dataset file itself, or at a link that leads straight to it."}
	case errors.Is(err, advisory.ErrDatasetTooLarge):
		reason = "the advisory dataset is over the size or record limit"
	case advisory.IsTruncated(err):
		reason = "the advisory dataset file is incomplete: it ends in the middle (an interrupted download or copy?)"
	case advisory.IsEmpty(err):
		reason = "the advisory dataset has no records, so every site would look as if nothing were known against it"
	case errors.Is(err, advisory.ErrDatasetInvalid):
		// A DatasetError names a record number and a format field, never
		// file content.
		var de *advisory.DatasetError
		if errors.As(err, &de) {
			if w := de.Where(); w != "" {
				reason += " (" + w + ")"
				if de.Field == "format" && de.Record < 0 {
					hints = append([]string{"The list from fleetrune-advisories --source=cisa-kev is given with --exploited=FILE instead."}, recreateHint...)
				}
			}
		}
	}
	return &Error{Kind: KindDataset, Reason: reason, Hints: hints, Cause: err}
}
