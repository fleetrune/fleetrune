package scanner

import (
	"slices"
	"time"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/buildinfo"
	"github.com/fleetrune/fleetrune/internal/clock"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report"
)

// PrepareRematch reads the WordPress headers once for a fleet. The matcher
// checks each source again on the handle from which it reads the records.
func (opts *Options) PrepareRematch() error {
	n := len(opts.AdvisoryPaths)
	if opts.ComposerLast {
		n--
	}
	if n < 1 || n > policy.MaxWordPressDatasets {
		return usage(FieldAdvisories, "give one to eight WordPress datasets and optionally one for Composer packages")
	}
	var seen advisory.Sources
	sources := make([]string, n)
	for i, path := range opts.AdvisoryPaths[:n] {
		resolved, err := advisory.ResolvePath(path)
		if err != nil {
			return datasetErrorOf(*opts, i, err)
		}
		h, err := advisory.ReadHeader(resolved)
		if err != nil {
			return datasetErrorOf(*opts, i, err)
		}
		if h.Covers != model.CoversWordPress {
			return &Error{Kind: KindDatasets, Reason: "--advisories must cover core, plugins and themes"}
		}
		if err := seen.Add(h); err != nil {
			return &Error{Kind: KindDatasets, Reason: err.Error()}
		}
		sources[i] = h.Source
	}
	opts.wordPressSources = sources
	return nil
}

// RematchOrder keeps the first report of a shared CVE with the same
// source, even if the files have moved or the arguments changed order.
func (opts Options) RematchOrder(stored *model.Inventory) ([]int, error) {
	if opts.ReplaceAdvisories {
		return nil, nil
	}
	if stored.Advisories == nil {
		// A first comparison uses the first WordPress file only.
		return []int{0}, nil
	}
	var order []int
	for _, d := range report.Datasets(stored) {
		if d.Composer {
			continue
		}
		i := slices.Index(opts.wordPressSources, d.Source)
		if i < 0 {
			return nil, &Error{Kind: KindDatasets, Reason: "missing a WordPress source used by the inventory: " + d.Source}
		}
		order = append(order, i)
	}
	return order, nil
}

// Rematch validates and compares a stored collection with WordPress datasets and
// optionally one Composer dataset, in that order. Only the data options
// and clock are used. No path in the inventory is opened.
func Rematch(stored *model.Inventory, opts Options, maxAge time.Duration) (*model.Inventory, error) {
	now := opts.Now
	if now.IsZero() {
		now = clock.Now()
	}
	if err := report.Validate(stored); err != nil {
		return nil, err
	}
	if err := report.ValidateCollection(stored, now); err != nil {
		return nil, err
	}
	if err := checkMarkFiles(opts, ""); err != nil {
		return nil, err
	}
	if opts.wordPressSources == nil {
		if err := opts.PrepareRematch(); err != nil {
			return nil, err
		}
	}
	order, err := opts.RematchOrder(stored)
	if err != nil {
		return nil, err
	}
	opts.AdvisoryPaths = slices.Clone(opts.AdvisoryPaths)
	for i, path := range opts.AdvisoryPaths {
		resolved, err := advisory.ResolvePath(path)
		if err != nil {
			return nil, datasetErrorOf(opts, i, err)
		}
		opts.AdvisoryPaths[i] = resolved
	}
	if maxAge == 0 {
		maxAge = policy.DefaultMaxCollectionAge
	}
	collected, _ := report.ParseTime(stored.CollectedAt)
	// Keep the collection intact. No finding, mark or dataset from an
	// earlier comparison is evidence about the new data.
	inv := *stored
	// Only a new comparison can establish that a slug has no record.
	opts.PluginCoverage = stored.PluginCoverage != nil
	inv.Checks = slices.Clone(stored.Checks)
	inv.Findings, inv.Advisories, inv.ComposerAdvisories, inv.AdditionalAdvisories = nil, nil, nil, nil
	inv.AcceptedFile, inv.KnownExploited = false, nil
	// A branch checked by hand was checked against the old data only.
	opts.ComposerUnversioned = nil
	inv.MatchedBy = buildinfo.Version
	inv.Rematched, inv.MatchedAt = true, now.UTC().Format(time.RFC3339Nano)
	inv.CollectionStale = now.Sub(collected) > maxAge
	check, updates, err := matchAdvisories(&inv, opts, now, deadline(), order)
	if err != nil {
		return nil, err
	}
	// A rematch drops branch reviews. A failed match also drops saved
	// coverage. Keep activation states from the collection. finish
	// accounts for the client ID.
	if inv.SchemaVersion == model.SchemaVersionCoverage && len(inv.AdditionalAdvisories) == 0 && !inv.WordPress.Component && inv.PluginCoverage == nil && inv.WPCLI == nil {
		inv.SchemaVersion = model.SchemaVersionAdvice
		for item := range inv.Installations() {
			if item.Active != nil {
				inv.Extend13()
				break
			}
		}
	}
	for i, c := range inv.Checks {
		if c.ID == model.CheckAdvisories {
			inv.Checks[i] = check
		}
	}
	// WordPress data alone can leave a finding in 1.0 form even when
	// the input was 1.2 or later. Fill the extended lists on those findings too.
	if inv.Advised() {
		inv.Extend()
	} else {
		inv.Extend12()
	}
	// release_data and every release object describe the release file
	// at collection time. They stay as collected, like the components.
	return finish(&inv, opts, now, updates, nil)
}
