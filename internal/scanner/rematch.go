package scanner

import (
	"slices"
	"time"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/buildinfo"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report"
)

// Rematch validates and compares a stored collection with WordPress datasets and
// optionally one Composer dataset, in that order. Only the data options
// and clock are used. No path in the inventory is opened.
func Rematch(stored *model.Inventory, opts Options, maxAge time.Duration) (*model.Inventory, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	if err := report.Validate(stored); err != nil {
		return nil, err
	}
	if err := report.ValidateCollection(stored, now); err != nil {
		return nil, err
	}
	if len(opts.AdvisoryPaths) < 1 || len(opts.AdvisoryPaths) > policy.MaxWordPressDatasets+1 {
		return nil, usage(FieldAdvisories, "give one to eight WordPress datasets and optionally one for Composer packages")
	}
	if err := checkMarkFiles(opts, ""); err != nil {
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
	check, updates, err := matchAdvisories(&inv, opts, now, deadline())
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
