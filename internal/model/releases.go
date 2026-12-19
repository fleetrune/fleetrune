package model

import (
	"fmt"
	"iter"

	"github.com/fleetrune/fleetrune/internal/policy"
)

// ReleaseHints keeps only the facts needed during a scan. A malformed
// header and a missing one both give a null installed version in JSON.
type ReleaseHints struct {
	CustomThemes   map[string]bool // by theme slug
	InvalidThemes  map[string]bool
	InvalidPlugins map[string]bool // by standard plugin entry ID
	InvalidCore    bool
}

// ReleaseMeta describes the directory snapshot at scan time.
type ReleaseMeta struct {
	GeneratedAt string            `json:"generated_at"`
	Age         int               `json:"age"` // signed seconds
	Stale       bool              `json:"stale"`
	File        string            `json:"file"`
	Plugins     DirectoryCoverage `json:"plugins"`
	Themes      DirectoryCoverage `json:"themes"`
}

// DirectoryCoverage compares distinct slugs with the highest reported total.
type DirectoryCoverage struct {
	Records int `json:"records"`
	Results int `json:"results"`
}

// Covered uses the exact counts, before rounding for display.
func (d DirectoryCoverage) Covered() bool {
	return d.Records > 0 && d.Records <= d.Results && d.Results <= policy.MaxReleaseEntries &&
		d.Records*100 >= d.Results*99
}

func (d DirectoryCoverage) Percent() string {
	if d.Records == d.Results {
		return "100%"
	}
	// Do not round a small gap away.
	if d.Records*2000 >= d.Results*1999 {
		return "over 99.9%"
	}
	return fmt.Sprintf("%.1f%%", 100*float64(d.Records)/float64(d.Results))
}

// Release describes a listed version, independently of any advisory.
type Release struct {
	Latest      *string `json:"latest"`
	State       string  `json:"state"`
	RequiresWP  *string `json:"requires_wp"`
	RequiresPHP *string `json:"requires_php"`
}

const (
	ReleaseAvailable     = "update_available"
	ReleaseCurrent       = "up_to_date"
	ReleaseAhead         = "newer_than_listed"
	ReleaseNotListed     = "not_listed"
	ReleaseOwnSource     = "not_checked_source"
	ReleaseUnknown       = "version_unknown"
	ReleaseNotComparable = "not_comparable"
)

// Installation is one component, including those without a directory source.
type Installation struct {
	Type, Slug       string
	EntryID, Version *string
	Release          *Release
}

// Installations visits components in inventory order.
func (inv *Inventory) Installations() iter.Seq[Installation] {
	return func(yield func(Installation) bool) {
		if !yield(Installation{ComponentCore, "wordpress", nil, inv.WordPress.Version, inv.WordPress.Release}) {
			return
		}
		for i := range inv.Plugins {
			p := &inv.Plugins[i]
			if !yield(Installation{ComponentPlugin, p.Slug, &p.EntryID, p.Version, p.Release}) {
				return
			}
		}
		for _, t := range inv.Themes {
			if !yield(Installation{ComponentTheme, t.Slug, nil, t.Version, t.Release}) {
				return
			}
		}
		for i := range inv.Composer {
			p := &inv.Composer[i]
			if !yield(Installation{ComponentComposer, p.Name, nil, &p.Version, p.Release}) {
				return
			}
		}
	}
}
