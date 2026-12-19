package model

import "iter"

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
	GeneratedAt string `json:"generated_at"`
	Age         int    `json:"age"` // signed seconds
	Stale       bool   `json:"stale"`
	File        string `json:"file"`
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
