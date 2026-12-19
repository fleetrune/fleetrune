package main

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/pathid"
	"github.com/fleetrune/fleetrune/internal/scanner"
)

// siteName is what scan-all calls a site.
type siteName struct{ label, file string }

// genericNames are directory names that say nothing about the site in them.
var genericNames = []string{"public_html", "httpdocs", "htdocs", "html", "www", "web", "public", "wordpress", "wp", "site", "current"}

func generic(name string) bool { return slices.Contains(genericNames, strings.ToLower(name)) }

// maxLevelsUp is how many names above the site's directory a default label
// can start with.
const maxLevelsUp = 3

// defaultLabel is the label of a site without one: parts holds the names on
// the way to its directory, the last one first, and the label is made of the
// first used of them.
type defaultLabel struct {
	parts []string
	used  int
}

// newDefaultLabel looks at the path as given, without following symbolic
// links, but made absolute, so that "." has a name.
func newDefaultLabel(dir string) *defaultLabel {
	if pathid.IsHome(dir) {
		// Refused as a site, but a dry run still names it: not by the name of
		// the account.
		return &defaultLabel{parts: []string{"home"}, used: 1}
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	d := &defaultLabel{}
	for dir = filepath.Clean(dir); len(d.parts) <= maxLevelsUp; dir = filepath.Dir(dir) {
		b := filepath.Base(dir)
		if b == "." || b == string(filepath.Separator) {
			break
		}
		d.parts = append(d.parts, b)
	}
	if len(d.parts) == 0 {
		d.parts = []string{"site"}
	}
	d.longer()
	return d
}

// longer adds the name above, and more while that name is generic. It
// reports false when there is none left.
func (d *defaultLabel) longer() bool {
	if d.used == len(d.parts) {
		return false
	}
	for d.used++; d.used < len(d.parts) && generic(d.parts[d.used-1]); d.used++ {
	}
	return true
}

func (d *defaultLabel) String() string {
	names := slices.Clone(d.parts[:d.used])
	slices.Reverse(names)
	if s := strings.Join(names, "-"); scanner.ValidLabel(s) {
		return s
	}
	return fileStem(strings.Join(names, "-"))
}

// nameSites gives every site its label and file name. Neither depends on the
// order of the sites, so a result never moves to another site's name when the
// list changes. The exception is two sites that were given the same label, or
// labels with the same file name; a warning says so. problem is why the sites
// cannot be told apart.
func nameSites(sites []siteArg) (names []siteName, warnings []string, problem string) {
	return nameSitesWithHint(sites, "Give each site a label of its own in --sites-file")
}

func nameSitesWithHint(sites []siteArg, hint string) (names []siteName, warnings []string, problem string) {
	names = make([]siteName, len(sites))
	defaults := make([]*defaultLabel, len(sites))
	for i, s := range sites {
		names[i].label = s.label
		if s.label == "" {
			defaults[i] = newDefaultLabel(s.dir)
		}
	}
	// Sites with the same name all get a longer one, until no two are the same.
	// File names are compared without case: not every disk tells them apart.
	var groups map[string][]int
	key := func(i int) string { return strings.ToLower(fileStem(names[i].label)) }
	for again := true; again; {
		groups = map[string][]int{}
		for i, d := range defaults {
			if d != nil {
				names[i].label = d.String()
			}
			groups[key(i)] = append(groups[key(i)], i)
		}
		again = false
		for _, g := range groups {
			for _, i := range g {
				if len(g) > 1 && defaults[i] != nil && defaults[i].longer() {
					again = true
				}
			}
		}
	}
	for i := range sites {
		g := groups[key(i)]
		if len(g) > 1 && slices.ContainsFunc(g, func(j int) bool { return defaults[j] != nil }) {
			where := make([]string, len(g))
			for n, j := range g {
				where[n] = sites[j].where
			}
			return nil, nil, fmt.Sprintf("%s would get the same label, %s: %s", plural(len(g), "site", "sites"), siteSubject(names[i].label, ""), firstFew(where))
		}
	}
	for i, s := range sites {
		stem := fileStem(names[i].label)
		if g := groups[key(i)]; g[0] != i {
			base := stem
			for n := 2; groups[strings.ToLower(stem)] != nil; n++ {
				stem = fmt.Sprintf("%s-%d", base, n)
			}
			groups[strings.ToLower(stem)] = []int{i}
			why := "an earlier site has the same file name"
			if slices.ContainsFunc(g, func(j int) bool { return j < i && names[j].label == names[i].label }) {
				why = "the label is used by an earlier site too"
			}
			warnings = append(warnings, fmt.Sprintf("%s: %s: %s; its file is %s.json, and the order of the sites decides which file is which. %s",
				siteSubject(names[i].label, ""), s.where, why, stem, hint))
		}
		names[i].file = stem + ".json"
	}
	return names, warnings, ""
}
