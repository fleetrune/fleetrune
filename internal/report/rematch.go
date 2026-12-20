package report

import (
	"fmt"
	"strings"
	"time"

	"github.com/fleetrune/fleetrune/internal/model"
)

// comparisonLines separates the age of the collection from the dates of
// the datasets. A saved report can be read long after either.
func comparisonLines(inv *model.Inventory, asOf time.Time) []string {
	collected, _ := ParseTime(inv.CollectedAt)
	matched, _ := ParseTime(inv.MatchedAt)
	if matched.After(asOf) {
		asOf = matched
	}
	days := (asOf.Unix() - collected.Unix()) / 86400
	age := plural(int(days), "day", "days") + " ago"
	if ahead := collected.Sub(asOf); ahead > 0 {
		age = fmt.Sprintf("in the future by %d h; check the clock", (ahead+time.Hour-1)/time.Hour)
	}
	date := FormatDate(inv.CollectedAt)
	line := fmt.Sprintf("Collected %s (%s)", date, age)
	if inv.Advisories == nil {
		line += ". The advisory comparison failed."
	} else {
		line += "; compared with advisory data from "
		if len(inv.AdditionalAdvisories) > 0 {
			line += inv.Advisories.Source + " "
		}
		line += FormatDate(inv.Advisories.FetchedAt)
		for _, d := range inv.AdditionalAdvisories {
			line += ", " + d.Source + " " + FormatDate(d.FetchedAt)
		}
		line += "."
	}
	lines := []string{line, "Component versions, plugin entry details and any Composer and core checksum results are from the collection on " + date + ". No site files were read again."}
	if inv.WordPress.Component {
		lines[1] = "The " + Subject(inv) + " and any locked packages are from the collection on " + date + ". No repository files were read again."
	}
	if inv.ComposerAdvisories == nil {
		lines = append(lines, "Composer packages were not checked against advisory data.")
	} else {
		lines = append(lines, "Composer advisory data from "+FormatDate(inv.ComposerAdvisories.FetchedAt)+".")
	}
	return lines
}

func comparisonBuilds(inv *model.Inventory) string {
	return "collected by FleetRune " + inv.ScannerVersion + ", compared by FleetRune " + inv.MatchedBy
}

// CollectionWarning says when a comparison used a list older than allowed.
func CollectionWarning(inv *model.Inventory) string {
	return "This comparison used a stale collection from " + FormatDate(inv.CollectedAt) + ". Scan the " + pick(inv.WordPress.Component, "repository", "site") + " again."
}

func comparisonWording(inv *model.Inventory, s string) string {
	if inv.Rematched {
		return strings.Replace(s, "this scan", "this comparison", 1)
	}
	return s
}
