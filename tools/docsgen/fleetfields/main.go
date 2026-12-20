// Command fleetfields prints the fleet reference block for docsgen.
// Like the command help, it comes from a build of the requested source tree.
package main

import (
	"encoding/csv"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/fleet"
	"github.com/fleetrune/fleetrune/internal/report"
)

func main() {
	text, err := fleetFields()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Print(text)
}

// Read CSV headers from the renderer. Walk the JSON types instead of a
// sample so that even empty lists and null objects have their fields here.
func fleetFields() (string, error) {
	var b strings.Builder
	var objects []reflect.Type
	for _, v := range []struct {
		name string
		view any
	}{
		{"summary", fleet.FleetSummary{}},
		{"updates", fleet.ReleaseList{}},
		{"find", fleet.FindResult{}},
		{"components", fleet.ComponentMatrix{}},
		{"coverage", fleet.CoverageList{}},
		{"findings", fleet.FindingList{}},
		{"findings by site", fleet.FindingList{BySite: []fleet.SiteWork{}}},
		{"diff for two files", fleet.DiffResult{}},
		{"diff for two directories", fleet.FleetDiff{}},
	} {
		var out strings.Builder
		if err := fleet.Render(&out, v.view, fleet.FormatCSV, report.Options{}); err != nil {
			return "", err
		}
		header, err := csv.NewReader(strings.NewReader(out.String())).Read()
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "\n### Fields of %s\n\n| CSV column | Meaning |\n| --- | --- |\n", v.name)
		t := reflect.TypeOf(v.view)
		for _, name := range header {
			if err := fleetRow(&b, t.Name()+"CSV", name, ""); err != nil {
				return "", err
			}
		}
		// The site view only adds CSV columns. Its optional JSON fields
		// already appear in the findings table.
		if list, ok := v.view.(fleet.FindingList); ok && list.BySite != nil {
			continue
		}
		if err := fleetJSON(&b, t, &objects); err != nil {
			return "", err
		}
	}
	// One table per nested object, including objects shared by views.
	// A constraint can contain another constraint.
	for i := 0; i < len(objects); i++ {
		t := objects[i]
		fmt.Fprintf(&b, "\n### %s\n", objectNames[t.Name()])
		if err := fleetJSON(&b, t, &objects); err != nil {
			return "", err
		}
	}
	return b.String() + "\n", nil
}

func fleetJSON(b *strings.Builder, t reflect.Type, objects *[]reflect.Type) error {
	b.WriteString("\n| JSON field | Meaning |\n| --- | --- |\n")
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		// ComponentRef also serves composer_advisories. Those fields
		// never appear in a finding's installed_as.
		if !f.IsExported() || name == "-" || f.Tag.Get("within") != "" {
			continue
		}
		ft := f.Type
		list := ft.Kind() == reflect.Slice
		for ft.Kind() == reflect.Pointer || ft.Kind() == reflect.Slice {
			ft = ft.Elem()
		}
		link := ""
		if ft.Kind() == reflect.Struct {
			title := objectNames[ft.Name()]
			if title == "" {
				return fmt.Errorf("no fleet table name for %s", ft)
			}
			if !slices.Contains(*objects, ft) {
				*objects = append(*objects, ft)
			}
			link = fmt.Sprintf(" [%s](#%s)", title, strings.ReplaceAll(strings.ToLower(title), " ", "-"))
		}
		if f.Anonymous && name == "" && link != "" {
			fmt.Fprintf(b, "| All fields of%s | In this same object |\n", link)
			continue
		}
		if name == "" {
			return fmt.Errorf("missing JSON tag on %s.%s", t, f.Name)
		}
		if list {
			name += "[]"
		}
		if err := fleetRow(b, t.Name(), name, link); err != nil {
			return err
		}
	}
	return nil
}

func fleetRow(b *strings.Builder, owner, name, link string) error {
	key := strings.TrimSuffix(name, "[]")
	meaning := fleetMeanings[owner+"."+key]
	if meaning == "" {
		meaning = fleetMeanings[key]
	}
	if meaning == "" {
		return fmt.Errorf("no description for fleet field %s.%s", owner, name)
	}
	fmt.Fprintf(b, "| `%s` | %s%s |\n", name, meaning, link)
	return nil
}

var objectNames = map[string]string{
	"CoverageRow":        "Slug without advisory data",
	"ActivationLists":    "Saved activation lists",
	"Activation":         "Activation filter",
	"SiteWork":           "Work on a site",
	"ComponentWork":      "Work on a component",
	"SiteSummary":        "Site summary",
	"Totals":             "Summary totals",
	"SeverityCounts":     "Counts by severity",
	"ReleaseCoverage":    "Release coverage",
	"ComponentExposure":  "Vulnerable component",
	"ExpiringAcceptance": "Expiring acceptance",
	"VersionCount":       "Installed release",
	"Spelling":           "Version spelling",
	"ComponentRelease":   "Release comparison",
	"ComponentUsage":     "Component in use",
	"Query":              "Search terms",
	"Constraint":         "Version comparison",
	"Hit":                "Search result",
	"NotChecked":         "Missing list",
	"IncompleteList":     "Incomplete list",
	"PartlyChecked":      "Partial check",
	"MissingSoftware":    "Missing software",
	"FleetFinding":       "Finding on a site",
	"Finding":            "Finding details",
	"Exploited":          "Exploited vulnerability",
	"Acceptance":         "Acceptance details",
	"UpdateAdvice":       "Update advice",
	"OtherReport":        "Related advisory",
	"AdvisoryDate":       "Advisory date",
	"ComponentRef":       "Related component",
	"CoreChange":         "Core file change",
	"Change":             "Component change",
	"RaisedFinding":      "Raised severity",
	"SiteDiff":           "Changes on a site",
	"FleetDiffTotals":    "Comparison totals",
}

// Qualify a name when the same key means something else in another table.
var fleetMeanings = map[string]string{
	"activation_lists":                       "Only for sites with a saved list. Site, export date, age at the scan and names without a match, as a count. A stale list is marked.",
	"CoverageList.checked":                   "Sites with saved plugin coverage.",
	"CoverageList.without_coverage":          "Sites without a saved comparison. Their findings cannot answer this question.",
	"CoverageList.components":                "One entry per type, slug and site with no advisory record.",
	"directory":                              "With release data, not_listed for a slug missing from the directory and not_confirmed otherwise. Without release data, not_checked.",
	"active":                                 "Only with an activation filter. True for --active, false for --inactive. Both leave out unknown entries.",
	"advisory":                               "ID or CVE number given with --advisory. Absent without that filter.",
	"by_site":                                "Sites with open findings shown, in priority order. Only with --by=site.",
	"SiteWork.components":                    "Work for the rated open findings shown on this site.",
	"SiteWork.severity":                      "Highest severity among the open findings shown.",
	"SiteWork.known_exploited":               "Whether any open finding shown is known to be exploited.",
	"ComponentWork.component":                "Component name as shown in the work list.",
	"ComponentWork.action":                   "Update, Review or Remove.",
	"ComponentWork.installed_version":        "Installed version or multiple versions.",
	"ComponentWork.advisories":               "Distinct open advisories shown for the component.",
	"ComponentWork.known_exploited":          "Whether any of them is known to be exploited.",
	"update":                                 "Update advice including qualifications. Empty without a target.",
	"site_severity":                          "Highest severity among the site's open findings shown.",
	"site_exploited":                         "Whether any open finding shown on the site is known to be exploited.",
	"ComponentRef.component_type":            "Plugin or theme.",
	"OtherReport.component_type":             "Composer package or the same WordPress component.",
	"advisory_dates":                         "Only with several WordPress datasets. One entry per advisory dataset.",
	"AdvisoryDate.fetched_at":                "When this dataset was fetched.",
	"AdvisoryDate.stale":                     "Whether the dataset was stale when compared.",
	"FleetDiff.totals":                       "Counts across the fleet before filtering.",
	"FleetDiffTotals.findings_now_exploited": "Findings newly marked as exploited, including suspended acceptances.",
	"FleetDiffTotals.no_longer_accepted":     "Acceptances that expired or were withdrawn.",
	"Change.old_version":                     "Version in the earlier inventory.",
	"Finding.title":                          "Advisory title.",
	"site":                                   "Site name.",
	"name":                                   "Site name as shown in the fleet.",
	"file":                                   "Inventory file. An absolute path is shortened to the file name.",
	"wordpress":                              "Installed WordPress version.",
	"plugins":                                "Plugin entries, including must-use plugins.",
	"themes":                                 "Theme entries.",
	"critical":                               "Critical findings.",
	"high":                                   "High findings.",
	"medium":                                 "Medium findings.",
	"low":                                    "Low findings.",
	"unknown":                                "Informational notices.",
	"informational":                          "Open informational notices.",
	"status":                                 "Inventory status, complete or partial.",
	"incomplete_checks":                      "Checks that were partial or failed.",
	"collected_at":                           "When the scanner read the site.",
	"scan_age_days":                          "Whole days since collection when the view ran.",
	"dataset_fetched_at":                     "When the oldest WordPress dataset was fetched.",
	"dataset_stale":                          "Whether either advisory dataset was stale at comparison time.",
	"undetermined":                           "Components the advisory check could not compare.",
	"findings_without_fix":                   "Open rated findings without a listed fix above the installed version.",
	"accepted_critical":                      "Accepted critical findings.",
	"accepted_high":                          "Accepted high findings.",
	"accepted_medium":                        "Accepted medium findings.",
	"accepted_low":                           "Accepted low findings.",
	"accepted_informational":                 "Accepted informational notices.",
	"expired_acceptances":                    "Findings open again because acceptance expired.",
	"composer_dataset_fetched_at":            "When the Composer advisory data was fetched.",
	"known_exploited":                        "Open findings on the list of known exploited vulnerabilities.",
	"suspended_acceptances":                  "Findings open because the acceptance does not cover known exploitation.",
	"exploited_list_fetched_at":              "When the list of known exploited vulnerabilities was fetched.",
	"exploited_list_stale":                   "Whether that list was stale at comparison time.",
	"composer_listed_not_checked":            "Whether packages were listed without a check for vulnerabilities.",
	"missing_software":                       "Plugins and themes found only in the lockfile.",
	"core_differences":                       "Listed core files that differed or were missing on this site.",
	"sites_with_core_differences":            "Sites with at least one different or missing core file.",
	"rematched":                              "Whether saved versions were checked again.",
	"matched_at":                             "When the rematch ran.",
	"updates":                                "Installed entries with a newer release.",
	"core_behind":                            "Sites behind on their installed WordPress branch.",
	"core_newer_major":                       "Sites current on their branch with a newer major available.",
	"release_coverage":                       "Fleet counts, null without release data.",
	"FleetSummary.sites":                     "One row per inventory.",
	"totals":                                 "Counts across the fleet.",
	"top_components":                         "Components with open rated findings.",
	"core_versions":                          "WordPress releases in use.",
	"attribution":                            "Source notices to keep with the results.",
	"acceptances_expiring":                   "Acceptances ending soon, earliest first.",
	"findings":                               "Open findings by severity.",
	"accepted_findings":                      "Accepted findings by severity, counted separately.",
	"Totals.sites":                           "Inventories loaded.",
	"partial":                                "Sites with partial inventories.",
	"no_dataset":                             "Sites without an advisory dataset.",
	"sites_with_findings":                    "Sites with an open rated finding.",
	"composer_checked":                       "Sites with a list of packages and Composer advisory data.",
	"composer_only":                          "Sites checked only for Composer vulnerabilities.",
	"exploited_checked":                      "Sites checked against the list of known exploited vulnerabilities.",
	"sites_with_critical_or_high":            "Sites with an open critical or high finding.",
	"findings_repeated":                      "Extra entry files excluded from the count of rated open findings on each site.",
	"component_type":                         "Core, plugin, theme or Composer package.",
	"slug":                                   "Component slug, wordpress for core or vendor/package for Composer.",
	"sites":                                  "Site names for this entry.",
	"ComponentExposure.findings":             "Open rated findings on the listed sites.",
	"worst_severity":                         "Highest severity among open findings.",
	"fixed_in":                               "Highest fix listed by the matched advisories.",
	"fixed_in_spellings":                     "All spellings of that fix when there are several.",
	"fixed_in_branch_dependent":              "Whether the fix applies only to its own branch.",
	"some_unfixed":                           "Whether any matched advisory lacks a fix.",
	"malicious":                              "Whether the package itself is malicious.",
	"ComponentExposure.update_to":            "Common update target across the listed sites, when known.",
	"update_to_spellings":                    "All spellings of the common target when there are several.",
	"expires":                                "Last day the acceptance counts, in UTC.",
	"version":                                "Installed version.",
	"VersionCount.version":                   "Spelling chosen for this release.",
	"spellings":                              "All spellings and their sites when a release has more than one spelling.",
	"count":                                  "Number of distinct sites with this release.",
	"latest":                                 "Newest release in the supplied file.",
	"coverage":                               "Compared, a reason comparison was unavailable, or no_data.",
	"ReleaseList.coverage":                   "Counts across all sites.",
	"ReleaseList.components":                 "Entries grouped by component, release data and coverage.",
	"partial_sites":                          "Sites with partial inventories. Components may be missing.",
	"installed_version":                      "Installed version of the component.",
	"version_sites":                          "Distinct sites with this installed release.",
	"site_names":                             "Names of those sites, separated by `; `.",
	"sites_behind":                           "Sites with an older installed version than latest.",
	"ReleaseListCSV.sites_behind":            "Sites behind for this installed release only.",
	"known":                                  "Installed entries with a known public release, across the fleet.",
	"total":                                  "All installed entries across the fleet, including core on each site.",
	"stale_sites":                            "Sites whose release file was stale at collection.",
	"branch_latest":                          "Newest listed WordPress release on the installed branch.",
	"branch_status":                          "For a core update, behind on this branch or newer_major when current on it.",
	"note":                                   "Warning when several entries could be the main plugin file.",
	"also_written":                           "Other spellings of the installed release, separated by `; `.",
	"versions":                               "Installed releases with their sites.",
	"not_checked_source":                     "Entries outside the public comparison or with uncertain identity.",
	"not_listed":                             "Entries missing from the release file.",
	"no_data":                                "Entries from scans without release data.",
	"ReleaseCoverage.version_unknown":        "Entries with an unknown installed version.",
	"ReleaseCoverage.not_comparable":         "Entries whose versions cannot be ordered.",
	"ComponentMatrixCSV.sites":               "Distinct sites with the component, across all versions.",
	"ComponentUsage.sites":                   "Distinct sites with the component, across all versions.",
	"distinct_versions":                      "Installed releases, counting unknown once.",
	"drift_only":                             "Whether only components with more than one release were requested.",
	"site_count":                             "Sites with at least one component shown after filtering.",
	"components":                             "Plugins and themes grouped by type and slug.",
	"not_checked":                            "Requested lists unavailable to the scan.",
	"incomplete_lists":                       "Lists that were searched but may lack entries.",
	"list":                                   "Which list of components was affected.",
	"cause":                                  "Check and reason for the gap.",
	"query":                                  "Component and version filters.",
	"hits":                                   "Matches, including entries whose version could not be tested.",
	"inventories_searched":                   "Inventories with at least one requested list or a search for core.",
	"sites_with_other_versions":              "Sites with the component only in versions excluded by the filter.",
	"type":                                   "Requested component type or any.",
	"Query.slug":                             "Slug or pattern to match.",
	"constraint":                             "Version filter.",
	"op":                                     "Comparison operator, empty without a filter.",
	"Constraint.version":                     "Version to compare against.",
	"and":                                    "Next comparison that must also hold, or null.",
	"entry_id":                               "Plugin file relative to its plugin directory.",
	"kind":                                   "Plugin kind or Composer group, otherwise empty.",
	"Hit.findings":                           "Open finding count, null if unchecked.",
	"FindResultCSV.findings":                 "Open finding count, blank if unchecked.",
	"checked_by_hand":                        "Whether a Composer branch was checked by hand. The automatic comparison remains undetermined.",
	"Hit.undetermined":                       "Whether the advisory check could not compare this entry.",
	"FindResultCSV.undetermined":             "Whether the advisory check could not compare this entry.",
	"version_unknown":                        "Whether the version filter could not be applied.",
	"Hit.accepted_findings":                  "Accepted finding count, null if unchecked.",
	"FindResultCSV.accepted_findings":        "Accepted finding count, blank if unchecked.",
	"core_files":                             "Groups of core file differences.",
	"min_severity":                           "Filter applied to findings.",
	"FindingList.findings":                   "Open findings shown, most urgent first.",
	"FindingList.not_checked":                "Sites without a usable WordPress advisory check.",
	"composer_not_checked":                   "Sites without a usable Composer advisory check.",
	"exploited_not_checked":                  "Sites scanned without the list of known exploited vulnerabilities.",
	"FindingList.composer_listed_not_checked": "Sites with packages listed but no vulnerability check for them.",
	"FindingList.accepted_findings":           "Accepted findings that pass the same filter.",
	"FindingList.findings_left_out":           "Open findings omitted by the filters, once per component and site.",
	"findings_left_out":                       "Open findings omitted by the severity or advisory filter, counting each entry file.",
	"partly_checked":                          "Sites where a check may have missed something.",
	"FindingList.missing_software":            "Sites with plugins or themes found only in the lockfile.",
	"MissingSoftware.count":                   "Number of plugins and themes found only in the lockfile.",
	"CoreChange.count":                        "Full number of paths in this group.",
	"CoreChange.change":                       "Different, missing or resolved.",
	"paths":                                   "Sample of up to 20 paths.",
	"severity":                                "Severity rating, or unknown for an informational notice.",
	"fixed_version":                           "Lowest listed fix above the installed version, if any.",
	"cve":                                     "CVE number, if assigned.",
	"advisory_id":                             "Identifier assigned by the advisory source.",
	"cvss":                                    "CVSS base score when available.",
	"title":                                   "Advisory title or, on a core file row, a summary of the paths.",
	"confidence":                              "Low for a plugin with its own update source.",
	"source":                                  "Source of the advisory.",
	"reference":                               "Advisory link, or an empty string.",
	"fixed_version_branch_dependent":          "Whether the listed fix is specific to one release branch.",
	"acceptance":                              "Accepted, expired, suspended or blank.",
	"acceptance_expires":                      "Last day the acceptance counts, in UTC.",
	"acceptance_reason":                       "Reason given for the acceptance, if available.",
	"composer_group":                          "Runtime or development for a Composer package.",
	"other_cves":                              "Further CVE numbers for this vulnerability.",
	"also_reported":                           "Other WordPress or Composer reports of the same vulnerability.",
	"FindingListCSV.known_exploited":          "Whether a CVE matched the list. Blank without a list or CVE.",
	"DiffResultCSV.known_exploited":           "Whether a CVE matched the list. Blank without a list or CVE.",
	"FleetDiffCSV.known_exploited":            "Whether a CVE matched the list. Blank without a list or CVE.",
	"exploited_cve":                           "CVE that matched the list of known exploited vulnerabilities.",
	"exploited_date_added":                    "Day the publisher added that CVE to the list.",
	"exploited_ransomware":                    "Whether the list reports use in ransomware campaigns.",
	"update_to":                               "Highest listed fix for the component when the scan could confirm it.",
	"severity_source":                         "Other dataset that supplied the higher rating.",
	"accept_exploited":                        "Whether the acceptance explicitly covers known exploitation.",
	"Finding.known_exploited":                 "Matching list entry, null when no match was established.",
	"date_added":                              "Day the publisher added this CVE to the list.",
	"ransomware":                              "Whether the list reports use in ransomware campaigns.",
	"installed_as":                            "Plugin or theme also installed under the package name.",
	"ComponentRef.entry_id":                   "Always null for this link to a plugin or theme.",
	"accepted":                                "Acceptance that still counts.",
	"expired_acceptance":                      "Acceptance whose last day has passed.",
	"suspended_acceptance":                    "Acceptance set aside because of known exploitation.",
	"reason":                                  "Why the finding was accepted, if supplied.",
	"update_advice":                           "Advice from inventory 1.2, including later targets than the listed fixes.",
	"UpdateAdvice.version":                    "Suggested target, or the insufficient highest fix for none_known.",
	"instead_of":                              "Highest listed fix passed over for a later version.",
	"UpdateAdvice.state":                      "How well the data supports the target (clean, unfixed, uncertain or none_known).",
	"change":                                  "Kind of change on this row.",
	"old_version":                             "Previous version. On finding rows, the affected version.",
	"new_version":                             "Version in the later inventory.",
	"direction":                               "Upgrade or downgrade where the versions have an order.",
	"not_comparable":                          "Whether a version lacked an order.",
	"before_collected_at":                     "Collection time of the earlier inventory.",
	"after_collected_at":                      "Collection time of the later inventory.",
	"core":                                    "Change of WordPress version, if any.",
	"added":                                   "Components confirmed added.",
	"removed":                                 "Components confirmed removed.",
	"updated":                                 "Components whose versions changed.",
	"DiffResult.spellings":                    "Changes of spelling alone.",
	"SiteDiff.spellings":                      "Changes of spelling alone.",
	"not_seen_now":                            "Components missing from a later list that may be incomplete.",
	"not_known_before":                        "Components missing from an earlier list that may be incomplete.",
	"findings_compared":                       "Whether findings could be compared.",
	"same_collection":                         "Whether the reports compare the same collection after a rematch.",
	"findings_no_longer_in_data":              "Findings missing from the new data with no proof of a fix.",
	"findings_resolved":                       "Findings confirmed gone.",
	"findings_new":                            "Findings appearing for the first time in this comparison.",
	"notes":                                   "Limits of the comparison and differences between scans.",
	"warnings":                                "Warnings about reversed dates or differing labels, also on stderr.",
	"findings_accepted":                       "Previously open findings now accepted.",
	"acceptances_expired":                     "Findings whose acceptance expired between comparisons.",
	"acceptances_withdrawn":                   "Findings whose previous acceptance was removed.",
	"findings_now_exploited":                  "Findings newly marked as exploited, apart from suspended acceptances.",
	"acceptances_suspended":                   "Findings whose acceptance stopped counting because of known exploitation.",
	"findings_unconfirmed":                    "Earlier findings that could not be checked again.",
	"previous_severity":                       "Rating before the increase.",
	"problem":                                 "Problem code or name of a file that could not be loaded.",
	"findings_not_compared":                   "Open findings in the new scan without a comparable earlier check.",
	"new_only":                                "Whether the view was limited to changes needing attention.",
	"FleetDiff.sites":                         "Comparison results by site.",
	"files_not_loaded":                        "Files that could not be used.",
	"state":                                   "Whether compared, not compared, new or missing now.",
	"problems":                                "Codes for gaps in this comparison.",
	"problems_new":                            "Problems absent from the earlier scan.",
	"partial_cause":                           "What the later partial scan could not check.",
	"partial_cause_new":                       "Parts of that gap the earlier scan could check.",
	"SiteDiff.dataset_stale":                  "Whether the later scan had stale advisory data or a stale exploited list.",
	"different_advisory_data":                 "Whether the recorded details of the advisory data differed.",
	"severity_raised":                         "Open findings rated higher now.",
	"findings_not_checked_now":                "Number of earlier findings that could not be checked again.",
	"exploited_not_compared":                  "Whether the older scan lacked the list needed to compare exploitation marks.",
	"compared":                                "Sites compared.",
	"not_compared":                            "Sites that could not be compared.",
	"not_scanned_now":                         "Sites only in the earlier directory.",
	"new_sites":                               "Sites only in the later directory.",
	"sites_with_problems":                     "Sites with at least one comparison problem.",
	"sites_checked_less":                      "Sites missing now, with new gaps or with findings no longer checked.",
	"FleetDiffTotals.findings_new":            "New open findings across the fleet.",
	"findings_new_accepted":                   "New findings already accepted.",
	"component_changes":                       "Confirmed changes, excluding changes of spelling alone.",
	"components_not_seen_now":                 "Components that may have been removed.",
	"components_not_known_before":             "Components that may have been added.",
}
