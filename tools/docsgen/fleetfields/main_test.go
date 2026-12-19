package main

import (
	"strings"
	"testing"
)

func TestFleetFields(t *testing.T) {
	out, err := fleetFields()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"| `distinct_versions` |", "| `partial_cause` |", "| `exploited_ransomware` |", "| `branch_status` |", "| `severity_raised[]` |", "| `instead_of` |", "All fields of [Finding details]", "[Version comparison](#version-comparison)"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s", want)
		}
	}
}

func TestUndocumentedField(t *testing.T) {
	var b strings.Builder
	if err := fleetRow(&b, "View", "undocumented", ""); err == nil {
		t.Fatal("accepted a field with no description")
	}
}

func TestFleetFieldContexts(t *testing.T) {
	out, err := fleetFields()
	if err != nil {
		t.Fatal(err)
	}
	_, updates, _ := strings.Cut(out, "### Fields of updates\n")
	updates, _, _ = strings.Cut(updates, "\n### ")
	for _, want := range []string{"| `coverage` | Compared", "| `coverage` | Counts across all sites."} {
		if !strings.Contains(updates, want) {
			t.Errorf("missing %s", want)
		}
	}
	_, ref, _ := strings.Cut(out, "### Related component\n")
	ref, _, _ = strings.Cut(ref, "\n### ")
	if !strings.Contains(ref, "`entry_id`") || strings.Contains(ref, "`installed_version`") || strings.Contains(ref, "`composer_group`") {
		t.Errorf("installed_as has only the WordPress reference fields: %s", ref)
	}
}
