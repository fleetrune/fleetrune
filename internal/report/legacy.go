package report

import "github.com/fleetrune/fleetrune/internal/model"

// inventoryV10 is model.Inventory as schema 1.0 writes it: the same fields in
// the same order, without those added in 1.1. TestInventoryV10InStep fails
// when a field is added to one and not to the other.
type inventoryV10 struct {
	SchemaVersion  string                  `json:"schema_version"`
	ScannerVersion string                  `json:"scanner_version"`
	CollectedAt    string                  `json:"collected_at"`
	Label          *string                 `json:"label"`
	Status         string                  `json:"status"`
	WordPress      model.WordPress         `json:"wordpress"`
	Plugins        []model.Plugin          `json:"plugins"`
	Themes         []model.Theme           `json:"themes"`
	Composer       []model.ComposerPackage `json:"composer"`
	Advisories     *model.AdvisoryMeta     `json:"advisories"`
	Findings       []findingV10            `json:"findings"`
	Checks         []model.Check           `json:"checks"`
}

// findingV10 leaves out the 1.1 and 1.2 fields: the empty fields here hide the
// embedded ones of the same JSON name, and omitempty then drops them.
type findingV10 struct {
	model.Finding
	UpdateAdvice        *model.UpdateAdvice `json:"update_advice,omitempty"`
	OtherCVEs           []string            `json:"other_cves,omitempty"`
	SeveritySource      *string             `json:"severity_source,omitempty"`
	UpdateTo            *string             `json:"update_to,omitempty"`
	ComposerGroup       *string             `json:"composer_group,omitempty"`
	Malicious           bool                `json:"malicious,omitempty"`
	InstalledAs         *model.ComponentRef `json:"installed_as,omitempty"`
	AlsoReported        []model.OtherReport `json:"also_reported,omitempty"`
	KnownExploited      *model.Exploited    `json:"known_exploited,omitempty"`
	Accepted            *model.Acceptance   `json:"accepted,omitempty"`
	SuspendedAcceptance *model.Acceptance   `json:"suspended_acceptance,omitempty"`
	ExpiredAcceptance   *model.Acceptance   `json:"expired_acceptance,omitempty"`
}

// asV10 converts a schema 1.0 inventory for writing. Validate has
// made sure that nothing in it needs a 1.1 field.
func asV10(inv *model.Inventory) *inventoryV10 {
	out := &inventoryV10{
		SchemaVersion: inv.SchemaVersion, ScannerVersion: inv.ScannerVersion, CollectedAt: inv.CollectedAt,
		Label: inv.Label, Status: inv.Status, WordPress: inv.WordPress, Plugins: inv.Plugins, Themes: inv.Themes,
		Composer: inv.Composer, Advisories: inv.Advisories, Checks: inv.Checks,
	}
	if inv.Findings != nil {
		out.Findings = make([]findingV10, len(inv.Findings))
		for i, f := range inv.Findings {
			out.Findings[i] = findingV10{Finding: f}
		}
	}
	return out
}

// inventoryV11 is model.Inventory as schema 1.1 writes it: the same order,
// without fields added in 1.2 in the inventory and in each finding.
// TestInventoryV11InStep fails when a field is added to one and not to the other.
type inventoryV11 struct {
	SchemaVersion      string                  `json:"schema_version"`
	ScannerVersion     string                  `json:"scanner_version"`
	CollectedAt        string                  `json:"collected_at"`
	Label              *string                 `json:"label"`
	Status             string                  `json:"status"`
	WordPress          model.WordPress         `json:"wordpress"`
	Plugins            []model.Plugin          `json:"plugins"`
	Themes             []model.Theme           `json:"themes"`
	Composer           []model.ComposerPackage `json:"composer"`
	MissingSoftware    *int                    `json:"missing_software"`
	Advisories         *model.AdvisoryMeta     `json:"advisories"`
	ComposerAdvisories *model.AdvisoryMeta     `json:"composer_advisories"`
	KnownExploited     *model.ExploitedMeta    `json:"known_exploited"`
	AcceptedFile       bool                    `json:"accepted_file"`
	Findings           []findingV11            `json:"findings"`
	Checks             []model.Check           `json:"checks"`
}

// findingV11 leaves out the 1.2 field, as findingV10 does those of 1.1.
type findingV11 struct {
	model.Finding
	UpdateAdvice *model.UpdateAdvice `json:"update_advice,omitempty"`
}

// asV11 converts a schema 1.1 inventory for writing. Validate has made sure
// that nothing in it needs the 1.2 fields.
func asV11(inv *model.Inventory) *inventoryV11 {
	out := &inventoryV11{
		SchemaVersion: inv.SchemaVersion, ScannerVersion: inv.ScannerVersion, CollectedAt: inv.CollectedAt,
		Label: inv.Label, Status: inv.Status, WordPress: inv.WordPress, Plugins: inv.Plugins, Themes: inv.Themes,
		Composer: inv.Composer, MissingSoftware: inv.MissingSoftware, Advisories: inv.Advisories,
		ComposerAdvisories: inv.ComposerAdvisories, KnownExploited: inv.KnownExploited, AcceptedFile: inv.AcceptedFile,
		Checks: inv.Checks,
	}
	if inv.Findings != nil {
		out.Findings = make([]findingV11, len(inv.Findings))
		for i, f := range inv.Findings {
			out.Findings[i] = findingV11{Finding: f}
		}
	}
	return out
}
