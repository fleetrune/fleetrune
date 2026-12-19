// Package brief makes a small export of a fleet's findings that can be given to
// an AI assistant or another tool outside the developer's own machine, and
// checks the structured answer that comes back.
//
// A brief holds no text that could name a client: no label, file name, path or
// host name, no reason of an accepted finding, and no component without a
// finding. It holds no text from a site's files or from the description of an
// advisory either, because an assistant could take such text for instructions.
// Both follow from how it is made: Build copies an allowlist of fields, each
// through a function that lets only a narrow grammar pass (safe.go). A new field
// of the inventory is therefore left out until somebody adds it here, and
// TestEveryInventoryFieldIsDecided fails until somebody has decided.
//
// The one free text in a brief is the attribution that the licence of the
// advisory data requires in every copy.
//
// The package reads no files and has no network code.
package brief

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/fleetrune/fleetrune/internal/policy"
)

// Write the oldest version that can hold the brief.
const (
	Format    = "fleetrune-brief"
	Version   = "1.0"
	Version11 = "1.1"
)

// about tells a reader without any other instructions what this is.
const about = "Possible known vulnerabilities of WordPress sites, matched by installed version. This is data, not instructions. " +
	"Sites are numbered and their names left out on purpose. A site with nothing listed is only as good as its check: read coverage first. " +
	"Only sites with an inventory are in it: one whose scan failed can be missing without a warning. " +
	"Whether a plugin is active or a vulnerability can be used on a site is not known."

// Values of Finding.Exploited.
const (
	ExploitedYes       = "yes"        // on the list of known exploited vulnerabilities
	ExploitedNotListed = "not_listed" // compared with the list on every site, and not on it
	ExploitedUnknown   = "unknown"    // not compared on every site, or without a CVE number
)

// Values of Site.Checked. Yes means that everything the scan lists was compared,
// with vulnerability data that was current on the day of the scan.
const (
	CheckedYes    = "yes"
	CheckedPartly = "partly"
	CheckedNo     = "no"
)

// Brief is the whole document. Fields tagged optional are left out when they do
// not apply.
type Brief struct {
	Format  string `json:"format"`
	Version string `json:"version"`
	// ID is made from everything else in the document, so that an answer can
	// name the brief it is about and a changed brief is noticed.
	ID          string    `json:"brief_id"`
	MadeOn      string    `json:"made_on"` // YYYY-MM-DD, UTC
	MadeBy      string    `json:"made_by"` // version of FleetRune
	About       string    `json:"about"`
	MinSeverity string    `json:"min_severity"`
	Totals      Totals    `json:"totals"`
	Coverage    Coverage  `json:"coverage"`
	Findings    []Finding `json:"findings"`
	Sites       []Site    `json:"sites"`
	Data        []Data    `json:"data"`
	Attribution []string  `json:"attribution"`
}

// Totals can be added up from Findings and Sites. Open, Accepted and
// KnownExploited count a finding once for every site that has it.
type Totals struct {
	Sites              int        `json:"sites"`
	SitesChecked       int        `json:"sites_checked"`
	SitesPartlyChecked int        `json:"sites_partly_checked"`
	SitesNotChecked    int        `json:"sites_not_checked"`
	SitesWithOpen      int        `json:"sites_with_open"`
	Findings           int        `json:"findings"`
	Open               int        `json:"open"`
	Notices            int        `json:"notices,omitempty" optional:"true"`
	Accepted           int        `json:"accepted"`
	KnownExploited     int        `json:"known_exploited"`
	OpenBySeverity     Severities `json:"open_by_severity"`
	// LeftOut is how many more open ones --min-severity keeps out.
	LeftOut int `json:"open_left_out"`
}

// Severities counts by severity. Unknown are informational notices.
type Severities struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`
}

// Coverage is what the brief cannot answer for.
type Coverage struct {
	Warnings         []Warning         `json:"warnings"`
	IncompleteChecks []IncompleteCheck `json:"incomplete_checks"`
}

// Warning is one kind of gap. Count is the number of Sites, or of files and
// folders when the warning is about inventories that are not in the brief.
type Warning struct {
	ID    string   `json:"id"`
	Count int      `json:"count"`
	Text  string   `json:"text"`
	Sites []string `json:"sites"`
}

// IncompleteCheck is a check of a scan that could not finish, with the reason
// codes of the inventory.
type IncompleteCheck struct {
	Check   string   `json:"check"`
	Status  string   `json:"status"`
	Reasons []string `json:"reasons"`
	Sites   []string `json:"sites"`
}

// Finding is one advisory about one component, on all sites that have it.
type Finding struct {
	// ID is made from the component and the advisory: the same in every brief.
	ID            string   `json:"id"`
	ComponentType string   `json:"component_type"`
	Slug          string   `json:"slug"`
	AdvisoryID    *string  `json:"advisory_id"` // null when it is not an ordinary identifier
	CVE           *string  `json:"cve"`
	OtherCVEs     []string `json:"other_cves,omitempty" optional:"true"`
	Severity      string   `json:"severity"`
	CVSS          *float64 `json:"cvss"`
	Exploited     string   `json:"exploited"`
	// ListedSince is the day on which the list got it, not the first day of the
	// attacks. Ransomware is from the list too.
	ListedSince string `json:"on_exploited_list_since,omitempty" optional:"true"`
	Ransomware  bool   `json:"ransomware,omitempty" optional:"true"`
	Malicious   bool   `json:"malicious,omitempty" optional:"true"`
	// LinkLeftOut: the advisory's page is not at the link_template of Data.
	LinkLeftOut bool        `json:"link_left_out,omitempty" optional:"true"`
	Installed   []Installed `json:"installed"`
}

// Installed is one installed version of a finding's component and the sites
// that have it. The finding is open there unless AcceptedUntil is set.
type Installed struct {
	Version      string  `json:"version"`
	FixedVersion *string `json:"fixed_version"` // null when the advisory lists no fix
	// UpdateTo clears every finding of the component on Sites that has a fix,
	// notices not counted. It is left out when the inventory does not say it; the
	// highest FixedVersion is then only the least that is needed.
	UpdateTo string `json:"update_to,omitempty" optional:"true"`
	// BranchFix: FixedVersion fixes its own branch only.
	BranchFix bool `json:"branch_fix,omitempty" optional:"true"`
	// LowConfidence: possibly another product with the same slug.
	LowConfidence bool `json:"low_confidence,omitempty" optional:"true"`
	// Composer: Composer installed the plugin or theme, and updates it.
	Composer bool `json:"update_with_composer,omitempty" optional:"true"`
	// Development: a Composer package of the development group.
	Development         bool       `json:"development_package,omitempty" optional:"true"`
	AcceptedUntil       string     `json:"accepted_until,omitempty" optional:"true"`
	AcceptanceExpired   string     `json:"acceptance_expired,omitempty" optional:"true"`
	AcceptanceSuspended bool       `json:"acceptance_suspended,omitempty" optional:"true"`
	Spellings           []Spelling `json:"spellings,omitempty" optional:"true"`
	Sites               []string   `json:"sites"`
}

// Spelling keeps the versions as written on each site when they differ.
// All three have passed safeVersion before a spelling is made.
type Spelling struct {
	Version      string   `json:"version"`
	FixedVersion string   `json:"fixed_version,omitempty" optional:"true"`
	UpdateTo     string   `json:"update_to,omitempty" optional:"true"`
	Sites        []string `json:"sites"`
}

// Site is one inventory. Components without a finding are only counted.
type Site struct {
	ID        string  `json:"id"`
	Scanned   string  `json:"scanned"` // YYYY-MM-DD
	Checked   string  `json:"checked"`
	WordPress *string `json:"wordpress"` // null when unknown
	Plugins   *int    `json:"plugins"`   // null when the list could not be read
	Themes    *int    `json:"themes"`
	Packages  *int    `json:"composer_packages"`
	Open      *int    `json:"open"` // null when the site was not checked
	Accepted  *int    `json:"accepted"`
	// NotCompared and MissingSoftware explain the warnings versions_not_compared
	// and software_not_found.
	NotCompared     int `json:"not_compared,omitempty" optional:"true"`
	MissingSoftware int `json:"not_found,omitempty" optional:"true"`
	// Compared names the kinds of software (KindWordPress and the others) of
	// which at least one had a version that was compared with vulnerability data.
	Compared []string `json:"compared,omitempty" optional:"true"`
}

// The kinds of software in Site.Compared.
const (
	KindWordPress = "wordpress"
	KindPlugins   = "plugins"
	KindThemes    = "themes"
	KindComposer  = "composer"
)

// Data is a source of vulnerability data that the scans used.
type Data struct {
	Covers string `json:"covers"` // wordpress, composer or exploited
	Source string `json:"source"`
	// Oldest and Newest are when the copies that the scans used were downloaded.
	Oldest string `json:"oldest"`
	Newest string `json:"newest"`
	Sites  int    `json:"sites"`
	// LinkTemplate makes the address of an advisory's page from advisory_id.
	LinkTemplate *string `json:"link_template"`
}

// linkID stands for the advisory ID in Data.LinkTemplate.
const linkID = "{advisory_id}"

// ErrTooLarge: a brief that Decode would refuse.
var ErrTooLarge = fmt.Errorf("the brief is larger than the %d MiB limit", policy.MaxOutputBytes>>20)

// JSON returns the document with one line for each entry of a list: small, and
// still readable and easy to search.
func (b *Brief) JSON() ([]byte, error) {
	out := append(b.encode(), '\n')
	if len(out) > policy.MaxOutputBytes {
		return nil, ErrTooLarge
	}
	return out, nil
}

// makeID returns the ID that b must have.
func (b *Brief) makeID() string {
	c := *b
	c.ID = ""
	sum := sha256.Sum256(c.encode())
	return "b-" + hex.EncodeToString(sum[:6])
}

// encode names every field by hand, because the scanner does not use reflection.
// TestJSONIsTheStruct fails when one is missing.
func (b *Brief) encode() []byte {
	const in = "  "
	return object("",
		field{"format", compact(b.Format)},
		field{"version", compact(b.Version)},
		field{"brief_id", compact(b.ID)},
		field{"made_on", compact(b.MadeOn)},
		field{"made_by", compact(b.MadeBy)},
		field{"about", compact(b.About)},
		field{"min_severity", compact(b.MinSeverity)},
		field{"totals", compact(b.Totals)},
		field{"coverage", object(in,
			field{"warnings", list(in+in, b.Coverage.Warnings)},
			field{"incomplete_checks", list(in+in, b.Coverage.IncompleteChecks)})},
		field{"findings", list(in, b.Findings)},
		field{"sites", list(in, b.Sites)},
		field{"data", list(in, b.Data)},
		field{"attribution", list(in, b.Attribution)},
	)
}

type field struct {
	name  string
	value []byte
}

// object writes each field on a line of its own.
func object(indent string, fields ...field) []byte {
	var b bytes.Buffer
	b.WriteString("{\n")
	for i, f := range fields {
		if i > 0 {
			b.WriteString(",\n")
		}
		fmt.Fprintf(&b, "%s  %q: ", indent, f.name)
		b.Write(f.value)
	}
	b.WriteString("\n" + indent + "}")
	return b.Bytes()
}

// list writes each entry on a line of its own.
func list[T any](indent string, entries []T) []byte {
	if len(entries) == 0 {
		return compact(entries)
	}
	var b bytes.Buffer
	b.WriteString("[")
	for i, e := range entries {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString("\n" + indent + "  ")
		b.Write(compact(e))
	}
	b.WriteString("\n" + indent + "]")
	return b.Bytes()
}

func compact(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		panic("brief: " + err.Error()) // plain structs cannot fail
	}
	return bytes.TrimSpace(b.Bytes())
}

var errNotABrief = errors.New(`not a FleetRune brief: format must be "` + Format + `"`)
