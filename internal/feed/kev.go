package feed

import (
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/fleetrune/fleetrune/internal/exploited"
	"github.com/fleetrune/fleetrune/internal/model"
)

// # CISA Known Exploited Vulnerabilities catalogue: verified vs assumed
//
// Verified on 2026-12-16 against the live file, which had 1,850 entries:
//
//   - GET KEVURL without a key, 2 MB of JSON: catalogVersion, dateReleased,
//     count, and vulnerabilities[] with cveID, dateAdded (YYYY-MM-DD),
//     knownRansomwareCampaignUse ("Known" or "Unknown") and more. count is the
//     number of entries and no CVE number is listed twice.
//   - CISA publishes the same file on GitHub, from where it can be fetched when
//     cisa.gov refuses the request. The data is CC0 1.0.
//
// Left out on purpose: dueDate, which binds US federal agencies and nobody
// else, and the vendor and product names, which are not plugin folder names.

// SourceKEV is the source name for CISA's catalogue.
const SourceKEV = "cisa-kev"

// Where the catalogue is published, and CISA's own mirror.
const (
	KEVURL       = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	KEVMirrorURL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
)

const maxKEVBytes = 32 << 20

type kevCatalog struct {
	CatalogVersion  string `json:"catalogVersion"`
	DateReleased    string `json:"dateReleased"`
	Count           *int   `json:"count"`
	Vulnerabilities []struct {
		CVEID      string `json:"cveID"`
		DateAdded  string `json:"dateAdded"`
		Ransomware string `json:"knownRansomwareCampaignUse"`
	} `json:"vulnerabilities"`
}

// ConvertKEV reads CISA's catalogue from r. Nothing in it is skipped: a list
// with a hole would read as "this one is not exploited", so anything unexpected
// in an entry refuses the whole file, and the list from before stays in use.
func ConvertKEV(r io.Reader, opts ConvertOptions) (*model.ExploitedList, Stats, error) {
	var st Stats
	if opts.FetchedAt.IsZero() {
		return nil, st, errors.New("feed: FetchedAt is required")
	}
	data, err := readAll(r, opts.MaxBytes, maxKEVBytes)
	if err != nil {
		return nil, st, err
	}
	var c kevCatalog
	if json.Unmarshal(data, &c) != nil || c.CatalogVersion == "" || c.Count == nil || *c.Count != len(c.Vulnerabilities) {
		return nil, st, ErrFeedInvalid
	}
	released, err := time.Parse(time.RFC3339, c.DateReleased)
	if err != nil {
		return nil, st, ErrFeedInvalid
	}
	l := &model.ExploitedList{
		Format: model.ExploitedFormat, Version: model.ExploitedVersion, Source: SourceKEV,
		ReleasedAt: released.UTC().Truncate(time.Second).Format(time.RFC3339),
		FetchedAt:  opts.FetchedAt.UTC().Truncate(time.Second).Format(time.RFC3339),
		Entries:    make([]model.Exploited, 0, len(c.Vulnerabilities)),
	}
	for _, v := range c.Vulnerabilities {
		e := model.Exploited{CVE: strings.ToUpper(strings.TrimSpace(v.CVEID)), DateAdded: v.DateAdded}
		switch strings.ToLower(strings.TrimSpace(v.Ransomware)) {
		case "known":
			e.Ransomware = true
		case "unknown":
		default:
			return nil, st, ErrFeedInvalid
		}
		l.Entries = append(l.Entries, e)
	}
	slices.SortStableFunc(l.Entries, func(a, b model.Exploited) int { return strings.Compare(a.CVE, b.CVE) })
	if exploited.Validate(l) != nil {
		return nil, st, ErrFeedInvalid
	}
	st.Advisories, st.Records = len(l.Entries), len(l.Entries)
	return l, st, nil
}
