package scanner

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"os"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report"
)

// The advisory dataset reader and report.Validate are written separately.
// These tests hold the seam: anything the reader accepts must be accepted by
// Validate once it lands in an inventory, with lengths counted the same way.

func inventoryWith(h advisory.Header, r model.AdvisoryRecord) *model.Inventory {
	inv := minimalInventory()
	inv.WordPress.Version = model.Str("6.7.1")
	inv.Plugins = []model.Plugin{}
	inv.Themes = []model.Theme{}
	inv.Advisories = &model.AdvisoryMeta{Source: h.Source, FeedUpdatedAt: h.FeedUpdatedAt, FetchedAt: h.FetchedAt,
		Records: 1, Attribution: h.Attribution, Undetermined: []model.ComponentRef{}}
	f := model.Finding{ComponentType: r.Type, Slug: r.Slug, InstalledVersion: "1.0", AdvisoryID: r.ID, Title: r.Title,
		CVE: r.CVE, Severity: r.Severity, CVSS: r.CVSS, FixedVersion: advisory.FixedAbove(r.Type, "1.0", r.FixedVersions), Source: h.Source,
		Reference: r.Reference, Confidence: model.ConfidenceSlugAndVersion}
	// The finding must refer to a component in the inventory.
	switch r.Type {
	case model.ComponentPlugin:
		f.EntryID = model.Str(r.Slug + "/" + r.Slug + ".php")
		inv.Plugins = []model.Plugin{{Slug: r.Slug, EntryID: *f.EntryID, Kind: model.PluginStandard, Version: model.Str("1.0"), OriginHint: model.OriginUnknown}}
	case model.ComponentTheme:
		inv.Themes = []model.Theme{{Slug: r.Slug, Version: model.Str("1.0")}}
	case model.ComponentCore:
		inv.WordPress.Version = model.Str("1.0")
	}
	inv.Findings = []model.Finding{f}
	return inv
}

func baseHeader() advisory.Header {
	return advisory.Header{Format: model.AdvisoryDatasetFormat, Version: "1.0", Source: "wordfence",
		FetchedAt: "2026-12-15T09:00:00Z", Attribution: "Copyright Example"}
}

func baseRecord() model.AdvisoryRecord {
	return model.AdvisoryRecord{ID: "R1", Type: model.ComponentPlugin, Slug: "acme-forms", Title: "XSS",
		Severity: model.SeverityHigh, Affected: []model.AffectedRange{{To: "2.0"}}, FixedVersions: []string{}, Reference: "https://example.test/a"}
}

// accepted runs one header/record pair through the reader's validators and,
// when they accept it, through report.Validate.
func accepted(t *testing.T, h advisory.Header, r model.AdvisoryRecord) (reader bool, validate error) {
	t.Helper()
	h2, err := advisory.ValidateHeader(h)
	if err != nil {
		return false, nil
	}
	r2, err := advisory.ValidateRecord(r)
	if err != nil {
		return false, nil
	}
	return true, report.Validate(inventoryWith(h2, r2))
}

func TestReaderOutputPassesValidate(t *testing.T) {
	long := func(c string, n int) string { return strings.Repeat(c, n) }
	type mut func(*advisory.Header, *model.AdvisoryRecord)
	cases := map[string]struct {
		m          mut
		wantReader bool
	}{
		"baseline":           {func(*advisory.Header, *model.AdvisoryRecord) {}, true},
		"id at limit":        {func(_ *advisory.Header, r *model.AdvisoryRecord) { r.ID = long("i", policy.MaxAdvisoryIDLen) }, true},
		"id over limit":      {func(_ *advisory.Header, r *model.AdvisoryRecord) { r.ID = long("i", policy.MaxAdvisoryIDLen+1) }, false},
		"id with space":      {func(_ *advisory.Header, r *model.AdvisoryRecord) { r.ID = "a b" }, false},
		"id non-ascii":       {func(_ *advisory.Header, r *model.AdvisoryRecord) { r.ID = "äb" }, false},
		"cve ok":             {func(_ *advisory.Header, r *model.AdvisoryRecord) { r.CVE = model.Str("CVE-2026-12345") }, true},
		"cve at limit":       {func(_ *advisory.Header, r *model.AdvisoryRecord) { r.CVE = model.Str("CVE-2026-" + long("1", 23)) }, true},
		"cve over limit":     {func(_ *advisory.Header, r *model.AdvisoryRecord) { r.CVE = model.Str("CVE-2026-" + long("1", 24)) }, false},
		"cve not a cve":      {func(_ *advisory.Header, r *model.AdvisoryRecord) { r.CVE = model.Str("GHSA-1234") }, false},
		"title 300 runes":    {func(_ *advisory.Header, r *model.AdvisoryRecord) { r.Title = long("ö", policy.MaxTitleLen) }, true},
		"title 301 runes":    {func(_ *advisory.Header, r *model.AdvisoryRecord) { r.Title = long("ö", policy.MaxTitleLen+1) }, false},
		"title controls":     {func(_ *advisory.Header, r *model.AdvisoryRecord) { r.Title = "a\x1b[2Jb\u202e" }, true},
		"title invalid utf8": {func(_ *advisory.Header, r *model.AdvisoryRecord) { r.Title = "a\xffb" }, true},
		"attribution 8192 runes": {func(h *advisory.Header, _ *model.AdvisoryRecord) {
			h.Attribution = long("ö", policy.MaxAttributionLen)
		}, true},
		"attribution 8193 runes": {func(h *advisory.Header, _ *model.AdvisoryRecord) {
			h.Attribution = long("ö", policy.MaxAttributionLen+1)
		}, false},
		"attribution 2001 ascii":  {func(h *advisory.Header, _ *model.AdvisoryRecord) { h.Attribution = long("a", 2001) }, true},
		"attribution invalid utf": {func(h *advisory.Header, _ *model.AdvisoryRecord) { h.Attribution = "Copyright \xff" }, true},
		"fetched with offset":     {func(h *advisory.Header, _ *model.AdvisoryRecord) { h.FetchedAt = "2026-12-15T11:00:00+02:00" }, false},
		"feed updated offset": {func(h *advisory.Header, _ *model.AdvisoryRecord) {
			h.FeedUpdatedAt = model.Str("2026-12-15T11:00:00+02:00")
		}, false},
		"fractional seconds": {func(h *advisory.Header, _ *model.AdvisoryRecord) { h.FetchedAt = "2026-12-15T09:00:00.25Z" }, true},
		"source uppercase":   {func(h *advisory.Header, _ *model.AdvisoryRecord) { h.Source = "Wordfence" }, false},
		"core record":        {func(_ *advisory.Header, r *model.AdvisoryRecord) { r.Type, r.Slug = model.ComponentCore, "wordpress" }, true},
		"theme record":       {func(_ *advisory.Header, r *model.AdvisoryRecord) { r.Type = model.ComponentTheme }, true},
		"fixed version":      {func(_ *advisory.Header, r *model.AdvisoryRecord) { r.FixedVersions = []string{"0.9", "2.0.1-beta+1"} }, true},
		"cvss 10":            {func(_ *advisory.Header, r *model.AdvisoryRecord) { v := 10.0; r.CVSS = &v }, true},
	}
	for name, c := range cases {
		h, r := baseHeader(), baseRecord()
		c.m(&h, &r)
		ok, err := accepted(t, h, r)
		if ok != c.wantReader {
			t.Errorf("%s: reader accepted=%v, want %v", name, ok, c.wantReader)
		}
		if err != nil {
			t.Errorf("%s: reader accepted but Validate refused: %v", name, err)
		}
	}
}

// TestReferenceGrammarsAgree: the reader keeps a reference exactly when the
// inventory validator accepts it (otherwise it is replaced by "").
func TestReferenceGrammarsAgree(t *testing.T) {
	samples := []string{
		"", "https://example.test", "https://example.test/", "https://example.test/a?b=c#d", "https://example.test:8443/x",
		"https://www.wordfence.com/threat-intel/vulnerabilities/id/00000000-0000-4000-8000-000000000001?source=api-prod",
		"http://example.test/", "https://", "https://user@example.test/", "https://example.test/@user", "https://[::1]/x",
		"https://example.test/'", "https://example.test/\"", "https://example.test/<x>", "https://example.test/a|b",
		"https://example.test/a{b}", "https://example.test/a^b", "https://example.test/`", "https://example.test/\\",
		"https://exa mple.test/", "https://-x.test/", "https://example.test:123456/", "https://example.test/%41",
		"https://example.test/a;b=c,d", "javascript:alert(1)", "https://example.test/\x1b[31m", "https://exämple.test/",
		"https://" + strings.Repeat("a", policy.MaxReferenceLen-8), "https://" + strings.Repeat("a", policy.MaxReferenceLen-7),
	}
	rng := rand.New(rand.NewPCG(1, 2))
	const alphabet = "aZ09-._~:/?#[]@!$&'()*+,;=% \"<>\\^`{|}\x01ä"
	for i := 0; i < 3000; i++ {
		var b strings.Builder
		b.WriteString("https://")
		for j := rng.IntN(12); j > 0; j-- {
			b.WriteString(string([]rune(alphabet)[rng.IntN(len([]rune(alphabet)))]))
		}
		samples = append(samples, b.String())
	}
	for _, s := range samples {
		r := baseRecord()
		r.Reference = s
		r2, err := advisory.ValidateRecord(r)
		if err != nil {
			t.Fatal(err)
		}
		inv := inventoryWith(baseHeader(), model.AdvisoryRecord{ID: "R1", Type: model.ComponentPlugin, Slug: "acme-forms",
			Severity: model.SeverityHigh, Reference: s})
		validateOK := report.Validate(inv) == nil
		kept := r2.Reference == s
		if kept != validateOK {
			t.Errorf("reference %q: reader keeps=%v, Validate accepts=%v", s, kept, validateOK)
		}
	}
}

// TestHostileDatasetNeverBreaksValidate streams generated datasets with
// randomised free text through advisory.Match on a real inventory.
func TestHostileDatasetNeverBreaksValidate(t *testing.T) {
	inv, err := Run(Options{Root: "../../testdata/sites/standard", Now: sampleNow})
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewPCG(3, 4))
	pieces := []string{"a", "ö", "東", "\x1b[2J", "\u202e", "\u200b", "\t", "\n", "\x00", "\u0085", " ", "\ufeff", "<script>", "%", "\U0001F600"}
	text := func(n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			b.WriteString(pieces[rng.IntN(len(pieces))])
		}
		return b.String()
	}
	dir := t.TempDir()
	for round := 0; round < 20; round++ {
		ds := &model.AdvisoryDataset{Format: model.AdvisoryDatasetFormat, Version: "1.0", Source: "wordfence",
			FetchedAt: "2026-12-15T09:00:00Z", Attribution: "Copyright " + text(50)}
		for _, slug := range []string{"agency-tools", "acme-premium", "cache-control"} {
			ds.Records = append(ds.Records, model.AdvisoryRecord{ID: fmt.Sprintf("id-%d-%s", round, slug), Type: model.ComponentPlugin,
				Slug: slug, Title: text(40), Severity: model.SeverityMedium, Affected: []model.AffectedRange{{}}, Reference: "https://example.test/" + text(3)})
		}
		var buf bytes.Buffer
		if err := advisory.Write(&buf, ds); err != nil {
			continue // Write refuses what Read would refuse; nothing to match
		}
		path := fmt.Sprintf("%s/ds%d.json", dir, round)
		if err := writeFile(path, buf.Bytes()); err != nil {
			t.Fatal(err)
		}
		c := *inv
		c.Advisories, c.Findings = nil, nil
		c.Checks = append([]model.Check{}, inv.Checks[:4]...)
		check, err := advisory.Match([]string{path}, &c, advisory.Options{Now: sampleNow})
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		c.Checks = append(c.Checks, check)
		c.Status = statusOf(c.Checks)
		if err := report.Validate(&c); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		for _, f := range []report.Format{report.FormatText, report.FormatMarkdown, report.FormatJSON} {
			var out bytes.Buffer
			if err := report.Render(&out, &c, f, report.Options{}); err != nil || bytes.IndexByte(out.Bytes(), 0x1b) >= 0 {
				t.Fatalf("round %d %s: err %v or ESC in output", round, f, err)
			}
		}
	}
}

func writeFile(path string, b []byte) error { return os.WriteFile(path, b, 0o600) }
