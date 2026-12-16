package report

import (
	"fmt"

	"github.com/fleetrune/fleetrune/internal/model"
)

func ptr[T any](v T) *T { return &v }

func checks(pairs ...string) []model.Check {
	var out []model.Check
	for i := 0; i+1 < len(pairs); i += 2 {
		c := model.Check{ID: pairs[i], Skipped: []model.SkippedCount{}}
		st, reason, _ := cut(pairs[i+1])
		c.Status = st
		if reason != "" {
			c.Reason = ptr(reason)
		}
		out = append(out, c)
	}
	return out
}

func cut(s string) (string, string, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] == ':' {
			return s[:i], s[i+1:], true
		}
	}
	return s, "", false
}

func plugin(slug, version string) model.Plugin {
	p := model.Plugin{Slug: slug, EntryID: slug + "/" + slug + ".php", Kind: model.PluginStandard, OriginHint: model.OriginUnknown}
	if version != "" {
		p.Version = ptr(version)
	}
	return p
}

func theme(slug, version string) model.Theme {
	t := model.Theme{Slug: slug}
	if version != "" {
		t.Version = ptr(version)
	}
	return t
}

func advisoryMeta() *model.AdvisoryMeta {
	return &model.AdvisoryMeta{
		Source:        "wordfence",
		FeedUpdatedAt: ptr("2026-12-14T06:00:00Z"),
		FetchedAt:     "2026-12-14T09:30:00Z",
		Records:       31842,
		Attribution:   "Contains vulnerability data from Wordfence Intelligence (synthetic test attribution).",
		Undetermined:  []model.ComponentRef{},
	}
}

func finding(typ, slug, installed, id, sev, fixed, title string) model.Finding {
	f := model.Finding{
		ComponentType:    typ,
		Slug:             slug,
		InstalledVersion: installed,
		AdvisoryID:       id,
		Title:            title,
		Severity:         sev,
		Source:           "wordfence",
		Reference:        "https://example.test/advisories/" + id,
		Confidence:       model.ConfidenceSlugAndVersion,
	}
	if typ == model.ComponentPlugin {
		f.EntryID = ptr(slug + "/" + slug + ".php")
	}
	if fixed != "" {
		f.FixedVersion = ptr(fixed)
	}
	return f
}

func baseInventory() *model.Inventory {
	return &model.Inventory{
		SchemaVersion:  model.SchemaVersion,
		ScannerVersion: "0.1.0",
		CollectedAt:    "2026-12-15T10:00:00Z",
		Label:          ptr("acme-shop"),
		Status:         model.StatusComplete,
		WordPress:      model.WordPress{Layout: model.LayoutStandard, Version: ptr("6.7.1")},
		Plugins:        []model.Plugin{},
		Themes:         []model.Theme{},
		Composer:       nil,
		Checks: checks(model.CheckCore, "ok", model.CheckPlugins, "ok", model.CheckThemes, "ok",
			model.CheckComposer, "skipped:not_enabled", model.CheckAdvisories, "skipped:no_dataset"),
	}
}

// completeWithFindings is the everyday case: a small agency site with a
// few outdated plugins, a matched dataset and one low-confidence finding.
func completeWithFindings() *model.Inventory {
	inv := baseInventory()
	cf7 := plugin("contact-form-7", "5.3.1")
	cf7.RequiresPHP = ptr("7.4")
	cf7.RequiresWordPress = ptr("6.2")
	mu := model.Plugin{Slug: "agency-loader", EntryID: "agency-loader.php", Kind: model.PluginMustUse, Version: ptr("1.2.0"), OriginHint: model.OriginUnknown}
	premium := plugin("gravityforms", "2.7.3")
	premium.OriginHint = model.OriginCustomUpdateSource
	inv.Plugins = []model.Plugin{
		plugin("akismet", "5.3"),
		plugin("contact-form-7", "5.3.1"),
		premium,
		plugin("legacy-gallery", ""),
		plugin("woocommerce", "8.2.0"),
		plugin("wordpress-seo", "21.5"),
		mu,
	}
	inv.Plugins[1] = cf7
	child := theme("storefront-child", "1.0.0")
	child.Parent = ptr("storefront")
	inv.Themes = []model.Theme{theme("storefront", "4.1.0"), child, theme("twentytwentyfour", "1.0")}
	inv.Advisories = advisoryMeta()
	inv.Advisories.Undetermined = []model.ComponentRef{{ComponentType: model.ComponentPlugin, Slug: "legacy-gallery", EntryID: ptr("legacy-gallery/legacy-gallery.php")}}
	gf := finding(model.ComponentPlugin, "gravityforms", "2.7.3", "6c1f0a2e-0001", model.SeverityMedium, "2.7.4", "Gravity Forms <= 2.7.3 - Unauthenticated PHP Object Injection")
	gf.Confidence = model.ConfidenceLow
	cve := finding(model.ComponentPlugin, "contact-form-7", "5.3.1", "6c1f0a2e-0002", model.SeverityCritical, "5.3.2", "Contact Form 7 <= 5.3.1 - Unrestricted File Upload")
	cve.CVE = ptr("CVE-2020-35489")
	cve.CVSS = ptr(10.0)
	woo := finding(model.ComponentPlugin, "woocommerce", "8.2.0", "6c1f0a2e-0003", model.SeverityHigh, "8.2.1", "WooCommerce <= 8.2.0 - Authenticated (Shop Manager+) SQL Injection via order search parameter in the admin dashboard")
	woo.CVE = ptr("CVE-2023-52222")
	woo.CVSS = ptr(7.5)
	woo2 := finding(model.ComponentPlugin, "woocommerce", "8.2.0", "6c1f0a2e-0004", model.SeverityLow, "", "WooCommerce <= 8.2.0 - Information Exposure")
	th := finding(model.ComponentTheme, "storefront", "4.1.0", "6c1f0a2e-0005", model.SeverityUnknown, "4.1.1", "Storefront <= 4.1.0 - Reflected Cross-Site Scripting")
	inv.Findings = []model.Finding{cve, gf, woo, woo2, th}
	inv.Checks[4] = model.Check{ID: model.CheckAdvisories, Status: model.CheckOK, Skipped: []model.SkippedCount{}}
	return inv
}

func completeNoDataset() *model.Inventory {
	inv := completeWithFindings()
	inv.Advisories = nil
	inv.Findings = nil
	inv.Checks[4] = model.Check{ID: model.CheckAdvisories, Status: model.CheckSkipped, Reason: ptr(model.ReasonNoDataset), Skipped: []model.SkippedCount{}}
	inv.Label = nil
	inv.WordPress.Layout = model.LayoutBedrock
	inv.Composer = []model.ComposerPackage{
		{Name: "composer/installers", Version: "v2.2.0", Group: model.ComposerRuntime},
		{Name: "roots/wordpress", Version: "6.7.1", Group: model.ComposerRuntime},
		{Name: "roots/wp-config", Version: "1.0.0", Group: model.ComposerRuntime},
		{Name: "squizlabs/php_codesniffer", Version: "3.7.2", Group: model.ComposerDevelopment},
		{Name: "vlucas/phpdotenv", Version: "dev-main", Group: model.ComposerRuntime},
	}
	inv.Checks[3] = model.Check{ID: model.CheckComposer, Status: model.CheckOK, Skipped: []model.SkippedCount{}}
	return inv
}

// partialSeveral: themes directory missing, plugins hit a symlink and two
// unsafe names (counted in skipped), core version unknown, stale dataset
// with undetermined versions and no findings.
func partialSeveral() *model.Inventory {
	inv := baseInventory()
	inv.Label = ptr("Bäckerei Müller GmbH")
	inv.Status = model.StatusPartial
	inv.WordPress.Version = nil
	inv.Plugins = []model.Plugin{plugin("akismet", "5.3"), plugin("hello-dolly", "")}
	inv.Plugins = append(inv.Plugins, model.Plugin{Slug: "hello-dolly", EntryID: "hello-dolly/hello-extra.php", Kind: model.PluginStandard, Version: ptr("0.9"), OriginHint: model.OriginUnknown})
	inv.Themes = nil
	inv.Advisories = advisoryMeta()
	inv.Advisories.FetchedAt = "2026-11-30T08:00:00Z"
	inv.Advisories.FeedUpdatedAt = nil
	inv.Advisories.Undetermined = []model.ComponentRef{
		{ComponentType: model.ComponentCore, Slug: "wordpress"},
		{ComponentType: model.ComponentPlugin, Slug: "hello-dolly", EntryID: ptr("hello-dolly/hello-dolly.php")},
	}
	inv.Findings = []model.Finding{}
	inv.Checks = checks(
		model.CheckCore, "partial:unknown_version",
		model.CheckPlugins, "partial:multiple",
		model.CheckThemes, "failed:not_found",
		model.CheckComposer, "failed:deadline_exceeded",
		// Undetermined versions and a stale dataset: the check is partial,
		// and the staleness must still be shown (advisories.stale).
		model.CheckAdvisories, "partial:multiple",
	)
	inv.Advisories.Stale = true
	inv.Checks[1].Skipped = []model.SkippedCount{{Reason: model.ReasonSymlinkSkipped, Count: 1}, {Reason: model.ReasonUnsafeEntry, Count: 2}}
	return inv
}

const esc = "\x1b"

// hostile carries terminal and markdown injection attempts in every free-text
// field the schema allows them in.
func hostile() *model.Inventory {
	inv := completeWithFindings()
	inv.Label = ptr("client | <b>bold</b> [x](javascript:alert(1)) *em* _u_ `code`")
	inv.Advisories.Attribution = "Data " + esc + "]0;owned" + "\x07" + esc + "[2J by \u202eevil\u202c source\u200b."
	inv.Findings[0].Title = "Title " + esc + "[31mRED" + esc + "[0m \u009b31m C1-CSI \x00 nul \u2066iso\u2069 line\nbreak\r\t| <script>alert(1)</script> [link](https://x) `tick` *star* _under_ \\back"
	inv.Findings[1].Title = "ok" + "\x7f DEL \u0085 NEL"
	inv.Findings[2].AdvisoryID = "id|<x>[y]*_`"
	inv.Findings[2].CVE = nil
	inv.Findings[3].Reference = "https://example.test/a?b=(c)&d=[e]"
	return inv
}

func emptySite() *model.Inventory {
	inv := baseInventory()
	inv.Label = nil
	inv.Advisories = advisoryMeta()
	inv.Findings = []model.Finding{}
	inv.Checks[4] = model.Check{ID: model.CheckAdvisories, Status: model.CheckOK, Skipped: []model.SkippedCount{}}
	return inv
}

func largeSite() *model.Inventory {
	inv := baseInventory()
	inv.Label = ptr("large-portal")
	for i := 0; i < 300; i++ {
		p := plugin(fmt.Sprintf("plugin-%03d", i), fmt.Sprintf("%d.%d.%d", 1+i%7, i%10, i%3))
		if i%50 == 0 {
			p.Version = nil
		}
		if i%40 == 0 {
			p.RequiresPHP = ptr("8.1")
		}
		inv.Plugins = append(inv.Plugins, p)
	}
	for i := 0; i < 12; i++ {
		inv.Themes = append(inv.Themes, theme(fmt.Sprintf("theme-%02d", i), "1."+fmt.Sprint(i)))
	}
	for i := 0; i < 45; i++ {
		inv.Composer = append(inv.Composer, model.ComposerPackage{Name: fmt.Sprintf("vendor/pkg-%02d", i), Version: "1.0." + fmt.Sprint(i), Group: model.ComposerRuntime})
	}
	inv.Checks[3] = model.Check{ID: model.CheckComposer, Status: model.CheckOK, Skipped: []model.SkippedCount{}}
	inv.Advisories = advisoryMeta()
	inv.Findings = []model.Finding{}
	for i := 0; i < 300; i += 23 {
		p := inv.Plugins[i]
		if p.Version == nil {
			continue
		}
		sev := []string{model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow}[i%4]
		inv.Findings = append(inv.Findings, finding(model.ComponentPlugin, p.Slug, *p.Version, fmt.Sprintf("adv-%03d", i), sev, "9.9.9", "Synthetic advisory for "+p.Slug))
	}
	for i := 0; i < 300; i += 50 {
		inv.Advisories.Undetermined = append(inv.Advisories.Undetermined, model.ComponentRef{ComponentType: model.ComponentPlugin, Slug: inv.Plugins[i].Slug, EntryID: ptr(inv.Plugins[i].EntryID)})
	}
	inv.Checks[4] = model.Check{ID: model.CheckAdvisories, Status: model.CheckOK, Skipped: []model.SkippedCount{}}
	return inv
}

// withAcceptances is the everyday site scanned with --accepted: the critical
// and the low finding are accepted, the medium one was until yesterday.
func withAcceptances() *model.Inventory {
	inv := completeWithFindings()
	inv.SchemaVersion = model.SchemaVersionAccepted
	inv.Findings[0].Accepted = &model.Acceptance{Reason: "Uploads are switched off in the form. Checked by the | web <b>team</b>.", Expires: "2027-01-31"}
	inv.Findings[1].ExpiredAcceptance = &model.Acceptance{Reason: "Waiting for the licence renewal", Expires: "2026-12-14"}
	inv.Findings[3].Accepted = &model.Acceptance{Reason: "No fix exists. Only administrators see the page.", Expires: "2026-12-15"}
	return inv
}

// allAccepted has one finding, for WordPress core, and it is accepted.
func allAccepted() *model.Inventory {
	inv := emptySite()
	inv.SchemaVersion = model.SchemaVersionAccepted
	f := finding(model.ComponentCore, "wordpress", "6.7.1", "6c1f0a2e-0006", model.SeverityMedium, "", "WordPress Core - Informational - All known Versions - Weak Hashing Algorithm")
	f.CVE = ptr("CVE-2012-6707")
	f.Accepted = &model.Acceptance{Reason: "No fixed version exists.", Expires: "2027-06-30"}
	inv.Findings = []model.Finding{f}
	return inv
}

var cases = []struct {
	name string
	inv  func() *model.Inventory
}{
	{"complete-findings", completeWithFindings},
	{"complete-no-dataset", completeNoDataset},
	{"partial", partialSeveral},
	{"hostile", hostile},
	{"empty", emptySite},
	{"large", largeSite},
	{"accepted", withAcceptances},
	{"all-accepted", allAccepted},
}
