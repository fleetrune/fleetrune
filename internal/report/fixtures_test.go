package report

import (
	"fmt"

	"github.com/fleetrune/fleetrune/internal/advisory"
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
	inv.ScannerVersion = "0.2.1" // update_to of an earlier one is not read
	inv.AcceptedFile = true
	inv.Findings[0].Accepted = &model.Acceptance{Reason: "Uploads are switched off in the form. Checked by the | web <b>team</b>.", Expires: "2027-01-31"}
	inv.Findings[1].ExpiredAcceptance = &model.Acceptance{Reason: "Waiting for the licence renewal", Expires: "2026-12-14"}
	inv.Findings[3].Accepted = &model.Acceptance{Reason: "No fix exists. Only administrators see the page.", Expires: "2026-12-15"}
	advisory.SetUpdates(inv, confirmedUpdates)
	inv.Extend()
	return inv
}

// advisedTargets are what the matcher would say about advisedSite: the highest
// fix of contact-form-7 is clean, the one of gravityforms is vulnerable itself and
// 2.7.5 is not, an advisory without a fix covers the one of woocommerce, the data
// is incomplete about the one of wordpress-seo, and akismet has no clean fix at all.
var advisedTargets = func() []advisory.UpdateTarget {
	ref := func(slug string) model.ComponentRef {
		return model.ComponentRef{ComponentType: model.ComponentPlugin, Slug: slug, EntryID: ptr(slug + "/" + slug + ".php")}
	}
	return []advisory.UpdateTarget{
		{Component: ref("contact-form-7"), Installed: "5.3.1", Version: "5.3.2"},
		{Component: ref("gravityforms"), Installed: "2.7.3", Version: "2.7.5", Instead: "2.7.4"},
		{Component: ref("woocommerce"), Installed: "8.2.0", Version: "8.2.1", State: advisory.Unfixed},
		{Component: ref("wordpress-seo"), Installed: "21.5", Version: "21.7", Instead: "21.6", State: advisory.Uncertain},
		{Component: ref("akismet"), Installed: "5.3", Version: "5.3.1", State: advisory.NoneKnown},
	}
}()

// advisedSite is the everyday site scanned with --accepted, and with findings for
// akismet and wordpress-seo, where update_to cannot say what the scan found: it has
// format 1.2.
func advisedSite() *model.Inventory {
	inv := completeWithFindings()
	inv.ScannerVersion = "0.3.2"
	inv.AcceptedFile = true
	ak := finding(model.ComponentPlugin, "akismet", "5.3", "6c1f0a2e-0006", model.SeverityHigh, "5.3.1", "Akismet <= 5.3 - Stored Cross-Site Scripting")
	seo := finding(model.ComponentPlugin, "wordpress-seo", "21.5", "6c1f0a2e-0007", model.SeverityMedium, "21.6", "Yoast SEO <= 21.5 - Reflected Cross-Site Scripting")
	inv.Findings = append([]model.Finding{ak}, inv.Findings...)
	inv.Findings = append(inv.Findings, seo)
	inv.Extend()
	advisory.SetUpdates(inv, advisedTargets)
	return inv
}

// allAccepted has one finding, for WordPress core, and it is accepted.
func allAccepted() *model.Inventory {
	inv := emptySite()
	inv.AcceptedFile = true
	f := finding(model.ComponentCore, "wordpress", "6.7.1", "6c1f0a2e-0006", model.SeverityMedium, "", "WordPress Core - Informational - All known Versions - Weak Hashing Algorithm")
	f.CVE = ptr("CVE-2012-6707")
	f.Accepted = &model.Acceptance{Reason: "No fixed version exists.", Expires: "2027-06-30"}
	inv.Findings = []model.Finding{f}
	advisory.SetUpdates(inv, confirmedUpdates)
	inv.Extend()
	return inv
}

// composerMeta describes a Composer dataset.
func composerMeta() *model.AdvisoryMeta {
	return &model.AdvisoryMeta{
		Source:        "osv-packagist",
		FeedUpdatedAt: ptr("2026-12-15T04:00:00Z"),
		FetchedAt:     "2026-12-15T05:30:00Z",
		Records:       7376,
		Attribution:   "Contains data from an example advisory database under an example licence (synthetic test attribution).",
		Undetermined:  []model.ComponentRef{},
	}
}

func composerFinding(name, installed, group, id, sev, fixed, title string) model.Finding {
	f := finding(model.ComponentComposer, name, installed, id, sev, fixed, title)
	f.Source, f.ComposerGroup = "osv-packagist", ptr(group)
	return f
}

// composerSite is a Bedrock site scanned with both datasets. One WooCommerce
// vulnerability is known to both and is one finding; another is only in the
// Composer data. One package is malware, one is for development, one is
// locked to a branch.
func composerSite() *model.Inventory {
	inv := baseInventory()
	inv.WordPress.Layout = model.LayoutBedrock
	inv.Plugins = []model.Plugin{plugin("akismet", "5.3"), plugin("woocommerce", "8.8.4")}
	inv.Themes = []model.Theme{theme("storefront", "4.1.0")}
	rt, dev := model.ComposerRuntime, model.ComposerDevelopment
	inv.Composer = []model.ComposerPackage{
		{Name: "acme/mailer", Version: "dev-main", Group: rt},
		{Name: "evil/intercom", Version: "5.0.2", Group: rt},
		{Name: "guzzlehttp/guzzle", Version: "7.4.4", Group: rt},
		{Name: "phpunit/phpunit", Version: "9.5.0", Group: dev},
		{Name: "roots/wordpress", Version: "6.7.1", Group: rt},
		{Name: "woocommerce/woocommerce", Version: "8.8.4", Group: rt},
	}
	inv.Checks = checks(model.CheckCore, "ok", model.CheckPlugins, "ok", model.CheckThemes, "ok",
		model.CheckComposer, "ok", model.CheckAdvisories, "partial:undetermined")
	inv.Status = model.StatusPartial
	inv.Advisories = advisoryMeta()
	inv.ComposerAdvisories = composerMeta()
	inv.ComposerAdvisories.Undetermined = []model.ComponentRef{{ComponentType: model.ComponentComposer, Slug: "acme/mailer", InstalledVersion: ptr("dev-main"), ComposerGroup: ptr(rt)}}

	woo := finding(model.ComponentPlugin, "woocommerce", "8.8.4", "6c1f0a2e-0101", model.SeverityMedium, "8.8.5", "WooCommerce 8.8.0 - 8.9.2 - Reflected Cross-Site Scripting")
	woo.CVE = ptr("CVE-2026-10001")
	woo.AlsoReported = []model.OtherReport{{ComponentType: model.ComponentComposer, Slug: "woocommerce/woocommerce", ComposerGroup: ptr(rt), InstalledVersion: "8.8.4",
		AdvisoryID: "GHSA-aaaa-0001-aaaa", Severity: model.SeverityMedium, CVSS: ptr(5.4), FixedVersion: ptr("8.8.5"), Source: "osv-packagist", Reference: "https://example.test/advisories/GHSA-aaaa-0001-aaaa"}}
	guzzle := composerFinding("guzzlehttp/guzzle", "7.4.4", rt, "GHSA-aaaa-0002-aaaa", model.SeverityHigh, "7.4.5", "CURLOPT_HTTPAUTH option not cleared on change of origin")
	guzzle.CVE, guzzle.OtherCVEs, guzzle.CVSS = ptr("CVE-2026-10002"), []string{"CVE-2026-10003"}, ptr(7.7)
	unit := composerFinding("phpunit/phpunit", "9.5.0", dev, "GHSA-aaaa-0003-aaaa", model.SeverityCritical, "9.5.1", "Remote code execution through a file in the vendor folder")
	evil := composerFinding("evil/intercom", "5.0.2", rt, "MAL-2026-0001", model.SeverityCritical, "", "Malicious code in evil/intercom (Packagist)")
	evil.Malicious = true
	second := composerFinding("woocommerce/woocommerce", "8.8.4", rt, "GHSA-aaaa-0004-aaaa", model.SeverityLow, "8.9.0", "Order notes shown to other customers")
	second.InstalledAs = &model.ComponentRef{ComponentType: model.ComponentPlugin, Slug: "woocommerce"}
	inv.Findings = []model.Finding{woo, evil, guzzle, unit, second}
	inv.Extend()
	return inv
}

// composerOnly was scanned with a Composer dataset alone, which is stale.
func composerOnly() *model.Inventory {
	inv := composerSite()
	inv.Advisories = nil
	inv.ComposerAdvisories.FetchedAt = "2026-11-01T05:30:00Z"
	inv.ComposerAdvisories.FeedUpdatedAt = nil
	inv.ComposerAdvisories.Stale = true
	inv.ComposerAdvisories.Undetermined = []model.ComponentRef{}
	inv.Composer[0].Version = "1.0.0"
	inv.Findings = inv.Findings[2:3]
	inv.Checks[4].Reason = ptr(model.ReasonMultipleReasons)
	return inv
}

// exploitedSite is composerSite compared with a list of known exploited
// vulnerabilities and an accepted file: the merged finding of woocommerce and
// the one of guzzle are on the list, the latter by its second CVE number and
// in spite of an acceptance; that of akismet is accepted knowing it.
func exploitedSite() *model.Inventory {
	inv := composerSite()
	inv.ScannerVersion = "0.2.1"
	inv.Composer = append(inv.Composer, model.ComposerPackage{Name: "wpackagist-plugin/redirection", Version: "5.5.0", Group: model.ComposerRuntime})
	inv.KnownExploited = &model.ExploitedMeta{Source: "cisa-kev", ReleasedAt: "2026-12-14T15:00:00Z", FetchedAt: "2026-12-15T05:00:00Z", Entries: 1850}
	inv.AcceptedFile = true
	// The package's report rates it higher.
	woo := &inv.Findings[0]
	woo.AlsoReported[0].Severity, woo.AlsoReported[0].CVSS = model.SeverityHigh, ptr(7.1)
	woo.Severity, woo.CVSS, woo.SeveritySource = model.SeverityHigh, ptr(7.1), ptr("osv-packagist")
	inv.Findings[0].KnownExploited = &model.Exploited{CVE: "CVE-2026-10001", DateAdded: "2026-11-20", Ransomware: true}
	inv.Findings[2].KnownExploited = &model.Exploited{CVE: "CVE-2026-10003", DateAdded: "2026-12-01"}
	inv.Findings[2].SuspendedAcceptance = &model.Acceptance{Reason: "Requests go to one known host.", Expires: "2027-01-31"}
	ak := finding(model.ComponentPlugin, "akismet", "5.3", "6c1f0a2e-0102", model.SeverityHigh, "5.3.1", "Akismet <= 5.3 - Unauthenticated Stored Cross-Site Scripting")
	ak.CVE = ptr("CVE-2026-10004")
	ak.KnownExploited = &model.Exploited{CVE: "CVE-2026-10004", DateAdded: "2026-12-05"}
	ak.Accepted = &model.Acceptance{Reason: "Comments are closed and the form is blocked at the proxy.", Expires: "2026-12-31", AcceptExploited: true}
	inv.Findings = append(inv.Findings, ak)
	inv.Findings[2].UpdateTo, inv.Findings[5].UpdateTo = ptr("7.4.5"), ptr("5.3.1")
	inv.Extend()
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
	{"composer", composerSite},
	{"composer-only", composerOnly},
	{"exploited", exploitedSite},
	{"advised", advisedSite},
}
