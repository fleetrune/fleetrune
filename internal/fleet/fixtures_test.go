package fleet

import (
	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/model"
)

// The synthetic fleet behind testdata/inventories. Run go test -update to
// rewrite the JSON files after changing anything here.

func ptr[T any](v T) *T { return &v }

func ok(id string) model.Check {
	return model.Check{ID: id, Status: model.CheckOK, Skipped: []model.SkippedCount{}}
}

func chk(id, status, reason string) model.Check {
	return model.Check{ID: id, Status: status, Reason: ptr(reason), Skipped: []model.SkippedCount{}}
}

func pl(slug, version string) model.Plugin {
	p := model.Plugin{Slug: slug, EntryID: slug + "/" + slug + ".php", Kind: model.PluginStandard, OriginHint: model.OriginUnknown}
	if version != "" {
		p.Version = ptr(version)
	}
	return p
}

func th(slug, version string) model.Theme {
	t := model.Theme{Slug: slug}
	if version != "" {
		t.Version = ptr(version)
	}
	return t
}

func meta(fetched string) *model.AdvisoryMeta {
	return &model.AdvisoryMeta{
		Source:        "wordfence",
		FeedUpdatedAt: ptr(fetched),
		FetchedAt:     fetched,
		Records:       31842,
		Attribution:   "Contains vulnerability data from Wordfence Intelligence (synthetic test attribution).",
		Undetermined:  []model.ComponentRef{},
	}
}

func fd(typ, slug, installed, id, sev, fixed, cve, title string) model.Finding {
	f := model.Finding{
		ComponentType: typ, Slug: slug, InstalledVersion: installed, AdvisoryID: id, Title: title,
		Severity: sev, Source: "wordfence", Reference: "https://example.test/advisories/" + id,
		Confidence: model.ConfidenceSlugAndVersion,
	}
	if typ == model.ComponentPlugin {
		f.EntryID = ptr(slug + "/" + slug + ".php")
	}
	if fixed != "" {
		f.FixedVersion = ptr(fixed)
	}
	if cve != "" {
		f.CVE = ptr(cve)
	}
	return f
}

// extend makes i a file of format 1.1 whose highest fixes are confirmed, as they
// are in most scans.
func extend(i *model.Inventory) {
	i.Extend()
	high := advisory.HighestFixes(i.Findings)
	for n := range i.Findings {
		if f := &i.Findings[n]; advisory.Updatable(f) {
			f.UpdateTo = ptr(high(f))
		}
	}
}

func inv(label, collected, wp string) *model.Inventory {
	i := &model.Inventory{
		SchemaVersion: model.SchemaVersion, ScannerVersion: "0.1.0", CollectedAt: collected,
		Status:    model.StatusComplete,
		WordPress: model.WordPress{Layout: model.LayoutStandard},
		Plugins:   []model.Plugin{}, Themes: []model.Theme{},
		Checks: []model.Check{ok(model.CheckCore), ok(model.CheckPlugins), ok(model.CheckThemes),
			chk(model.CheckComposer, model.CheckSkipped, model.ReasonNotEnabled), ok(model.CheckAdvisories)},
	}
	if label != "" {
		i.Label = ptr(label)
	}
	if wp != "" {
		i.WordPress.Version = ptr(wp)
	}
	return i
}

var (
	cf7Crit = func(v string) model.Finding {
		return fd("plugin", "contact-form-7", v, "wf-cf7-0001", "critical", "5.3.2", "CVE-2020-35489", "Contact Form 7 <= 5.3.1 - Unrestricted File Upload")
	}
	wooHigh = func(v string) model.Finding {
		return fd("plugin", "woocommerce", v, "wf-woo-0001", "high", "8.2.1", "CVE-2023-52222", "WooCommerce <= 8.2.0 - Authenticated (Shop Manager+) SQL Injection")
	}
	wooLow = func(v string) model.Finding {
		return fd("plugin", "woocommerce", v, "wf-woo-0002", "low", "", "", "WooCommerce <= 8.2.0 - Information Exposure")
	}
	elemHigh = func(v string) model.Finding {
		return fd("plugin", "elementor", v, "wf-elem-0001", "high", "3.6.3", "CVE-2022-1329", "Elementor 3.6.0 - 3.6.2 - Authenticated Remote Code Execution")
	}
)

// fleetFixtures returns the synthetic site inventories keyed by file name.
func fleetFixtures() map[string]*model.Inventory {
	m := map[string]*model.Inventory{}

	a := inv("acme-shop", "2026-12-15T09:00:00Z", "6.7.1")
	a.Plugins = []model.Plugin{pl("akismet", "5.3"), pl("contact-form-7", "5.3.1"), pl("woocommerce", "8.2.0"), pl("wordpress-seo", "21.5")}
	a.Themes = []model.Theme{th("storefront", "4.1.0")}
	a.Advisories = meta("2026-12-14T09:30:00Z")
	a.Findings = []model.Finding{cf7Crit("5.3.1"), wooHigh("8.2.0"), wooLow("8.2.0")}
	m["acme-shop.json"] = a

	b := inv("Bäckerei Müller", "2026-12-14T08:00:00Z", "6.6.2")
	b.Plugins = []model.Plugin{pl("akismet", "5.3"), pl("contact-form-7", "5.3.2"), pl("elementor", "3.6.0"), pl("woocommerce", "8.2.1")}
	b.Themes = []model.Theme{th("hello-elementor", "2.8.1")}
	b.Advisories = meta("2026-12-13T07:00:00Z")
	// An informational notice (no severity rating): listed, never counted.
	b.Findings = []model.Finding{elemHigh("3.6.0"),
		fd("theme", "hello-elementor", "2.8.1", "wf-hello-0001", "unknown", "2.8.2", "", "Hello Elementor <= 2.8.1 - Missing Security Headers (informational)")}
	m["bakery.json"] = b

	c := inv("clinic", "2026-12-13T10:00:00Z", "6.7.1")
	c.Status = model.StatusPartial
	c.Plugins = []model.Plugin{pl("akismet", "5.2"), pl("contact-form-7", "5.3.1"), pl("legacy-booking", "")}
	c.Themes = nil
	c.Checks[0] = ok(model.CheckCore)
	c.Checks[1] = chk(model.CheckPlugins, model.CheckPartial, model.ReasonSymlinkSkipped)
	c.Checks[1].Skipped = []model.SkippedCount{{Reason: model.ReasonSymlinkSkipped, Count: 1}}
	c.Checks[2] = chk(model.CheckThemes, model.CheckFailed, model.ReasonNotFound)
	c.Advisories = meta("2026-12-12T09:00:00Z")
	c.Advisories.Undetermined = []model.ComponentRef{{ComponentType: "plugin", Slug: "legacy-booking", EntryID: ptr("legacy-booking/legacy-booking.php")}}
	c.Findings = []model.Finding{cf7Crit("5.3.1")}
	m["clinic.json"] = c

	// No label: the site is named after the file. No dataset.
	d := inv("", "2026-12-10T15:30:00Z", "6.4.3")
	d.Plugins = []model.Plugin{pl("akismet", "5.3"), pl("woocommerce", "7.9.0")}
	d.Themes = []model.Theme{th("storefront", "4.0.0")}
	d.Checks[4] = chk(model.CheckAdvisories, model.CheckSkipped, model.ReasonNoDataset)
	m["dental.json"] = d

	e := inv("events", "2026-12-15T07:45:00Z", "6.5.0")
	e.WordPress.Layout = model.LayoutBedrock
	gf := pl("gravityforms", "2.7.3")
	gf.OriginHint = model.OriginCustomUpdateSource
	mu := model.Plugin{Slug: "bedrock-autoloader", EntryID: "bedrock-autoloader.php", Kind: model.PluginMustUse, Version: ptr("1.0.4"), OriginHint: model.OriginUnknown}
	e.Plugins = []model.Plugin{pl("akismet", "5.3"), pl("elementor", "3.6.0"), gf, mu}
	e.Themes = []model.Theme{th("astra", "4.1.0"), {Slug: "astra-child", Version: ptr("1.0.0"), Parent: ptr("astra")}}
	e.Composer = []model.ComposerPackage{
		{Name: "composer/installers", Version: "v2.2.0", Group: model.ComposerRuntime},
		{Name: "roots/wordpress", Version: "6.5.0", Group: model.ComposerRuntime},
		{Name: "roave/security-advisories", Version: "dev-latest", Group: model.ComposerDevelopment},
	}
	e.Checks[3] = ok(model.CheckComposer)
	e.Advisories = meta("2026-12-14T09:30:00Z")
	gff := fd("plugin", "gravityforms", "2.7.3", "wf-gf-0001", "medium", "2.7.4", "", "Gravity Forms <= 2.7.3 - Unauthenticated PHP Object Injection")
	gff.Confidence = model.ConfidenceLow
	e.Findings = []model.Finding{
		fd("core", "wordpress", "6.5.0", "wf-core-0001", "medium", "6.5.5", "CVE-2024-6307", "WordPress Core < 6.5.5 - Authenticated (Contributor+) Stored Cross-Site Scripting via HTML API"),
		elemHigh("3.6.0"), gff,
		fd("theme", "astra", "4.1.0", "wf-astra-0001", "medium", "4.1.1", "", "Astra <= 4.1.0 - Reflected Cross-Site Scripting"),
	}
	m["events.json"] = e

	f := inv("florist", "2026-12-12T11:00:00Z", "6.7.1")
	f.Plugins = []model.Plugin{pl("akismet", "5.3"), pl("woocommerce", "8.2.1")}
	f.Themes = []model.Theme{th("storefront", "4.1.1")}
	f.Advisories = meta("2026-11-30T08:00:00Z")
	f.Findings = []model.Finding{}
	f.Checks[4] = chk(model.CheckAdvisories, model.CheckStale, model.ReasonStaleDataset)
	f.Advisories.Stale = true
	m["florist.json"] = f

	// Before and after one maintenance window on the same site.
	gb := inv("gallery", "2026-11-15T10:00:00Z", "6.6.2")
	gb.Plugins = []model.Plugin{pl("akismet", "5.2"), pl("contact-form-7", "5.3.1"), pl("old-slider", "1.4.0"), pl("woocommerce", "8.2.0")}
	gb.Themes = []model.Theme{th("storefront", "4.1.0")}
	gb.Advisories = meta("2026-11-14T09:00:00Z")
	gb.Findings = []model.Finding{cf7Crit("5.3.1"), wooHigh("8.2.0"), wooLow("8.2.0")}
	m["gallery-before.json"] = gb

	ga := inv("gallery", "2026-12-15T10:00:00Z", "6.7.1")
	ga.Plugins = []model.Plugin{pl("akismet", "5.3"), pl("contact-form-7", "5.3.2"), pl("redirection", "5.4.2"), pl("woocommerce", "8.2.0")}
	ga.Themes = []model.Theme{th("storefront", "4.0.0")}
	ga.Advisories = meta("2026-12-14T09:30:00Z")
	ga.Findings = []model.Finding{wooHigh("8.2.0"), wooLow("8.2.0"),
		fd("plugin", "redirection", "5.4.2", "wf-redir-0001", "low", "5.4.3", "", "Redirection <= 5.4.2 - Missing Authorization")}
	ga.Findings[2].EntryID = ptr("redirection/redirection.php")
	m["gallery-after.json"] = ga
	return m
}

// fleetFiles are the six site inventories used for fleet views.
var fleetFiles = []string{"acme-shop.json", "bakery.json", "clinic.json", "dental.json", "events.json", "florist.json"}
