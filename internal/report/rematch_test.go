package report

import (
	"strings"
	"testing"
)

func TestRematchSchema(t *testing.T) {
	root := loadSchema(t)
	v12 := string(render(t, advisedSite(), FormatJSON, Options{}))
	const stamp = `"matched_at":"2026-12-18T10:00:00Z",`
	const by = `"matched_by":"0.3.1-dev",`
	const mark = `"rematched":true,` + by
	add := func(doc, fields string) string { return "{" + fields + doc[1:] }
	for name, doc := range map[string]string{
		"valid":              add(v12, stamp+mark),
		"no version":         add(v12, stamp+`"rematched":true,`),
		"version alone":      add(v12, by),
		"invalid version":    add(v12, stamp+strings.Replace(mark, "0.3.1-dev", "bad build", 1)),
		"empty version":      add(v12, stamp+strings.Replace(mark, "0.3.1-dev", "", 1)),
		"long version":       add(v12, stamp+strings.Replace(mark, "0.3.1-dev", strings.Repeat("x", 65), 1)),
		"stale without mark": add(v12, `"collection_stale":true,`),
		"false stale":        add(v12, stamp+mark+`"collection_stale":false,`),
		"no mark":            add(v12, stamp),
		"no time":            add(v12, mark),
		"false":              add(v12, stamp+`"rematched":false,`),
		"null":               add(v12, mark+`"matched_at":null,`),
		"not UTC":            add(v12, mark+strings.Replace(stamp, "Z", "+02:00", 1)),
		"old format":         add(string(render(t, withAcceptances(), FormatJSON, Options{})), stamp+mark),
		"before collection":  add(v12, mark+strings.Replace(stamp, "2026", "2025", 1)),
	} {
		ok := name == "valid"
		if _, err := Decode(strings.NewReader(doc)); (err == nil) != ok {
			t.Errorf("%s: Decode: %v", name, err)
		}
		if name != "before collection" {
			if err := schemaValidate(t, root, []byte(doc)); (err == nil) != ok {
				t.Errorf("%s: schema: %v", name, err)
			}
		}
	}
}

func TestInventoryWriter(t *testing.T) {
	root := loadSchema(t)
	for _, version := range []string{"0.1.0", "v0.2.9-dev", "0.3.0", "0.3.1-dev", "0.3.1", "0.10.0", "dev"} {
		old := version == "0.1.0" || version == "v0.2.9-dev" || version == "0.3.0"
		for _, rematch := range []bool{false, true} {
			inv := advisedSite()
			inv.ScannerVersion = version
			field := "scanner_version"
			if rematch {
				inv.ScannerVersion = "0.1.0"
				inv.Rematched, inv.MatchedBy, inv.MatchedAt = true, version, inv.CollectedAt
				field = "matched_by"
			}
			err := Validate(inv)
			if old && (err == nil || !strings.Contains(err.Error(), field) || !strings.Contains(err.Error(), "1.2")) || !old && err != nil {
				t.Errorf("%s %s: %v", field, version, err)
			}
			doc, err := MarshalJSON(inv)
			if err != nil {
				t.Fatal(err)
			}
			if err := schemaValidate(t, root, doc); (err != nil) != old {
				t.Errorf("schema: %s %s: %v", field, version, err)
			}
		}
	}
}

func TestInventoryFetchTime(t *testing.T) {
	for _, composer := range []bool{false, true} {
		inv := composerSite()
		inv.Extend12()
		inv.ScannerVersion = "0.3.1-dev"
		m, path := inv.Advisories, "advisories.fetched_at"
		if composer {
			m, path = inv.ComposerAdvisories, "composer_advisories.fetched_at"
		}
		m.FetchedAt = "2026-12-16T10:00:00Z"
		if err := Validate(inv); err != nil {
			t.Fatal(err)
		}
		m.FetchedAt = "2026-12-16T10:00:00.000000001Z"
		if err := Validate(inv); err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "24 hours") {
			t.Errorf("%s: %v", path, err)
		}
		inv.Rematched, inv.MatchedBy, inv.MatchedAt = true, inv.ScannerVersion, "2026-12-17T10:00:00Z"
		if err := Validate(inv); err != nil {
			t.Fatal(err)
		}
	}
}
