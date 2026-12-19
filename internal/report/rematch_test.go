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
