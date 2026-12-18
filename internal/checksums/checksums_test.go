package checksums

import (
	"fmt"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/policy"
)

const digest = "d41d8cd98f00b204e9800998ecf8427e"
const entry = `"wp-login.php":"` + digest + `"`
const flat = `{"checksums":{` + entry + `}}`

func TestParse(t *testing.T) {
	for _, data := range []string{
		flat,
		`{"checksums":{"6.9":{` + entry + `}}}`,
		`{"6.9":{"checksums":{` + entry + `}}}`,
		`{"6.9":{` + entry + `}}`,
	} {
		f, err := Parse([]byte(data), "checksums-6.9-en_US.json")
		if err != nil || f.Version != "6.9" || len(f.Entries) != 1 || f.Entries[0].Path != "wp-login.php" {
			t.Errorf("%s: %+v %v", data, f, err)
		}
	}
	for _, data := range []string{
		"",
		"null",
		flat + "{}",
		strings.Replace(flat, "checksums", "CHECKSUMS", 1),
		`{"checksums":null}`,
		`{"checksums":{}}`,
		`{"checksums":{` + entry + `},"extra":0}`,
		`{"checksums":{` + entry + `},"checksums":{` + entry + `}}`,
		`{"checksums":{` + entry + `, "wp-\u006cogin.php":"` + digest + `"}}`,
		`{"checksums":{"6.9":{` + entry + `},"6.8":{` + entry + `}}}`,
		strings.Replace(flat, digest, digest+"0", 1),
		strings.Replace(flat, digest, "z"+digest[1:], 1),
		strings.Repeat(" ", policy.MaxChecksumBytes) + flat,
	} {
		if _, err := Parse([]byte(data), "checksums-6.9.json"); err == nil {
			t.Errorf("accepted %.80s", data)
		}
	}
	for _, path := range []string{
		"wp-config.php",
		"wp-includes/WP-CONFIG.PHP",
		"wp-includes/auth.json",
		"wp-admin/.env",
		"wp-admin/vendor/key.php",
		"wp-admin/foo.log",
		"wp-includes/../../secret.php",
		"/wp-login.php",
		"wp-admin//index.php",
		"wp-includes/a\\\\b.php",
		"wp-content/../index.php",
		"wp-content/index.php",
		"wp-evil.php",
		"wp-includes/" + strings.Repeat("a", 300) + ".php",
	} {
		if _, err := Parse([]byte(strings.Replace(flat, "wp-login.php", path, 1)), "6.9.json"); err == nil {
			t.Errorf("accepted %q", path)
		}
	}
}

func TestFlatRelease(t *testing.T) {
	for _, name := range []string{"6.9-RC1.json", "6.9-beta1.json", "latest.json"} {
		if _, err := Parse([]byte(flat), name); err == nil {
			t.Errorf("took a release from %q", name)
		}
	}
	data := strings.Replace(flat, "wp-login.php", "wp-admin/css/colors/blue/colors.scss", 1)
	if _, err := Parse([]byte(data), "6.9-en_US.json"); err != nil {
		t.Fatal(err)
	}
}

func TestEntryLimit(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"checksums":{` + entry)
	for i := 1; i <= policy.MaxChecksumEntries; i++ {
		if i == policy.MaxChecksumEntries {
			if _, err := Parse([]byte(b.String()+"}}"), "6.9.json"); err != nil {
				t.Fatal(err)
			}
		}
		fmt.Fprintf(&b, `,"wp-content/%d.php":"%s"`, i, digest)
	}
	if _, err := Parse([]byte(b.String()+"}}"), "6.9.json"); err == nil {
		t.Fatal("ignored paths did not count")
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(flat))
	f.Add([]byte(`{"checksums":{"6.9":{` + entry + `}}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		file, err := Parse(data, "6.9.json")
		if err == nil {
			if len(file.Entries) == 0 || len(file.Entries) > policy.MaxChecksumEntries {
				t.Fatal("bad count")
			}
			for _, e := range file.Entries {
				if !policy.CorePath(e.Path) {
					t.Fatal("unsafe path")
				}
			}
		}
	})
}
