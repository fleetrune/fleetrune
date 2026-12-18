package checksums

import (
	"fmt"
	"os"
	"path/filepath"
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
		"wp-includes/SimplePie/library/SimplePie/Cache/Wp-config.php",
		"wp-includes/auth.json",
		"wp-admin/.env",
		"wp-content/.env.local",
		"wp-admin/COMPOSER.json",
		"wp-includes/a\u0000b",
		"wp-admin/\xff.php",
		"C:/wp-login.php",
		"wp-includes/../../secret.php",
		"/wp-login.php",
		"wp-admin//index.php",
		"wp-includes/a\\\\b.php",
		"wp-content/../index.php",
		"wp-content/themes/wp-config.php",
	} {
		// Include a valid core path too. Otherwise the empty core list alone
		// would reject a credential name even if the name check regressed.
		bad := strings.Replace(flat, "wp-login.php", path, 1)
		for _, data := range []string{bad, strings.Replace(bad, "}}", ","+entry+"}}", 1)} {
			if _, err := Parse([]byte(data), "6.9.json"); err == nil {
				t.Errorf("accepted %q", path)
			}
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
			if len(file.Entries) == 0 || len(file.Entries)+file.NotCompared > policy.MaxChecksumEntries {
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

func TestReleasePaths(t *testing.T) {
	const name = "checksums-6.7.1-en_US.json"
	data, err := os.ReadFile("../../testdata/checksums/release/" + name)
	if err != nil {
		t.Fatal(err)
	}
	f, err := Parse(data, name)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Entries) < 90 || f.NotCompared != 21 {
		t.Fatalf("%d compared, %d excluded", len(f.Entries), f.NotCompared)
	}
	for _, p := range []string{"wp-includes/SimplePie/Cache/Base.php", "wp-includes/SimplePie/src/Cache/File.php", "wp-includes/SimplePie/library/SimplePie/Cache/File.php", "wp-includes/sodium_compat/LICENSE"} {
		if !policy.CorePath(p) {
			t.Errorf("excluded %s", p)
		}
	}
	for _, p := range []string{"6.9", "wp-includes/SimplePie/library/SimplePie/Cache/Cache/index.php", "wp-includes/SimplePie/Cache/Cache/index.php", "wp-admin/vendor/key.php", "wp-admin/foo.log", "wp-content/index.php", "wp-evil.php", "wp-includes/" + strings.Repeat("a", 300) + ".php", "wp-includes/cache/data.php", "wp-admin/uploads/a.jpg", "wp-admin/logs/a.php", "wp-includes/node_modules/index.js"} {
		data := strings.Replace(flat, "wp-login.php", p, 1)
		if _, err := Parse([]byte(data), name); err == nil || !strings.Contains(err.Error(), "core path") {
			t.Errorf("no core path in %q: %v", p, err)
		}
		f, err := Parse([]byte(strings.Replace(data, "}}", ","+entry+"}}", 1)), name)
		if err != nil || len(f.Entries) != 1 || f.NotCompared != 1 {
			t.Errorf("%q must never be opened: %v", p, err)
		}
	}
}

func TestLocaleInReleaseKey(t *testing.T) {
	f, err := Parse([]byte(`{"6.9-fi":{"checksums":{`+entry+`}}}`), "local.json")
	if err != nil || f.Locale != "fi" || f.Version != "6.9" {
		t.Fatalf("%+v %v", f, err)
	}
}

func TestDirectoryLimits(t *testing.T) {
	if policy.MaxChecksumFiles < 256 {
		t.Error("too few releases and locales")
	}
	for _, tc := range []struct {
		name string
		n    int
		ext  string
	}{{"listing", policy.MaxChecksumDirEntries, ".txt"}, {"files", policy.MaxChecksumFiles, ".json"}} {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			for i := 0; i <= tc.n; i++ {
				if i == tc.n {
					if _, err := new(Budget).Load(d, nil); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.WriteFile(filepath.Join(d, fmt.Sprintf("checksums-6.%d%s", i, tc.ext)), []byte(flat), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := new(Budget).Load(d, nil); err == nil {
				t.Fatal("over limit")
			} else if tc.name == "files" {
				want := fmt.Sprintf("%q: too many checksum files (limit %d per run)", filepath.Base(d), tc.n)
				if err.Error() != want {
					t.Errorf("got %v, want %s", err, want)
				}
			}
		})
	}
}

func TestStrictDirectoryNames(t *testing.T) {
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "6.9.json"), []byte(flat), 0600); err != nil {
		t.Fatal(err)
	}
	if s, err := new(Budget).Load(d, nil); err != nil || len(s.Files) != 0 {
		t.Fatalf("did not ignore 6.9.json: %v", err)
	}
}

func TestDirectoryBytes(t *testing.T) {
	d := t.TempDir()
	data := []byte(flat + strings.Repeat(" ", policy.MaxChecksumBytes-len(flat)))
	for i := 0; i < 17; i++ {
		p := filepath.Join(d, fmt.Sprintf("checksums-6.%02d.json", i))
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := new(Budget).Load(d, nil); err == nil || !strings.Contains(err.Error(), "checksums-6.16.json") || !strings.Contains(err.Error(), "32 MiB") {
		t.Errorf("expected a named error past 32 MiB, got %v", err)
	}
}
