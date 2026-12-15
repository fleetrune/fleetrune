package composer

import (
	"fmt"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/fsread"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

func checkIs(t *testing.T, c model.Check, status, reason string) {
	t.Helper()
	got := ""
	if c.Reason != nil {
		got = *c.Reason
	}
	if c.ID != model.CheckComposer || c.Status != status || got != reason {
		t.Errorf("check = {%s %s %q}, want {composer %s %q}", c.ID, c.Status, got, status, reason)
	}
}

func keys(ps []model.ComposerPackage) string {
	var out []string
	for _, p := range ps {
		out = append(out, p.Name+"@"+p.Version+"#"+p.Group)
	}
	return strings.Join(out, " ")
}

func lock(s string) *fsread.MemFS {
	return &fsread.MemFS{Files: map[string]string{"composer.lock": s}}
}

const realLock = `{
    "_readme": ["This file locks the dependencies of your project to a known state"],
    "content-hash": "0123456789abcdef",
    "packages": [
        {"name": "roots/wordpress", "version": "6.7.1", "type": "metapackage",
         "source": {"type": "git", "url": "https://user:token@example.com/x.git", "reference": "abc"}},
        {"name": "wpackagist-plugin/akismet", "version": "5.3", "dist": {"url": "https://downloads.wordpress.org/plugin/akismet.5.3.zip"}},
        {"name": "composer/installers", "version": "v2.3.0", "description": "A multi-framework Composer library installer"},
        {"name": "acme/private-lib", "version": "dev-main"},
        {"name": "acme/feature", "version": "dev-feature/login"},
        {"name": "vlucas/phpdotenv", "version": "v5.6.1"}
    ],
    "packages-dev": [
        {"name": "squizlabs/php_codesniffer", "version": "3.11.2"},
        {"name": "roave/security-advisories", "version": "dev-latest"},
        {"name": "acme/next", "version": "1.0.x-dev"}
    ],
    "aliases": [], "minimum-stability": "dev", "stability-flags": {}, "prefer-stable": true,
    "platform": {"php": ">=8.1"}, "platform-dev": [], "plugin-api-version": "2.6.0"
}`

func TestScan(t *testing.T) {
	cases := []struct {
		name   string
		fs     fsread.FS
		status string
		reason string
		want   string
		isNil  bool
	}{
		{"real lockfile", lock(realLock), model.CheckOK, "",
			"acme/feature@dev-feature/login#runtime acme/next@1.0.x-dev#development acme/private-lib@dev-main#runtime " +
				"composer/installers@v2.3.0#runtime roave/security-advisories@dev-latest#development roots/wordpress@6.7.1#runtime " +
				"squizlabs/php_codesniffer@3.11.2#development vlucas/phpdotenv@v5.6.1#runtime wpackagist-plugin/akismet@5.3#runtime", false},
		// No lockfile is normal: skipped, not failed, so the scan stays complete.
		{"missing", &fsread.MemFS{Files: map[string]string{"composer.json": "{}"}}, model.CheckSkipped, model.ReasonNotFound, "", true},
		{"too large", lock(strings.Repeat(" ", policy.MaxComposerLockBytes+1)), model.CheckFailed, model.ReasonLimitReached, "", true},
		{"unreadable", &fsread.MemFS{Files: map[string]string{"composer.lock": "{}"}, Denied: map[string]bool{"composer.lock": true}}, model.CheckFailed, model.ReasonUnreadable, "", true},
		{"symlink", &fsread.MemFS{Symlinks: map[string]bool{"composer.lock": true}}, model.CheckFailed, model.ReasonSymlinkSkipped, "", true},
		{"fifo", &fsread.MemFS{Special: map[string]bool{"composer.lock": true}}, model.CheckFailed, model.ReasonSpecialFile, "", true},
		{"directory", &fsread.MemFS{Files: map[string]string{"composer.lock/x": ""}}, model.CheckFailed, model.ReasonUnsafeEntry, "", true},
		{"not json", lock("packages: []"), model.CheckFailed, model.ReasonMalformed, "", true},
		{"truncated json", lock(`{"packages": [{"name": "a/b"`), model.CheckFailed, model.ReasonMalformed, "", true},
		{"array top", lock(`[]`), model.CheckFailed, model.ReasonMalformed, "", true},
		{"null top", lock(`null`), model.CheckFailed, model.ReasonMalformed, "", true},
		{"no package keys", lock(`{"content-hash": "x"}`), model.CheckFailed, model.ReasonMalformed, "", true},
		{"wrong key case", lock(`{"Packages": [{"name": "a/b", "version": "1"}]}`), model.CheckFailed, model.ReasonMalformed, "", true},
		{"packages not array", lock(`{"packages": {"a/b": "1"}}`), model.CheckFailed, model.ReasonMalformed, "", true},
		{"empty", lock(`{"packages": [], "packages-dev": []}`), model.CheckOK, "", "", false},
		// null is treated like a missing key.
		{"null lists", lock(`{"packages": null, "packages-dev": null}`), model.CheckFailed, model.ReasonMalformed, "", true},
		{"null packages, dev present", lock(`{"packages": null, "packages-dev": [{"name": "a/b", "version": "1.0"}]}`), model.CheckOK, "", "a/b@1.0#development", false},
		{"only packages", lock(`{"packages": [{"name": "a/b", "version": "1.0"}]}`), model.CheckOK, "", "a/b@1.0#runtime", false},
		{"same in both groups", lock(`{"packages": [{"name": "a/b", "version": "1.0"}], "packages-dev": [{"name": "a/b", "version": "1.0"}]}`),
			model.CheckOK, "", "a/b@1.0#development a/b@1.0#runtime", false},
		{"bad entries dropped", lock(`{"packages": [
			{"name": "ok/one", "version": "1.0"},
			{"name": "no-slash", "version": "1.0"},
			{"name": "a/b/c", "version": "1.0"},
			{"name": "a/b c", "version": "1.0"},
			{"name": "-a/b", "version": "1.0"},
			{"name": "a/b", "version": "latest"},
			{"name": "a/c", "version": "1.0 || 2.0"},
			{"name": "a/d", "version": "1/2"},
			{"name": "a/e", "version": "dev-"},
			{"name": "a/f", "version": "\u001b[31m1.0"},
			{"name": "a/g", "version": "1.0\u0000"},
			{"name": "\u001b]0;x\u0007/y", "version": "1.0"},
			{"name": 5, "version": "1.0"},
			{"name": "a/h", "version": 1.0},
			{"name": "a/i"},
			{"version": "1.0"},
			{"name": null, "version": "1"},
			"a/j",
			null,
			[],
			{"name": "a/k", "version": "` + strings.Repeat("1", 65) + `"},
			{"name": "` + strings.Repeat("a", 100) + "/" + strings.Repeat("b", 100) + `", "version": "1"},
			{"name": "café/x", "version": "1"},
			{"NAME": "a/l", "VERSION": "1"}
		]}`), model.CheckPartial, model.ReasonMalformed, "ok/one@1.0#runtime", false},
		{"invalid utf8 dropped", lock("{\"packages\": [{\"name\": \"a/\xff\", \"version\": \"1\"}, {\"name\": \"a/b\", \"version\": \"1\xfe\"}]}"),
			model.CheckPartial, model.ReasonMalformed, "", false},
		{"duplicate keys take last", lock(`{"packages": [{"name": "a/b", "version": "bad version", "version": "2.0"}]}`), model.CheckOK, "", "a/b@2.0#runtime", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, check := Scan(c.fs)
			checkIs(t, check, c.status, c.reason)
			if (got == nil) != c.isNil {
				t.Fatalf("nil = %v, want %v", got == nil, c.isNil)
			}
			if k := keys(got); k != c.want {
				t.Errorf("packages = %q, want %q", k, c.want)
			}
			assertValid(t, got)
		})
	}
}

func assertValid(t *testing.T, ps []model.ComposerPackage) {
	t.Helper()
	for i, p := range ps {
		if !validName(p.Name) || !validVersion(p.Version) || (p.Group != model.ComposerRuntime && p.Group != model.ComposerDevelopment) {
			t.Errorf("invalid package exported: %+v", p)
		}
		if i > 0 {
			a, b := ps[i-1], p
			if a.Name > b.Name || (a.Name == b.Name && a.Group > b.Group) {
				t.Errorf("not sorted: %v before %v", a, b)
			}
		}
	}
}

func TestComponentLimit(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"packages": [`)
	for i := 0; i < policy.MaxComponents+10; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"name": "v/p%05d", "version": "1.0"}`, i)
	}
	b.WriteString(`], "packages-dev": [{"name": "d/d", "version": "1"}]}`)
	got, check := Scan(lock(b.String()))
	if len(got) != policy.MaxComponents {
		t.Errorf("got %d packages", len(got))
	}
	checkIs(t, check, model.CheckPartial, model.ReasonLimitReached)
}

func TestMultipleReasons(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"packages": [{"name": "bad", "version": "1"}`)
	for i := 0; i < policy.MaxComponents+1; i++ {
		fmt.Fprintf(&b, `,{"name": "v/p%05d", "version": "1.0"}`, i)
	}
	b.WriteString(`]}`)
	_, check := Scan(lock(b.String()))
	checkIs(t, check, model.CheckPartial, model.ReasonMultipleReasons)
}

func TestReadsOnlyLockfile(t *testing.T) {
	canary := "FLEETRUNE_CANARY_SECRET_DO_NOT_LEAK"
	m := &fsread.MemFS{Files: map[string]string{
		"composer.lock":    `{"packages": [{"name": "a/b", "version": "1", "source": {"url": "https://` + canary + `@x"}}]}`,
		"auth.json":        canary,
		"composer.json":    canary,
		"vendor/a/b/x.php": canary,
		".env":             canary,
	}}
	r := &recFS{FS: m}
	got, _ := Scan(r)
	if len(r.paths) != 1 || r.paths[0] != "composer.lock" {
		t.Errorf("read %v", r.paths)
	}
	if strings.Contains(fmt.Sprintf("%+v", got), canary) {
		t.Errorf("canary leaked")
	}
}

type recFS struct {
	fsread.FS
	paths []string
}

func (r *recFS) ReadAll(rel string, max int64) ([]byte, error) {
	r.paths = append(r.paths, rel)
	return r.FS.ReadAll(rel, max)
}

func (r *recFS) ReadHead(rel string, max int64) ([]byte, bool, error) {
	r.paths = append(r.paths, rel)
	return r.FS.ReadHead(rel, max)
}

func (r *recFS) ReadDir(rel string) ([]fsread.Entry, error) {
	r.paths = append(r.paths, rel+"/")
	return r.FS.ReadDir(rel)
}

type errFS struct {
	fsread.FS
	err error
}

func (e errFS) ReadAll(string, int64) ([]byte, error) { return nil, e.err }

func TestErrors(t *testing.T) {
	for _, c := range []struct {
		err    error
		reason string
	}{
		{fsread.ErrIO, model.ReasonUnreadable},
		{fsread.ErrDeadline, model.ReasonDeadline},
		{fsread.ErrTooLarge, model.ReasonLimitReached},
		{fsread.ErrUnsafePath, model.ReasonUnsafeEntry},
	} {
		got, check := Scan(errFS{err: c.err})
		if got != nil {
			t.Errorf("%v: want nil", c.err)
		}
		checkIs(t, check, model.CheckFailed, c.reason)
	}
}

func TestGrammar(t *testing.T) {
	versions := map[string]bool{
		"1.2.3": true, "v1.2.3": true, "1.0.x-dev": true, "dev-main": true, "dev-master": true,
		"dev-feature/login": true, "2.0.0-RC1": true, "9999999-dev": true, "1.0.0+20130313": true,
		"": false, "dev-": false, "latest": false, "main": false, "1/2": false, "v1 ": false,
		"dev-a b": false, "dev-\x1b[0m": false, strings.Repeat("1", 65): false, "dev-" + strings.Repeat("a", 61): false,
	}
	for v, want := range versions {
		if got := validVersion(v); got != want {
			t.Errorf("validVersion(%q) = %v", v, got)
		}
	}
	names := map[string]bool{
		"roots/wordpress": true, "wpackagist-plugin/akismet": true, "Vendor/Pkg": true, "a.b/c_d": true,
		"": false, "a": false, "a/": false, "/a": false, "a/b/c": false, "_a/b": false, "a/.b": false, "a b/c": false,
	}
	for n, want := range names {
		if got := validName(n); got != want {
			t.Errorf("validName(%q) = %v", n, got)
		}
	}
}

func TestScanSkippedCounts(t *testing.T) {
	_, c := Scan(&fsread.MemFS{Symlinks: map[string]bool{"composer.lock": true}})
	if len(c.Skipped) != 1 || c.Skipped[0] != (model.SkippedCount{Reason: model.ReasonSymlinkSkipped, Count: 1}) {
		t.Errorf("symlinked lockfile: skipped = %+v", c.Skipped)
	}
	for _, fs := range []fsread.FS{
		lock(`{"packages": []}`),
		&fsread.MemFS{Files: map[string]string{}},
		lock(`not json`),
	} {
		if _, c := Scan(fs); c.Skipped == nil || len(c.Skipped) != 0 {
			t.Errorf("skipped = %#v, want []", c.Skipped)
		}
	}
}
