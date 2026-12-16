package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func labelsOf(t *testing.T, sites ...siteArg) (labels, files []string, warnings []string) {
	t.Helper()
	for i := range sites {
		sites[i].where = fmt.Sprintf("argument %d", i+1)
	}
	names, warnings, problem := nameSites(sites)
	if problem != "" {
		t.Fatalf("%+v: %s", sites, problem)
	}
	for _, n := range names {
		labels, files = append(labels, n.label), append(files, n.file)
	}
	return labels, files, warnings
}

// TestDefaultLabels: the label is the directory's name, with the names above
// it when that says too little. It never depends on the order of the sites.
func TestDefaultLabels(t *testing.T) {
	for _, tc := range []struct {
		name string
		dirs []string
		want []string
	}{
		{"base name", []string{"/srv/acme", "/srv/bakery/"}, []string{"acme", "bakery"}},
		{"generic name", []string{"/home/bakery/public_html"}, []string{"bakery-public_html"}},
		{"generic in capitals", []string{"/home/bakery/Public_HTML", "/c/acme/WWW"}, []string{"bakery-Public_HTML", "acme-WWW"}},
		{"two generic levels", []string{"/home/bakery/public_html/wordpress"}, []string{"bakery-public_html-wordpress"}},
		{"three levels up and no further", []string{"/srv/acme/current/web/wp/html"}, []string{"current-web-wp-html"}},
		{"top of the disk", []string{"/www", "/acme"}, []string{"www", "acme"}},
		{"generic up to the top", []string{"/www/html"}, []string{"www-html"}},
		{"Debian default", []string{"/var/www/html", "/var/www/acme"}, []string{"var-www-html", "acme"}},
		{"same name", []string{"/home/a/shop", "/home/b/shop", "/home/c/blog"}, []string{"a-shop", "b-shop", "blog"}},
		{"same name, other case", []string{"/home/a/Shop", "/home/b/shop"}, []string{"a-Shop", "b-shop"}},
		{"same name and parent", []string{"/x/a/shop", "/y/a/shop"}, []string{"x-a-shop", "y-a-shop"}},
		{"same name below a generic one", []string{"/x/www/shop", "/y/www/shop"}, []string{"x-www-shop", "y-www-shop"}},
		{"a longer label meets another name", []string{"/home/a/shop", "/home/b/shop", "/srv/a-shop"}, []string{"home-a-shop", "b-shop", "srv-a-shop"}},
		{"same file name only", []string{"/srv/x/a b", "/srv/y/a+b"}, []string{"x-a b", "y-a+b"}},
		{"a number in the name is a name", []string{"/srv/shop", "/srv/shop-2"}, []string{"shop", "shop-2"}},
	} {
		sites := make([]siteArg, len(tc.dirs))
		for i, d := range tc.dirs {
			sites[i].dir = d
		}
		for range sites { // every rotation, and each of them backwards
			sites, tc.want = append(sites[1:], sites[0]), append(tc.want[1:], tc.want[0])
			for range 2 {
				slices.Reverse(sites)
				slices.Reverse(tc.want)
				labels, files, warnings := labelsOf(t, slices.Clone(sites)...)
				if !slices.Equal(labels, tc.want) || len(warnings) > 0 {
					t.Errorf("%s: %+v: labels %q, want %q; warnings %q", tc.name, sites, labels, tc.want, warnings)
				}
				for i, f := range files {
					if f != fileStem(labels[i])+".json" {
						t.Errorf("%s: label %q has the file %q", tc.name, labels[i], f)
					}
				}
			}
		}
	}
}

// TestDefaultLabelsOtherSites: adding or removing a site changes the labels
// only of sites with the same directory name.
func TestDefaultLabelsOtherSites(t *testing.T) {
	dirs := []siteArg{{dir: "/home/a/public_html"}, {dir: "/home/b/public_html"}, {dir: "/srv/shop"}, {dir: "/srv/blog"}}
	all, _, _ := labelsOf(t, dirs...)
	for i := range dirs {
		rest, _, _ := labelsOf(t, slices.Delete(slices.Clone(dirs), i, i+1)...)
		if want := slices.Delete(slices.Clone(all), i, i+1); !slices.Equal(rest, want) {
			t.Errorf("without %s: %q, want %q", dirs[i].dir, rest, want)
		}
	}
	more, _, _ := labelsOf(t, append(slices.Clone(dirs), siteArg{dir: "/home/c/shop"})...)
	if want := []string{"a-public_html", "b-public_html", "srv-shop", "blog", "c-shop"}; !slices.Equal(more, want) {
		t.Errorf("with a second shop: %q, want %q", more, want)
	}
}

// TestDefaultLabelSpelling: a relative path gives the label of the absolute
// one, and a symbolic link is named as it was given.
func TestDefaultLabelSpelling(t *testing.T) {
	base := t.TempDir()
	for _, d := range []string{"bakery/public_html", "sites", "acme"} {
		if err := os.MkdirAll(filepath.Join(base, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{"sites/shop": "bakery/public_html", "acme/current": "bakery/public_html"} {
		if err := os.Symlink(filepath.Join(base, target), filepath.Join(base, link)); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(filepath.Join(base, "bakery", "public_html"))
	for dir, want := range map[string]string{
		".": "bakery-public_html", "./": "bakery-public_html", "../public_html": "bakery-public_html", "..": "bakery", "../../acme": "acme",
		filepath.Join(base, "bakery", "public_html"): "bakery-public_html", "../../sites/shop": "shop", "../../acme/current": "acme-current",
	} {
		if got, _, _ := labelsOf(t, siteArg{dir: dir}); got[0] != want {
			t.Errorf("%s: %q, want %q", dir, got[0], want)
		}
	}
}

// TestGivenLabels: a label somebody wrote is never changed, and a default one
// makes way for it.
func TestGivenLabels(t *testing.T) {
	for _, sites := range [][]siteArg{
		{{label: "shop", dir: "/home/x/y"}, {dir: "/home/a/shop"}},
		{{label: "public_html", dir: "/home/x/y"}, {dir: "/home/a/shop"}, {label: "Shop", dir: "/z"}},
	} {
		for range 2 {
			slices.Reverse(sites)
			labels, _, warnings := labelsOf(t, slices.Clone(sites)...)
			for i, s := range sites {
				want := s.label
				if want == "" {
					want = "a-shop"
				}
				if labels[i] != want || len(warnings) > 0 {
					t.Errorf("%+v: %q %q", sites, labels, warnings)
				}
			}
		}
	}
	// The same label, and two labels with one file name: the order decides,
	// and the warning says so. The number never takes another site's name.
	labels, files, warnings := labelsOf(t, siteArg{label: "Acme", dir: "/a"}, siteArg{label: "Acme", dir: "/b"}, siteArg{label: "acme", dir: "/c"}, siteArg{dir: "/srv/acme-2"}, siteArg{label: "b b", dir: "/d"}, siteArg{label: "b+b", dir: "/e"})
	if !slices.Equal(labels, []string{"Acme", "Acme", "acme", "acme-2", "b b", "b+b"}) ||
		!slices.Equal(files, []string{"Acme.json", "Acme-3.json", "acme-4.json", "acme-2.json", "b-b.json", "b-b-2.json"}) {
		t.Errorf("labels %q files %q", labels, files)
	}
	if len(warnings) != 3 || !strings.Contains(warnings[0], "Acme: argument 2: the label is used by an earlier site too; its file is Acme-3.json") ||
		!strings.Contains(warnings[2], "b+b: argument 6: an earlier site has the same file name; its file is b-b-2.json") {
		t.Errorf("warnings %q", warnings)
	}
	for _, w := range warnings {
		if !strings.Contains(w, "the order of the sites decides which file is which") || !strings.Contains(w, "--sites-file") {
			t.Errorf("warning %q", w)
		}
	}
}

// TestScanAllEqualLabels: default labels that stay equal stop the run before
// anything is scanned or written, also as a dry run.
func TestScanAllEqualLabels(t *testing.T) {
	scanSupported(t)
	base := t.TempDir()
	var dirs []string
	for _, top := range []string{"one", "two"} {
		d := filepath.Join(base, top, "a", "b", "c", "shop")
		if err := os.CopyFS(d, os.DirFS(sites+"/standard")); err != nil {
			t.Fatal(err)
		}
		dirs = append(dirs, d)
	}
	out := filepath.Join(base, "out")
	for _, args := range [][]string{{dirs[0], dirs[1]}, {dirs[1], dirs[0], "--dry-run"}, {dirs[0], dirs[0] + "/"}} {
		r := runCmd(append([]string{"scan-all", "--out=" + out}, args...)...)
		if r.code != exitUsage || r.stdout != "" || !strings.Contains(r.stderr, "2 sites would get the same label, a-b-c-shop: argument 1, argument 2") && args[1] != dirs[0]+"/" ||
			!strings.Contains(r.stderr, "--sites-file") || strings.Contains(r.stderr, base) {
			t.Errorf("%+v", r)
		}
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("the output directory was created")
	}
}

// TestScanAllLabelsFollowTheSite: swapping the sites swaps neither the files
// nor the accepted findings.
func TestScanAllLabelsFollowTheSite(t *testing.T) {
	scanSupported(t)
	dirs := copySites(t, "acme/public_html", "bakery/public_html")
	ds := "--advisories=" + manyFindings(t, 1)
	file := "--accepted=" + acceptedFile(t, entry("id-00", "core", "wordpress", "2027-01-01", `,"labels":["bakery-public_html"]`))
	for _, order := range [][]string{{dirs[0], dirs[1]}, {dirs[1], dirs[0]}, {dirs[1]}} {
		out := filepath.Join(t.TempDir(), "out")
		r := runCmd(append([]string{"scan-all", "--out=" + out, ds, file, "--fail-on=medium"}, order...)...)
		if !strings.Contains(r.stderr, "bakery-public_html: --fail-on=medium: none open") || strings.Contains(r.stderr, "acme-public_html: --fail-on=medium: none open") {
			t.Errorf("%q: %s", order, r.stderr)
		}
		for _, label := range []string{"acme-public_html", "bakery-public_html"} {
			b, err := os.ReadFile(filepath.Join(out, label+".json"))
			if err != nil {
				if len(order) == 2 {
					t.Error(err)
				}
				continue
			}
			if !strings.Contains(string(b), `"label": "`+label+`"`) || strings.Contains(string(b), "Reviewed, no fix.") != (label == "bakery-public_html") {
				t.Errorf("%q: %s.json holds another site's result", order, label)
			}
		}
	}
}

// TestScanAllSharedGivenLabel: which of two sites with one label an entry
// means cannot be told, so nothing is scanned.
func TestScanAllSharedGivenLabel(t *testing.T) {
	scanSupported(t)
	dirs := copySites(t, "a", "b")
	list := writeFile(t, "sites.txt", "acme\t"+dirs[0]+"\nacme\t"+dirs[1]+"\n")
	out := filepath.Join(t.TempDir(), "out")
	args := []string{"scan-all", "--out=" + out, "--sites-file=" + list, "--advisories=" + manyFindings(t, 1), "--fail-on=medium"}
	e := entry("id-00", "core", "wordpress", "2027-01-01", `,"labels":["x","acme"]`)
	r := runCmd(append(args, "--accepted="+acceptedFile(t, entry("id-01", "core", "wordpress", "2027-01-01", ""), e))...)
	if r.code != exitUsage || r.stdout != "" || !strings.Contains(r.stderr, "entry 2 (WordPress core) is limited to the label acme, which more than one site has (--sites-file line 1, --sites-file line 2)") {
		t.Errorf("%+v", r)
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("the output directory was created")
	}
	for _, more := range []string{"", `,"labels":["Acme"]`} {
		if r := runCmd(append(args, "--accepted="+acceptedFile(t, entry("id-00", "core", "wordpress", "2027-01-01", more)))...); r.code == exitUsage {
			t.Errorf("an entry that does not name the label: %+v", r)
		}
	}
}

// TestAcceptedThroughDefaultLabel: a label made by scan-all can belong to
// another site when the list changes, so relying on one is never silent.
func TestAcceptedThroughDefaultLabel(t *testing.T) {
	scanSupported(t)
	dirs := copySites(t, "a/shop", "b/blog", "c/acme")
	ds := "--advisories=" + manyFindings(t, 2)
	const text = "made by scan-all and not given by you: "
	run := func(list string, entries ...string) result {
		t.Helper()
		r := runCmd("scan-all", "--out="+filepath.Join(t.TempDir(), "out"), ds, "--sites-file="+writeFile(t, "sites.txt", list), "--accepted="+acceptedFile(t, entries...))
		if r.code != exitOK {
			t.Errorf("exit %d: %s", r.code, r.stderr)
		}
		return r
	}
	labelled := func(id, expires, labels string) string {
		return entry(id, "core", "wordpress", expires, `,"labels":[`+labels+`]`)
	}
	plain := strings.Join(dirs, "\n") + "\n"
	given := "shop\t" + dirs[0] + "\nblog\t" + dirs[1] + "\n" + dirs[2] + "\n"

	r := run(plain, labelled("id-00", "2027-01-01", `"shop","blog"`), labelled("id-01", "2027-01-01", `"shop"`))
	if strings.Count(r.stderr, text) != 1 || !strings.Contains(r.stderr, text+"shop, blog. ") || !strings.Contains(r.stderr, "--sites-file") {
		t.Errorf("default labels: %q", r.stderr)
	}
	for name, r := range map[string]result{
		"given labels":           run(given, labelled("id-00", "2027-01-01", `"shop","blog"`)),
		"entry without labels":   run(plain, entry("id-00", "core", "wordpress", "2027-01-01", "")),
		"no site has the label":  run(plain, labelled("id-00", "2027-01-01", `"other"`)),
		"expired, so no effect":  run(plain, labelled("id-00", "2026-12-14", `"shop"`)),
		"no such finding at all": run(plain, labelled("id-77", "2027-01-01", `"shop"`)),
	} {
		if strings.Contains(r.stderr, text) {
			t.Errorf("%s: %q", name, r.stderr)
		}
	}
	// Only the site without a label of its own is named.
	if r := run(given, labelled("id-00", "2027-01-01", `"shop","acme"`)); !strings.Contains(r.stderr, text+"acme. ") {
		t.Errorf("mixed: %q", r.stderr)
	}
}
