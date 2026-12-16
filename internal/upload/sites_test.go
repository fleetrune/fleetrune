package upload

import (
	"reflect"
	"strings"
	"testing"
)

const (
	idA = "01jfz3k8r2x9q4m7v6c5b1n0ta"
	idB = "01jfz3k8r2x9q4m7v6c5b1n0tb"
)

func TestParseSites(t *testing.T) {
	in := "\ufeff# sites\r\n\r\n" +
		"shop.json\t" + strings.ToUpper(idA) + "\tExample Shop\r\n" +
		"blog.json   " + idB + "  Example blog, two words \n" +
		"internal.json skip\n" +
		"my site.json\tskip\tMy site\n"
	got, err := ParseSites([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	want := []Site{
		{File: "shop.json", ID: idA, Label: "Example Shop", Line: 3},
		{File: "blog.json", ID: idB, Label: "Example blog, two words", Line: 4},
		{File: "internal.json", Skip: true, Line: 5},
		{File: "my site.json", Skip: true, Label: "My site", Line: 6},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

// Any doubt about the mapping refuses the whole file, and the message names
// the line, never its content.
func TestParseSitesRefuses(t *testing.T) {
	for name, c := range map[string]struct{ in, want string }{
		"no site id":          {"shop.json\n", "line 1"},
		"placeholder":         {"\nshop.json\tSITE-ID\tShop", "line 2"},
		"id too short":        {"shop.json 01jfz3k8r2x9q4m7v6c5b1n0t", "line 1"},
		"id with a slash":     {"shop.json 01jfz3k8r2x9q4m7v6c5b1n0t/", "line 1"},
		"id with letter i":    {"shop.json 01jfz3k8r2x9q4m7v6c5b1n0ti", "line 1"},
		"same file twice":     {"shop.json " + idA + "\nSHOP.json " + idB, "line 2"},
		"same site twice":     {"a.json " + idA + "\nb.json " + strings.ToUpper(idA), "line 2"},
		"a path":              {"../shop.json " + idA, "line 1"},
		"backslash":           {"x\\shop.json " + idA, "line 1"},
		"not .json":           {"shop " + idA, "line 1"},
		"escape in the name":  {"a\x1b[2Jb.json " + idA, "line 1"},
		"bidi in the label":   {"a.json " + idA + " x\u202ey", "line 1"},
		"not UTF-8":           {"a.json " + idA + " \xff", "line 1"},
		"same label twice":    {"a.json " + idA + " Acme\nb.json " + idB + " Acme", "line 2"},
		"same label, skipped": {"a.json skip Acme\nb.json " + idB + " Acme", "line 2"},
		"columns swapped":     {idA + " shop.json", "line 1"},
		"nothing but comment": {"# nothing\n", "no site"},
	} {
		got, err := ParseSites([]byte(c.in))
		if err == nil {
			t.Errorf("%s: accepted: %+v", name, got)
			continue
		}
		if !strings.Contains(err.Error(), c.want) || strings.ContainsAny(err.Error(), "\x1b\u202e") || strings.Contains(err.Error(), "shop") {
			t.Errorf("%s: message %q", name, err)
		}
	}
}

func TestParseDestination(t *testing.T) {
	for in, want := range map[string]string{
		"https://cloud.example.com":      "https://cloud.example.com",
		"https://cloud.example.com/":     "https://cloud.example.com",
		"https://Cloud.Example.com:8443": "https://cloud.example.com:8443",
		"http://127.0.0.1:8000":          "http://127.0.0.1:8000",
		"http://[::1]:8000":              "http://[::1]:8000",
		"http://localhost:8000":          "http://localhost:8000",
	} {
		d, err := ParseDestination(in)
		if err != nil || d.String() != want {
			t.Errorf("%s: %v, %v", in, d, err)
		}
	}
	for _, in := range []string{
		"", "cloud.example.com", "http://cloud.example.com", "http://127.0.0.1.example.com", "http://localhost.example.com",
		"http://10.0.0.1", "http://127.1", "https://", "ftp://cloud.example.com", "https://user:secret@cloud.example.com",
		"https://cloud.example.com/api", "https://cloud.example.com?x=1", "https://cloud.example.com#x",
		"https://cloud.example.com?", "https://cl\u043eud.example.com", "https://cloud.example.com:99999", "https://a b.example.com",
		"https://cloud.example.com:", "https://-x.example.com",
	} {
		if d, err := ParseDestination(in); err == nil {
			t.Errorf("%q accepted as %s", in, d)
		} else if strings.Contains(err.Error(), "secret") {
			t.Errorf("%q: the message repeats the input", in)
		}
	}
}
