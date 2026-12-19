package releases

import (
	"os"
	"strings"
	"testing"
)

func TestReleaseFile(t *testing.T) {
	b, err := os.ReadFile("../../testdata/advisories/sample-releases.json")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if _, err := Read(strings.NewReader(s)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		s + "{}",
		s[:len(s)-8],
		strings.Replace(s, "true", "false", 1),
		strings.Replace(s, `"records":4`, `"records":2`, 1),
		strings.Replace(s, `"agency-tools"`, `"../secret"`, 1),
		strings.Replace(s, "agency-tools", "agency-loader", 1),
		strings.Replace(s, `"latest":"2"`, `"latest":"2","latest":"3"`, 1),
		strings.Replace(s, "6.9", "bad", 1),
	} {
		if _, err := Read(strings.NewReader(bad)); err == nil {
			t.Error("accepted invalid file", bad)
		}
	}
}

func TestReleaseFileName(t *testing.T) {
	data, err := os.ReadFile("../../testdata/advisories/sample-releases.json")
	if err != nil {
		t.Fatal(err)
	}
	path := t.TempDir() + "/private notes.json"
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	f, err := Load(path, nil)
	if err != nil || f.name != "withheld" {
		t.Fatalf("%v, %v", f, err)
	}
}

func FuzzRead(f *testing.F) {
	b, _ := os.ReadFile("../../testdata/advisories/sample-releases.json")
	f.Add(string(b))
	f.Fuzz(func(t *testing.T, s string) { _, _ = Read(strings.NewReader(s)) })
}
