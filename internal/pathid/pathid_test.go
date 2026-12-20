package pathid

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestInside(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "site")
	other := filepath.Join(base, "other")
	for _, d := range []string{filepath.Join(root, "wp-content"), other} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(root, "wp-content", "a.json"), []byte("{}"), 0o600)
	os.WriteFile(filepath.Join(other, "a.json"), []byte("{}"), 0o600)
	link := filepath.Join(base, "link")
	if err := os.Symlink(filepath.Join(root, "wp-content"), link); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		path string
		want bool
	}{
		{root, true},
		{filepath.Join(root, "wp-content", "a.json"), true},
		{filepath.Join(root, "wp-content", "missing", "new.json"), true},
		{filepath.Join(link, "a.json"), true},        // symlink into the root
		{filepath.Join(link, "..", "a.json"), false}, // .. after a symlink is lexical in filepath.Abs
		{filepath.Join(other, "a.json"), false},
		{filepath.Join(base, "site-backup", "a.json"), false}, // shared string prefix
		{base, false},
	}
	roots := Roots([]string{filepath.Join(base, "missing"), root})
	for _, c := range cases {
		if i := roots.Containing(c.path); (i == 1) != c.want {
			t.Errorf("Containing(%s) = %d, inside second root: %v", c.path, i, c.want)
		}
		got, ok := Inside(c.path, root)
		if !ok || got != c.want {
			t.Errorf("Inside(%s) = %v, %v; want %v", c.path, got, ok, c.want)
		}
	}
	if _, ok := Inside(filepath.Join(other, "a.json"), filepath.Join(base, "nope")); ok {
		t.Error("missing dir must give ok=false")
	}
}

// TestInsideOtherCase: on a case-insensitive filesystem the same directory
// spelled in another case is still inside; on a case-sensitive one
// the other spelling is a different (here: missing) directory.
func TestInsideOtherCase(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "Site")
	os.MkdirAll(root, 0o755)
	upper := filepath.Join(base, "SITE")
	_, err := os.Stat(upper)
	caseInsensitive := err == nil
	got, _ := Inside(filepath.Join(upper, "ds.json"), root)
	if got != caseInsensitive {
		t.Errorf("Inside via %s = %v, filesystem case-insensitive = %v (%s)", strings.ToUpper("site"), got, caseInsensitive, runtime.GOOS)
	}
}
