//go:build linux || darwin

package outdir

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEditJSONRefusals(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	for _, name := range []string{"standard/wp-includes", "standard/notes", "bedrock/web/wp/wp-includes", "target/notes", "shared"} {
		if err := os.MkdirAll(filepath.Join(dir, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(target, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "shared"), 0777); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"standard", "standard/notes", "bedrock", "link", "link/notes", "shared"} {
		path := filepath.Join(dir, name, "accepted.json")
		err := EditJSON(path, 100, func([]byte) ([]byte, error) { return []byte("new"), nil })
		if _, stat := os.Lstat(path); err == nil || !os.IsNotExist(stat) {
			t.Errorf("wrote in %s: %v", name, err)
		}
	}
}

func TestEditJSONConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "accepted.json")
	write := func([]byte) ([]byte, error) { return []byte("another"), nil }
	err := EditJSON(path, 100, func(data []byte) ([]byte, error) {
		if data != nil {
			t.Fatal("expected a missing file")
		}
		if EditJSON(path, 100, write) == nil {
			t.Fatal("second edit did not stop")
		}
		return []byte("first"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	err = EditJSON(path, 100, func(data []byte) ([]byte, error) {
		if string(data) != "first" {
			t.Fatal("lost the first edit")
		}
		return []byte("second"), os.WriteFile(path, []byte("third"), 0600)
	})
	if got, readErr := os.ReadFile(path); err == nil || readErr != nil || string(got) != "third" {
		t.Fatalf("lost an edit: %q, %v, %v", got, err, readErr)
	}
}
