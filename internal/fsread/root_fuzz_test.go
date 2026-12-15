//go:build linux || darwin

package fsread

import (
	"bytes"
	"errors"
	"testing"
)

// FuzzOpenRel feeds arbitrary relative paths to every Root method. Nothing
// may panic, invalid paths must be refused before any filesystem access, and
// nothing from the canary directory outside the root may ever be returned,
// whether through traversal, an absolute path or a symlink.
func FuzzOpenRel(f *testing.F) {
	for _, s := range []string{
		".", "a.txt", "dir/b.txt", "dir/sub/c.txt", "link-in", "link-out",
		"linkdir/b.txt", "linkdir-out/secret.txt", "linkdir-out/b.txt", "dir/link-up/a.txt",
		"../outside/secret.txt", "..", "/", "/etc/passwd", "dir/../../outside/secret.txt",
		"dir//b.txt", "dir/./b.txt", "dir\\..\\..\\outside", "a\x00", "linkdir-out",
		"dir/link-up/linkdir-out/secret.txt", "\xff\xfe", "dir/",
	} {
		f.Add(s)
	}
	fx := newFixture(f, f.TempDir())
	f.Fuzz(func(t *testing.T, rel string) {
		for _, m := range resolveModes {
			r, err := Open(fx.root, Options{})
			if err != nil {
				t.Fatal(err)
			}
			if !m.fast {
				r.fast.Store(false)
			}
			valid := ValidRel(rel)
			check := func(op string, data []byte, err error) {
				if bytes.Contains(data, []byte(canary)) {
					t.Fatalf("%s(%q, %s) returned data from outside the root", op, rel, m.name)
				}
				if !valid && !errors.Is(err, ErrUnsafePath) {
					t.Fatalf("%s(%q, %s) = %v for an invalid path", op, rel, m.name, err)
				}
				if err != nil && !isSentinel(err) {
					t.Fatalf("%s(%q, %s) returned a non-sentinel error %v", op, rel, m.name, err)
				}
			}
			_, err = r.Kind(rel)
			check("Kind", nil, err)
			head, _, err := r.ReadHead(rel, 1<<10)
			check("ReadHead", head, err)
			all, err := r.ReadAll(rel, 1<<10)
			check("ReadAll", all, err)
			ents, err := r.ReadDir(rel)
			check("ReadDir", nil, err)
			for _, e := range ents {
				if e.Name == "secret.txt" {
					t.Fatalf("ReadDir(%q, %s) listed the outside directory", rel, m.name)
				}
			}
			r.Close()
		}
	})
}

func isSentinel(err error) bool {
	for _, s := range sentinels {
		if err == s {
			return true
		}
	}
	return false
}
