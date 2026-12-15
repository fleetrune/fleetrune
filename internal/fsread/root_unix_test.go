//go:build linux || darwin

package fsread

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/fleetrune/fleetrune/internal/policy"
)

const canary = "CANARY-OUTSIDE-ROOT-7f3a"

// fixture is a scan root next to an "outside" directory holding a canary.
type fixture struct {
	base, root, outside string
}

// newFixture builds:
//
//	root/a.txt            "hello world"
//	root/empty.txt        ""
//	root/dir/b.txt        "bbb"
//	root/dir/sub/c.txt    "c"
//	root/link-in        -> a.txt
//	root/link-out       -> ../outside/secret.txt
//	root/link-dangling  -> nope
//	root/linkdir        -> dir
//	root/linkdir-out    -> ../outside
//	root/dir/link-up    -> ..
//	outside/secret.txt    canary
//	outside/b.txt         canary
func newFixture(t testing.TB, base string) fixture {
	t.Helper()
	fx := fixture{base: base, root: filepath.Join(base, "root"), outside: filepath.Join(base, "outside")}
	mustMkdir(t, fx.root, "dir/sub")
	mustMkdir(t, fx.outside, "")
	mustWrite(t, fx.root, "a.txt", "hello world")
	mustWrite(t, fx.root, "empty.txt", "")
	mustWrite(t, fx.root, "dir/b.txt", "bbb")
	mustWrite(t, fx.root, "dir/sub/c.txt", "c")
	mustWrite(t, fx.outside, "secret.txt", canary)
	mustWrite(t, fx.outside, "b.txt", canary)
	mustSymlink(t, fx.root, "link-in", "a.txt")
	mustSymlink(t, fx.root, "link-out", "../outside/secret.txt")
	mustSymlink(t, fx.root, "link-dangling", "nope")
	mustSymlink(t, fx.root, "linkdir", "dir")
	mustSymlink(t, fx.root, "linkdir-out", "../outside")
	mustSymlink(t, fx.root, "dir/link-up", "..")
	return fx
}

func mustMkdir(t testing.TB, base, rel string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(base, rel), 0o755); err != nil {
		t.Fatal(err)
	}
}

func mustWrite(t testing.TB, base, rel, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(base, rel), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func mustSymlink(t testing.TB, base, rel, target string) {
	t.Helper()
	if err := os.Symlink(target, filepath.Join(base, rel)); err != nil {
		t.Fatal(err)
	}
}

// resolveMode selects the open strategy under test: the platform's
// single-call confined open, or the per-component O_NOFOLLOW walk.
type resolveMode struct {
	name string
	fast bool
}

var resolveModes = []resolveMode{{"fast", true}, {"walk", false}}

func openMode(t testing.TB, m resolveMode, dir string, opts Options) *Root {
	t.Helper()
	r, err := Open(dir, opts)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { r.Close() })
	if m.fast && !r.fast.Load() {
		t.Skip("platform fast path unavailable")
	}
	if !m.fast {
		r.fast.Store(false)
	}
	return r
}

func forModes(t *testing.T, fn func(t *testing.T, m resolveMode)) {
	for _, m := range resolveModes {
		t.Run(m.name, func(t *testing.T) { fn(t, m) })
	}
}

// checkErr asserts err matches want and carries no path text.
func checkErr(t *testing.T, what string, err, want error) {
	t.Helper()
	if want == nil {
		if err != nil {
			t.Errorf("%s: unexpected error %v", what, err)
		}
		return
	}
	if !errors.Is(err, want) {
		t.Errorf("%s: error = %v, want %v", what, err, want)
		return
	}
	if strings.Contains(err.Error(), "/") {
		t.Errorf("%s: error text leaks a path: %q", what, err.Error())
	}
}

func TestReadHeadBoundaries(t *testing.T) {
	forModes(t, func(t *testing.T, m resolveMode) {
		fx := newFixture(t, t.TempDir())
		r := openMode(t, m, fx.root, Options{})
		tests := []struct {
			rel       string
			max       int64
			want      string
			truncated bool
		}{
			{"a.txt", 11, "hello world", false}, // exactly max
			{"a.txt", 10, "hello worl", true},   // max+1 bytes in file
			{"a.txt", 12, "hello world", false},
			{"a.txt", 1, "h", true},
			{"a.txt", 0, "", true},
			{"a.txt", -5, "", true},
			{"a.txt", 1 << 62, "hello world", false},
			{"empty.txt", 0, "", false},
			{"empty.txt", 8, "", false},
			{"dir/sub/c.txt", 1, "c", false},
		}
		for _, tc := range tests {
			got, trunc, err := r.ReadHead(tc.rel, tc.max)
			if err != nil {
				t.Errorf("ReadHead(%q, %d): %v", tc.rel, tc.max, err)
				continue
			}
			if string(got) != tc.want || trunc != tc.truncated {
				t.Errorf("ReadHead(%q, %d) = %q, %v; want %q, %v", tc.rel, tc.max, got, trunc, tc.want, tc.truncated)
			}
		}
	})
}

func TestReadAll(t *testing.T) {
	forModes(t, func(t *testing.T, m resolveMode) {
		fx := newFixture(t, t.TempDir())
		r := openMode(t, m, fx.root, Options{})
		tests := []struct {
			rel     string
			max     int64
			want    string
			wantErr error
		}{
			{"a.txt", 11, "hello world", nil},
			{"a.txt", 100, "hello world", nil},
			{"a.txt", 10, "", ErrTooLarge},
			{"a.txt", 0, "", ErrTooLarge},
			{"empty.txt", 0, "", nil},
			{"dir/b.txt", 3, "bbb", nil},
			{"dir/b.txt", 2, "", ErrTooLarge},
		}
		for _, tc := range tests {
			got, err := r.ReadAll(tc.rel, tc.max)
			checkErr(t, fmt.Sprintf("ReadAll(%q, %d)", tc.rel, tc.max), err, tc.wantErr)
			if tc.wantErr != nil {
				if got != nil {
					t.Errorf("ReadAll(%q, %d) returned data with error", tc.rel, tc.max)
				}
				continue
			}
			if string(got) != tc.want {
				t.Errorf("ReadAll(%q, %d) = %q, want %q", tc.rel, tc.max, got, tc.want)
			}
		}
	})
}

func TestReadAllLargeFile(t *testing.T) {
	forModes(t, func(t *testing.T, m resolveMode) {
		dir := t.TempDir()
		big := bytes.Repeat([]byte("0123456789abcdef"), 200_000) // 3.2 MB, several chunks
		if err := os.WriteFile(filepath.Join(dir, "big"), big, 0o644); err != nil {
			t.Fatal(err)
		}
		r := openMode(t, m, dir, Options{})
		got, err := r.ReadAll("big", int64(len(big)))
		if err != nil || !bytes.Equal(got, big) {
			t.Fatalf("ReadAll big: len %d err %v", len(got), err)
		}
		_, err = r.ReadAll("big", int64(len(big))-1)
		checkErr(t, "ReadAll big-1", err, ErrTooLarge)
		head, trunc, err := r.ReadHead("big", 1<<20)
		if err != nil || !trunc || !bytes.Equal(head, big[:1<<20]) {
			t.Fatalf("ReadHead big: len %d trunc %v err %v", len(head), trunc, err)
		}
	})
}

func TestUnsafeRel(t *testing.T) {
	fx := newFixture(t, t.TempDir())
	r := openMode(t, resolveModes[1], fx.root, Options{})
	bad := []string{
		"", "../x", "..", "/abs", "/", "a/../b", "a//b", "a/./b", "./a.txt",
		"a.txt/", "dir/..", "a\x00b", "dir\\b.txt", "..\\outside", "../outside/secret.txt",
		strings.Repeat("a/", 2049) + "a",
	}
	for _, rel := range bad {
		_, err := r.Kind(rel)
		checkErr(t, fmt.Sprintf("Kind(%q)", rel), err, ErrUnsafePath)
		_, _, err = r.ReadHead(rel, 10)
		checkErr(t, fmt.Sprintf("ReadHead(%q)", rel), err, ErrUnsafePath)
		_, err = r.ReadAll(rel, 10)
		checkErr(t, fmt.Sprintf("ReadAll(%q)", rel), err, ErrUnsafePath)
		_, err = r.ReadDir(rel)
		checkErr(t, fmt.Sprintf("ReadDir(%q)", rel), err, ErrUnsafePath)
	}
}

func TestSymlinks(t *testing.T) {
	forModes(t, func(t *testing.T, m resolveMode) {
		fx := newFixture(t, t.TempDir())
		r := openMode(t, m, fx.root, Options{})

		// Final component is a symlink.
		for _, rel := range []string{"link-in", "link-out", "link-dangling", "linkdir", "linkdir-out", "dir/link-up"} {
			k, err := r.Kind(rel)
			if err != nil || k != KindSymlink {
				t.Errorf("Kind(%q) = %v, %v; want KindSymlink", rel, k, err)
			}
			_, _, err = r.ReadHead(rel, 100)
			checkErr(t, "ReadHead "+rel, err, ErrSymlink)
			_, err = r.ReadAll(rel, 100)
			checkErr(t, "ReadAll "+rel, err, ErrSymlink)
			_, err = r.ReadDir(rel)
			checkErr(t, "ReadDir "+rel, err, ErrSymlink)
		}

		// A symlink as an intermediate component.
		for _, rel := range []string{"linkdir/b.txt", "linkdir-out/secret.txt", "linkdir/sub/c.txt", "dir/link-up/a.txt", "linkdir-out/b.txt"} {
			_, err := r.Kind(rel)
			checkErr(t, "Kind "+rel, err, ErrSymlink)
			data, _, err := r.ReadHead(rel, 100)
			checkErr(t, "ReadHead "+rel, err, ErrSymlink)
			if bytes.Contains(data, []byte(canary)) {
				t.Fatalf("ReadHead %s read outside the root", rel)
			}
			_, err = r.ReadAll(rel, 100)
			checkErr(t, "ReadAll "+rel, err, ErrSymlink)
		}
		for _, rel := range []string{"linkdir/sub", "dir/link-up/dir"} {
			_, err := r.ReadDir(rel)
			checkErr(t, "ReadDir "+rel, err, ErrSymlink)
		}
	})
}

func TestSymlinkedRoot(t *testing.T) {
	forModes(t, func(t *testing.T, m resolveMode) {
		base := t.TempDir()
		fx := newFixture(t, base)
		// A deploy-style "current" link, and a symlinked parent above it.
		mustSymlink(t, base, "current", "root")
		mustSymlink(t, base, "alias", ".")
		for _, p := range []string{filepath.Join(base, "current"), filepath.Join(base, "alias", "current"), filepath.Join(base, "alias", "root")} {
			r := openMode(t, m, p, Options{})
			got, err := r.ReadAll("a.txt", 100)
			if err != nil || string(got) != "hello world" {
				t.Errorf("Open(%s) ReadAll = %q, %v", p, got, err)
			}
			// Symlinks below the resolved root are still refused.
			_, err = r.ReadAll("link-in", 100)
			checkErr(t, "ReadAll link-in via symlinked root", err, ErrSymlink)
		}
		_ = fx
	})
}

func TestRelativeRoot(t *testing.T) {
	fx := newFixture(t, t.TempDir())
	t.Chdir(fx.base)
	r := openMode(t, resolveModes[1], "root", Options{})
	// The handle was taken at Open; changing directory later does not matter.
	t.Chdir(fx.outside)
	got, err := r.ReadAll("a.txt", 100)
	if err != nil || string(got) != "hello world" {
		t.Fatalf("ReadAll = %q, %v", got, err)
	}
}

// withTimeout fails the test if fn does not return in time, which is how a
// blocking open of a FIFO would show up.
func withTimeout(t *testing.T, what string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); fn() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s did not return: blocked", what)
	}
}

func TestFIFO(t *testing.T) {
	forModes(t, func(t *testing.T, m resolveMode) {
		fx := newFixture(t, t.TempDir())
		if err := unix.Mkfifo(filepath.Join(fx.root, "dir", "fifo"), 0o644); err != nil {
			t.Skipf("mkfifo: %v", err)
		}
		r := openMode(t, m, fx.root, Options{})
		withTimeout(t, "fifo ops", func() {
			k, err := r.Kind("dir/fifo")
			if err != nil || k != KindOther {
				t.Errorf("Kind(fifo) = %v, %v; want KindOther", k, err)
			}
			_, _, err = r.ReadHead("dir/fifo", 10)
			checkErr(t, "ReadHead fifo", err, ErrSpecial)
			_, err = r.ReadAll("dir/fifo", 10)
			checkErr(t, "ReadAll fifo", err, ErrSpecial)
			_, err = r.ReadDir("dir/fifo")
			checkErr(t, "ReadDir fifo", err, ErrSpecial)
			ents, err := r.ReadDir("dir")
			if err != nil {
				t.Errorf("ReadDir dir: %v", err)
			}
			if i := slices.IndexFunc(ents, func(e Entry) bool { return e.Name == "fifo" }); i < 0 || ents[i].Kind != KindOther {
				t.Errorf("ReadDir dir: fifo entry missing or wrong kind: %v", ents)
			}
		})
		// The low-level open must not block on a FIFO either, for the case
		// where one is swapped in after the type check.
		withTimeout(t, "raw fifo open", func() {
			fd, err := openNoatime(func(fl int) (int, error) { return r.openBeneath("dir/fifo", fl) }, fileFlags)
			if err == nil {
				var st unix.Stat_t
				unix.Fstat(fd, &st)
				unix.Close(fd)
				if kindOf(uint32(st.Mode)) != KindOther {
					t.Errorf("fifo opened as %v", kindOf(uint32(st.Mode)))
				}
			}
		})
		withTimeout(t, "Open(fifo)", func() {
			_, err := Open(filepath.Join(fx.root, "dir", "fifo"), Options{})
			checkErr(t, "Open fifo", err, ErrSpecial)
		})
	})
}

func TestSocket(t *testing.T) {
	// Short base path: sun_path is limited to about 100 bytes.
	base, err := os.MkdirTemp("", "frs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Skipf("socket: %v", err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrUnix{Name: filepath.Join(base, "s")}); err != nil {
		t.Skipf("bind: %v", err)
	}
	forModes(t, func(t *testing.T, m resolveMode) {
		r := openMode(t, m, base, Options{})
		withTimeout(t, "socket ops", func() {
			k, err := r.Kind("s")
			if err != nil || k != KindOther {
				t.Errorf("Kind(socket) = %v, %v", k, err)
			}
			_, _, err = r.ReadHead("s", 10)
			checkErr(t, "ReadHead socket", err, ErrSpecial)
			_, err = r.ReadAll("s", 10)
			checkErr(t, "ReadAll socket", err, ErrSpecial)
		})
	})
}

func TestTypeMismatchAndMissing(t *testing.T) {
	forModes(t, func(t *testing.T, m resolveMode) {
		fx := newFixture(t, t.TempDir())
		r := openMode(t, m, fx.root, Options{})
		tests := []struct {
			op, rel string
			want    error
		}{
			{"head", "dir", ErrWrongType},
			{"all", "dir", ErrWrongType},
			{"head", ".", ErrWrongType},
			{"dir", "a.txt", ErrWrongType},
			{"dir", "dir/b.txt", ErrWrongType},
			{"head", "a.txt/x", ErrNotExist},
			{"kind", "a.txt/x", ErrNotExist},
			{"dir", "a.txt/x", ErrNotExist},
			{"kind", "missing", ErrNotExist},
			{"head", "missing", ErrNotExist},
			{"all", "dir/missing", ErrNotExist},
			{"dir", "missing", ErrNotExist},
			{"dir", "missing/deeper", ErrNotExist},
			{"head", "missing/deeper/file", ErrNotExist},
		}
		for _, tc := range tests {
			var err error
			switch tc.op {
			case "head":
				_, _, err = r.ReadHead(tc.rel, 10)
			case "all":
				_, err = r.ReadAll(tc.rel, 10)
			case "dir":
				_, err = r.ReadDir(tc.rel)
			case "kind":
				_, err = r.Kind(tc.rel)
			}
			checkErr(t, tc.op+" "+tc.rel, err, tc.want)
		}
		for rel, want := range map[string]Kind{".": KindDir, "dir": KindDir, "a.txt": KindFile, "dir/sub/c.txt": KindFile, "dir/sub": KindDir} {
			if k, err := r.Kind(rel); err != nil || k != want {
				t.Errorf("Kind(%q) = %v, %v; want %v", rel, k, err, want)
			}
		}
	})
}

func TestPermission(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission bits do not restrict root")
	}
	forModes(t, func(t *testing.T, m resolveMode) {
		fx := newFixture(t, t.TempDir())
		mustMkdir(t, fx.root, "locked")
		mustWrite(t, fx.root, "locked/f", "x")
		mustWrite(t, fx.root, "noread", "x")
		for _, p := range []string{"locked", "noread"} {
			p := filepath.Join(fx.root, p)
			if err := os.Chmod(p, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(p, 0o755) })
		}
		r := openMode(t, m, fx.root, Options{})
		_, _, err := r.ReadHead("noread", 10)
		checkErr(t, "ReadHead noread", err, ErrPermission)
		_, err = r.ReadAll("noread", 10)
		checkErr(t, "ReadAll noread", err, ErrPermission)
		_, err = r.ReadDir("locked")
		checkErr(t, "ReadDir locked", err, ErrPermission)
		_, _, err = r.ReadHead("locked/f", 10)
		checkErr(t, "ReadHead locked/f", err, ErrPermission)
		_, err = r.Kind("locked/f")
		checkErr(t, "Kind locked/f", err, ErrPermission)
		// The entry itself is still visible from its parent.
		if k, err := r.Kind("noread"); err != nil || k != KindFile {
			t.Errorf("Kind(noread) = %v, %v", k, err)
		}
	})
}

func TestReadDir(t *testing.T) {
	forModes(t, func(t *testing.T, m resolveMode) {
		fx := newFixture(t, t.TempDir())
		r := openMode(t, m, fx.root, Options{})
		got, err := r.ReadDir(".")
		if err != nil {
			t.Fatal(err)
		}
		want := []Entry{
			{"a.txt", KindFile}, {"dir", KindDir}, {"empty.txt", KindFile},
			{"link-dangling", KindSymlink}, {"link-in", KindSymlink}, {"link-out", KindSymlink},
			{"linkdir", KindSymlink}, {"linkdir-out", KindSymlink},
		}
		if !slices.Equal(got, want) {
			t.Errorf("ReadDir(.) =\n%v\nwant\n%v", got, want)
		}
		// Listing the root twice gives the same result (no shared offset).
		again, err := r.ReadDir(".")
		if err != nil || !slices.Equal(again, want) {
			t.Errorf("second ReadDir(.) = %v, %v", again, err)
		}
		got, err = r.ReadDir("dir")
		wantDir := []Entry{{"b.txt", KindFile}, {"link-up", KindSymlink}, {"sub", KindDir}}
		if err != nil || !slices.Equal(got, wantDir) {
			t.Errorf("ReadDir(dir) = %v, %v", got, err)
		}
		mustMkdir(t, fx.root, "emptydir")
		got, err = r.ReadDir("emptydir")
		if err != nil || len(got) != 0 {
			t.Errorf("ReadDir(emptydir) = %v, %v", got, err)
		}
	})
}

func TestReadDirSortingLarge(t *testing.T) {
	forModes(t, func(t *testing.T, m resolveMode) {
		dir := t.TempDir()
		var names []string
		for i := range 700 { // more than one batch
			n := fmt.Sprintf("f%04d-%c", (i*7919)%700, 'a'+rune(i%26))
			names = append(names, n)
			mustWrite(t, dir, n, "")
		}
		slices.Sort(names)
		r := openMode(t, m, dir, Options{})
		got, err := r.ReadDir(".")
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != len(names) {
			t.Fatalf("got %d entries, want %d", len(got), len(names))
		}
		for i := range got {
			if got[i].Name != names[i] || got[i].Kind != KindFile {
				t.Fatalf("entry %d = %v, want %s", i, got[i], names[i])
			}
		}
	})
}

func TestReadDirBudget(t *testing.T) {
	forModes(t, func(t *testing.T, m resolveMode) {
		dir := t.TempDir()
		for _, d := range []string{"x", "y", "z"} {
			mustMkdir(t, dir, d)
			for i := range 4 {
				mustWrite(t, dir, fmt.Sprintf("%s/%d", d, i), "")
			}
		}
		mustMkdir(t, dir, "empty")
		r := openMode(t, m, dir, Options{MaxDirEntries: 10})

		// "." has 4 entries, x has 4: 8 used, complete.
		if got, err := r.ReadDir("."); err != nil || len(got) != 4 {
			t.Fatalf("ReadDir(.) = %v, %v", got, err)
		}
		if got, err := r.ReadDir("x"); err != nil || len(got) != 4 {
			t.Fatalf("ReadDir(x) = %v, %v", got, err)
		}
		// y has 4 but only 2 remain: partial, sorted, ErrLimit.
		got, err := r.ReadDir("y")
		checkErr(t, "ReadDir(y)", err, ErrLimit)
		if len(got) != 2 || !slices.IsSortedFunc(got, func(a, b Entry) int { return strings.Compare(a.Name, b.Name) }) {
			t.Fatalf("ReadDir(y) partial = %v", got)
		}
		// Budget exhausted: nothing more, still ErrLimit.
		got, err = r.ReadDir("z")
		checkErr(t, "ReadDir(z)", err, ErrLimit)
		if len(got) != 0 {
			t.Fatalf("ReadDir(z) = %v", got)
		}
		// An empty directory is complete even with no budget left.
		if got, err := r.ReadDir("empty"); err != nil || len(got) != 0 {
			t.Fatalf("ReadDir(empty) = %v, %v", got, err)
		}
	})
}

func TestReadDirBudgetExact(t *testing.T) {
	dir := t.TempDir()
	for i := range 5 {
		mustWrite(t, dir, fmt.Sprint(i), "")
	}
	r := openMode(t, resolveModes[1], dir, Options{MaxDirEntries: 5})
	if got, err := r.ReadDir("."); err != nil || len(got) != 5 {
		t.Fatalf("exact budget: %v, %v", got, err)
	}
	_, err := r.ReadDir(".")
	checkErr(t, "after exact budget", err, ErrLimit)
}

func TestBudgetClamp(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []int{0, -1, policy.MaxDirEntries + 1, 1 << 40} {
		r, err := Open(dir, Options{MaxDirEntries: n})
		if err != nil {
			t.Fatal(err)
		}
		if r.budget != policy.MaxDirEntries {
			t.Errorf("MaxDirEntries %d gave budget %d", n, r.budget)
		}
		r.Close()
	}
}

func TestReadDirConcurrentBudget(t *testing.T) {
	dir := t.TempDir()
	for i := range 50 {
		mustWrite(t, dir, fmt.Sprint(i), "")
	}
	r := openMode(t, resolveModes[0], dir, Options{MaxDirEntries: 120})
	var total atomic.Int64
	var limited atomic.Int64
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			got, err := r.ReadDir(".")
			total.Add(int64(len(got)))
			if errors.Is(err, ErrLimit) {
				limited.Add(1)
			} else if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if total.Load() != 120 || limited.Load() == 0 {
		t.Fatalf("total %d limited %d; want 120 entries handed out and some ErrLimit", total.Load(), limited.Load())
	}
}

func TestDeadline(t *testing.T) {
	fx := newFixture(t, t.TempDir())
	_, err := Open(fx.root, Options{Deadline: time.Now().Add(-time.Second)})
	checkErr(t, "Open past deadline", err, ErrDeadline)

	r, err := Open(fx.root, Options{Deadline: time.Now().Add(200 * time.Millisecond)})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := r.ReadAll("a.txt", 100); err != nil {
		t.Fatalf("before deadline: %v", err)
	}
	time.Sleep(250 * time.Millisecond)
	_, err = r.Kind("a.txt")
	checkErr(t, "Kind", err, ErrDeadline)
	_, _, err = r.ReadHead("a.txt", 10)
	checkErr(t, "ReadHead", err, ErrDeadline)
	_, err = r.ReadAll("a.txt", 10)
	checkErr(t, "ReadAll", err, ErrDeadline)
	_, err = r.ReadDir(".")
	checkErr(t, "ReadDir", err, ErrDeadline)
	// The deadline wins over path validation.
	_, err = r.Kind("../x")
	checkErr(t, "Kind unsafe after deadline", err, ErrDeadline)
}

func TestClose(t *testing.T) {
	fx := newFixture(t, t.TempDir())
	r, err := Open(fx.root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	_, err = r.ReadAll("a.txt", 10)
	checkErr(t, "ReadAll after Close", err, ErrIO)
	_, err = r.ReadDir(".")
	checkErr(t, "ReadDir after Close", err, ErrIO)
}

func TestWriteFlagsPanic(t *testing.T) {
	fx := newFixture(t, t.TempDir())
	r := openMode(t, resolveModes[1], fx.root, Options{})
	for _, fl := range []int{unix.O_WRONLY, unix.O_RDWR, unix.O_CREAT, unix.O_TRUNC, unix.O_APPEND} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("flag %#x did not panic", fl)
				}
			}()
			r.openBeneath("new-file", fl)
		}()
	}
	if _, err := os.Lstat(filepath.Join(fx.root, "new-file")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a file was created: %v", err)
	}
}

func TestUnsafeRoots(t *testing.T) {
	realHome, _ := os.UserHomeDir()

	_, err := Open("/", Options{})
	checkErr(t, "Open(/)", err, ErrUnsafePath)
	_, err = Open("", Options{})
	checkErr(t, "Open(\"\")", err, ErrUnsafePath)
	_, err = Open("a\x00b", Options{})
	checkErr(t, "Open(NUL)", err, ErrUnsafePath)
	// macOS: the data volume "/" firmlinks into is refused like "/".
	if _, serr := os.Stat("/System/Volumes/Data"); serr == nil {
		_, err = Open("/System/Volumes/Data", Options{})
		checkErr(t, "Open(/System/Volumes/Data)", err, ErrUnsafePath)
	}
	if realHome != "" {
		if _, serr := os.Stat(realHome); serr == nil {
			_, err = Open(realHome, Options{})
			checkErr(t, "Open(real home)", err, ErrUnsafePath)
		}
	}

	base := t.TempDir()
	home := filepath.Join(base, "users", "me")
	mustMkdir(t, home, "site")
	mustSymlink(t, base, "homelink", "users/me")
	t.Setenv("HOME", home)

	for _, p := range []string{home, filepath.Join(base, "users"), base, filepath.Join(base, "homelink"), home + "/site/.."} {
		_, err := Open(p, Options{})
		checkErr(t, "Open("+p+")", err, ErrUnsafePath)
	}
	r, err := Open(filepath.Join(home, "site"), Options{})
	if err != nil {
		t.Fatalf("Open(home/site): %v", err)
	}
	r.Close()

	// HOME given through a symlink: the physical ancestors are refused too.
	t.Setenv("HOME", filepath.Join(base, "homelink"))
	_, err = Open(filepath.Join(base, "users"), Options{})
	checkErr(t, "Open(physical parent of symlinked home)", err, ErrUnsafePath)

	// Not a directory, missing.
	mustWrite(t, home, "site/file", "x")
	_, err = Open(filepath.Join(home, "site", "file"), Options{})
	checkErr(t, "Open(file)", err, ErrSpecial)
	_, err = Open(filepath.Join(home, "site", "missing"), Options{})
	checkErr(t, "Open(missing)", err, ErrNotExist)
	_, err = Open(filepath.Join(home, "site", "file", "x"), Options{})
	checkErr(t, "Open(file/x)", err, ErrNotExist)
}

// treeState captures what a scan must not change: names, types, modes,
// sizes, modification times, link targets and file contents.
func treeState(t *testing.T, root string) map[string]string {
	t.Helper()
	state := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		s := fmt.Sprintf("%v %d %d", fi.Mode(), fi.Size(), fi.ModTime().UnixNano())
		switch {
		case fi.Mode()&fs.ModeSymlink != 0:
			target, _ := os.Readlink(p)
			s += " -> " + target
		case fi.Mode().IsRegular():
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			s += fmt.Sprintf(" %x", sha256.Sum256(b))
		}
		state[p] = s
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func TestTreeUnchanged(t *testing.T) {
	forModes(t, func(t *testing.T, m resolveMode) {
		fx := newFixture(t, t.TempDir())
		if err := unix.Mkfifo(filepath.Join(fx.root, "fifo"), 0o644); err != nil {
			t.Skipf("mkfifo: %v", err)
		}
		before := treeState(t, fx.base)
		r := openMode(t, m, fx.root, Options{})
		var walk func(rel string)
		walk = func(rel string) {
			ents, _ := r.ReadDir(rel)
			for _, e := range ents {
				p := Join(rel, e.Name)
				r.Kind(p)
				r.ReadHead(p, 4)
				r.ReadAll(p, 1<<20)
				r.ReadDir(p)
				if e.Kind == KindDir {
					walk(p)
				}
			}
		}
		walk(".")
		for _, rel := range []string{"nope", "nope/x", "dir/nope", "link-out/x"} {
			r.ReadAll(rel, 10)
			r.ReadDir(rel)
		}
		r.Close()
		after := treeState(t, fx.base)
		for p, s := range before {
			if after[p] != s {
				t.Errorf("%s changed:\n before %s\n after  %s", p, s, after[p])
			}
		}
		for p := range after {
			if _, ok := before[p]; !ok {
				t.Errorf("%s was created", p)
			}
		}
	})
}

// TestRaceReplacement swaps entries between a regular file or directory and
// a symlink to outside the root while another goroutine reads through them.
// No read may ever return the outside canary.
func TestRaceReplacement(t *testing.T) {
	forModes(t, func(t *testing.T, m resolveMode) {
		fx := newFixture(t, t.TempDir())
		mustWrite(t, fx.root, "victim", "inside")
		mustMkdir(t, fx.root, "vdir")
		mustWrite(t, fx.root, "vdir/b.txt", "inside")
		r := openMode(t, m, fx.root, Options{MaxDirEntries: policy.MaxDirEntries})

		stop := make(chan struct{})
		var wg sync.WaitGroup
		var swaps atomic.Int64
		swap := func(name, outsideTarget string) {
			defer wg.Done()
			real := filepath.Join(fx.base, name+".real")
			path := filepath.Join(fx.root, name)
			for {
				select {
				case <-stop:
					return
				default:
				}
				// real -> path, path -> real, symlink at path, remove it.
				os.Rename(path, real)
				os.Symlink(outsideTarget, path)
				os.Remove(path)
				os.Rename(real, path)
				swaps.Add(1)
			}
		}
		wg.Add(2)
		go swap("victim", filepath.Join(fx.outside, "secret.txt"))
		go swap("vdir", fx.outside)

		var reads, ok int
		deadline := time.Now().Add(700 * time.Millisecond)
		for time.Now().Before(deadline) {
			for _, rel := range []string{"victim", "vdir/b.txt"} {
				reads++
				if b, _, err := r.ReadHead(rel, 64); err == nil {
					ok++
					if bytes.Contains(b, []byte(canary)) {
						t.Fatalf("ReadHead(%s) returned outside content", rel)
					}
				}
				if b, err := r.ReadAll(rel, 64); err == nil && bytes.Contains(b, []byte(canary)) {
					t.Fatalf("ReadAll(%s) returned outside content", rel)
				}
			}
			if ents, err := r.ReadDir("vdir"); err == nil {
				for _, e := range ents {
					if e.Name == "secret.txt" {
						t.Fatal("ReadDir(vdir) listed the outside directory")
					}
				}
			}
		}
		close(stop)
		wg.Wait()
		t.Logf("%d reads (%d succeeded), %d swaps", reads, ok, swaps.Load())
		if swaps.Load() == 0 {
			t.Fatal("swapper made no progress")
		}
	})
}

// TestFastPathRefusesSymlinks checks the kernel-level guarantee of the
// single-call open directly, without the fallback walk behind it.
func TestFastPathRefusesSymlinks(t *testing.T) {
	fx := newFixture(t, t.TempDir())
	r := openMode(t, resolveModes[0], fx.root, Options{})
	for rel, wantLoop := range map[string]bool{
		"dir/b.txt": false, "dir/sub": false,
		"link-in": true, "link-out": true, "linkdir": true, "linkdir/b.txt": true,
		"linkdir-out/secret.txt": true, "dir/link-up/a.txt": true,
	} {
		fd, ok, err := r.fastOpen(rel, fileFlags)
		if !ok {
			t.Fatalf("fastOpen(%q) fell back", rel)
		}
		if err == nil {
			unix.Close(fd)
		}
		if wantLoop && err != unix.ELOOP {
			t.Errorf("fastOpen(%q) = %v, want ELOOP", rel, err)
		}
		if !wantLoop && err != nil {
			t.Errorf("fastOpen(%q) = %v", rel, err)
		}
	}
}

// TestUnsafeRootWithoutHome: the home guard does not depend on $HOME alone.
// With HOME unset or pointing elsewhere, the real home directory
// (a direct child of a conventional home parent owned by this user), the
// conventional parents themselves and their ancestors are still refused.
func TestUnsafeRootWithoutHome(t *testing.T) {
	realHome, err := os.UserHomeDir()
	for _, home := range []string{"", "relative/home", "/nonexistent-home"} {
		t.Setenv("HOME", home)
		if err == nil && realHome != "/" {
			if fi, serr := os.Stat(realHome); serr == nil && underHomeParent(realHome) && ownedByMe(fi) {
				_, oerr := Open(realHome, Options{})
				checkErr(t, "Open(real home, HOME="+home+")", oerr, ErrUnsafePath)
			}
		}
		for _, p := range []string{"/home", "/Users", "/root"} {
			if _, serr := os.Stat(p); serr != nil {
				continue
			}
			_, oerr := Open(p, Options{})
			if unix.Access(p, unix.R_OK|unix.X_OK) != nil {
				// Not even listable by this user (/root for a non-root
				// CI runner): refused before the unsafe-root check.
				checkErr(t, "Open("+p+") (unreadable)", oerr, ErrPermission)
				continue
			}
			checkErr(t, "Open("+p+")", oerr, ErrUnsafePath)
		}
	}
	// An ordinary site directory stays scannable with HOME unset.
	t.Setenv("HOME", "")
	site := t.TempDir()
	r, err := Open(site, Options{})
	if err != nil {
		t.Fatalf("Open(temp site) with HOME unset: %v", err)
	}
	r.Close()
}

func underHomeParent(p string) bool {
	parent := filepath.Dir(p)
	for _, hp := range homeParents {
		if parent == hp {
			return true
		}
	}
	return false
}

// TestNameTooLong: ENAMETOOLONG is reported as ErrNameTooLong, not as an
// unsafe path.
func TestNameTooLong(t *testing.T) {
	long := filepath.Join(t.TempDir(), strings.Repeat("a", 300))
	_, err := Open(long, Options{})
	checkErr(t, "Open(long name)", err, ErrNameTooLong)
	if errors.Is(err, ErrUnsafePath) {
		t.Fatal("a long name must not read as an unsafe root")
	}
}
