//go:build windows

package fsread

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/fleetrune/fleetrune/internal/safeopen"
)

func windowsRoot(t *testing.T, dir string, opts Options) *Root {
	t.Helper()
	r, err := Open(dir, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

func TestWindowsNames(t *testing.T) {
	dir := t.TempDir()
	r := windowsRoot(t, dir, Options{})
	for _, p := range []string{"", "..", "../x", "a/../x", "a//b", "a/./b", "/x", "a\\b", "a\x00b", "\xff",
		"C:x", "a:stream", "a::$DATA", "dir:x/file", "file.", "a /x", "con", "NuL.php", "AUX .txt",
		"clock$", "COM0", "LPT0.txt", "a\x01b", "COM1", "dir/lpt9.php", "com².txt", "prn", "conout$", "CONIN$.txt", "foo*"} {
		if ValidRel(p) {
			t.Errorf("ValidRel(%q) = true", p)
		}
		_, e1 := r.Kind(p)
		_, _, e2 := r.ReadHead(p, 32)
		_, e3 := r.ReadAll(p, 32)
		_, e4 := r.ReadDir(p)
		for _, err := range []error{e1, e2, e3, e4} {
			if err != ErrUnsafePath {
				t.Errorf("%q: got %v, want ErrUnsafePath", p, err)
			}
		}
	}
	for _, p := range []string{"", filepath.VolumeName(dir) + "\\", dir + "\\..", dir + ":stream", "\\\\?\\GLOBALROOT", "\\\\.\\pipe\\file", "\\\\invalid\\share"} {
		if r, err := Open(p, Options{}); r != nil || err != ErrUnsafePath {
			t.Errorf("Open(%q) = %v, %v", p, r, err)
		}
	}
	t.Setenv("USERPROFILE", dir)
	for _, p := range []string{strings.ToUpper(dir), filepath.Dir(dir)} {
		if _, err := Open(p, Options{}); err != ErrUnsafePath {
			t.Errorf("Open(home or ancestor) = %v", err)
		}
	}
}

func TestWindowsStream(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "plugin.php")
	if err := os.WriteFile(path, []byte("inside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+":other", []byte("hidden"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := windowsRoot(t, dir, Options{})
	if b, err := r.ReadAll("plugin.php", 32); err != nil || string(b) != "inside" {
		t.Fatalf("default stream = %q, %v", b, err)
	}
	if b, err := r.ReadAll("plugin.php:other", 32); err != ErrUnsafePath || b != nil {
		t.Fatalf("alternate stream = %q, %v", b, err)
	}
}

func TestWindowsReads(t *testing.T) {
	dir := filepath.Join(t.TempDir(), strings.Repeat("a", 150), strings.Repeat("b", 150))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Z.php", "a.PHP"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("inside"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Open(dir, Options{Deadline: time.Now().Add(-time.Second)}); err != ErrDeadline {
		t.Errorf("deadline: %v", err)
	}
	r := windowsRoot(t, dir, Options{MaxDirEntries: 3})
	if got, err := r.ReadDir("."); err != nil || !slices.Equal(got, []Entry{{"Z.php", KindFile}, {"a.PHP", KindFile}}) {
		t.Fatalf("ReadDir = %v, %v", got, err)
	}
	if got, err := r.ReadDir("."); len(got) != 1 || err != ErrLimit {
		t.Errorf("second listing = %v, %v", got, err)
	}
	if got, tr, err := r.ReadHead("z.PHP", 3); string(got) != "ins" || !tr || err != nil {
		t.Errorf("ReadHead = %q, %v, %v", got, tr, err)
	}
	if got, err := r.ReadAll("Z.php", 5); got != nil || err != ErrTooLarge {
		t.Errorf("ReadAll = %q, %v", got, err)
	}
	if got, err := r.ReadAll("Z.php", 6); string(got) != "inside" || err != nil {
		t.Errorf("ReadAll = %q, %v", got, err)
	}
	if _, err := r.ReadDir("Z.php"); err != ErrWrongType {
		t.Errorf("ReadDir(file) = %v", err)
	}
	if _, err := r.ReadAll(".", 1); err != ErrWrongType {
		t.Errorf("ReadAll(dir) = %v", err)
	}
	if _, err := r.Kind("missing"); err != ErrNotExist {
		t.Errorf("Kind(missing) = %v", err)
	}
	r.Close()
	if _, err := r.Kind("."); !errors.Is(err, ErrIO) {
		t.Errorf("after Close: %v", err)
	}
}

func TestWindowsRootHandle(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "site")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "file"), []byte("inside"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := windowsRoot(t, path, Options{})
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	junction(t, path, t.TempDir())
	if b, err := r.ReadAll("file", 32); err != nil || string(b) != "inside" {
		t.Fatalf("read after replacing root = %q, %v", b, err)
	}
}

func TestWindowsShortName(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "long plugin name.php")
	if err := os.WriteFile(path, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, _ := syscall.UTF16PtrFromString(path)
	var buf [1024]uint16
	n, err := syscall.GetShortPathName(p, &buf[0], uint32(len(buf)))
	if err != nil || n >= uint32(len(buf)) {
		t.Fatalf("GetShortPathName: %d, %v", n, err)
	}
	short := filepath.Base(syscall.UTF16ToString(buf[:n]))
	if strings.EqualFold(short, filepath.Base(path)) {
		t.Skip("8.3 names disabled on this volume")
	}
	r := windowsRoot(t, dir, Options{})
	if b, err := r.ReadAll(short, 32); err != ErrUnsafePath || b != nil {
		t.Fatalf("ReadAll(%q) = %q, %v", short, b, err)
	}
}

func checkReparse(t *testing.T, dir, name string) {
	t.Helper()
	r := windowsRoot(t, dir, Options{})
	if k, err := r.Kind(name); k != KindSymlink || err != nil {
		t.Errorf("Kind(%s) = %v, %v", name, k, err)
	}
	if list, err := r.ReadDir("."); err != nil || !slices.Contains(list, Entry{name, KindSymlink}) {
		t.Errorf("listing = %v, %v", list, err)
	}
	for _, p := range []string{name, name + "/secret.php"} {
		if b, err := r.ReadAll(p, 64); b != nil || err != ErrSymlink {
			t.Errorf("ReadAll(%s) = %q, %v", p, b, err)
		}
		if b, _, err := r.ReadHead(p, 64); b != nil || err != ErrSymlink {
			t.Errorf("ReadHead(%s) = %q, %v", p, b, err)
		}
		if list, err := r.ReadDir(p); list != nil || err != ErrSymlink {
			t.Errorf("ReadDir(%s) = %v, %v", p, list, err)
		}
		if _, err := Open(filepath.Join(dir, p), Options{}); err != ErrSymlink {
			t.Errorf("Open(%s) = %v", p, err)
		}
	}
}

func TestWindowsSymlinks(t *testing.T) {
	dir, out := t.TempDir(), t.TempDir()
	file := filepath.Join(out, "secret.php")
	if err := os.WriteFile(file, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{"dir": out, "file.php": file} {
		t.Run(name, func(t *testing.T) {
			if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
				if errors.Is(err, syscall.ERROR_PRIVILEGE_NOT_HELD) {
					t.Skip("creating symlinks needs Developer Mode or the symlink privilege")
				}
				t.Fatal(err)
			}
			checkReparse(t, dir, name)
		})
	}
}

// junction writes a mount-point reparse buffer directly. No shell or
// symlink privilege is needed on NTFS.
func junction(t *testing.T, path, target string) {
	t.Helper()
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	p, _ := syscall.UTF16PtrFromString(path)
	h, err := syscall.CreateFile(p, syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_OPEN_REPARSE_POINT|syscall.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.CloseHandle(h)
	sub, _ := syscall.UTF16FromString("\\??\\" + target)
	printName, _ := syscall.UTF16FromString(target)
	buf := make([]byte, 16+2*(len(sub)+len(printName)))
	const mountPoint = 0xa0000003          // IO_REPARSE_TAG_MOUNT_POINT
	const setReparsePoint = 0x900a4        // FSCTL_SET_REPARSE_POINT
	const notSupported = syscall.Errno(50) // ERROR_NOT_SUPPORTED
	binary.LittleEndian.PutUint32(buf, mountPoint)
	binary.LittleEndian.PutUint16(buf[4:], uint16(len(buf)-8))
	binary.LittleEndian.PutUint16(buf[10:], uint16(2*len(sub)-2))
	binary.LittleEndian.PutUint16(buf[12:], uint16(2*len(sub)))
	binary.LittleEndian.PutUint16(buf[14:], uint16(2*len(printName)-2))
	for i, u := range append(sub, printName...) {
		binary.LittleEndian.PutUint16(buf[16+2*i:], u)
	}
	var n uint32
	if err := syscall.DeviceIoControl(h, setReparsePoint, &buf[0], uint32(len(buf)), nil, 0, &n, nil); err != nil {
		if errors.Is(err, syscall.ERROR_PRIVILEGE_NOT_HELD) || errors.Is(err, notSupported) {
			t.Skipf("cannot create a junction: %v", err)
		}
		t.Fatal(err)
	}
}

func TestWindowsJunction(t *testing.T) {
	dir := t.TempDir()
	junction(t, filepath.Join(dir, "link"), t.TempDir())
	checkReparse(t, dir, "link")
}

func TestWindowsOutsideInput(t *testing.T) {
	base, out := t.TempDir(), t.TempDir()
	dir := filepath.Join(base, "data")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{dir, out} {
		if err := os.WriteFile(filepath.Join(d, "file"), []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := safeopen.Resolve(dir + "\\..\\data\\file"); err != safeopen.ErrNotRegular {
		t.Errorf("Resolve with .. = %v", err)
	}
	p, err := safeopen.Resolve(filepath.Join(dir, "file"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir, dir+".old"); err != nil {
		t.Fatal(err)
	}
	junction(t, dir, out)
	if f, _, err := safeopen.Open(p, 32); f != nil || err != safeopen.ErrNotRegular {
		t.Fatalf("open through junction = %v, %v", f, err)
	}
	if _, err := safeopen.Resolve(p); err != safeopen.ErrNotRegular {
		t.Errorf("Resolve through junction = %v", err)
	}
}

func TestWindowsRaceReplacement(t *testing.T) {
	dir, out := t.TempDir(), t.TempDir()
	path := filepath.Join(dir, "plugin")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	for d, data := range map[string]string{path: "inside", out: "outside"} {
		if err := os.WriteFile(filepath.Join(d, "secret.php"), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link, real := path+"-link", path+"-real"
	junction(t, link, out)
	r := windowsRoot(t, dir, Options{})
	stop, done := make(chan struct{}), make(chan int)
	go func() {
		swaps := 0
		defer func() { done <- swaps }()
		for {
			select {
			case <-stop:
				return
			default:
			}
			for _, pair := range [][2]string{{path, real}, {link, path}, {path, link}, {real, path}} {
				for {
					err := os.Rename(pair[0], pair[1])
					if err == nil {
						break
					}
					// Windows can refuse a directory rename while a child is open.
					const sharingViolation = syscall.Errno(32) // ERROR_SHARING_VIOLATION
					if !errors.Is(err, syscall.ERROR_ACCESS_DENIED) && !errors.Is(err, sharingViolation) {
						t.Error(err)
						return
					}
					select {
					case <-stop:
						return
					case <-time.After(time.Millisecond):
					}
				}
			}
			swaps++
		}
	}()
	defer func() {
		close(stop)
		if <-done == 0 {
			t.Error("no swaps")
		}
	}()
	for end := time.Now().Add(700 * time.Millisecond); time.Now().Before(end); {
		if b, err := r.ReadAll("plugin/secret.php", 64); err == nil && string(b) != "inside" {
			t.Fatalf("read outside content: %q", b)
		}
	}
}

func TestWindowsObjectAttributesSize(t *testing.T) {
	if unsafe.Sizeof(objectAttributes{}) != 6*unsafe.Sizeof(uintptr(0)) {
		t.Fatal("wrong OBJECT_ATTRIBUTES size")
	}
}

func TestWindowsUnicodeName(t *testing.T) {
	dir := t.TempDir()
	// 255 UTF-16 code units. The last character needs a surrogate pair.
	name := strings.Repeat("a", 253) + "\U0001f331"
	if err := os.WriteFile(filepath.Join(dir, name), []byte("inside"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := windowsRoot(t, dir, Options{})
	if b, err := r.ReadAll(name, 6); err != nil || string(b) != "inside" {
		t.Fatalf("ReadAll = %q, %v", b, err)
	}
	if _, err := r.Kind(name + "a"); err != ErrNameTooLong {
		t.Errorf("256 UTF-16 code units: %v", err)
	}
}

func TestWindowsAttributes(t *testing.T) {
	for _, a := range []uint32{0x40, 0x1000, 0x40000, 0x400000} {
		if k := kindOf(a | syscall.FILE_ATTRIBUTE_DIRECTORY); k != KindOther {
			t.Errorf("special directory %#x: %v", a, k)
		}
		if k := kindOf(a | syscall.FILE_ATTRIBUTE_REPARSE_POINT); k != KindSymlink {
			t.Errorf("reparse point %#x: %v", a, k)
		}
	}
}
