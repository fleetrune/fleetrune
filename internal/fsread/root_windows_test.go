//go:build windows

package fsread

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/fleetrune/fleetrune/internal/safeopen"
	"github.com/fleetrune/fleetrune/internal/wintest"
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
	if got, err := r.ReadAll("Z.php", 5); got != nil || !errors.Is(err, ErrTooLarge) {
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
	short := filepath.Base(shortPath(t, path))
	r := windowsRoot(t, dir, Options{})
	if b, err := r.ReadAll(short, 32); err != ErrUnsafePath || b != nil {
		t.Fatalf("ReadAll(%q) = %q, %v", short, b, err)
	}
}

func shortPath(t *testing.T, path string) string {
	t.Helper()
	p, _ := syscall.UTF16PtrFromString(path)
	var buf [1024]uint16
	n, err := syscall.GetShortPathName(p, &buf[0], uint32(len(buf)))
	if err != nil || n >= uint32(len(buf)) {
		t.Fatalf("GetShortPathName: %d, %v", n, err)
	}
	short := syscall.UTF16ToString(buf[:n])
	if strings.EqualFold(filepath.Base(short), filepath.Base(path)) {
		t.Skip("8.3 names disabled on this volume")
	}
	return short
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

func junction(t *testing.T, path, target string) {
	t.Helper()
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	wintest.Junction(t, path, target)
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

func TestWindowsFinalName(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Z.php"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	r := windowsRoot(t, dir, Options{})
	h, _, err := r.openRegular("z.php")
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.CloseHandle(h)
	var buf [32768]uint16
	n := finalName(h, buf[:])
	if n == 0 || n >= uint32(len(buf)) {
		t.Fatalf("finalName length = %d", n)
	}
	path := syscall.UTF16ToString(buf[:n])
	if filepath.VolumeName(path) != "" {
		t.Error("finalName included a volume prefix")
	}
	if got := filepath.Base(path); got != "Z.php" {
		t.Errorf("finalName returned %q, want Z.php", got)
	}
}

func TestWindowsShortArguments(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "directory with a long name")
	site := filepath.Join(dir, "site")
	if err := os.MkdirAll(site, 0o700); err != nil {
		t.Fatal(err)
	}
	short := shortPath(t, dir)
	windowsRoot(t, filepath.Join(short, "site"), Options{})
	t.Run("no parent listing", func(t *testing.T) {
		denyAccess(t, filepath.Dir(dir), windows.FILE_LIST_DIRECTORY)
		windowsRoot(t, filepath.Join(short, "site"), Options{})
	})
	path := filepath.Join(dir, "advisory dataset.json")
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(short, filepath.Base(path)), shortPath(t, path)} {
		resolved, err := safeopen.Resolve(p)
		if err != nil {
			t.Fatal(err)
		}
		f, _, err := safeopen.Open(resolved, 2)
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	t.Setenv("USERPROFILE", site)
	if r, err := Open(short, Options{}); r != nil || err != ErrUnsafePath {
		t.Errorf("short home parent = %v, %v", r, err)
	}
}

func TestWindowsHeldJunction(t *testing.T) {
	dir, out := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(out, "secret.php"), []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := windowsRoot(t, dir, Options{})
	wintest.Junction(t, dir, out)
	if k, err := r.Kind("."); k != KindSymlink || err != nil {
		t.Errorf("Kind(.) = %v, %v", k, err)
	}
	if list, err := r.ReadDir("."); list != nil || err != ErrSymlink {
		t.Errorf("ReadDir(.) = %v, %v", list, err)
	}
	if b, err := r.ReadAll("secret.php", 32); b != nil || err != ErrSymlink {
		t.Errorf("read through held junction = %q, %v", b, err)
	}
}

// Use a free letter and remove only the mapping made by this test.
func mapDrive(t *testing.T, target string) string {
	t.Helper()
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		t.Skipf("cannot find a free drive letter: %v", err)
	}
	path, err := windows.UTF16PtrFromString(target)
	if err != nil {
		t.Fatal(err)
	}
	for letter := 'Z'; letter >= 'D'; letter-- {
		drive := string(letter) + ":"
		if mask&(1<<(letter-'A')) != 0 || driveDevice(drive) != "" {
			continue
		}
		name, _ := windows.UTF16PtrFromString(drive)
		const flags = windows.DDD_RAW_TARGET_PATH | windows.DDD_NO_BROADCAST_SYSTEM
		if err := windows.DefineDosDevice(flags, name, path); err != nil {
			t.Skipf("cannot define a drive: %v", err)
		}
		t.Cleanup(func() {
			if err := windows.DefineDosDevice(flags|windows.DDD_REMOVE_DEFINITION|windows.DDD_EXACT_MATCH_ON_REMOVE, name, path); err != nil {
				t.Errorf("removing drive: %v", err)
			}
		})
		if driveDevice(drive) != target {
			t.Skip("drive mapping not visible")
		}
		return drive
	}
	t.Skip("no free drive letter")
	return ""
}

func TestWindowsSubst(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "site"), 0o700); err != nil {
		t.Fatal(err)
	}
	drive := mapDrive(t, "\\??\\"+dir)
	if r, err := Open(drive+"\\site", Options{}); r != nil || err != ErrUnsafePath {
		t.Fatalf("substituted drive = %v, %v", r, err)
	}
}

func TestWindowsProfileIdentity(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "profile")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	// A second letter for the same volume, not a substituted directory.
	drive := mapDrive(t, driveDevice(dir[:2]))
	windowsRoot(t, drive+home[2:], Options{})
	t.Setenv("USERPROFILE", home)
	for _, p := range []string{dir, home} {
		if r, err := Open(drive+p[2:], Options{}); r != nil || err != ErrUnsafePath {
			t.Errorf("profile or parent on second letter = %v, %v", r, err)
		}
	}
}

func TestWindowsNonNTFS(t *testing.T) {
	// CI supplies a FAT32 volume. Otherwise look for a local non-NTFS disk.
	required := os.Getenv("FLEETRUNE_TEST_FAT32")
	for letter := 'C'; letter <= 'Z'; letter++ {
		drive := string(letter) + ":"
		root := drive + "\\"
		if required != "" && !strings.EqualFold(root, required) {
			continue
		}
		if !strings.HasPrefix(driveDevice(drive), "\\Device\\HarddiskVolume") {
			continue
		}
		p, _ := windows.UTF16PtrFromString(root)
		var fs [32]uint16
		if windows.GetDriveType(p) != windows.DRIVE_FIXED || windows.GetVolumeInformation(p, nil, 0, nil, nil, nil, &fs[0], uint32(len(fs))) != nil || windows.UTF16ToString(fs[:]) == "NTFS" {
			continue
		}
		if required != "" && windows.UTF16ToString(fs[:]) != "FAT32" {
			t.Fatalf("got %s, want FAT32", windows.UTF16ToString(fs[:]))
		}
		// Open would reject the drive root even on NTFS.
		if h, _, err := new(Root).openPath(root, KindOther); h != 0 || err != ErrUnsafePath {
			t.Errorf("openPath on %s = %v, %v", windows.UTF16ToString(fs[:]), h, err)
		}
		return
	}
	if required != "" {
		t.Fatal("FLEETRUNE_TEST_FAT32 must name a local FAT32 drive root")
	}
	t.Skip("no local non-NTFS fixed volume")
}

func TestWindowsOffline(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "file")
	if err := os.WriteFile(path, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, _ := syscall.UTF16PtrFromString(path)
	if err := syscall.SetFileAttributes(p, offlineFile); err != nil {
		t.Skipf("cannot set offline attribute: %v", err)
	}
	defer syscall.SetFileAttributes(p, syscall.FILE_ATTRIBUTE_NORMAL)
	if a, err := syscall.GetFileAttributes(p); err != nil || a&offlineFile == 0 {
		t.Skipf("offline attribute not retained: %#x, %v", a, err)
	}
	r := windowsRoot(t, dir, Options{})
	if list, err := r.ReadDir("."); err != nil || !slices.Equal(list, []Entry{{"file", KindOther}}) {
		t.Errorf("listing = %v, %v", list, err)
	}
	if b, err := r.ReadAll("file", 32); b != nil || err != ErrSpecial {
		t.Errorf("offline file = %q, %v", b, err)
	}
}

func TestWindowsNonSurrogate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "file")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// REPARSE_GUID_DATA_BUFFER with a private tag, a nonzero GUID
	// and no data. The name surrogate bit (0x20000000) is clear.
	var buf [24]byte
	binary.LittleEndian.PutUint32(buf[:], 0x1234)
	buf[8] = 1
	if err := wintest.SetReparsePoint(path, buf[:]); err != nil {
		t.Skipf("cannot set a private reparse tag: %v", err)
	}
	checkReparse(t, dir, "file")
}

func TestWindowsShare(t *testing.T) {
	if os.Getenv("FLEETRUNE_TEST_WRITER") == "1" {
		if b, err := os.ReadFile("file"); err != nil || string(b) != "inside" {
			t.Fatalf("missing fixture: %v", err)
		}
		if err := os.WriteFile("file", []byte("changed"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove("file"); err != nil {
			t.Fatal(err)
		}
		return
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "file")
	if err := os.WriteFile(path, []byte("inside"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := windowsRoot(t, dir, Options{})
	if b, err := r.ReadAll("file", 32); err != nil || string(b) != "inside" {
		t.Fatalf("read = %q, %v", b, err)
	}
	// Also check the share flags while the read handle is still open.
	h, _, err := r.openRegular("file")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := windows.UTF16PtrFromString(path)
	const share = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	writer, err := windows.CreateFile(p, windows.GENERIC_WRITE|windows.DELETE, share, nil, windows.OPEN_EXISTING, 0, 0)
	syscall.CloseHandle(h)
	if err != nil {
		t.Fatal(err)
	}
	windows.CloseHandle(writer)

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestWindowsShare$")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "FLEETRUNE_TEST_WRITER=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("write and delete: %v: %s", err, out)
	}
	if _, err := r.Kind("file"); err != ErrNotExist {
		t.Errorf("after delete: %v", err)
	}
}

// The deny entry does not apply to children.
func denyAccess(t *testing.T, path string, mask uint32) {
	t.Helper()
	// Keep a handle for restoring the ACL even when listing is denied.
	p, _ := windows.UTF16PtrFromString(path)
	const share = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.WRITE_DAC, share, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Skipf("cannot change ACL: %v", err)
	}
	t.Cleanup(func() { windows.CloseHandle(h) })
	const info = windows.DACL_SECURITY_INFORMATION
	old, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, info)
	if err != nil {
		t.Skipf("cannot read ACL: %v", err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString(fmt.Sprintf("D:(D;;%#x;;;WD)(A;;FA;;;%s)", mask, user.User.Sid.String()))
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetKernelObjectSecurity(h, info, sd); err != nil {
		t.Skipf("cannot set deny ACL: %v", err)
	}
	t.Cleanup(func() {
		if err := windows.SetKernelObjectSecurity(h, info, old); err != nil {
			t.Errorf("restoring ACL: %v", err)
		}
	})
}

func TestWindowsPermission(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "file")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	denyAccess(t, path, windows.FILE_READ_DATA)
	r := windowsRoot(t, dir, Options{})
	if b, err := r.ReadAll("file", 32); b != nil || err != ErrPermission {
		t.Errorf("denied read = %q, %v", b, err)
	}
}

func TestWindowsTraverse(t *testing.T) {
	dir := t.TempDir()
	parent := filepath.Join(dir, "parent")
	site := filepath.Join(parent, "site")
	if err := os.MkdirAll(site, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(site, "file"), []byte("inside"), 0o600); err != nil {
		t.Fatal(err)
	}
	denyAccess(t, parent, windows.FILE_LIST_DIRECTORY|windows.FILE_TRAVERSE)
	r := windowsRoot(t, dir, Options{})
	if _, err := r.ReadDir("parent"); err != ErrPermission {
		t.Errorf("denied listing = %v", err)
	}
	if b, err := r.ReadAll("parent/site/file", 32); err != nil || string(b) != "inside" {
		t.Errorf("traverse = %q, %v", b, err)
	}
	windowsRoot(t, site, Options{})
}

func TestWindowsTrailingNames(t *testing.T) {
	for _, name := range []string{"plugin.php.", "plugin.php "} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := `\\?\` + filepath.Join(dir, name)
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Skipf("cannot create trailing character: %v", err)
			}
			defer os.Remove(path)
			r := windowsRoot(t, dir, Options{})
			if list, err := r.ReadDir("."); err != nil || !slices.Equal(list, []Entry{{name, KindFile}}) {
				t.Fatalf("listing = %v, %v", list, err)
			}
			if b, err := r.ReadAll(name, 32); b != nil || err != ErrUnsafePath {
				t.Errorf("read = %q, %v", b, err)
			}
		})
	}
}

func TestWindowsLargeListing(t *testing.T) {
	dir := t.TempDir()
	// More than 64 KiB of names alone, and more than two batches.
	want := make([]Entry, 2*dirBatch+1)
	for i := range want {
		name := fmt.Sprintf("%03d-%s.php", i, strings.Repeat("a", 64))
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		want[i] = Entry{name, KindFile}
	}
	r := windowsRoot(t, dir, Options{MaxDirEntries: len(want) + dirBatch + 1})
	if list, err := r.ReadDir("."); err != nil || !slices.Equal(list, want) {
		t.Fatalf("listing = %d entries, %v, want all %d in order", len(list), err, len(want))
	}
	if list, err := r.ReadDir("."); err != ErrLimit || len(list) != dirBatch+1 {
		t.Errorf("limited listing = %d entries, %v", len(list), err)
	}
}

func TestWindowsUnexpectedSuccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	p, _ := syscall.UTF16PtrFromString(path)
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ, 0, nil, syscall.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	// STATUS_OBJECT_NAME_EXISTS is informational (NT_SUCCESS).
	if got, err := ntOpenResult(h, 0x40000000); got != 0 || err != ErrIO {
		t.Errorf("unexpected success = %v, %v", got, err)
	}
	if err := os.Remove(path); err != nil {
		syscall.CloseHandle(h)
		t.Fatal("exclusive handle still open:", err)
	}
}

func TestWindowsDontReparseOpen(t *testing.T) {
	build := windows.RtlGetVersion().BuildNumber
	if build < 20348 { // Windows Server 2022
		t.Skipf("Windows build %d predates Server 2022", build)
	}
	windowsRoot(t, t.TempDir(), Options{})
	if reparse.flags&dontReparse == 0 {
		t.Fatalf("OBJ_DONT_REPARSE disabled on build %d", build)
	}
}

func TestWindowsDontReparseFailedRetry(t *testing.T) {
	var support reparseSupport
	var calls []uint32
	status := support.open(func(flags uint32) uint32 {
		calls = append(calls, flags)
		if flags&0x1000 != 0 {
			return 0xc000000d // STATUS_INVALID_PARAMETER
		}
		return 0xc0000022 // STATUS_ACCESS_DENIED
	})
	if status != 0xc0000022 {
		t.Fatalf("retry status = %#x", status)
	}
	support.open(func(flags uint32) uint32 {
		calls = append(calls, flags)
		return 0
	})
	if want := []uint32{0x1040, 0x40, 0x1040}; !slices.Equal(calls, want) {
		t.Errorf("attributes %#x, want %#x", calls, want)
	}
}

func TestWindowsDontReparse(t *testing.T) {
	for _, old := range []bool{false, true} {
		var support reparseSupport
		var calls []uint32
		for range 3 {
			status := support.open(func(flags uint32) uint32 {
				calls = append(calls, flags)
				if old && flags&0x1000 != 0 {
					return 0xc000000d // STATUS_INVALID_PARAMETER
				}
				return 0
			})
			if status != 0 {
				t.Fatalf("old=%v: status %#x", old, status)
			}
		}
		want := []uint32{0x1040, 0x1040, 0x1040}
		if old {
			want = []uint32{0x1040, 0x40, 0x40, 0x40}
		}
		if !slices.Equal(calls, want) {
			t.Errorf("old=%v: attributes %#x, want %#x", old, calls, want)
		}
	}
}
