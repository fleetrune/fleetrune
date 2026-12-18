//go:build windows

// Package wintest creates reparse points for the Windows tests.
package wintest

import (
	"encoding/binary"
	"errors"
	"syscall"
	"testing"
)

// Junction writes a mount-point reparse buffer directly. No shell or
// symlink privilege is needed on NTFS.
func Junction(t *testing.T, path, target string) {
	t.Helper()
	sub, _ := syscall.UTF16FromString("\\??\\" + target)
	printName, _ := syscall.UTF16FromString(target)
	buf := make([]byte, 16+2*(len(sub)+len(printName)))
	const mountPoint = 0xa0000003 // IO_REPARSE_TAG_MOUNT_POINT
	binary.LittleEndian.PutUint32(buf, mountPoint)
	binary.LittleEndian.PutUint16(buf[4:], uint16(len(buf)-8))
	binary.LittleEndian.PutUint16(buf[10:], uint16(2*len(sub)-2))
	binary.LittleEndian.PutUint16(buf[12:], uint16(2*len(sub)))
	binary.LittleEndian.PutUint16(buf[14:], uint16(2*len(printName)-2))
	for i, u := range append(sub, printName...) {
		binary.LittleEndian.PutUint16(buf[16+2*i:], u)
	}
	if err := SetReparsePoint(path, buf); err != nil {
		if errors.Is(err, syscall.ERROR_PRIVILEGE_NOT_HELD) || errors.Is(err, syscall.Errno(50)) {
			t.Skipf("cannot create a junction: %v", err)
		}
		t.Fatal(err)
	}
}

// SetReparsePoint also works when the reader already holds the directory.
func SetReparsePoint(path string, buf []byte) error {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	const share = syscall.FILE_SHARE_READ | syscall.FILE_SHARE_WRITE | syscall.FILE_SHARE_DELETE
	const flags = syscall.FILE_FLAG_OPEN_REPARSE_POINT | syscall.FILE_FLAG_BACKUP_SEMANTICS
	h, err := syscall.CreateFile(p, syscall.GENERIC_WRITE, share, nil, syscall.OPEN_EXISTING, flags, 0)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(h)
	const setReparsePoint = 0x900a4 // FSCTL_SET_REPARSE_POINT
	var n uint32
	return syscall.DeviceIoControl(h, setReparsePoint, &buf[0], uint32(len(buf)), nil, 0, &n, nil)
}
