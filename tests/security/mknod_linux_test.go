//go:build unix

package security_test

import "golang.org/x/sys/unix"

func mknodChar(p string, major, minor uint32) error {
	return unix.Mknod(p, unix.S_IFCHR|0o644, int(unix.Mkdev(major, minor)))
}
