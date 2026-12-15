//go:build unix && !linux

package security_test

import "errors"

func mknodChar(p string, major, minor uint32) error { return errors.New("unsupported") }
