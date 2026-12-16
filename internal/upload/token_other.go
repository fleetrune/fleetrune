//go:build !unix

package upload

import "os"

func checkPrivate(os.FileInfo) error { return ErrTokenFileOS }
