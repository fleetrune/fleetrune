//go:build !linux && !darwin

package outdir

import (
	"errors"
	"os"
)

func checkReportDir(string, os.FileInfo) error { return errors.ErrUnsupported }

// EditJSON needs the directory ownership checks and a directory lock.
func EditJSON(string, int64, func([]byte) ([]byte, error)) error {
	return errors.ErrUnsupported
}
