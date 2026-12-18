//go:build !linux && !darwin && (!windows || !confinedwindows)

package fsread

import (
	"errors"
	"fmt"
)

// Supported reports whether this build has a confined reader.
const Supported = false

// FleetRune refuses a platform rather than claiming confinement it
// cannot enforce.
var errUnsupported = fmt.Errorf("fsread: confined filesystem access is not supported on this platform: %w %w",
	errors.ErrUnsupported, ErrUnsafePath)

// Root is not available on this platform; Open always fails.
type Root struct{}

// Open always fails on this platform with an error matching
// errors.ErrUnsupported and ErrUnsafePath.
func Open(root string, opts Options) (*Root, error) { return nil, errUnsupported }

// Close implements io.Closer.
func (r *Root) Close() error { return nil }

// Kind implements FS.
func (r *Root) Kind(rel string) (Kind, error) { return KindOther, errUnsupported }

// ReadHead implements FS.
func (r *Root) ReadHead(rel string, max int64) ([]byte, bool, error) {
	return nil, false, errUnsupported
}

// ReadAll implements FS.
func (r *Root) ReadAll(rel string, max int64) ([]byte, error) { return nil, errUnsupported }

// ReadDir implements FS.
func (r *Root) ReadDir(rel string) ([]Entry, error) { return nil, errUnsupported }
