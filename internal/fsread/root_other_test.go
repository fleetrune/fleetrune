//go:build !linux && !darwin && (!windows || !confinedwindows)

package fsread

import (
	"errors"
	"testing"
)

func TestOpenUnsupported(t *testing.T) {
	r, err := Open(t.TempDir(), Options{})
	if r != nil || !errors.Is(err, errors.ErrUnsupported) || !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("Open = %v, %v; want refusal", r, err)
	}
}
