//go:build windows && confinedwindows

package fsread

import (
	"os"

	"github.com/fleetrune/fleetrune/internal/safeopen"
)

// The scanner uses the same component walk for metadata and for the
// operator's files. In particular a junction in a dataset path must not
// be followed even to check whether the dataset is inside the site.
func init() {
	safeopen.UseConfinedOpener(openExternal)
}

func openExternal(path string, read bool) (*os.File, error) {
	abs, err := localPath(path)
	if err != nil {
		return nil, safeopen.ErrNotRegular
	}
	want := KindOther
	if read {
		want = KindFile
	}
	h, _, err := new(Root).openPath(abs, want)
	switch err {
	case nil:
		return os.NewFile(uintptr(h), abs), nil
	case ErrNotExist:
		return nil, os.ErrNotExist
	case ErrWrongType, ErrSymlink, ErrSpecial, ErrUnsafePath:
		return nil, safeopen.ErrNotRegular
	default:
		return nil, safeopen.ErrUnreadable
	}
}
