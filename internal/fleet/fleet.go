// Package fleet analyses many inventory files together: a fleet summary,
// "which sites run X", the component and version matrix, all findings, and
// a before/after diff of one site.
//
// It reads only the inventory files named by the caller, never site trees,
// and every file passes report.Decode (strict, bounded, validated) before it
// is used. It has no network or subprocess code.
package fleet

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report"
	"github.com/fleetrune/fleetrune/internal/report/textfmt"
	"github.com/fleetrune/fleetrune/internal/safeopen"
)

// MaxFiles bounds how many inventory files one command loads.
const MaxFiles = 5000

// Site is one loaded inventory.
type Site struct {
	Path string // as given by the caller
	// Name is the inventory label, else the file name without extension,
	// sanitized (control and format characters removed, at most 100
	// characters) and unique within a load. File names are not validated
	// like labels, so this is the one place a hostile name is cleaned for
	// every view and format.
	Name string
	Inv  *model.Inventory
}

// LoadError reports a file that was skipped. Err never contains OS error
// text or file content.
type LoadError struct {
	Path string
	Err  error
}

func (e LoadError) Error() string { return e.Path + ": " + e.Err.Error() }

// Load errors. Decode errors (report.ErrInvalidJSON, *report.ValidationError,
// report.ErrTooLarge) are passed through.
var (
	ErrNotFound     = errors.New("file not found")
	ErrNotRegular   = errors.New("not a regular file")
	ErrUnreadable   = errors.New("file could not be read")
	ErrTooManyFiles = fmt.Errorf("too many inventory files (limit %d)", MaxFiles)
	ErrChanged      = errors.New("file changed while it was being opened")
)

// Load reads each path as one inventory. Files that cannot be read or are
// not valid inventories are reported in the second result and skipped; the
// rest are returned in input order. Duplicate names get " (2)", " (3)", …
func Load(paths []string) ([]Site, []LoadError) {
	var sites []Site
	var errs []LoadError
	if len(paths) > MaxFiles {
		errs = append(errs, LoadError{Path: fmt.Sprintf("(%d files not loaded)", len(paths)-MaxFiles), Err: ErrTooManyFiles})
		paths = paths[:MaxFiles]
	}
	used := map[string]bool{}
	for _, p := range paths {
		inv, err := loadFile(p)
		if err != nil {
			errs = append(errs, LoadError{Path: p, Err: err})
			continue
		}
		name := baseName(p)
		if inv.Label != nil {
			name = *inv.Label
		}
		sites = append(sites, Site{Path: p, Name: uniqueName(SafeName(name), used), Inv: inv})
	}
	return sites, errs
}

// loadFile opens p non-blocking, without following a final symlink, and
// checks the open handle: a FIFO, device, socket, directory or symlink is
// refused and none of them can block the open.
func loadFile(p string) (*model.Inventory, error) {
	f, _, err := safeopen.Open(p, policy.MaxOutputBytes)
	switch {
	case errors.Is(err, safeopen.ErrNotExist):
		return nil, ErrNotFound
	case errors.Is(err, safeopen.ErrNotRegular):
		return nil, ErrNotRegular
	case errors.Is(err, safeopen.ErrTooLarge):
		return nil, report.ErrTooLarge
	case err != nil:
		return nil, ErrUnreadable
	}
	defer f.Close()
	return report.Decode(f)
}

// SafeName cleans a site name for display: control and format characters
// are removed (textfmt.Sanitize), runs of spaces collapse, and the result is
// cut to policy.MaxLabelLen characters. An empty result becomes "(unnamed)".
func SafeName(s string) string {
	s = strings.Join(strings.Fields(textfmt.Sanitize(s)), " ")
	if r := []rune(s); len(r) > policy.MaxLabelLen {
		s = string(r[:policy.MaxLabelLen])
	}
	if s == "" {
		return "(unnamed)"
	}
	return s
}

func baseName(p string) string {
	b := filepath.Base(p)
	if ext := filepath.Ext(b); ext != "" && ext != b {
		b = strings.TrimSuffix(b, ext)
	}
	return b
}

func uniqueName(name string, used map[string]bool) string {
	n := name
	for i := 2; used[n]; i++ {
		n = fmt.Sprintf("%s (%d)", name, i)
	}
	used[n] = true
	return n
}
