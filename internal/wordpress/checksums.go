package wordpress

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/checksums"
	"github.com/fleetrune/fleetrune/internal/fsread"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report/textfmt"
)

// VerifyChecksums reads only the paths named for this release. The root
// enforces the same deadline as for the other checks.
func VerifyChecksums(fs fsread.FS, site Result, source *checksums.Source) (*model.CoreChecksums, model.Check) {
	file, reason := source.Select(site.WordPress.Version, site.Locale)
	if reason != "" {
		return nil, model.Check{ID: model.CheckCoreChecksums, Status: model.CheckPartial, Reason: model.Str(reason), Skipped: []model.SkippedCount{}}
	}
	return verifyChecksums(fs, site.CoreDir, file, policy.MaxChecksumTotalBytes)
}

func verifyChecksums(fs fsread.FS, core string, file *checksums.File, left int64) (*model.CoreChecksums, model.Check) {
	var t tally
	x := &model.CoreChecksums{
		Version: file.Version, Files: len(file.Entries) + file.NotCompared,
		NotCompared: file.NotCompared, NotComparedPaths: file.NotComparedPaths,
		DifferentPaths: []string{}, MissingPaths: []string{}, TooLargePaths: []string{}, NotReadPaths: []string{},
	}
	// A later scan can prove a match by omission only for the same set of
	// eligible paths. Hash the whole list in its sorted order, never the sums.
	h := sha256.New()
	for _, e := range file.Entries {
		h.Write([]byte(e.Path))
		h.Write([]byte{0})
	}
	x.PathSet = hex.EncodeToString(h.Sum(nil))

	// Check the release marker before the budget can run out. If it differs,
	// keep every other result but warn that the list may be for another release.
	stopped := ""
	for _, anchor := range []bool{true, false} {
		for _, e := range file.Entries {
			if (e.Path == policy.CoreVersionFile) != anchor {
				continue
			}
			if !policy.CorePath(e.Path) {
				t.skip(model.ReasonUnsafeEntry)
				continue
			}
			if left <= 0 && stopped == "" {
				stopped = model.ReasonLimitReached
			}
			if stopped != "" {
				t.add(stopped)
				x.NotReadPaths = append(x.NotReadPaths, e.Path)
				continue
			}
			fileLimit := int64(policy.MaxChecksumFileBytes)
			if strings.EqualFold(e.Path, policy.CoreVersionFile) {
				fileLimit = policy.MaxCoreVersionBytes
			}
			data, err := fs.ReadAll(fsread.Join(core, e.Path), min(left, fileLimit))
			left -= fsread.BytesRead(data, err)
			var size *fsread.SizeError
			switch {
			case errors.Is(err, fsread.ErrNotExist):
				x.MissingPaths = append(x.MissingPaths, e.Path)
			case errors.Is(err, fsread.ErrDeadline):
				stopped = model.ReasonDeadline
			case errors.As(err, &size) && size.Size <= fileLimit:
				// Only the remaining budget was too small.
				stopped = model.ReasonLimitReached
			case err != nil:
				t.skipErr(err)
				if errors.Is(err, fsread.ErrTooLarge) {
					x.TooLargePaths = append(x.TooLargePaths, e.Path)
				}
			default:
				x.Compared++
				if md5.Sum(data) != e.MD5 {
					x.DifferentPaths = append(x.DifferentPaths, e.Path)
					if anchor {
						x.Reason = model.Str(model.ReasonReleaseMismatch)
						t.add(model.ReasonReleaseMismatch)
					}
				}
			}
			if stopped != "" {
				t.add(stopped)
				x.NotReadPaths = append(x.NotReadPaths, e.Path)
			}
		}
	}
	for _, paths := range [][]string{x.DifferentPaths, x.MissingPaths, x.TooLargePaths, x.NotReadPaths} {
		slices.SortFunc(paths, textfmt.NaturalCompare)
	}
	x.Different, x.Missing = len(x.DifferentPaths), len(x.MissingPaths)
	x.TooLarge, x.NotRead = len(x.TooLargePaths), len(x.NotReadPaths)
	x.AllExamined = x.Compared+x.Missing == len(file.Entries)
	return x, t.check(model.CheckCoreChecksums)
}
