package wordpress

import (
	"crypto/md5"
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
		return nil, model.Check{ID: model.CheckCoreChecksums, Status: model.CheckSkipped, Reason: model.Str(reason), Skipped: []model.SkippedCount{}}
	}
	return verifyChecksums(fs, site.CoreDir, file, policy.MaxChecksumTotalBytes)
}

func verifyChecksums(fs fsread.FS, core string, file *checksums.File, left int64) (*model.CoreChecksums, model.Check) {
	var t tally
	x := &model.CoreChecksums{
		Version: file.Version, Files: len(file.Entries) + file.NotCompared,
		NotCompared: file.NotCompared, NotComparedPaths: file.NotComparedPaths,
		DifferentPaths: []string{}, MissingPaths: []string{}, TooLargePaths: []string{}, PathResults: []string{},
	}
	sample := func(paths *[]string, path string) {
		at, _ := slices.BinarySearchFunc(*paths, path, textfmt.NaturalCompare)
		if at < policy.MaxChecksumPaths {
			list := slices.Insert(*paths, at, path)
			*paths = list[:min(len(list), policy.MaxChecksumPaths)]
		}
	}
	// Check the release marker first. A mismatch makes the rest of the
	// list unreliable, but must still trip --fail-on=checksums.
	for _, anchor := range []bool{true, false} {
		for i, e := range file.Entries {
			if (e.Path == policy.CoreVersionFile) != anchor {
				continue
			}
			if left <= 0 || i >= policy.MaxChecksumEntries {
				t.add(model.ReasonLimitReached)
				return x, t.check(model.CheckCoreChecksums)
			}
			if !policy.CorePath(e.Path) {
				t.skip(model.ReasonUnsafeEntry)
				continue
			}
			limit := min(left, policy.MaxChecksumFileBytes)
			if strings.EqualFold(e.Path, policy.CoreVersionFile) {
				limit = min(limit, policy.MaxCoreVersionBytes)
			}
			data, err := fs.ReadAll(fsread.Join(core, e.Path), limit)
			left -= fsread.BytesRead(data, err)
			switch {
			case errors.Is(err, fsread.ErrNotExist):
				x.Missing++
				sample(&x.MissingPaths, e.Path)
				x.PathResults = append(x.PathResults, "missing:"+model.CorePathID(e.Path))
			case err != nil:
				t.skipErr(err)
				if errors.Is(err, fsread.ErrDeadline) {
					return x, t.check(model.CheckCoreChecksums)
				}
				if errors.Is(err, fsread.ErrTooLarge) {
					x.TooLarge++
					sample(&x.TooLargePaths, e.Path)
				}
			default:
				x.Compared++
				if md5.Sum(data) == e.MD5 {
					x.PathResults = append(x.PathResults, "match:"+model.CorePathID(e.Path))
					continue
				}
				x.Different++
				sample(&x.DifferentPaths, e.Path)
				x.PathResults = append(x.PathResults, "different:"+model.CorePathID(e.Path))
				if anchor {
					x.Reason = model.Str(model.ReleaseMismatch)
					return x, t.check(model.CheckCoreChecksums)
				}
			}
		}
	}
	return x, t.check(model.CheckCoreChecksums)
}
