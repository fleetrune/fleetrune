package wordpress

import (
	"crypto/md5" // the published format uses MD5
	"errors"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/checksums"
	"github.com/fleetrune/fleetrune/internal/fsread"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

// VerifyChecksums reads only the paths named for this release. The root
// enforces the same deadline as for the other checks.
func VerifyChecksums(fs fsread.FS, site Result, file *checksums.File) (*model.CoreChecksums, model.Check) {
	return verifyChecksums(fs, site.CoreDir, site.WordPress.Version, file, policy.MaxChecksumTotalBytes)
}

func verifyChecksums(fs fsread.FS, core string, version *string, file *checksums.File, left int64) (*model.CoreChecksums, model.Check) {
	var t tally
	x := &model.CoreChecksums{
		Version: file.Version, Files: len(file.Entries),
		DifferentPaths: []string{}, MissingPaths: []string{},
	}
	switch {
	case version == nil:
		t.fail(model.ReasonUnknownVersion)
	case !advisory.SameRelease(model.ComponentCore, *version, file.Version):
		t.fail(model.ReasonVersionMismatch)
	}
	if t.failed {
		return x, t.check(model.CheckCoreChecksums)
	}

	for i, e := range file.Entries {
		if left <= 0 || i >= policy.MaxChecksumEntries {
			t.add(model.ReasonLimitReached)
			break
		}
		if !policy.CorePath(e.Path) {
			t.skip(model.ReasonUnsafeEntry)
			continue
		}
		limit := min(left, policy.MaxChecksumFileBytes)
		if e.Path == policy.CoreVersionFile {
			limit = min(limit, policy.MaxCoreVersionBytes)
		}
		data, err := fs.ReadAll(fsread.Join(core, e.Path), limit)
		if errors.Is(err, fsread.ErrNotExist) {
			x.Missing++
			if len(x.MissingPaths) < policy.MaxChecksumPaths {
				x.MissingPaths = append(x.MissingPaths, e.Path)
			}
			t.add(model.ReasonNotFound)
			continue
		}
		if err != nil {
			t.skipErr(err)
			if errors.Is(err, fsread.ErrDeadline) {
				break
			}
			// A growing file or a read error can cost the whole allowance
			// even when ReadAll has no bytes to return.
			if errors.Is(err, fsread.ErrTooLarge) || errors.Is(err, fsread.ErrIO) {
				left -= limit
			}
			continue
		}
		left -= int64(len(data))
		x.Compared++
		if md5.Sum(data) != e.MD5 {
			x.Different++
			if len(x.DifferentPaths) < policy.MaxChecksumPaths {
				x.DifferentPaths = append(x.DifferentPaths, e.Path)
			}
			t.add(model.ReasonChecksumMismatch)
		}
	}
	// A complete comparison can fail. Refused or unexamined files
	// make it partial even when some differences are already known.
	t.failed = x.Compared+x.Missing == x.Files && (x.Different > 0 || x.Missing > 0)
	return x, t.check(model.CheckCoreChecksums)
}
