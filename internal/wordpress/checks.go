package wordpress

import (
	"errors"

	"github.com/fleetrune/fleetrune/internal/fsread"
	"github.com/fleetrune/fleetrune/internal/model"
)

// tally collects the problems one check ran into and turns them into a
// model.Check. A check fails only when it could not produce a usable result at
// all; anything else that was skipped or limited makes it partial.
type tally struct {
	directory string // fixed name of an unreadable top-level directory
	failed    bool
	reasons   []string       // distinct, in the order first seen
	skipped   map[string]int // refused entries by reason (model.SkippedReasons)
}

// skip records one directory entry (or file) that was refused: it adds the
// reason and, for the reasons model.SkippedReasons lists, counts the entry.
func (t *tally) skip(reason string) {
	t.add(reason)
	for _, r := range model.SkippedReasons {
		if r == reason {
			if t.skipped == nil {
				t.skipped = map[string]int{}
			}
			t.skipped[reason]++
		}
	}
}

// skipErr is skip for an fsread error on one entry. Only refusals and
// unreadable entries are counted; not_found, limit_reached and
// deadline_exceeded just add their reason.
func (t *tally) skipErr(err error) { t.skip(reasonFor(err)) }

func (t *tally) add(reason string) {
	for _, r := range t.reasons {
		if r == reason {
			return
		}
	}
	t.reasons = append(t.reasons, reason)
}

func (t *tally) fail(reason string) {
	t.failed = true
	t.add(reason)
}

func (t *tally) check(id string) model.Check {
	c := model.Check{ID: id, Status: model.CheckOK, Skipped: SkippedList(t.skipped)}
	if len(t.reasons) == 0 {
		return c
	}
	c.Status = model.CheckPartial
	if t.failed {
		c.Status = model.CheckFailed
	}
	if len(t.reasons) == 1 {
		c.Reason = model.Str(t.reasons[0])
	} else {
		c.Reason = model.Str(model.ReasonMultipleReasons)
	}
	if t.directory != "" {
		c.ReasonDetail = model.Str(t.directory)
	}
	return c
}

// directoryError records only a fixed directory name, never an entry
// from a listing, a path override or an operating system message.
func (t *tally) directoryError(err error, name string) {
	reason := reasonFor(err)
	if reason == model.ReasonUnreadable {
		t.directory = name
	}
	t.add(reason)
}

// reasonFor maps an fsread error to a stable reason code. The error text itself
// is never exported.
func reasonFor(err error) string {
	switch {
	case errors.Is(err, fsread.ErrNotExist):
		return model.ReasonNotFound
	case errors.Is(err, fsread.ErrSymlink):
		return model.ReasonSymlinkSkipped
	case errors.Is(err, fsread.ErrSpecial):
		return model.ReasonSpecialFile
	case errors.Is(err, fsread.ErrWrongType), errors.Is(err, fsread.ErrUnsafePath):
		return model.ReasonUnsafeEntry
	case errors.Is(err, fsread.ErrTooLarge), errors.Is(err, fsread.ErrLimit):
		return model.ReasonLimitReached
	case errors.Is(err, fsread.ErrDeadline):
		return model.ReasonDeadline
	default:
		// ErrPermission, ErrIO and anything an implementation adds later.
		return model.ReasonUnreadable
	}
}

// SkippedList turns per-reason counts into the inventory's skipped list, in
// model.SkippedReasons order; [] when nothing was refused.
func SkippedList(m map[string]int) []model.SkippedCount {
	out := []model.SkippedCount{}
	for _, r := range model.SkippedReasons {
		if n := m[r]; n > 0 {
			out = append(out, model.SkippedCount{Reason: r, Count: n})
		}
	}
	return out
}
