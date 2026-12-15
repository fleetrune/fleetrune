package composer

import (
	"errors"

	"github.com/fleetrune/fleetrune/internal/fsread"
	"github.com/fleetrune/fleetrune/internal/model"
)

// tally collects distinct problems and turns them into the composer check.
type tally struct {
	failed  bool
	reasons []string
	skipped []model.SkippedCount
}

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

func (t *tally) check() model.Check {
	c := model.Check{ID: model.CheckComposer, Status: model.CheckOK, Skipped: t.skipped}
	if c.Skipped == nil {
		c.Skipped = []model.SkippedCount{}
	}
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
	return c
}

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
		return model.ReasonUnreadable
	}
}
