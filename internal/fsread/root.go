package fsread

import "time"

// Options configures Open.
type Options struct {
	// MaxDirEntries is the total number of directory entries ReadDir may
	// enumerate over the life of the Root. Zero, negative and values above
	// policy.MaxDirEntries all mean policy.MaxDirEntries: run-time options
	// may tighten the policy limit but never widen it.
	MaxDirEntries int

	// Deadline, when non-zero, makes every call made at or after it return
	// ErrDeadline. Reads also check it between chunks and batches.
	Deadline time.Time
}

var _ FS = (*Root)(nil)
