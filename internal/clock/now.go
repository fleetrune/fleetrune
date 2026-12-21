//go:build !fleetrune_testclock

package clock

import "time"

// Now returns the current time for timestamps, ages and expiry dates.
func Now() time.Time { return time.Now() }
