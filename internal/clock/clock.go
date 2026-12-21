// Package clock separates dates from elapsed time. Fixing Now in tests
// must never stop a scan deadline, a timeout or a retry timer.
package clock

import "time"

// Start and Since measure elapsed time.
func Start() time.Time                    { return time.Now() }
func Since(start time.Time) time.Duration { return time.Since(start) }

func Deadline(d time.Duration) time.Time { return time.Now().Add(d) }

func Expired(deadline time.Time) bool {
	return !deadline.IsZero() && !time.Now().Before(deadline)
}

// Until returns the time left before a context deadline or an HTTP retry.
func Until(t time.Time) time.Duration { return time.Until(t) }
