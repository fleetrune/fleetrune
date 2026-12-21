//go:build fleetrune_testclock

package clock

import (
	"os"
	"time"

	"github.com/fleetrune/fleetrune/internal/clock/clocktest"
)

// Read once per process. Some tests run the binary with an empty environment.
var testNow = func() time.Time {
	s := os.Getenv("FLEETRUNE_TEST_NOW")
	if s == "" {
		return clocktest.Now()
	}
	at, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic("FLEETRUNE_TEST_NOW must be an RFC 3339 timestamp")
	}
	return at.UTC()
}()

func Now() time.Time { return testNow }
