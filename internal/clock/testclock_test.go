//go:build fleetrune_testclock

package clock_test

import (
	"os"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/clock"
	"github.com/fleetrune/fleetrune/internal/clock/clocktest"
)

// Positive control for make test-dates. An unpinned caller sees the
// selected date even when the tests of dated samples use clocktest.Now.
func TestClockDate(t *testing.T) {
	want := clocktest.Now()
	if s := os.Getenv("FLEETRUNE_TEST_NOW"); s != "" {
		var err error
		want, err = time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
	}
	if got := clock.Now(); !got.Equal(want) {
		t.Errorf("clock.Now() = %v, want %v", got, want)
	}
}
