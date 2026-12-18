package fleet

import (
	"strings"
	"testing"
)

// TestConstraintRange: comparisons joined by commas must all hold, as in
// Composer, so that --version='>=4.0,<5.3.2' finds a range.
func TestConstraintRange(t *testing.T) {
	c, err := ParseConstraint(">=4.0, <5.3.2")
	if err != nil {
		t.Fatal(err)
	}
	if c.String() != ">=4.0,<5.3.2" {
		t.Errorf("String() = %q", c.String())
	}
	for v, want := range map[string]bool{"3.9": false, "4.0": true, "5.3.1": true, "5.3.2": false, "6.0": false} {
		if got := c.Match("plugin", v); got != want {
			t.Errorf("%s: %v, want %v", v, got, want)
		}
	}
	for _, bad := range []string{">=4.0,", ",<5", ">=4.0,,<5", ">=4.0,abc", ">=1,<2,<3,<4,<5"} {
		if _, err := ParseConstraint(bad); err == nil || !strings.Contains(err.Error(), "invalid version constraint") {
			t.Errorf("ParseConstraint(%q): %v", bad, err)
		}
	}
}
