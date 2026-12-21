// Package clocktest gives tests a date when the sample datasets are current.
package clocktest

import "time"

func Now() time.Time {
	return time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
}
