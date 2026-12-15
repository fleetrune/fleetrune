package feed

import (
	"bytes"
	"errors"
	"os"
	"testing"

	"github.com/fleetrune/fleetrune/internal/advisory"
)

// FuzzConvertWordfence: any input either fails with a controlled error or
// yields a dataset that advisory.Write accepts and advisory.Read reads back.
func FuzzConvertWordfence(f *testing.F) {
	if b, err := os.ReadFile(sampleFeed); err == nil {
		f.Add(b)
	}
	f.Add([]byte(`{"u":{"software":[{"type":"plugin","slug":"p","affected_versions":{"*":{"from_version":"*","from_inclusive":true,"to_version":"1.0","to_inclusive":true}},"patched":true,"patched_versions":["1.1"]}],"copyrights":{"x":{"notice":"n"}}}}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		ds, _, err := ConvertWordfence(bytes.NewReader(data), ConvertOptions{FetchedAt: sampleFetched, MaxBytes: 1 << 20})
		if err != nil {
			if !errors.Is(err, ErrFeedInvalid) && !errors.Is(err, ErrFeedTooLarge) {
				t.Fatalf("uncontrolled error: %v", err)
			}
			return
		}
		var buf bytes.Buffer
		if err := advisory.Write(&buf, ds); err != nil {
			t.Fatalf("converted dataset not writable: %v", err)
		}
		n, err := advisory.Read(&buf, advisory.Limits{}, nil, nil)
		if err != nil || n != len(ds.Records) {
			t.Fatalf("reread: n=%d err=%v", n, err)
		}
	})
}
