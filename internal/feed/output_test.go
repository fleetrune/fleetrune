package feed

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestWriteInterrupted: a cancelled context (SIGINT/SIGTERM in the
// fetcher) stops the write, leaves no temporary file and keeps the previous
// dataset.
func TestWriteInterrupted(t *testing.T) {
	ds, _ := convertSample(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "advisories.json")
	if err := os.WriteFile(out, []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := WriteFile(ctx, out, Document{Advisories: ds}); !errors.Is(err, ErrInterrupted) {
		t.Fatalf("err = %v, want ErrInterrupted", err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("temporary file left behind: %v", entries)
	}
	if b, _ := os.ReadFile(out); string(b) != "previous" {
		t.Errorf("previous dataset replaced: %q", b)
	}
}
