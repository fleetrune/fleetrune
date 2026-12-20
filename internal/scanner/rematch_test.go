package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
)

func TestRematchValidatesBeforeMatching(t *testing.T) {
	inv := minimalInventory()
	inv.SchemaVersion = "1.5"
	_, err := Rematch(inv, Options{Now: sampleNow, AdvisoryPaths: []string{"missing.json"}}, 0)
	if err == nil || !strings.Contains(err.Error(), "schema_version") {
		t.Fatalf("expected a schema error before reading the dataset, got %v", err)
	}
}

func TestRematchRequiresLoadedFiles(t *testing.T) {
	for _, opts := range []Options{{AcceptedPath: "rules.json"}, {ExploitedPath: "list.json"}} {
		opts.Now, opts.AdvisoryPaths = sampleNow, []string{dataset}
		if inv, err := Rematch(minimalInventory(), opts, 0); err == nil || inv != nil || !strings.Contains(err.Error(), "was not read") {
			t.Errorf("missing file ignored: %v", err)
		}
	}
}

func TestRematchDeadline(t *testing.T) {
	f, err := os.Open("../../testdata/inventories/gallery-before.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	before, err := report.Decode(f)
	if err != nil {
		t.Fatal(err)
	}
	old := deadline
	defer func() { deadline = old }()
	deadline = func() time.Time { return time.Now().Add(-time.Second) }
	inv, err := Rematch(before, Options{Now: sampleNow, AdvisoryPaths: []string{dataset}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if inv.Status != model.StatusPartial || inv.Findings != nil || inv.Advisories != nil || inv.Checks[4].Status != model.CheckFailed || *inv.Checks[4].Reason != model.ReasonDeadline || !inv.CollectionStale {
		t.Fatalf("did not fail closed: %+v", inv)
	}
	if before.Rematched || before.Advisories == nil || before.Checks[4].Status == model.CheckFailed {
		t.Error("original changed")
	}
}

func TestRematchSourceChanged(t *testing.T) {
	raw, err := os.ReadFile(dataset)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "data.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	opts := Options{AdvisoryPaths: []string{path}, Now: sampleNow}
	if err := opts.PrepareRematch(); err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(raw), `"source":"wordfence"`, `"source":"other"`, 1)
	if err := os.WriteFile(path, []byte(changed), 0600); err != nil {
		t.Fatal(err)
	}
	if inv, err := Rematch(minimalInventory(), opts, 0); inv != nil || err == nil || !strings.Contains(err.Error(), "source changed") {
		t.Fatalf("used a different source after the header check: %v", err)
	}
}
