package advisory

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/model"
)

const (
	benchRecords = 200_000
	benchSlugs   = 40_000 // distinct plugin slugs in the dataset
)

// writeBenchDataset streams a realistic dataset to disk without holding it in
// memory, so the benchmark measures Match and not the generator.
func writeBenchDataset(tb testing.TB, dir string) (string, int64) {
	tb.Helper()
	p := filepath.Join(dir, "bench-advisories.json")
	f, err := os.Create(p)
	if err != nil {
		tb.Fatal(err)
	}
	w := bufio.NewWriterSize(f, 1<<20)
	fmt.Fprint(w, `{"format":"fleetrune-advisories","version":"1.0","source":"wordfence","feed_updated_at":"2026-12-15T06:00:00Z",`+
		`"fetched_at":"2026-12-15T09:00:00Z","attribution":"Copyright 2012-2026 Defiant Inc.","records":[`)
	sev := []string{"low", "medium", "high", "critical"}
	for i := 0; i < benchRecords; i++ {
		if i > 0 {
			w.WriteByte(',')
		}
		typ, slug := "plugin", fmt.Sprintf("plugin-%05d", i%benchSlugs)
		switch {
		case i%50 == 0:
			typ, slug = "theme", fmt.Sprintf("theme-%04d", i%2000)
		case i%997 == 0:
			typ, slug = "core", "wordpress"
		}
		major, minor := i%7+1, i%13
		// Realistic Wordfence-shaped records: UUID ids, full titles, CVE and
		// advisory URL on every record (about 450 bytes each).
		fmt.Fprintf(w, "\n"+`{"id":"%08x-1c2d-4e5f-8a9b-%012x","type":"%s","slug":"%s",`+
			`"title":"Example Plugin <= %d.%d.0 - Authenticated (Contributor+) Stored Cross-Site Scripting",`+
			`"cve":"CVE-2026-%05d","cvss":6.4,"severity":"%s",`+
			`"affected":[{"from":"","from_inclusive":false,"to":"%d.%d.0","to_inclusive":true}],"fixed_versions":["%d.%d.1"],`+
			`"reference":"https://www.wordfence.com/threat-intel/vulnerabilities/id/%08x-1c2d-4e5f-8a9b-%012x?source=api-prod"}`,
			i, i, typ, slug, major, minor, i%100000, sev[i%4], major, minor, major, minor, i, i)
	}
	fmt.Fprint(w, "\n]}\n")
	if err := w.Flush(); err != nil {
		tb.Fatal(err)
	}
	fi, _ := f.Stat()
	f.Close()
	return p, fi.Size()
}

// benchInventory looks like a typical agency site: core, 100 plugins (some
// sharing a directory, one must-use, one with a custom update source, one
// with an unknown version) and 20 themes.
func benchInventory() *model.Inventory {
	inv := &model.Inventory{WordPress: model.WordPress{Layout: model.LayoutStandard, Version: model.Str("6.4.1")}}
	for i := 0; i < 100; i++ {
		slug := fmt.Sprintf("plugin-%05d", i*397%benchSlugs)
		p := model.Plugin{Slug: slug, EntryID: slug + "/" + slug + ".php", Kind: model.PluginStandard,
			Version: model.Str(fmt.Sprintf("%d.%d.%d", i%5+1, i%11, i%3)), OriginHint: model.OriginUnknown}
		switch i {
		case 7:
			p.Kind = model.PluginMustUse
			p.EntryID = slug + ".php"
		case 8:
			p.OriginHint = model.OriginCustomUpdateSource
		case 9:
			p.Version = nil
		}
		inv.Plugins = append(inv.Plugins, p)
	}
	for i := 0; i < 20; i++ {
		inv.Themes = append(inv.Themes, model.Theme{Slug: fmt.Sprintf("theme-%04d", i*50), Version: model.Str("1.0")})
	}
	return inv
}

func BenchmarkMatch200k(b *testing.B) {
	path, size := writeBenchDataset(b, b.TempDir())
	b.SetBytes(size)
	b.ReportMetric(float64(size)/(1<<20), "dataset-MiB")
	runtime.GC()

	var peak atomic.Uint64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		s := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
		t := time.NewTicker(time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				metrics.Read(s)
				if v := s[0].Value.Uint64(); v > peak.Load() {
					peak.Store(v)
				}
			}
		}
	}()

	b.ReportAllocs()
	b.ResetTimer()
	var findings int
	for i := 0; i < b.N; i++ {
		inv := benchInventory()
		c, err := Match([]string{path}, inv, Options{Now: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)})
		if err != nil {
			b.Fatal(err)
		}
		if c.Status == model.CheckFailed {
			b.Fatal(c)
		}
		findings = len(inv.Findings)
	}
	b.StopTimer()
	close(stop)
	wg.Wait()
	b.ReportMetric(float64(peak.Load())/(1<<20), "peak-heap-MiB")
	b.ReportMetric(float64(findings), "findings")
}

// TestBenchDatasetFitsPolicy keeps the benchmark honest: the generated file
// must be accepted by the reader with default limits.
func TestBenchDatasetFitsPolicy(t *testing.T) {
	if testing.Short() {
		t.Skip("writes a large file")
	}
	path, _ := writeBenchDataset(t, t.TempDir())
	inv := benchInventory()
	c, err := Match([]string{path}, inv, Options{Now: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	if inv.Advisories.Records != benchRecords || len(inv.Findings) == 0 || c.Status != model.CheckPartial {
		t.Fatalf("records=%d findings=%d check=%+v", inv.Advisories.Records, len(inv.Findings), c)
	}
}
