package feed

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/exploited"
)

const (
	kevSample        = "../../testdata/advisories/cisa-kev-sample.json"
	kevSampleDataset = "../../testdata/advisories/sample-exploited.json"
)

// TestKEVSample keeps testdata/advisories/sample-exploited.json equal to the
// converter's output. Regenerate with
// go test ./internal/feed -run TestKEVSample -update
func TestKEVSample(t *testing.T) {
	in, err := os.ReadFile(kevSample)
	if err != nil {
		t.Fatal(err)
	}
	l, st, err := ConvertKEV(bytes.NewReader(in), ConvertOptions{FetchedAt: sampleFetched})
	if err != nil || st.Records != 5 {
		t.Fatalf("%+v %v", st, err)
	}
	var buf bytes.Buffer
	if err := exploited.Write(&buf, l); err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile(kevSampleDataset, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(kevSampleDataset)
	if err != nil || !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("sample-exploited.json is out of date (%v); run go test ./internal/feed -run TestKEVSample -update", err)
	}
	if _, err := exploited.Parse(want); err != nil {
		t.Error(err)
	}
	// Deadlines for US agencies and product names stay out.
	if s := string(want); strings.Contains(strings.ToLower(s), "due") || strings.Contains(s, "Example") {
		t.Errorf("the list has more than it needs:\n%s", s)
	}
}

// TestKEVRefused: one entry that cannot be read refuses the whole file.
func TestKEVRefused(t *testing.T) {
	in, err := os.ReadFile(kevSample)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string][2]string{
		"count too high":     {`"count": 5`, `"count": 6`},
		"no count":           {`"count": 5,`, ``},
		"no version":         {`"2026.12.14"`, `""`},
		"no release date":    {`2026-12-14T15:00:00.1234Z`, `yesterday`},
		"not a CVE number":   {`CVE-2026-90009`, `CVE-2026-9`},
		"the same CVE twice": {`CVE-2026-90009`, `cve-2026-90010`},
		"no such day":        {`2026-12-10`, `2026-13-10`},
		"ransomware":         {`"Known"`, `"Maybe"`},
		"wrong type":         {`"Known"`, `true`},
		"entries renamed":    {`"vulnerabilities"`, `"entries"`},
		"cut short":          {"]\n}\n", ""},
	} {
		data := strings.Replace(string(in), change[0], change[1], 1)
		if data == string(in) {
			t.Fatalf("%s: nothing changed", name)
		}
		if l, _, err := ConvertKEV(strings.NewReader(data), ConvertOptions{FetchedAt: sampleFetched}); l != nil || !errors.Is(err, ErrFeedInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, data := range map[string]string{"empty": "", "no entries": `{"catalogVersion":"1","dateReleased":"2026-12-14T15:00:00Z","count":0,"vulnerabilities":[]}`, "a web page": "<html>"} {
		if _, _, err := ConvertKEV(strings.NewReader(data), ConvertOptions{FetchedAt: sampleFetched}); !errors.Is(err, ErrFeedInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, err := ConvertKEV(bytes.NewReader(in), ConvertOptions{FetchedAt: sampleFetched, MaxBytes: 100}); !errors.Is(err, ErrFeedTooLarge) {
		t.Errorf("over the limit: %v", err)
	}
}
