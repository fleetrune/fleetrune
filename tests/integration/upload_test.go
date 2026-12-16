package integration

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// The way of an agency, with the built programs and a fake service: scan-all,
// sites file, preview, send, send again. The program writes no files and the
// service gets the scanner's bytes.
func TestScanThenUpload(t *testing.T) {
	needScan(t)
	var mu sync.Mutex
	got := map[string][]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		status := http.StatusCreated
		if len(got[r.URL.Path]) > 0 {
			status = http.StatusOK
		}
		got[r.URL.Path] = append(got[r.URL.Path], string(b))
		w.WriteHeader(status)
		io.WriteString(w, `{"id":"01jfz3k8r2x9q4m7v6c5b1n0tz","received_at":"2026-12-15T09:00:05Z"}`)
	}))
	defer srv.Close()

	sites := func() int { // that got at least one report
		mu.Lock()
		defer mu.Unlock()
		return len(got)
	}

	work := t.TempDir()
	reports := filepath.Join(work, "reports")
	if r := fleetrune(t, "scan-all", "--out="+reports, "--advisories="+sampleDS, "--max-advisory-age=3650d", site("standard"), site("bedrock")); r.code > 1 {
		t.Fatalf("scan-all: exit %d: %s", r.code, r.stderr)
	}
	token := "frc_" + "MADEUP00" + "_" + strings.Repeat("NotARealTokenAtAll00", 2) // the shape only
	tokenFile := filepath.Join(work, "token")
	if err := os.WriteFile(tokenFile, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	up := func(args ...string) result {
		r := runBin(t, uploadBin, runOpts{env: cleanEnv(), dir: work}, args...)
		if strings.Contains(r.stdout+r.stderr, token) {
			t.Errorf("%q prints the token", args)
		}
		return r
	}
	r := up("reports", "--sites-template")
	list := r.stdout
	for _, id := range []string{"01jfz3k8r2x9q4m7v6c5b1n0ta", "01jfz3k8r2x9q4m7v6c5b1n0tb"} {
		list = strings.Replace(list, "\tSITE-ID\t", "\t"+id+"\t", 1)
	}
	writeFile(t, filepath.Join(work, "sites.txt"), list)
	before := snapshot(t, work)

	args := []string{"reports", "--url=" + srv.URL, "--sites=sites.txt", "--token-file=token"}
	if r := up(args...); r.code != 0 || !strings.Contains(r.stdout, "Nothing has been sent") || sites() != 0 {
		t.Fatalf("preview: exit %d, %d sites got a report\n%s%s", r.code, sites(), r.stdout, r.stderr)
	}
	if r := up(append(args, "--send")...); r.code != 0 || !strings.Contains(r.stdout, "2 stored") {
		t.Fatalf("send: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	if r := up(append(args, "--send")...); r.code != 0 || !strings.Contains(r.stdout, "2 already there") {
		t.Fatalf("send again: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	mu.Lock()
	defer mu.Unlock()
	want, _ := os.ReadFile(filepath.Join(reports, "standard.json"))
	found := 0
	for _, bodies := range got {
		if bodies[0] != bodies[1] {
			t.Error("the second run sent other bytes")
		}
		if bodies[0] == string(want) {
			found++
		}
	}
	if found != 1 {
		t.Errorf("standard.json was sent unchanged to %d sites, want 1", found)
	}
	if d := diffSnapshots(before, snapshot(t, work)); len(d) != 0 {
		t.Errorf("the program changed files: %v", d)
	}
}
