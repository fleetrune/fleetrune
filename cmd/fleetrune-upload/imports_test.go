//go:build unix

package main

import (
	osexec "os/exec"
	"strings"
	"testing"
)

// TestUploaderSeparation: the uploader has network code, so it must have
// none that reads a website, runs a program or fetches advisories, and the
// fetcher must not contain the uploader (docs/security/threat-model.md). The
// opposite direction, the scanner without network code, is checked by
// TestNoNetworkImports in cmd/fleetrune.
func TestUploaderSeparation(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go list")
	}
	const module = "github.com/fleetrune/fleetrune/"
	deps := func(pkg string) map[string]bool {
		out, err := osexec.Command("go", "list", "-deps", pkg).Output()
		if err != nil {
			t.Fatalf("go list -deps %s: %v", pkg, err)
		}
		m := map[string]bool{}
		for _, d := range strings.Fields(string(out)) {
			m[d] = true
		}
		return m
	}
	up := deps(".")
	if !up["net/http"] || !up[module+"internal/upload"] {
		t.Fatal("net/http or internal/upload is missing; this test looks at the wrong program")
	}
	for _, d := range []string{"internal/fsread", "internal/scanner", "internal/wordpress", "internal/composer", "internal/feed", "internal/outdir"} {
		if up[module+d] {
			t.Errorf("cmd/fleetrune-upload depends on %s", d)
		}
	}
	for _, d := range []string{"os/exec", "plugin", "net/http/cookiejar"} {
		if up[d] {
			t.Errorf("cmd/fleetrune-upload depends on %s", d)
		}
	}
	if deps("../fleetrune-advisories")[module+"internal/upload"] {
		t.Error("cmd/fleetrune-advisories contains the uploader")
	}
}
