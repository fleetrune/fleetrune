package advisory

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestNoNetworkImports enforces the trust boundary (S-01 and S-11 in docs/security/threat-model.md): this
// package is linked into the offline scanner, so neither it nor anything it
// imports may pull in networking, subprocesses or the feed client. os/exec is
// used here only, in a _test file, which `go list -deps` does not include.
func TestNoNetworkImports(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go list")
	}
	//lint:ignore SA1019 go test runs this binary on the build machine, so GOROOT is meaningful here.
	goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if _, err := exec.LookPath(goBin); err != nil {
		if goBin, err = exec.LookPath("go"); err != nil {
			t.Skip("go tool not found")
		}
	}
	for _, pkg := range []string{".", "./jsonguard"} {
		out, err := exec.Command(goBin, "list", "-deps", pkg).Output()
		if err != nil {
			t.Fatalf("go list -deps %s: %v", pkg, err)
		}
		deps := strings.Fields(string(out))
		if len(deps) < 5 {
			t.Fatalf("go list returned too little: %q", out)
		}
		for _, d := range deps {
			if d == "net" || strings.HasPrefix(d, "net/") || d == "os/exec" || d == "plugin" ||
				strings.HasSuffix(d, "/internal/feed") || strings.Contains(d, "/internal/feed/") {
				t.Errorf("%s depends on forbidden package %s", pkg, d)
			}
		}
	}
}
