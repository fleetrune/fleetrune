//go:build linux

package security_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestNestedBindMount documents a residual risk stated in
// internal/fsread/root_doc.go: a directory bind-mounted below the root is
// entered like any directory (mount points are not detected). Needs root
// and CAP_SYS_ADMIN (docker run --cap-add=SYS_ADMIN); skipped otherwise.
func TestNestedBindMount(t *testing.T) {
	if !isRoot() {
		t.Skip("needs root")
	}
	site := copySite(t, "standard")
	out := outsideCanaries(t)
	target := filepath.Join(site, "wp-content", "plugins", "bound")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount(filepath.Join(out, "plugdir"), target, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("bind mount not permitted here: %v", err)
	}
	defer unix.Unmount(target, unix.MNT_DETACH)
	r := scan(t, site, "--format=json")
	if r.code > 1 {
		t.Fatalf("%s", r)
	}
	// Plugin names are not in the inventory; the canary version is.
	if strings.Contains(string(r.stdout), canaryVersion) {
		t.Logf("RESIDUAL RISK (documented): bind-mounted outside directory was read through the mount: version %s listed", canaryVersion)
	} else {
		t.Logf("bind-mounted directory was not read")
	}
	// A bind mount of a regular file over an entry file.
	entry := filepath.Join(site, "wp-content", "plugins", "akismet", "akismet.php")
	if err := unix.Mount(filepath.Join(out, "canary-file.php"), entry, "", unix.MS_BIND, ""); err == nil {
		defer unix.Unmount(entry, unix.MNT_DETACH)
		r = scan(t, site, "--format=json")
		t.Logf("file bind mount over an entry file: outside file read = %v", strings.Contains(string(r.stdout), canaryVersion))
	}
}
