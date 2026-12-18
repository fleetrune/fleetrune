//go:build !unix

package outdir

import "os"

// heldInside has no handle-based walk on this platform; Open's path-based
// identity check (internal/pathid) is the only one. Check refuses Windows before any I/O.
func heldInside(string, os.FileInfo, []string) bool { return false }

// checkSecure and checkSecureParent: file ownership and modes do not apply
// on this platform.
func checkSecure(string, os.FileInfo) error { return nil }
func checkSecureParent(string) error        { return nil }
