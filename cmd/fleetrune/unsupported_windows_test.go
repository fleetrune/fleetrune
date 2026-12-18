//go:build windows && !confinedwindows

package main

import (
	"strings"
	"testing"
)

func TestWindowsWithoutReader(t *testing.T) {
	r := runCmd("scan", ".", "--advisories=missing.json")
	if r.code != exitFatal || r.stdout != "" || !strings.Contains(r.stderr, "windowsbuild") {
		t.Fatalf("scan without reader: %d %s", r.code, r.stderr)
	}
}
