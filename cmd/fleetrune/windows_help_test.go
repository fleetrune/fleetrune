package main

import (
	"strings"
	"testing"
)

func TestWindowsHelp(t *testing.T) {
	for _, topic := range []string{"scan", "scan-all", "security", "snapshots", "exit-codes"} {
		r := runCmd("help", topic)
		if r.code != 0 || !strings.Contains(r.stdout, "Windows") || !strings.Contains(r.stdout, "scan-all") ||
			strings.Contains(r.stdout, "cannot confine reads (Windows)") || strings.Contains(r.stdout, "not supported natively") {
			t.Errorf("help %s does not describe the Windows limits", topic)
		}
	}
}
