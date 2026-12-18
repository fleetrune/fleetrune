package main

import (
	"strings"
	"testing"
)

func TestWindowsHelp(t *testing.T) {
	for _, topic := range []string{"scan", "scan-all", "security", "snapshots", "exit-codes"} {
		r := runCmd("help", topic)
		if topic == "scan" && (!strings.Contains(r.stdout, "source") || !strings.Contains(r.stdout, "local NTFS")) {
			t.Error("help scan does not say how to get the Windows scanner or where it runs")
		}
		if (topic == "scan" || topic == "security") && !strings.Contains(r.stdout, "8.3") {
			t.Errorf("help %s does not explain where 8.3 names work", topic)
		}
		if topic == "security" && !strings.Contains(r.stdout, "list access") {
			t.Error("help security does not explain where Windows needs list access")
		}
		if r.code != 0 || !strings.Contains(r.stdout, "Windows") || !strings.Contains(r.stdout, "scan-all") ||
			strings.Contains(r.stdout, "cannot confine reads (Windows)") || strings.Contains(r.stdout, "not supported natively") {
			t.Errorf("help %s does not describe the Windows limits", topic)
		}
	}
}
