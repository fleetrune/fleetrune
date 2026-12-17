package report

import (
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/buildinfo"
	"github.com/fleetrune/fleetrune/internal/model"
)

// TestOldPrograms: results of every build up to and including 0.2.0 have its
// faults, whatever it calls itself. Of one that does not say, nobody knows.
func TestOldPrograms(t *testing.T) {
	was := buildinfo.Version
	defer func() { buildinfo.Version = was }()
	buildinfo.Version = "0.2.0-9-gfeedface"
	for version, old := range map[string]bool{
		"0.1.0": true, "0.1.2": true, "0.1.0-dev": true, "0.1.2-rc.1": true, "0.0.0": true,
		"0.2.0": true, "0.2.0-rc.2": true, "0.2.0-dev": true, "v0.2.0": true, "0.2.0+dirty": true, "0.2.0-dirty": true,
		// git describe in "make build", a GoReleaser snapshot, and go install of a commit.
		"0.2.0-3-gabc1234": true, "v0.2.0-3-gabc1234-dirty": true, "0.2.0-SNAPSHOT-abc1234": true,
		"0.2.1-0.20261217120000-abcdef123456": true, "0.0.0-20261217120000-abcdef123456": true,
		"0.2.0-rc.2.0.20261217120000-abcdef123456": true,
		"dev": true, "repro": true, "abc1234": true, "abc1234-dirty": true, "1234567": true, "unknown": true,
		// The running program, built from a commit, knows what it is.
		"0.2.0-9-gfeedface": false,
		"0.2.1":             false, "v0.2.1": false, "0.2.1-dev": false, "0.2.1-rc.1": false, "0.2.1-3-gabc1234": false, "0.2.2-0.20261218120000-abcdef123456": false,
		"0.3.0": false, "0.10.0": false, "1.0.0": false, "1.0": false, "0.2.10": false, "12.0.0-dev": false,
	} {
		inv := completeWithFindings()
		inv.WordPress.Version, inv.ScannerVersion = model.Str("6.9"), version
		if got := MissedCore(inv) != ""; got != old {
			t.Errorf("%s: old is %v, want %v", version, got, old)
		}
		if text := missedCoreText(inv); (text != "") != old || old && !strings.Contains(text, "FleetRune "+version+". ") {
			t.Errorf("%s: %q", version, text)
		}
	}
	// Where it runs, a name without a commit says nothing.
	buildinfo.Version = "dev"
	if !oldProgram("dev") {
		t.Error("dev is trusted")
	}
}
