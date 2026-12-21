package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The scripts use local dates for directory names and UTC for rematch
// ages. Run both in UTC. Keep date apart from the binaries so the tests
// that simulate midnight can put their own date first.
func setClock(bin string) error {
	if err := os.Setenv("FLEETRUNE_TEST_NOW", testNow.Format(time.RFC3339)); err != nil {
		return err
	}
	dir := filepath.Join(bin, "clock")
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	const script = `#!/bin/sh
at=${FLEETRUNE_TEST_NOW:?}
day=${at%T*}
hour=${at#*T}
case "$*" in
  +%F|"-u +%F") echo "$day" ;;
  "+%F %H:%M") echo "$day ${hour%:*}" ;;
  "-u +%FT%TZ") echo "$at" ;;
  *) echo "unexpected date arguments: $*" >&2; exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "date"), []byte(script), 0o700); err != nil {
		return err
	}
	return os.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// Moving the clock must change the verdict in both programs, with the
// sample and the default age limit unchanged.
func TestAdvisoryClock(t *testing.T) {
	needScan(t)
	for _, tc := range []struct {
		at, status string
	}{
		{testNow.Format(time.RFC3339), "ok"},
		{"2039-01-01T00:00:00Z", "stale"},
	} {
		t.Setenv("FLEETRUNE_TEST_NOW", tc.at)
		r := scan(t, site("bedrock"), "--advisories="+sampleDS, "--format=json")
		inv := decodeOne(t, r.stdout)
		if status, _ := check(inv, "advisories"); r.code != 0 || inv["collected_at"] != tc.at || status != tc.status {
			t.Errorf("at %s: exit %d, collected %v, advisories %s", tc.at, r.code, inv["collected_at"], status)
		}
		r = runBin(t, fetchBin, runOpts{}, "inspect", sampleDS)
		if r.code != 0 || strings.Contains(r.stdout, "STALE") != (tc.status == "stale") {
			t.Errorf("inspect at %s: %s", tc.at, r.out())
		}
	}
}
