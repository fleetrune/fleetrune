package integration

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The command of the guide for shared hosting writes accepted.json only when it
// is a valid file with the entry in it. Anything else there would stop the next
// check, and a second try.
func TestGuideAcceptsTheFindingOfEverySite(t *testing.T) {
	needScan(t)
	guide, err := os.ReadFile(filepath.Join(repoRoot, "docs", "guides", "shared-hosting.md"))
	if err != nil {
		t.Fatal(err)
	}
	var command string
	for _, m := range regexp.MustCompile("(?s)\n```sh\n(.*?)\n```\n").FindAllStringSubmatch(string(guide), -1) {
		if strings.Contains(m[1], "fleetrune-accepted") {
			command = m[1]
		}
	}
	if command == "" {
		t.Fatal("the guide has no command that writes an accepted file")
	}
	tools := t.TempDir() // a PATH without jq
	for _, name := range []string{"date", "ln", "mv", "rm", "cat", "ls"} {
		if err := os.Symlink(needTool(t, name), filepath.Join(tools, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(scanBin, filepath.Join(tools, "fleetrune")); err != nil {
		t.Fatal(err)
	}
	// The guide uses jq's now to set the expiry. Give it the scanner's clock.
	home := t.TempDir()
	writeFile(t, filepath.Join(home, ".jq"), "def now: (env.FLEETRUNE_TEST_NOW | fromdateiso8601);\n")
	withJQ := filepath.Dir(needTool(t, "date")) + ":" + filepath.Dir(scanBin) + ":" + filepath.Dir(needTool(t, "jq")) + ":/usr/bin:/bin"
	data := filepath.Join(repoRoot, "testdata", "advisories", "sample-no-fix.json")
	for _, shell := range []string{"bash", "zsh"} {
		t.Run(shell, func(t *testing.T) {
			shell := needTool(t, shell)
			dir := filepath.Join(t.TempDir(), "my sites")
			today := filepath.Join(dir, "inventories", testNow.Format("2006-01-02"))
			accepted := filepath.Join(dir, "accepted.json")
			run := func(path string) (string, error) {
				cmd := exec.Command(shell, "-c", command)
				cmd.Env = append(cleanEnv(), "PATH="+path, "HOME="+home, "dir="+dir)
				out, err := cmd.CombinedOutput()
				return string(out), err
			}
			refused := func(name, path string) {
				t.Helper()
				out, err := run(path)
				if err == nil || strings.TrimSpace(out) == "" {
					t.Errorf("%s: err %v, printed %q", name, err, out)
				}
				if _, err := os.Lstat(accepted); err == nil {
					t.Fatalf("%s: it left an accepted.json", name)
				}
			}
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			refused("no results", withJQ)
			if err := os.MkdirAll(today, 0o700); err != nil {
				t.Fatal(err)
			}
			refused("no results of today", withJQ)
			writeFile(t, filepath.Join(today, "a.json"), scan(t, site("standard"), "--format=json", "--advisories="+sampleDS, "--max-advisory-age=3650d").stdout)
			refused("results without the finding", withJQ)
			for _, name := range []string{"a", "b"} {
				writeFile(t, filepath.Join(today, name+".json"), scan(t, site("standard"), "--format=json", "--label="+name, "--advisories="+data, "--max-advisory-age=3650d").stdout)
			}
			refused("no jq", tools)
			writeFile(t, filepath.Join(today, "c.json"), "{")
			refused("a broken result", withJQ)
			if err := os.Remove(filepath.Join(today, "c.json")); err != nil {
				t.Fatal(err)
			}
			if out, err := run(withJQ); err != nil || !strings.Contains(out, "(1 entry: 1 current)") {
				t.Fatalf("with everything: %v\n%s", err, out)
			}
			if r := fleetrune(t, "validate", accepted); r.code != 0 {
				t.Errorf("%s", r.out())
			}
			left, err := os.ReadDir(dir)
			if err != nil || len(left) != 2 {
				t.Errorf("left behind: %v, %v", left, err)
			}
			// A file that is there already stays as it is. ln says "File exists" or "Already exists".
			writeFile(t, accepted, "mine")
			out, err := run(withJQ)
			if raw, _ := os.ReadFile(accepted); err == nil || !strings.Contains(out, "exists") || string(raw) != "mine" {
				t.Errorf("with a file of mine: %v\n%s\nnow it has %q", err, out, raw)
			}
		})
	}
}
