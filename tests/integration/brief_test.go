package integration

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestA24BriefWorkflow goes the way of docs/guides/ai-assistant.md: scan sites
// with telling names, make a brief, check an answer, and put the names back.
func TestA24BriefWorkflow(t *testing.T) {
	needScan(t)
	for _, p := range []string{"jq", "python3"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Skip("needs " + p)
		}
	}
	work := t.TempDir()
	if err := os.Chmod(work, 0o700); err != nil { // scan-all wants a private parent
		t.Fatal(err)
	}
	names := []string{"harbour-bakery", "lindqvist-dental", "old-mill"}
	args := []string{"scan-all", "--out=" + filepath.Join(work, "inventories"), "--advisories=" + sampleDS, "--max-advisory-age=3650d"}
	for i, fixture := range []string{"standard", "standard", "bedrock"} {
		dir := filepath.Join(work, "sites", names[i])
		copyTree(t, site(fixture), dir)
		args = append(args, dir)
	}
	if r := fleetrune(t, args...); r.code != 1 {
		t.Fatalf("scan-all: exit %d %s", r.code, r.stderr)
	}
	inv, brief, answer := filepath.Join(work, "inventories"), filepath.Join(work, "brief.json"), filepath.Join(work, "answer.json")
	named := regexp.MustCompile(`(?i)harbour|bakery|lindqvist|dental|mill|` + regexp.QuoteMeta(filepath.Base(work)+"/"))

	r := fleetrune(t, "fleet", "brief", inv)
	if r.code != 0 || named.MatchString(r.out()) {
		t.Fatalf("brief: exit %d\n%s", r.code, r.out())
	}
	writeFile(t, brief, r.stdout)
	said, err := exec.Command("jq", "-f", filepath.Join("..", "..", "examples", "sample-answer.jq"), brief).Output()
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, answer, string(said))
	if r := fleetrune(t, "fleet", "check-answer", brief, answer, "--work-list"); r.code != 0 || named.MatchString(r.out()) || !strings.Contains(r.stdout, "on: site-0") {
		t.Errorf("check-answer: exit %d\n%s", r.code, r.out())
	}
	writeFile(t, answer, strings.Replace(string(said), "Known to be exploited", "Fixed in 9.8.7. Known to be exploited", 1))
	if r := fleetrune(t, "fleet", "check-answer", brief, answer, "--work-list"); r.code != 4 || r.stdout != "" || !strings.Contains(r.stderr, "9.8.7") {
		t.Errorf("a wrong answer: exit %d\n%s", r.code, r.out())
	}
	writeFile(t, answer, string(said))

	// The names: not without a terminal, and with one on either stream.
	for _, args := range [][]string{{"fleet", "brief", inv, "--names-for=" + brief}, {"fleet", "check-answer", brief, answer, "--names-from=" + inv}} {
		if r := fleetrune(t, args...); r.code != 2 || named.MatchString(r.out()) {
			t.Errorf("%v without a terminal: exit %d\n%s", args[:2], r.code, r.out())
		}
		cmd := exec.Command("python3", append([]string{"-c", `import pty, subprocess, sys
main, side = pty.openpty()
r = subprocess.run(sys.argv[1:], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=side)
sys.stdout.buffer.write(r.stdout)
sys.exit(r.returncode)`, scanBin}, args...)...)
		out, err := cmd.Output()
		if err != nil {
			t.Errorf("%v in a terminal: %v", args[:2], err)
		}
		for _, n := range names {
			if !strings.Contains(string(out), n) {
				t.Errorf("%v in a terminal does not name %s:\n%s", args[:2], n, out)
			}
		}
	}
}
