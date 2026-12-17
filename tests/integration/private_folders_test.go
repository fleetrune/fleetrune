package integration

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// mkdirLine is a documented command that makes folders below the home folder.
var mkdirLine = regexp.MustCompile(`(?m)^[ \t]*(mkdir -p [^\n#]*)`)

// TestDocumentedFoldersArePrivate runs every documented mkdir command in an
// empty home folder, with the umask that many systems have. mkdir -p -m 700 sets
// the mode only of the folders it is given, not of the parents it makes.
func TestDocumentedFoldersArePrivate(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	files := []string{filepath.Join(repoRoot, "README.md")}
	err := filepath.WalkDir(filepath.Join(repoRoot, "docs"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && strings.HasSuffix(p, ".md") && !strings.Contains(p, "contributing") {
			files = append(files, p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	ran := 0
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		demo := ""
		if m := regexp.MustCompile(`(?m)^demo=.*$`).FindString(string(raw)); m != "" {
			demo = m
		}
		made := "" // folders that an earlier command of the page made
		for _, m := range mkdirLine.FindAllStringSubmatch(string(raw), -1) {
			line := strings.TrimSpace(strings.Split(m[1], "&&")[0])
			if !strings.Contains(line, "$HOME") && !strings.Contains(line, "$demo") {
				continue
			}
			ran++
			home := t.TempDir()
			cmd := exec.Command("bash", "-c", "set -e\numask 002\nday=2026-12-15\n"+demo+"\n"+made+"\n"+line)
			cmd.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH")}
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("%s: %s: %v\n%s", file, line, err, out)
			}
			made += line + "\n"
			err := filepath.WalkDir(home, func(p string, d fs.DirEntry, err error) error {
				if err != nil || p == home {
					return err
				}
				info, err := d.Info()
				if err == nil && info.Mode().Perm() != 0o700 {
					t.Errorf("%s: %s makes %s with mode %o", file, line, strings.TrimPrefix(p, home), info.Mode().Perm())
				}
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	if ran < 12 {
		t.Errorf("only %d commands found", ran)
	}
}

// TestSnapshotFoldersArePrivate: the copying scripts make the folder above DEST,
// also when one of them is used on its own.
func TestSnapshotFoldersArePrivate(t *testing.T) {
	for _, tool := range []string{"rsync", "sftp"} {
		t.Run(tool, func(t *testing.T) {
			if _, err := exec.LookPath(tool); err != nil || tool == "sftp" && !localSftpServer() {
				t.Skip(tool + " not installed")
			}
			base := t.TempDir()
			cmd := exec.Command("bash", "-c", `umask 002; exec bash "$@"`, "-", filepath.Join(repoRoot, "examples", "snapshot-"+tool+".sh"), site("standard")+"/", filepath.Join(base, "a", "b", "shop"))
			cmd.Env = cleanEnv()
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			for _, d := range []string{"a", "a/b"} {
				info, err := os.Stat(filepath.Join(base, d))
				if err != nil {
					t.Fatal(err)
				}
				if info.Mode().Perm()&0o077 != 0 {
					t.Errorf("%s has mode %o", d, info.Mode().Perm())
				}
			}
		})
	}
}
