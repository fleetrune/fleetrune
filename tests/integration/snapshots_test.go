package integration

import (
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// snapshotScript returns a function that copies a site with
// examples/snapshot-TOOL.sh. It returns the script's output and whether it
// succeeded.
func snapshotScript(t *testing.T, tool string, env ...string) func(src, dst string, flags ...string) (string, bool) {
	t.Helper()
	needScan(t)
	for _, name := range []string{tool, "bash"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skip(name + " not installed")
		}
	}
	return func(src, dst string, flags ...string) (string, bool) {
		t.Helper()
		cmd := exec.Command("bash", append(append([]string{filepath.Join(repoRoot, "examples", "snapshot-"+tool+".sh")}, flags...), src+"/", dst)...)
		cmd.Env = append(os.Environ(), env...)
		out, err := cmd.CombinedOutput()
		if strings.Contains(string(out), "no local sftp-server") {
			t.Skip("no local sftp-server")
		}
		return string(out), err == nil
	}
}

// scanResult is what a scan says about a site, without the time of the scan.
func scanResult(t *testing.T, dir string, flags ...string) string {
	t.Helper()
	r := scan(t, append([]string{dir, "--format=json", "--label=x"}, flags...)...)
	if r.code != 0 && r.code != 1 {
		return fmt.Sprintf("exit %d", r.code)
	}
	inv := decodeOne(t, r.stdout)
	delete(inv, "collected_at")
	return mustJSON(inv)
}

func pluginHeader(version string) string {
	return "<?php\n/*\nPlugin Name: X\nVersion: " + version + "\n*/\n"
}

func themeHeader(version string) string {
	return "/*\nTheme Name: X\nVersion: " + version + "\n*/\n"
}

// emptySite is a standard site without plugins and with one theme.
func emptySite(t *testing.T, dir string) {
	t.Helper()
	writeFile(t, filepath.Join(dir, "wp-includes", "version.php"), "<?php\n$wp_version = '6.8';\n")
	writeFile(t, filepath.Join(dir, "wp-content", "themes", "plain", "style.css"), themeHeader("1.0"))
	if err := os.MkdirAll(filepath.Join(dir, "wp-content", "plugins"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func link(t *testing.T, name string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../elsewhere", name); err != nil {
		t.Skip("symlinks not supported")
	}
}

// Everything in the plugin and theme folders that the scan of the site lists or
// says it skipped, the scan of the copy must list or skip as well.
func TestSnapshotLosesNothing(t *testing.T) {
	plugin := func(name, version string) func(t *testing.T, c string) {
		return func(t *testing.T, c string) { writeFile(t, filepath.Join(c, name), pluginHeader(version)) }
	}
	theme := func(name, version string) func(t *testing.T, c string) {
		return func(t *testing.T, c string) { writeFile(t, filepath.Join(c, name), themeHeader(version)) }
	}
	links := func(names ...string) func(t *testing.T, c string) {
		return func(t *testing.T, c string) {
			for _, n := range names {
				link(t, filepath.Join(c, n))
			}
		}
	}
	pipe := func(name string) func(t *testing.T, c string) {
		return func(t *testing.T, c string) {
			writeFile(t, filepath.Join(c, filepath.Dir(name), "x"), "")
			mkfifo(t, filepath.Join(c, name))
		}
	}
	for _, tc := range []struct {
		name string
		make func(t *testing.T, content string)
		want string // in the result of the site itself
	}{
		{"plugin folder uploads", plugin("plugins/uploads/a.php", "1.1"), `"slug":"uploads"`},
		{"plugin folder x.log", plugin("plugins/x.log/a.php", "1.1"), `"slug":"x.log"`},
		{"plugin folder x.sql", plugin("plugins/x.sql/a.php", "1.1"), `"slug":"x.sql"`},
		{"plugin folder x.zip", plugin("plugins/x.zip/a.php", "1.1"), `"slug":"x.zip"`},
		{"plugin folder auth.json", plugin("plugins/auth.json/a.php", "1.1"), `"slug":"auth.json"`},
		{"plugin folder wp-config.php", plugin("plugins/wp-config.php/a.php", "1.1"), `"slug":"wp-config.php"`},
		{"must-use folder uploads", plugin("mu-plugins/uploads/a.php", "1.1"), `"slug":"uploads"`},
		{"theme folder uploads", theme("themes/uploads/style.css", "1.1"), `"slug":"uploads"`},
		{"grouped theme uploads", theme("themes/group/uploads/style.css", "1.1"), `"slug":"group/uploads"`},
		{"links with the names of leftovers", links("plugins/a.old", "plugins/b.zip", "plugins/c.log", "plugins/d.sql.gz", "plugins/uploads", "themes/e.bak", "mu-plugins/f.txt"), `"count":6`},
		{"links with special characters", links(`plugins/a[1]`, `plugins/b*`, `plugins/c?`, `plugins/d"`, `plugins/e\`, `plugins/f{1}`, "plugins/g ", "plugins/h\tb"), `"count":8`},
		{"names with a line end", links("plugins/i\nj", "plugins/ok/k\nl.php"), `"count":2`},
		{"links with an arrow in the name", links("plugins/a -> b", "plugins/c -> d.php", "plugins/ok/e -> f.php", "themes/g -> h", "mu-plugins/i -> j.php"), `"count":4`},
		{"a link with an arrow and its first half", func(t *testing.T, c string) {
			plugin("plugins/a/a.php", "1.1")(t, c)
			links("plugins/a -> b", "themes/plain -> b")(t, c)
		}, `"slug":"a"`},
		{"a link to a name with an arrow", func(t *testing.T, c string) {
			if err := os.Symlink("x -> y", filepath.Join(c, "plugins", "a")); err != nil {
				t.Skip("symlinks not supported")
			}
		}, `"symlink_skipped"`},
		{"link inside a plugin folder", links("plugins/a/b.php", `plugins/a/c[].php`), `"count":2`},
		{"link in a theme group", links("themes/group/child", "themes/group/style"), `"count":2`},
		{"link in place of a stylesheet", links("themes/a/style.css", "themes/group/b/style.css"), `"count":2`},
		{"folder in place of a stylesheet", plugin("themes/a/b/style.css/c", "1"), `"reason":"unsafe_entry"`},
		{"names that are not accepted", func(t *testing.T, c string) {
			for _, n := range []string{`a[1]`, `b*`, `c?`, `d"`, `e\`, `f{1}`, "g ", " h", "-k", "ä"} {
				plugin("plugins/"+n+"/a.php", "1.1")(t, c)
				plugin("plugins/ok/"+n+".php", "1.1")(t, c)
				plugin("plugins/"+n+".php", "1.1")(t, c)
				plugin("mu-plugins/"+n+".php", "1.1")(t, c)
				theme("themes/"+n+"/style.css", "1.1")(t, c)
				theme("themes/group/"+n+"/style.css", "1.1")(t, c)
			}
		}, `"reason":"unsafe_entry"`},
		{"pipes", func(t *testing.T, c string) {
			for _, n := range []string{"plugins/pipe", "plugins/a/pipe.php", "mu-plugins/pipe.php", "themes/pipe", "themes/a/style.css"} {
				pipe(n)(t, c)
			}
		}, `"count":3`},
		{"link in place of mu-plugins", links("mu-plugins"), `"symlink_skipped"`},
		{"empty mu-plugins", func(t *testing.T, c string) {
			if err := os.Mkdir(filepath.Join(c, "mu-plugins"), 0o755); err != nil {
				t.Fatal(err)
			}
		}, `"status":"complete"`},
		{"file only others may read", func(t *testing.T, c string) {
			plugin("plugins/a.php", "1.1")(t, c)
			if err := os.Chmod(filepath.Join(c, "plugins", "a.php"), 0o444); err != nil {
				t.Fatal(err)
			}
		}, `"slug":"a"`},
	} {
		for _, tool := range []string{"rsync", "sftp"} {
			t.Run(tool+"/"+tc.name, func(t *testing.T) {
				copySite := snapshotScript(t, tool)
				src, dst := filepath.Join(t.TempDir(), "site"), filepath.Join(t.TempDir(), "copy")
				emptySite(t, src)
				tc.make(t, filepath.Join(src, "wp-content"))
				want := scanResult(t, src)
				if !strings.Contains(want, tc.want) {
					t.Fatalf("the site itself has no %s:\n%s", tc.want, want)
				}
				for run := 1; run <= 2; run++ {
					out, ok := copySite(src, dst)
					if tool == "sftp" && strings.Contains(tc.name, "line end") {
						if ok || !strings.Contains(out, "has a line end in it") {
							t.Fatalf("not refused:\n%s", out)
						}
						return
					}
					if !ok {
						t.Fatalf("run %d failed:\n%s", run, out)
					}
					if got := scanResult(t, dst); got != want {
						t.Errorf("run %d: the scan of the copy differs:\nsite %s\ncopy %s", run, want, got)
					}
				}
			})
		}
	}
}

// A plain file can stand where a folder should be. The scan of the copy says the
// same as that of the site, its content is not copied, and the copy can be made
// again. A script may also refuse, with the name of what it cannot list.
func TestSnapshotFileInPlaceOfFolder(t *testing.T) {
	for _, tool := range []string{"rsync", "sftp"} {
		for _, name := range []string{"wp-content", "wp-content/plugins", "wp-content/mu-plugins", "wp-content/themes"} {
			t.Run(tool+"/"+name, func(t *testing.T) {
				copySite := snapshotScript(t, tool)
				src, dst := filepath.Join(t.TempDir(), "site"), filepath.Join(t.TempDir(), "copy")
				emptySite(t, src)
				file := filepath.Join(src, filepath.FromSlash(name))
				if err := os.RemoveAll(file); err != nil {
					t.Fatal(err)
				}
				writeFile(t, file, "PRIVATE")
				want := scanResult(t, src)
				for run := 1; run <= 2; run++ {
					out, ok := copySite(src, dst)
					if !ok {
						if tool == "rsync" || !strings.Contains(out, "cannot list '"+name) {
							t.Fatalf("run %d: %s", run, out)
						}
						continue
					}
					if got := scanResult(t, dst); got != want {
						t.Errorf("run %d:\nsite %s\ncopy %s", run, want, got)
					}
					if raw, err := os.ReadFile(filepath.Join(dst, filepath.FromSlash(name))); err != nil || len(raw) > 0 {
						t.Errorf("run %d: the copy has %q, %v", run, raw, err)
					}
				}
			})
		}
	}
	// Other files in the target are still no reason to delete it.
	copySite := snapshotScript(t, "rsync")
	src := filepath.Join(t.TempDir(), "site")
	emptySite(t, src)
	for name, body := range map[string]string{"plugins": "mine", "notes": "", "wp-content/plugins": "mine"} {
		dst := filepath.Join(t.TempDir(), "copy")
		writeFile(t, filepath.Join(dst, name), body)
		if out, ok := copySite(src, dst); ok || !strings.Contains(out, "DEST holds files that no snapshot has") {
			t.Errorf("%s with %q: %s", name, body, out)
		}
	}
}

// When sftp stops, the message says at what: not being let in is something else
// than a folder that is not there.
func TestSnapshotSFTPSaysWhatStopped(t *testing.T) {
	copySite := snapshotScript(t, "sftp")
	for _, tc := range []struct {
		remove    string
		want, not string
	}{
		{"wp-content/themes", "cannot list 'wp-content/themes'", "cannot connect"},
		{"wp-content/plugins", "cannot list 'wp-content/plugins'", "cannot connect"},
		{"wp-content", "cannot list 'wp-content'", "cannot connect"},
		{"wp-includes", "cannot list 'wp-includes'", "cannot connect"},
	} {
		src := filepath.Join(t.TempDir(), "site")
		emptySite(t, src)
		if err := os.RemoveAll(filepath.Join(src, filepath.FromSlash(tc.remove))); err != nil {
			t.Fatal(err)
		}
		if out, ok := copySite(src, filepath.Join(t.TempDir(), "copy")); ok || !strings.Contains(out, tc.want) || strings.Contains(out, tc.not) {
			t.Errorf("without %s: %s", tc.remove, out)
		}
	}
	if out, ok := copySite(filepath.Join(t.TempDir(), "nowhere"), filepath.Join(t.TempDir(), "copy")); ok || !strings.Contains(out, "snapshot-sftp.sh: cannot open the folder") {
		t.Errorf("a folder that is not there: %s", out)
	}
	bin := t.TempDir()
	for body, want := range map[string]string{
		"echo 'Permission denied (publickey).' >&2\nexit 255\n":                                     "cannot connect",
		"printf 'sftp> cd \"site\"\\n'\necho \"Couldn't canonicalize: No such file\" >&2\nexit 1\n": "cannot open the folder 'site'",
	} {
		writeFile(t, filepath.Join(bin, "sftp"), "#!/bin/sh\n"+body)
		if err := os.Chmod(filepath.Join(bin, "sftp"), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("bash", filepath.Join(repoRoot, "examples", "snapshot-sftp.sh"), "web1:site", filepath.Join(t.TempDir(), "copy"))
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), want) {
			t.Errorf("%v, want %q: %s", err, want, out)
		}
	}
}

// Each file of the list must have arrived, whatever the exit code of the
// copying program. Without that check a plugin would be missing without a word.
func TestSnapshotFileDidNotArrive(t *testing.T) {
	for tool, script := range map[string]string{
		"rsync": "#!/bin/sh\n\"$REAL\" \"$@\" || exit $?\ncase \" $* \" in *\" --list-only \"*) exit 0 ;; esac\nfor dest; do :; done\nrm -f \"$dest/$LOST\"\n",
		"sftp":  "#!/bin/sh\nfor batch; do case \"$batch\" in */batch) sed \"\\|^get \\\"$LOST|d\" \"$batch\" > \"$batch.new\" && cat \"$batch.new\" > \"$batch\" ;; esac; done\nexec \"$REAL\" \"$@\"\n",
	} {
		for _, lost := range []string{"wp-content/plugins/a/a.php", "wp-content/mu-plugins/b.php", "wp-content/themes/plain/style.css"} {
			t.Run(tool+"/"+lost, func(t *testing.T) {
				_ = snapshotScript(t, tool)
				real, err := exec.LookPath(tool)
				if err != nil {
					t.Fatal(err)
				}
				bin := t.TempDir()
				writeFile(t, filepath.Join(bin, tool), script)
				if err := os.Chmod(filepath.Join(bin, tool), 0o755); err != nil {
					t.Fatal(err)
				}
				src, dst := filepath.Join(t.TempDir(), "site"), filepath.Join(t.TempDir(), "copy")
				emptySite(t, src)
				for _, p := range []string{"plugins/a/a.php", "mu-plugins/b.php"} {
					writeFile(t, filepath.Join(src, "wp-content", p), pluginHeader("1.0"))
				}
				if out, ok := snapshotScript(t, tool)(src, dst); !ok {
					t.Fatalf("with every file:\n%s", out)
				}
				before := scanResult(t, dst)
				lossy := snapshotScript(t, tool, "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "REAL="+real, "LOST="+lost)
				if out, ok := lossy(src, dst); ok || !strings.Contains(out, "not copied: "+lost+"; "+dst+" was not changed") {
					t.Errorf("ok=%v\n%s", ok, out)
				}
				if after := scanResult(t, dst); after != before {
					t.Errorf("the earlier copy changed:\n%s\n%s", before, after)
				}
			})
		}
	}
}

// Some servers do not say whether an entry is a file or a folder. Then nobody
// knows what is missing, so there is no copy.
func TestSnapshotSFTPWithoutTypes(t *testing.T) {
	_ = snapshotScript(t, "sftp")
	real, err := exec.LookPath("sftp")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	writeFile(t, filepath.Join(bin, "sftp"), "#!/bin/bash\nset -o pipefail\n\""+real+"\" \"$@\" | sed -E 's|^[-d][-rwx]{9}(.* wp-content/plugins/a)$|?---------\\1|'\n")
	if err := os.Chmod(filepath.Join(bin, "sftp"), 0o755); err != nil {
		t.Fatal(err)
	}
	src, dst := filepath.Join(t.TempDir(), "site"), filepath.Join(t.TempDir(), "copy")
	emptySite(t, src)
	writeFile(t, filepath.Join(src, "wp-content", "plugins", "a", "a.php"), pluginHeader("1.0"))
	out, ok := snapshotScript(t, "sftp", "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))(src, dst)
	if ok || !strings.Contains(out, "does not say whether this is a file or a folder: wp-content/plugins/a") {
		t.Errorf("ok=%v\n%s", ok, out)
	}
	if _, err := os.Lstat(dst); err == nil {
		t.Error("it made a copy")
	}
}

// The scan does not look into the folders of a theme that has a style.css of its
// own, so it does not matter that they are closed. In a folder without one, each
// folder can be a theme.
func TestSnapshotClosedFolderInTheme(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads everything")
	}
	for _, tool := range []string{"rsync", "sftp"} {
		for _, mode := range []os.FileMode{0, 0o111, 0o444} {
			for _, tc := range []struct {
				closed []string
				ok     bool
			}{
				{[]string{"themes/plain/node_modules"}, true},
				{[]string{"themes/plain/node_modules", "themes/br.a-c_k/cache", "themes/linked/x", "themes/my theme/x", "plugins/a/logs", "themes/plain/.git", "uploads"}, true},
				{[]string{"themes/group/other"}, false},
				{[]string{"themes/plain/node_modules", "themes/group/other"}, false},
				{[]string{"themes/plain"}, false},
				{[]string{"themes/plain/node_modules", "plugins/a"}, false},
			} {
				t.Run(fmt.Sprintf("%s/%o/%s", tool, mode, strings.Join(tc.closed, " ")), func(t *testing.T) {
					copySite := snapshotScript(t, tool)
					src, dst := filepath.Join(t.TempDir(), "site"), filepath.Join(t.TempDir(), "copy")
					emptySite(t, src)
					content := filepath.Join(src, "wp-content")
					writeFile(t, filepath.Join(content, "plugins", "a", "a.php"), pluginHeader("1.0"))
					writeFile(t, filepath.Join(content, "themes", "br.a-c_k", "style.css"), themeHeader("1.0"))
					writeFile(t, filepath.Join(content, "themes", "brXa-c_k", "in", "style.css"), themeHeader("1.0"))
					writeFile(t, filepath.Join(content, "themes", "group", "in", "style.css"), themeHeader("1.0"))
					link(t, filepath.Join(content, "themes", "linked", "style.css"))
					writeFile(t, filepath.Join(content, "themes", "my theme", "style.css"), themeHeader("1.0"))
					writeFile(t, filepath.Join(content, "themes", "wrong", "style.css", "inside.css"), themeHeader("1.0"))
					writeFile(t, filepath.Join(content, "themes", "br*", "style.css"), themeHeader("1.0")) // as a pattern, also brXa-c_k
					for _, p := range tc.closed {
						dir := filepath.Join(content, filepath.FromSlash(p))
						writeFile(t, filepath.Join(dir, "style.css"), themeHeader("1.0"))
						if err := os.Chmod(dir, mode); err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
					}
					for run := 1; run <= 2; run++ {
						out, ok := copySite(src, dst)
						if ok != tc.ok {
							t.Fatalf("run %d: ok=%v\n%s", run, ok, out)
						}
						if ok && scanResult(t, dst) != scanResult(t, src) {
							t.Errorf("run %d: the scans differ:\nsite %s\ncopy %s\n%s", run, scanResult(t, src), scanResult(t, dst), out)
						}
					}
				})
			}
		}
	}
}

// What is there but cannot be read makes a script fail. It is not "absent", and
// the message of the server plays no part in that.
func TestSnapshotUnreadable(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads everything")
	}
	real, _ := exec.LookPath("sftp") // without it, only the cases for rsync run
	quiet := t.TempDir()
	writeFile(t, filepath.Join(quiet, "sftp"), "#!/bin/sh\nexec "+real+" \"$@\" 2> /dev/null\n")
	if err := os.Chmod(filepath.Join(quiet, "sftp"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"wp-content", "wp-content/plugins", "wp-content/themes", "wp-content/mu-plugins", "wp-content/plugins/a", "wp-content/mu-plugins/b",
		"wp-content/themes/plain", "wp-content/themes/group/c", "wp-content/plugins/a/a.php", "wp-content/mu-plugins/d.php"} {
		for _, tool := range []string{"rsync", "sftp", "sftp without messages"} {
			t.Run(tool+"/"+name, func(t *testing.T) {
				var env []string
				if strings.HasSuffix(tool, "messages") {
					env = []string{"PATH=" + quiet + string(os.PathListSeparator) + os.Getenv("PATH")}
				}
				copySite := snapshotScript(t, strings.Fields(tool)[0], env...)
				src, dst := filepath.Join(t.TempDir(), "site"), filepath.Join(t.TempDir(), "copy")
				emptySite(t, src)
				for _, p := range []string{"plugins/a/a.php", "mu-plugins/b/b.php", "mu-plugins/d.php"} {
					writeFile(t, filepath.Join(src, "wp-content", p), pluginHeader("1.0"))
				}
				writeFile(t, filepath.Join(src, "wp-content", "themes", "group", "c", "style.css"), themeHeader("1.0"))
				if out, ok := copySite(src, dst); !ok {
					t.Fatalf("with everything readable:\n%s", out)
				}
				locked := filepath.Join(src, filepath.FromSlash(name))
				if err := os.Chmod(locked, 0); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
				if out, ok := copySite(src, dst); ok {
					t.Errorf("no failure:\n%s\n%s", out, scanResult(t, dst))
				}
			})
		}
	}
}

// A copy without WordPress, for example because of a missing slash, is an error.
func TestSnapshotRsyncEmpty(t *testing.T) {
	_ = snapshotScript(t, "rsync")
	base := t.TempDir()
	src := filepath.Join(base, "site")
	emptySite(t, src)
	for _, tc := range []struct{ name, src, want string }{
		{"no slash", src, "needs a slash at the end"},
		{"another folder", filepath.Join(src, "wp-content") + "/", "no wp-includes/version.php"},
	} {
		dst := filepath.Join(base, "copy")
		out, err := exec.Command("bash", filepath.Join(repoRoot, "examples", "snapshot-rsync.sh"), tc.src, dst).CombinedOutput()
		if err == nil || !strings.Contains(string(out), tc.want) {
			t.Errorf("%s: err=%v, want %q in:\n%s", tc.name, err, tc.want, out)
		}
		if _, err := os.Stat(dst); err == nil {
			t.Errorf("%s: it made an empty copy", tc.name)
		}
	}
}

// An update that leaves size and time of a file as they were must reach a copy
// that is there already.
func TestSnapshotSameSizeAndTime(t *testing.T) {
	for _, tool := range []string{"rsync", "sftp"} {
		t.Run(tool, func(t *testing.T) {
			copySite := snapshotScript(t, tool)
			src, dst := filepath.Join(t.TempDir(), "site"), filepath.Join(t.TempDir(), "copy")
			emptySite(t, src)
			file := filepath.Join(src, "wp-content", "plugins", "a", "a.php")
			at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
			for _, v := range []string{"1.2", "1.1"} {
				writeFile(t, file, pluginHeader(v))
				if err := os.Chtimes(file, at, at); err != nil {
					t.Fatal(err)
				}
				if out, ok := copySite(src, dst); !ok {
					t.Fatalf("%s", out)
				}
				if got := scanResult(t, dst); !strings.Contains(got, `"version":"`+v+`"`) {
					t.Errorf("the copy has not version %s:\n%s", v, got)
				}
			}
		})
	}
}

// wp-config.php holds passwords, so it is not copied from a forgotten site in a
// plugin folder either. The scripts say that it was there.
func TestSnapshotNamesConfigFiles(t *testing.T) {
	for _, tool := range []string{"rsync", "sftp"} {
		t.Run(tool, func(t *testing.T) {
			copySite := snapshotScript(t, tool)
			src, dst := filepath.Join(t.TempDir(), "site"), filepath.Join(t.TempDir(), "copy")
			emptySite(t, src)
			names := []string{"wp-content/plugins/old/wp-config.php", "wp-content/mu-plugins/wp-config.php", "wp-content/plugins/older/WP-Config.php", "wp-content/plugins/Wp-config.php"}
			for _, n := range names {
				writeFile(t, filepath.Join(src, n), "<?php // SECRET\n")
			}
			out, ok := copySite(src, dst)
			if !ok || !strings.Contains(out, "note: not copied") {
				t.Errorf("%s", out)
			}
			for _, n := range names {
				if _, err := os.Lstat(filepath.Join(dst, n)); err == nil || !strings.Contains(out, "    "+n+"\n") {
					t.Errorf("%s: copied, or not named:\n%s", n, out)
				}
			}
		})
	}
}

// The copy's composer.lock reads as the site's, whatever is in its place. A
// copy without it says so: a scan of the copy could only say that there is none.
func TestSnapshotComposerLock(t *testing.T) {
	for _, tool := range []string{"rsync", "sftp"} {
		for name, lock := range map[string]func(t *testing.T, p string){
			"none":   func(*testing.T, string) {},
			"good":   func(t *testing.T, p string) { writeFile(t, p, `{"packages":[{"name":"acme/a","version":"1.0"}]}`) },
			"broken": func(t *testing.T, p string) { writeFile(t, p, `{`) },
			"link":   link,
			"folder": func(t *testing.T, p string) { writeFile(t, filepath.Join(p, "x"), "") },
			"pipe":   mkfifo,
		} {
			t.Run(tool+"/"+name, func(t *testing.T) {
				copySite := snapshotScript(t, tool)
				src, dst := filepath.Join(t.TempDir(), "site"), filepath.Join(t.TempDir(), "copy")
				emptySite(t, src)
				lock(t, filepath.Join(src, "composer.lock"))
				out, ok := copySite(src, dst)
				if noted := strings.Contains(out, "composer.lock, which is not in this copy"); !ok || noted != (name != "none") {
					t.Errorf("without --composer: %s", out)
				}
				if out, ok := copySite(src, dst, "--composer"); !ok || strings.Contains(out, "not in this copy") {
					t.Fatalf("with --composer: %s", out)
				}
				if live, copied := scanResult(t, src, "--include-composer"), scanResult(t, dst, "--include-composer"); live != copied {
					t.Errorf("site %s\ncopy %s", live, copied)
				}
			})
		}
	}
}

// Two names that differ only in case are two plugins on the server and one
// folder on some disks.
func TestSnapshotNamesThatDifferInCase(t *testing.T) {
	for _, tool := range []string{"rsync", "sftp"} {
		t.Run(tool, func(t *testing.T) {
			copySite := snapshotScript(t, tool)
			base := os.Getenv("FLEETRUNE_CASE_SENSITIVE_DIR") // a disk image, on macOS
			if base == "" {
				base = t.TempDir()
			}
			src, err := os.MkdirTemp(base, "site")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = os.RemoveAll(src) }()
			emptySite(t, src)
			content := filepath.Join(src, "wp-content")
			writeFile(t, filepath.Join(content, "plugins", "forms", "forms.php"), pluginHeader("1.0"))
			if _, err := os.Stat(filepath.Join(content, "plugins", "Forms")); err == nil {
				t.Skip("this disk does not tell Forms from forms")
			}
			writeFile(t, filepath.Join(content, "plugins", "Forms", "forms.php"), pluginHeader("2.0"))
			dst := filepath.Join(t.TempDir(), "copy")
			out, ok := copySite(src, dst)
			if ok && scanResult(t, dst) != scanResult(t, src) || !ok && !strings.Contains(out, "takes two names") {
				t.Errorf("ok=%v\n%s", ok, out)
			}
		})
	}
}

// WordPress and the scan open some files and folders by name. Under a name with
// other capitals they are there on some servers and not on others, so the scripts
// do not copy them, and say so.
func TestSnapshotNamesInCapitals(t *testing.T) {
	const theme, plugin = "/*\nTheme Name: X\nVersion: 1.1\n*/\n", "<?php\n/*\nPlugin Name: X\nVersion: 1.1\n*/\n"
	const note = "are not in this copy, because their names have other capital letters"
	for _, tc := range []struct {
		name   string
		files  map[string]string
		remove string // from the ordinary site
		noted  string // "" for no note
		stops  string // the tools that can refuse to make a copy
	}{
		{"stylesheet", map[string]string{"wp-content/themes/a/Style.css": theme}, "", "wp-content/themes/a/Style.css (not style.css)", ""},
		{"stylesheet, all capitals", map[string]string{"wp-content/themes/a/STYLE.CSS": theme}, "", "wp-content/themes/a/STYLE.CSS (not style.css)", ""},
		{"stylesheet in a group", map[string]string{"wp-content/themes/group/a/Style.css": theme, "wp-content/themes/group/b/style.css": theme}, "", "wp-content/themes/group/a/Style.css (not style.css)", ""},
		{"must-use folder", map[string]string{"wp-content/MU-Plugins/a.php": plugin}, "", "wp-content/MU-Plugins (not mu-plugins)", ""},
		{"plugins folder", map[string]string{"wp-content/Plugins/a.php": plugin}, "wp-content/plugins", "wp-content/Plugins (not plugins)", "sftp"},
		{"themes folder", map[string]string{"wp-content/Themes/a/style.css": theme}, "wp-content/themes", "wp-content/Themes (not themes)", "sftp"},
		{"content folder", map[string]string{"WP-Content/themes/a/style.css": theme}, "wp-content", "WP-Content (not wp-content)", "sftp"},
		{"version", map[string]string{"wp-includes/Version.php": "<?php\n$wp_version = '6.8';\n"}, "wp-includes/version.php", "wp-includes/Version.php (not version.php)", "rsync sftp"},
		{"core folder", map[string]string{"WP-Includes/version.php": "<?php\n$wp_version = '6.8';\n"}, "wp-includes", "WP-Includes (not wp-includes)", "rsync sftp"},
		{"lock file", map[string]string{"Composer.lock": `{"packages":[]}`}, "", "Composer.lock (not composer.lock)", ""},
		// Nobody reads these, on any server.
		{"plugin files", map[string]string{"wp-content/plugins/a/A.PHP": plugin, "wp-content/plugins/B.Php": plugin, "wp-content/mu-plugins/C.PHP": plugin}, "", "", ""},
		{"stylesheets inside a theme", map[string]string{"wp-content/themes/plain/assets/Style.css": theme, "wp-content/themes/group/a/style.css": theme, "wp-content/themes/group/a/x/Style.css": theme}, "", "", ""},
		{"stylesheets elsewhere", map[string]string{"wp-content/themes/CVS/Style.css": theme, "wp-content/themes/Style.css": theme, "wp-content/plugins/a/Style.css": theme, "wp-content/uploads/Style.css": theme, "Style.css": theme}, "", "", ""},
		{"folders with such a name", map[string]string{"wp-content/themes/Style.css/x/y": "x", "wp-content/themes/a/Style.css/y": "x", "wp-content/plugins/Plugins/Themes.php": plugin}, "", "", ""},
		// Only where a disk tells the two apart. WordPress reads the right one there.
		{"both", map[string]string{"wp-content/themes/plain/Style.css": theme, "wp-content/Themes/a/style.css": theme, "Composer.lock": "{}", "composer.lock": `{"packages":[]}`}, "", "", ""},
	} {
		for _, tool := range []string{"rsync", "sftp"} {
			t.Run(tool+"/"+tc.name, func(t *testing.T) {
				copySite := snapshotScript(t, tool)
				base := os.Getenv("FLEETRUNE_CASE_SENSITIVE_DIR") // a disk image, on macOS
				if base == "" {
					base = t.TempDir()
				}
				src, err := os.MkdirTemp(base, "site")
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = os.RemoveAll(src) }()
				emptySite(t, src)
				_, err = os.Stat(filepath.Join(src, "WP-CONTENT"))
				caseSensitive := err != nil
				if tc.name == "both" && !caseSensitive {
					t.Skip("this disk does not tell Style.css from style.css")
				}
				if tc.remove != "" {
					if err := os.RemoveAll(filepath.Join(src, tc.remove)); err != nil {
						t.Fatal(err)
					}
				}
				for name, body := range tc.files {
					writeFile(t, filepath.Join(src, name), body)
				}
				dst := filepath.Join(t.TempDir(), "copy")
				if tc.name == "folders with such a name" { // the disk of the copy must be like that of the site
					dst = filepath.Join(src, "copy")
				}
				out, ok := copySite(src, dst, "--composer")
				if tool == "rsync" && tc.name == "content folder" {
					if ok || !strings.Contains(out, "--content-dir") {
						t.Errorf("missing content folder: %s", out)
					}
				} else if !ok && !strings.Contains(tc.stops, tool) {
					t.Fatalf("no copy:\n%s", out)
				}
				if tc.noted == "" && strings.Contains(out, note) || tc.noted != "" && (!strings.Contains(out, note) || strings.Count(out, "    "+tc.noted+"\n") != 1) {
					t.Errorf("want the note %q once in:\n%s", tc.noted, out)
				}
				if !ok {
					return
				}
				// Where the disk of the site has no style.css, the scan of the site
				// finds none either. Elsewhere it finds what the note is about.
				live, copied := scanResult(t, src, "--include-composer"), scanResult(t, dst, "--include-composer")
				if same := live == copied; same != (caseSensitive || tc.noted == "") {
					t.Errorf("same result: %v\nsite %s\ncopy %s\n%s", same, live, copied, out)
				}
			})
		}
	}
}

// The disk of a server can take a longer name than the disk of the copy. The
// script says which one it is, and the earlier copy stays.
func TestSnapshotSFTPLongName(t *testing.T) {
	_ = snapshotScript(t, "sftp")
	long := "start-" + strings.Repeat("n", 300) + "-end"
	for _, tc := range []struct{ path, want string }{
		{"wp-content/plugins/" + long, "in 'wp-content/plugins'"},
		{"wp-content/plugins/" + long + ".php", "in 'wp-content/plugins'"},
		{"wp-content/plugins/one/" + long + ".php", "in 'wp-content/plugins/one'"},
		{"wp-content/mu-plugins/" + long + ".php", "in 'wp-content/mu-plugins'"},
		{"wp-content/themes/" + long, "in 'wp-content/themes'"},
		{"wp-content/themes/group/" + long, "in 'wp-content/themes/group'"},
		// Places where the scan does not look, and a name that it does not accept.
		{long, ""},
		{"wp-content/" + long, ""},
		{"wp-content/themes/zz/" + long, ""},
		{"wp-content/plugins/one/" + long, ""},
		{"wp-content/plugins/\x1b[31m" + long, ""},
		{"wp-content/plugins/\x1b[31m" + long + ".php", ""},
	} {
		base, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(base, "copy")
		tableSite(t, filepath.Join(base, "site"))
		run := func(fault string) (string, bool) {
			cmd := exec.Command("bash", filepath.Join(repoRoot, "examples", "snapshot-sftp.sh"), "--composer", "web1:site", dst)
			cmd.Env = append(os.Environ(), jailedSFTP(t, base, fault)...)
			out, err := cmd.CombinedOutput()
			return string(out), err == nil
		}
		if out, ok := run(""); !ok {
			t.Fatalf("without the name:\n%s", out)
		}
		writeFile(t, filepath.Join(dst, "wp-content", "plugins", "earlier.php"), pluginHeader("1.0"))
		before := snapshot(t, dst)
		out, ok := run("extra /site/" + tc.path)
		if strings.ContainsAny(out, "\x1b") || strings.Contains(out, "File name too long") || strings.Contains(out, long) {
			t.Errorf("%.40q: the output has more than the script's own words:\n%q", tc.path, out)
		}
		if tc.want == "" {
			if !ok {
				t.Errorf("%.40q: no copy:\n%s", tc.path, out)
			}
			continue
		}
		for _, want := range []string{"snapshot-sftp.sh: the name 'start-nnn", tc.want, "characters long", "Rename or delete it", dst + " was not changed"} {
			if ok || !strings.Contains(out, want) {
				t.Errorf("%.40q: ok=%v, want %q in:\n%s", tc.path, ok, want, out)
			}
		}
		if diff := diffSnapshots(before, snapshot(t, dst)); len(diff) > 0 {
			t.Errorf("%.40q: the earlier copy changed: %v", tc.path, diff)
		}
		if left, _ := filepath.Glob(dst + ".*"); len(left) > 0 {
			t.Errorf("%.40q: left behind: %v", tc.path, left)
		}
	}
}

// Many odd sites: the scan of the copy says what the scan of the site says, or
// the script fails. Set FLEETRUNE_SNAPSHOT_ROUNDS for a longer search.
func TestSnapshotRandomSites(t *testing.T) {
	rounds := 12
	if s := os.Getenv("FLEETRUNE_SNAPSHOT_ROUNDS"); s != "" {
		if _, err := fmt.Sscan(s, &rounds); err != nil {
			t.Fatal(err)
		}
	}
	for _, tool := range []string{"rsync", "sftp"} {
		t.Run(tool, func(t *testing.T) {
			copySite := snapshotScript(t, tool)
			same, failed := 0, 0
			dst := filepath.Join(t.TempDir(), "copy") // kept, as in daily use
			for seed := 0; seed < rounds; seed++ {
				src := filepath.Join(t.TempDir(), "site")
				made := oddSite(t, src, rand.New(rand.NewSource(int64(seed))))
				want := scanResult(t, src)
				out, ok := copySite(src, dst)
				unlock(src)
				if !ok {
					// A name with a line end is refused by the script for SFTP.
					if !strings.Contains(made, "locked") && (tool == "rsync" || !strings.Contains(made, `\n`) || !strings.Contains(out, "line end")) {
						t.Errorf("seed %d: failed for no reason:\n%s%s", seed, made, out)
					}
					failed++
					continue
				}
				if got := scanResult(t, dst); got != want {
					t.Errorf("seed %d: the copy differs:\n%ssite %s\ncopy %s\n%s", seed, made, want, got, out)
				}
				same++
			}
			t.Logf("%d copies with the same result, %d failed", same, failed)
			if same == 0 {
				t.Error("no copy succeeded")
			}
		})
	}
}

func unlock(dir string) {
	_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if info != nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().Perm()&0o700 == 0 {
			_ = os.Chmod(p, 0o755)
		}
		return nil
	})
}

// oddSite makes a site with unusual entries and returns what it made.
func oddSite(t *testing.T, dir string, r *rand.Rand) string {
	t.Helper()
	emptySite(t, dir)
	content := filepath.Join(dir, "wp-content")
	var log strings.Builder
	names := []string{"forms", "uploads", "Cache", "x.log", "y.sql", "z.sql.gz", "old.zip", "backup.tar.gz", "readme.txt", "wp-config", "auth.json", "CVS", ".git", ".env", ".hidden",
		"a b", " lead", "trail ", "-dash", "br[1]", "st*r", "q?", `qu"ote`, "it's", `back\slash`, "cu{r,l}y", "tab\tbed", "new\nline", "ünï", "a -> b", "#x", "~x", "$HOME", "`id`", "!x", "a;b", "100%", "style.css", "index", "plugins", "mu-plugins", "node.js", "x.PHP", strings.Repeat("n", 150), "wp-content", "l rwx"}
	pick := func() string { return names[r.Intn(len(names))] }
	var put func(p string, depth int)
	put = func(p string, depth int) {
		kind := r.Intn(12)
		if kind >= 9 && depth > 0 {
			kind = 4 // more folders than links
		}
		if kind <= 3 && r.Intn(2) == 0 || (kind == 4 || kind > 8) && r.Intn(3) == 0 {
			p += ".php"
		}
		if _, err := os.Lstat(p); err == nil || kind <= 3 && filepath.Base(p) == "wp-config.php" {
			return // such files are left out on purpose
		}
		rel, _ := filepath.Rel(dir, p)
		switch {
		case kind <= 3:
			body := []string{pluginHeader(fmt.Sprintf("%d.%d", r.Intn(9), r.Intn(9))), "<?php\n", "", themeHeader("3.3"), "<?php\n/*\nPlugin Name: No version\n*/"}[r.Intn(5)]
			writeFile(t, p, body)
			fmt.Fprintf(&log, "  file   %q\n", rel)
		case kind <= 8 && depth > 0:
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&log, "  folder %q\n", rel)
			for n := r.Intn(4); n > 0; n-- {
				put(filepath.Join(p, pick()), depth-1)
			}
			if r.Intn(3) == 0 {
				put(filepath.Join(p, "style.css"), 0)
			}
			if r.Intn(60) == 0 {
				if err := os.Chmod(p, 0); err != nil {
					t.Fatal(err)
				}
				fmt.Fprintf(&log, "  locked %q\n", rel)
			}
		case kind == 11 || kind == 5:
			if exec.Command("mkfifo", p).Run() == nil {
				fmt.Fprintf(&log, "  pipe   %q\n", rel)
			}
		default:
			if err := os.Symlink([]string{"../elsewhere", ".", "/"}[r.Intn(3)], p); err == nil {
				fmt.Fprintf(&log, "  link   %q\n", rel)
			}
		}
	}
	if r.Intn(12) == 0 {
		link(t, filepath.Join(content, "mu-plugins"))
		log.WriteString("  link   \"mu-plugins\"\n")
	}
	for n := 2 + r.Intn(10); n > 0; n-- {
		folder := []string{"plugins", "themes", "mu-plugins"}[r.Intn(3)]
		if fi, err := os.Lstat(filepath.Join(content, folder)); err == nil && !fi.IsDir() {
			continue
		}
		if err := os.MkdirAll(filepath.Join(content, folder), 0o755); err != nil {
			t.Fatal(err)
		}
		put(filepath.Join(content, folder, pick()), 2)
	}
	return log.String()
}

// Two labels that a disk can take for one name would give two sites one copy,
// and one of them the result of the other.
func TestCheckSitesLabels(t *testing.T) {
	_ = snapshotScript(t, "rsync")
	base := t.TempDir()
	copyTree(t, site("standard"), filepath.Join(base, "one"))
	copyTree(t, site("standard"), filepath.Join(base, "two"))
	dir := filepath.Join(base, "fleet")
	data, err := os.ReadFile(sampleDS)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "data", "wordfence.json"), string(data))
	for _, tc := range []struct {
		first, second string
		locale        string
		want          string // "" for a list that is fine
	}{
		{"Acme", "acme", "C", "the label is there twice"},
		{"acme.example", "ACME.example", "en_US.UTF-8", "the label is there twice"},
		{"acme", "acme", "C", "the label is there twice"},
		{"café", "café", "en_US.UTF-8", "use only the letters a to z"},
		{"cafe", "café", "C.UTF-8", "use only the letters a to z"},
		{"acme", "acme2", "en_US.UTF-8", ""},
	} {
		writeFile(t, filepath.Join(dir, "hosting.txt"), tc.first+" rsync "+filepath.Join(base, "one")+"\n"+tc.second+" rsync "+filepath.Join(base, "two")+"\n")
		cmd := exec.Command("bash", filepath.Join(repoRoot, "examples", "check-sites.sh"), dir)
		cmd.Env = append(os.Environ(), "LC_ALL="+tc.locale, "PATH="+filepath.Dir(scanBin)+string(os.PathListSeparator)+os.Getenv("PATH"))
		out, _ := cmd.CombinedOutput()
		code := cmd.ProcessState.ExitCode()
		if tc.want == "" && code != 1 || tc.want != "" && (code != 2 || !strings.Contains(string(out), tc.want)) {
			t.Errorf("%s and %s: exit %d, want %q in:\n%s", tc.first, tc.second, code, tc.want, out)
		}
		copies, _ := os.ReadDir(filepath.Join(dir, "snapshots"))
		if tc.want != "" && len(copies) > 0 {
			t.Errorf("%s and %s: something was copied", tc.first, tc.second)
		}
	}
}

// The plain rsync command of "fleetrune help snapshots" leaves out no plugin or
// theme either, and copies no secrets or uploads.
func TestSnapshotHelpCommand(t *testing.T) {
	_ = snapshotScript(t, "rsync")
	help := fleetrune(t, "help", "snapshots").stdout
	from := strings.Index(help, "mkdir -p")
	to := strings.Index(help, "fleetrune scan")
	if from < 0 || to < from {
		t.Fatalf("no rsync command in:\n%s", help)
	}
	home, src := t.TempDir(), filepath.Join(t.TempDir(), "site")
	emptySite(t, src)
	content := filepath.Join(src, "wp-content")
	for _, n := range []string{"plugins/uploads", "plugins/x.log", "plugins/vendor", "plugins/one", "mu-plugins/uploads", "mu-plugins/vendor"} {
		writeFile(t, filepath.Join(content, n, "a.php"), pluginHeader("1.0"))
	}
	for _, n := range []string{"themes/uploads", "themes/group/vendor", "themes/group/x.log"} {
		writeFile(t, filepath.Join(content, n, "style.css"), themeHeader("1.0"))
	}
	link(t, filepath.Join(content, "plugins", "linked"))
	private := []string{"wp-config.php", ".env", "auth.json", "wp-content/debug.log", "wp-content/uploads/plugins/x/a.txt", "wp-content/plugins/one/uploads/a.txt", "wp-content/plugins/one/vendor/a.php", "wp-content/plugins/one/error.log"}
	for _, n := range private {
		writeFile(t, filepath.Join(src, n), "secret")
	}
	cmd := exec.Command("bash", "-c", strings.Replace(help[from:to], "user@server:/var/www/example.com/", "'"+src+"/'", 1))
	cmd.Env = append(os.Environ(), "HOME="+home)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	copies, _ := filepath.Glob(filepath.Join(home, "fleetrune", "snapshots", "*"))
	if len(copies) != 1 {
		t.Fatalf("copies: %v", copies)
	}
	if want, got := scanResult(t, src), scanResult(t, copies[0]); got != want {
		t.Errorf("the scan of the copy differs:\nsite %s\ncopy %s", want, got)
	}
	for _, n := range private {
		if _, err := os.Lstat(filepath.Join(copies[0], n)); err == nil {
			t.Errorf("copied: %s", n)
		}
	}
}

func TestSnapshotMovedContent(t *testing.T) {
	copySite := snapshotScript(t, "rsync")
	for _, core := range []string{".", "wp", "web/wp"} {
		t.Run(core, func(t *testing.T) {
			src, dst := t.TempDir(), filepath.Join(t.TempDir(), "copy")
			emptySite(t, dst)
			before := snapshot(t, dst)
			writeFile(t, filepath.Join(src, core, "wp-includes/version.php"), "<?php\n$wp_version = '6.8';\n")
			writeFile(t, filepath.Join(src, core, "wp-config.php"), "<?php define('WP_CONTENT_DIR', 'app'); // "+canary)
			writeFile(t, filepath.Join(src, "app/plugins/one.php"), pluginHeader("1.0"))
			// A directory for the other layout cannot stand in for this one.
			other := "web/app"
			if core == "web/wp" {
				other = "wp-content"
			}
			writeFile(t, filepath.Join(src, other, "plugins/other.php"), pluginHeader("1.0"))
			var flags []string
			if core == "wp" {
				flags = []string{"--core-dir=wp"}
			}
			if out, ok := copySite(src, dst, flags...); ok || !strings.Contains(out, "--content-dir") || strings.Contains(out, canary) {
				t.Errorf("without --content-dir: ok=%v\n%s", ok, out)
			}
			if diff := diffSnapshots(before, snapshot(t, dst)); len(diff) > 0 {
				t.Errorf("the earlier copy changed: %v", diff)
			}
			flags = append(flags, "--content-dir=app")
			if out, ok := copySite(src, dst, flags...); !ok || scanResult(t, dst, flags...) != scanResult(t, src, flags...) {
				t.Errorf("with --content-dir: ok=%v\n%s", ok, out)
			}
		})
	}
}

func TestSnapshotExplicitStandardCore(t *testing.T) {
	copySite := snapshotScript(t, "rsync")
	dst := filepath.Join(t.TempDir(), "copy")
	if out, ok := copySite(site("standard"), dst, "--core-dir=."); !ok || scanResult(t, dst) != scanResult(t, site("standard")) {
		t.Errorf("standard content under an explicit core: %s", out)
	}
}
