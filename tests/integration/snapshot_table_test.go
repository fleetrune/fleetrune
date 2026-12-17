package integration

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func needTool(t *testing.T, name string) string {
	t.Helper()
	p, err := exec.LookPath(name)
	if err != nil {
		t.Skip(name + " not installed")
	}
	return p
}

// tableSite is a site on which everything has a vulnerability, and tableData
// the dataset that says so.
func tableSite(t *testing.T, dir string) {
	t.Helper()
	emptySite(t, dir)
	for _, p := range []string{"plugins/one/one.php", "plugins/one/z.php", "plugins/single.php", "mu-plugins/loader.php", "mu-plugins/must/must.php"} {
		writeFile(t, filepath.Join(dir, "wp-content", p), pluginHeader("1.0"))
	}
	for _, p := range []string{"themes/zz", "themes/group/inner", "themes/group/other"} {
		writeFile(t, filepath.Join(dir, "wp-content", p, "style.css"), themeHeader("1.0"))
	}
	writeFile(t, filepath.Join(dir, "composer.lock"), `{"packages":[{"name":"acme/a","version":"1.0"}]}`)
	writeFile(t, filepath.Join(dir, "license.txt"), "x")
}

func tableData(t *testing.T) string {
	t.Helper()
	var records []string
	for _, c := range []string{"core wordpress", "plugin one", "plugin single", "plugin loader", "plugin must", "theme plain", "theme zz", "theme inner", "theme other"} {
		typ, slug, _ := strings.Cut(c, " ")
		records = append(records, fmt.Sprintf(`{"id":"id-%s","type":%q,"slug":%q,"title":"Example in %s","cve":null,"cvss":9.1,"severity":"critical","affected":[{"from":"","from_inclusive":false,"to":"","to_inclusive":false}],"fixed_versions":[],"reference":"https://example.test/%s"}`, slug, typ, slug, slug, slug))
	}
	file := filepath.Join(t.TempDir(), "data.json")
	writeFile(t, file, `{"format":"fleetrune-advisories","version":"1.0","source":"example","feed_updated_at":"2026-12-14T06:00:00Z","fetched_at":"2026-12-15T00:00:00Z","attribution":"x","records":[`+strings.Join(records, ",")+`]}`)
	return file
}

// tableScan returns the result of a scan without its time, whether it is
// complete, and which components have findings.
func tableScan(t *testing.T, dir, data string) (all string, complete bool, findings []string) {
	t.Helper()
	r := scan(t, dir, "--format=json", "--label=x", "--include-composer", "--advisories="+data, "--max-advisory-age=3650d")
	if r.code != 0 && r.code != 1 {
		return fmt.Sprintf("exit %d", r.code), false, nil
	}
	inv := decodeOne(t, r.stdout)
	delete(inv, "collected_at")
	fs, _ := inv["findings"].([]any)
	for _, f := range fs {
		f := f.(map[string]any)
		findings = append(findings, fmt.Sprintf("%v %v %v", f["component_type"], f["slug"], f["entry_id"]))
	}
	sort.Strings(findings)
	return mustJSON(inv), inv["status"] == "complete", findings
}

// lossyRsync is an rsync with a fault at one path: the server does not say what
// the entry is, or stops there, in the list and in the copy.
func lossyRsync(t *testing.T, kind, at string) []string {
	t.Helper()
	real := needTool(t, "rsync")
	code := map[string]string{"untyped": "0", "halfway": "23", "dropped": "12"}[kind]
	name := regexp.QuoteMeta(at)
	list := "sed -E 's#^.([^ ]+ .* " + name + ")$#?\\1#'"
	if kind != "untyped" {
		list = "awk '/ " + strings.ReplaceAll(name, "/", `\/`) + "(\\/|$)/ { exit } { print }'"
	}
	if at == "." { // of the site itself, only the first name arrives
		list = "head -n 1"
	}
	bin := t.TempDir()
	writeFile(t, filepath.Join(bin, "rsync"), `#!/bin/bash
case " $* " in
  *" --server "*) exec "$REAL" "$@" ;; # some rsyncs call it for a local source
  *" --list-only "*)
    list="$("$REAL" "$@")" || exit $?
    printf '%s\n' "$list" | `+list+`
    exit `+code+` ;;
esac
"$REAL" "$@" || exit $?
for dest; do :; done
if [ `+code+` != 0 ]; then rm -rf "$dest/`+at+`" 2> /dev/null; fi
exit `+code+`
`)
	if err := os.Chmod(filepath.Join(bin, "rsync"), 0o755); err != nil {
		t.Fatal(err)
	}
	return []string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"), "REAL=" + real}
}

// Every place of a site that the scripts look at, with everything that can be
// there instead of what belongs there. The copy of it never looks better than
// the site: its scan is not complete where that of the site is not, and has the
// same findings. Or there is no copy, and the script says why.
func TestSnapshotEveryLevelEveryKind(t *testing.T) {
	needScan(t)
	needTool(t, "bash")
	data := tableData(t)
	levels := []struct {
		path string
		file bool
	}{
		{".", false},
		{"composer.lock", true},
		{"wp-includes", false},
		{"wp-includes/version.php", true},
		{"wp-content", false},
		{"wp-content/plugins", false},
		{"wp-content/mu-plugins", false},
		{"wp-content/themes", false},
		{"wp-content/plugins/one", false},
		{"wp-content/plugins/one/one.php", true},
		{"wp-content/plugins/single.php", true},
		{"wp-content/mu-plugins/must", false},
		{"wp-content/mu-plugins/must/must.php", true},
		{"wp-content/mu-plugins/loader.php", true},
		{"wp-content/themes/zz", false},
		{"wp-content/themes/zz/style.css", true},
		{"wp-content/themes/group", false},
		{"wp-content/themes/group/inner", false},
		{"wp-content/themes/group/inner/style.css", true},
	}
	// copied: the script must make a copy, and not only refuse. The kinds after
	// "dropped" are for a server that says nothing. rsync has a server of its own,
	// which says what it cannot look at, and a checksum for each file.
	kinds := []struct {
		name   string
		copied bool
	}{
		{"folder", true}, {"file", true}, {"link that works", true}, {"link that leads nowhere", true}, {"link out of the jail", true}, {"loop", true}, {"pipe", true},
		{"unreadable", false}, {"may list, not enter", false}, {"missing", false}, {"untyped", false}, {"halfway", false}, {"dropped", false},
		{"hidden", false}, {"short", false}, {"sizeless", false}, {"dotless", true},
	}
	silent := map[string]bool{"hidden": true, "short": true, "sizeless": true, "dotless": true}
	for _, tool := range []string{"sftp", "rsync"} {
		for _, level := range levels {
			for _, kind := range kinds {
				switch {
				case silent[kind.name] && tool == "rsync",
					kind.name == "may list, not enter" && level.file,
					kind.name == "hidden" && level.path == ".",
					(kind.name == "short" || kind.name == "sizeless") && !level.file,
					kind.name == "dotless" && level.path != ".":
					continue
				}
				t.Run(tool+"/"+level.path+"/"+kind.name, func(t *testing.T) {
					t.Parallel()
					if (kind.name == "unreadable" || kind.name == "may list, not enter") && os.Getuid() == 0 {
						t.Skip("root reads everything")
					}
					needTool(t, tool)
					// macOS has a link in the path of its temporary folder.
					base, err := filepath.EvalSymlinks(t.TempDir())
					if err != nil {
						t.Fatal(err)
					}
					jail, src, dst := filepath.Join(base, "jail"), filepath.Join(base, "jail", "site"), filepath.Join(base, "copy")
					tableSite(t, src)
					at := filepath.Join(src, filepath.FromSlash(level.path))
					fault := ""
					switch kind.name {
					case "untyped", "halfway", "dropped", "hidden", "short", "sizeless", "dotless":
						fault = kind.name
					default:
						replace(t, at, kind.name, level.file, jail, base)
					}
					seen := src
					if kind.name == "hidden" {
						// Known limit: nothing shows that the server leaves out a
						// single name. The copy is then one of the site without it, or
						// there is none.
						seen = filepath.Join(base, "seen")
						tableSite(t, seen)
						replace(t, filepath.Join(seen, filepath.FromSlash(level.path)), "missing", level.file, jail, base)
					}
					live, complete, findings := tableScan(t, seen, data)

					var env []string
					from := src
					if tool == "sftp" {
						jailed := strings.TrimSuffix("/site/"+level.path, "/.")
						if fault != "" {
							fault += " " + jailed
						}
						env, from = jailedSFTP(t, jail, fault), "web1:site"
					} else if fault != "" {
						env = lossyRsync(t, fault, level.path)
					}
					cmd := exec.Command("bash", filepath.Join(repoRoot, "examples", "snapshot-"+tool+".sh"), "--composer", from+"/", dst)
					cmd.Env = append(os.Environ(), env...)
					raw, err := cmd.CombinedOutput()
					out := string(raw)
					if err != nil {
						if _, gone := os.Lstat(dst); gone == nil {
							t.Errorf("the script failed and left a copy:\n%s", out)
						}
						if !strings.Contains(out, "snapshot-"+tool+".sh: ") {
							t.Errorf("no reason given: %q", out)
						}
						core := level.path == "." || strings.HasPrefix(level.path, "wp-includes")
						if kind.name == "may list, not enter" && tool == "sftp" && !strings.Contains(out, "but not enter") {
							t.Errorf("not the likely reason: %s", out)
						}
						if kind.copied && !core || kind.name == "folder" && !level.file {
							t.Errorf("no copy:\n%s", out)
						}
						return
					}
					// The folders that every site has are asked for by name as well.
					if kind.name == "hidden" && (level.path == "wp-content" || level.path == "wp-content/plugins" || level.path == "wp-content/themes") {
						t.Errorf("a copy without %s:\n%s", level.path, out)
					}
					if kind.name == "may list, not enter" || kind.name == "short" || kind.name == "sizeless" {
						t.Errorf("a copy in spite of the fault:\n%s", out)
					}
					copied, whole, found := tableScan(t, dst, data)
					if whole && !complete {
						t.Errorf("the copy is complete and the site is not:\nsite %s\ncopy %s\n%s", live, copied, out)
					}
					if mustJSON(found) != mustJSON(findings) {
						t.Errorf("findings of the site %q, of the copy %q\n%s", findings, found, out)
					}
					if copied != live {
						t.Errorf("the scans differ:\nsite %s\ncopy %s\n%s", live, copied, out)
					}
					// The next night the script must take this copy for its own.
					if raw, err := cmdAgain(cmd).CombinedOutput(); err != nil {
						t.Errorf("the second time: %s", raw)
					}
				})
			}
		}
	}
}

func cmdAgain(c *exec.Cmd) *exec.Cmd {
	again := exec.Command(c.Path, c.Args[1:]...)
	again.Env = c.Env
	return again
}

// replace puts something else at a place of the site.
func replace(t *testing.T, at, kind string, file bool, jail, outside string) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	gone := func() { must(os.RemoveAll(at)) }
	symlink := func(to string) {
		if err := os.Symlink(to, at); err != nil {
			t.Skip("symlinks not supported")
		}
	}
	switch kind {
	case "folder":
		if file {
			gone()
			writeFile(t, filepath.Join(at, "inside.php"), pluginHeader("1.0"))
		}
	case "file":
		if !file {
			gone()
			writeFile(t, at, "x")
		}
	case "link that works":
		must(os.Rename(at, filepath.Join(jail, "real")))
		to, err := filepath.Rel(filepath.Dir(at), filepath.Join(jail, "real"))
		must(err)
		symlink(to)
	case "link out of the jail":
		must(os.Rename(at, filepath.Join(outside, "real")))
		symlink(filepath.Join(outside, "real"))
	case "link that leads nowhere":
		gone()
		symlink("../nowhere")
	case "loop":
		gone()
		symlink(filepath.Base(at))
	case "pipe":
		gone()
		mkfifo(t, at)
	case "missing":
		gone()
	case "unreadable", "may list, not enter":
		mode := os.FileMode(0)
		if kind != "unreadable" {
			mode = 0o444
		}
		must(os.Chmod(at, mode))
		t.Cleanup(func() { _ = os.Chmod(at, 0o755) })
	}
}

// fakeProgram puts a program of this name in front of the PATH. Its REAL is the
// one that was there.
func fakeProgram(t *testing.T, name, body string) []string {
	t.Helper()
	real, bin := needTool(t, name), t.TempDir()
	writeFile(t, filepath.Join(bin, name), "#!/bin/bash\nset -o pipefail\nREAL='"+real+"'\n"+body+"\n")
	if err := os.Chmod(filepath.Join(bin, name), 0o755); err != nil {
		t.Fatal(err)
	}
	return []string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH")}
}

// In a folder that may be read and not entered, rsync cannot tell files from
// folders. It says so while it lists them, and then takes them for files that the
// rules leave out: the copy is empty and goes well. The rsync of macOS fails there.
func TestSnapshotRsyncListingWithErrors(t *testing.T) {
	src, dst := filepath.Join(t.TempDir(), "site"), filepath.Join(t.TempDir(), "copy")
	emptySite(t, src)
	out, ok := snapshotScript(t, "rsync", fakeProgram(t, "rsync", `case " $* " in
  *" --server "*) exec "$REAL" "$@" ;;
  *" --list-only "*) "$REAL" "$@" | grep -v 'wp-content/themes/'; exit 23 ;;
esac
"$REAL" "$@" || exit $?
for dest; do :; done
rm -rf "$dest"/wp-content/themes/*`)...)(src, dst)
	if ok || !strings.Contains(out, "snapshot-rsync.sh: ") || !strings.Contains(out, "but not enter") {
		t.Errorf("ok=%v\n%s", ok, out)
	}
	if _, err := os.Lstat(dst); err == nil {
		t.Error("it made a copy")
	}
}

// The script knows which commands it sent. When sftp does not repeat every one of
// them, a listing belongs to nobody or is missing, also when sftp ends well.
func TestSnapshotSFTPListingMissing(t *testing.T) {
	copySite := snapshotScript(t, "sftp")
	src, dst := filepath.Join(t.TempDir(), "site"), filepath.Join(t.TempDir(), "copy")
	emptySite(t, src)
	for _, name := range []string{"bare", "bare2"} {
		if err := os.Mkdir(filepath.Join(src, "wp-content", "plugins", name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if out, ok := copySite(src, dst); !ok {
		t.Fatalf("%s", out)
	}
	for name, body := range map[string]string{
		"one is left out":       `"$REAL" "$@" | grep -v '^sftp> ls [^ ]* .wp-content/plugins/bare"'`,
		"the last is missing":   `"$REAL" "$@" | grep -v '^sftp> pwd'`,
		"one comes twice":       `"$REAL" "$@" | sed '/^sftp> ls [^ ]* .wp-content.plugins.bare"/p'`,
		"one too many":          `"$REAL" "$@" && echo 'sftp> pwd'`,
		"a line without a name": `"$REAL" "$@" | sed 's|\(wp-content/themes/plain/\)style.css$|\1|'`,
		"a name with a slash":   `"$REAL" "$@" | sed 's|\(wp-content/plugins/bare\)$|\1/x|'`,
	} {
		out, ok := snapshotScript(t, "sftp", fakeProgram(t, "sftp", body)...)(src, dst)
		if ok || !strings.Contains(out, "snapshot-sftp.sh: ") {
			t.Errorf("%s: ok=%v\n%s", name, ok, out)
		}
	}
	// What sftp prints is lost on its way to the disk.
	out, ok := snapshotScript(t, "sftp", fakeProgram(t, "cat", `if [ $# -gt 0 ]; then exec "$REAL" "$@"; fi; "$REAL"; exit 1`)...)(src, dst)
	if ok {
		t.Errorf("a listing that could not be saved: %s", out)
	}
	// sftp says this of a name with a slash, and goes on without it.
	out, ok = snapshotScript(t, "sftp", fakeProgram(t, "sftp", `echo 'Server sent suspect path "../x" during readdir of "/site/wp-content/plugins"' >&2; exec "$REAL" "$@"`)...)(src, dst)
	if ok || !strings.Contains(out, "suspect path") {
		t.Errorf("a name that sftp refused: ok=%v\n%s", ok, out)
	}
}

// An empty listing is not an empty folder: the server leaves out what it may not
// look at. What shows that it could look is "." or another name.
func TestSnapshotSFTPEmptyListing(t *testing.T) {
	needScan(t)
	if os.Getuid() == 0 {
		t.Skip("root enters every folder")
	}
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(base, "site")
	tableSite(t, src)
	empty := filepath.Join(src, "wp-content", "plugins", "empty")
	if err := os.Mkdir(empty, 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(fault string) (string, bool) {
		dst := filepath.Join(t.TempDir(), "copy")
		cmd := exec.Command("bash", filepath.Join(repoRoot, "examples", "snapshot-sftp.sh"), "web1:site", dst)
		cmd.Env = append(os.Environ(), jailedSFTP(t, base, fault)...)
		out, err := cmd.CombinedOutput()
		if _, gone := os.Lstat(dst); err != nil && gone == nil {
			t.Errorf("failed and left a copy: %s", out)
		}
		if err == nil && scanResult(t, dst) != scanResult(t, src) {
			t.Errorf("%s: the scans differ", fault)
		}
		return string(out), err == nil
	}
	// Nobody looks at this one, so it does not matter that it cannot be listed.
	dot := filepath.Join(src, "wp-content", "plugins", ".git")
	if err := os.Mkdir(dot, 0); err != nil {
		t.Fatal(err)
	}
	if out, ok := run(""); !ok {
		t.Errorf("an empty folder: %s", out)
	}
	// These servers do not say "." so nothing shows what the folder is. What is
	// above it is no proof.
	for _, fault := range []string{"dotless /", "upward /"} {
		if out, ok := run(fault); ok || !strings.Contains(out, "wp-content/plugins/empty") {
			t.Errorf("an empty folder, %s: ok=%v %s", fault, ok, out)
		}
	}
	for _, p := range []string{"plugins/one", "themes/zz", "mu-plugins/must"} {
		locked := filepath.Join(src, "wp-content", filepath.FromSlash(p))
		if err := os.Chmod(locked, 0o744&^0o100); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	}
	// All of them in one message, so that they are put right at once.
	out, ok := run("")
	defer func() { // ten, and how many more
		for i := 0; i < 12; i++ {
			dir := filepath.Join(src, "wp-content", "plugins", fmt.Sprintf("more%d", i))
			if err := os.Mkdir(dir, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if out, ok := run(""); ok || !strings.Contains(out, " and 4 more. ") {
			t.Errorf("ok=%v, not the number of the others: %s", ok, out)
		}
	}()
	for _, p := range []string{"wp-content/plugins/one", "wp-content/themes/zz", "but not enter"} {
		if ok || !strings.Contains(out, p) {
			t.Errorf("ok=%v, no %q in %s", ok, p, out)
		}
	}
}

// A name can have a line end in it, and then what looks like a command of sftp or
// another entry. The copy is like the site, or there is none.
func TestSnapshotSFTPNamesLikeOutput(t *testing.T) {
	needScan(t)
	data := tableData(t)
	names := []string{"a\nsftp> pwd", "a\nsftp> x", "a\nsftp> ls -ln", "a\nsftp> ls -lan \".\"", "a\nsftp> ls -lan \"wp-includes\"", "a\nsftp> ls -lan \"wp-content\"", "\nsftp> pwd", "a\n\nsftp> pwd\n",
		"a\rsftp> pwd", "sftp> pwd", "a\nb", "a -> b", "a\" b", "\"", "a\\", "a\n-rw-r--r--    1 0 0 5 Jan  1 10:00 composer.lock", "a\ndrwxr-xr-x    1 0 0 5 Jan  1 10:00 wp-content", "x 5 Jan  1 10:00 wp-content", "a\ndrwxr-xr-x    1 0 0 5 Jan  1 10:00 ."}
	for _, place := range []string{".", "wp-includes", "wp-content", "wp-content/plugins", "wp-content/themes", "wp-content/mu-plugins", "wp-content/plugins/one", "wp-content/themes/zz", "wp-content/themes/group"} {
		for i, name := range names {
			for _, kind := range []string{"file", "php", "folder", "link"} {
				t.Run(fmt.Sprintf("%s/%d/%s", place, i, kind), func(t *testing.T) {
					t.Parallel()
					base, err := filepath.EvalSymlinks(t.TempDir())
					if err != nil {
						t.Fatal(err)
					}
					src, dst := filepath.Join(base, "site"), filepath.Join(base, "copy")
					tableSite(t, src)
					at := filepath.Join(src, filepath.FromSlash(place)) + "/" + name
					switch kind {
					case "file":
						writeFile(t, at, "x")
					case "php":
						writeFile(t, at+".php", "x")
					case "folder":
						writeFile(t, at+"/inside.php", "x")
					case "link":
						if err := os.Symlink("/nowhere", at); err != nil {
							t.Skip("symlinks not supported")
						}
					}
					cmd := exec.Command("bash", filepath.Join(repoRoot, "examples", "snapshot-sftp.sh"), "--composer", "web1:site", dst)
					cmd.Env = append(os.Environ(), jailedSFTP(t, base, "")...)
					out, err := cmd.CombinedOutput()
					if err != nil {
						if !strings.Contains(string(out), "snapshot-sftp.sh: ") {
							t.Errorf("no reason given: %s", out)
						}
						// A name that only looks odd is no reason to stop.
						if !strings.Contains(name, "\n") {
							t.Errorf("no copy: %s", out)
						}
						return
					}
					live, _, _ := tableScan(t, src, data)
					if copied, _, _ := tableScan(t, dst, data); copied != live {
						t.Errorf("the scans differ:\nsite %s\ncopy %s\n%s", live, copied, out)
					}
				})
			}
		}
	}
}

// A file that arrives with another length than the server listed was changed in
// between, or cut off. It gets one new try.
func TestSnapshotSFTPOtherLength(t *testing.T) {
	_ = snapshotScript(t, "sftp")
	for _, tc := range []struct {
		name, change, then string // before the first copy, and before the second
		ok                 bool
	}{
		{"longer", `echo '// more' >> "$FILE"`, ":", true},
		{"shorter", `printf '<?php\n/*\nPlugin Name: X\nVersion: 2\n*/\n' > "$FILE"`, ":", true},
		{"longer every time", `echo '// more' >> "$FILE"`, `echo '// more' >> "$FILE"`, true},
		{"gone", `rm "$FILE"`, ":", false},
		{"a link now", `mv "$FILE" "$FILE.real"; echo x >> "$FILE.real"; ln -s "$FILE.real" "$FILE"`, ":", false},
		{"a link to an empty file", `rm "$FILE"; : > "$FILE.real"; ln -s "$FILE.real" "$FILE"`, ":", false},
		{"longer, then a link to what it was", `cp "$FILE" "$FILE.real"; echo x >> "$FILE"`, `rm "$FILE"; ln -s "$FILE.real" "$FILE"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src, dst := filepath.Join(t.TempDir(), "site"), filepath.Join(t.TempDir(), "copy")
			emptySite(t, src)
			writeFile(t, filepath.Join(src, "wp-content", "plugins", "a", "a.php"), pluginHeader("1.0"))
			writeFile(t, filepath.Join(src, "wp-content", "plugins", "b.php"), pluginHeader("1.0"))
			file := filepath.Join(src, "wp-content", "plugins", "a", "a.php")
			// After the lists were made and before the files are copied.
			fake := fakeProgram(t, "sftp", `for b; do case "$b" in */batch) if grep -q '^get ' "$b"; then if [ ! -e "$ONCE" ]; then : > "$ONCE"; `+tc.change+`; else `+tc.then+`; fi; fi ;; esac; done; exec "$REAL" "$@"`)
			copySite := snapshotScript(t, "sftp", append(fake, "FILE="+file, "ONCE="+filepath.Join(t.TempDir(), "once"))...)
			out, ok := copySite(src, dst)
			if ok != tc.ok {
				t.Fatalf("ok=%v\n%s", ok, out)
			}
			if ok && scanResult(t, dst) != scanResult(t, src) {
				t.Errorf("the scans differ:\n%s\n%s", scanResult(t, src), scanResult(t, dst))
			}
			if _, gone := os.Lstat(dst); !ok && gone == nil {
				t.Error("it made a copy")
			}
		})
	}
}
