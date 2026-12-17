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
	// copied: the script must make a copy, and not only refuse.
	kinds := []struct {
		name   string
		copied bool
	}{
		{"folder", true}, {"file", true}, {"link that works", true}, {"link that leads nowhere", true}, {"link out of the jail", true}, {"loop", true}, {"pipe", true},
		{"unreadable", false}, {"missing", false}, {"untyped", false}, {"halfway", false}, {"dropped", false},
	}
	for _, tool := range []string{"sftp", "rsync"} {
		for _, level := range levels {
			for _, kind := range kinds {
				t.Run(tool+"/"+level.path+"/"+kind.name, func(t *testing.T) {
					t.Parallel()
					if kind.name == "unreadable" && os.Getuid() == 0 {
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
					case "untyped", "halfway", "dropped":
						fault = kind.name
					default:
						replace(t, at, kind.name, level.file, jail, base)
					}
					live, complete, findings := tableScan(t, src, data)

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
						if kind.copied && !core || kind.name == "folder" && !level.file {
							t.Errorf("no copy:\n%s", out)
						}
						return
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
	case "unreadable":
		must(os.Chmod(at, 0))
		t.Cleanup(func() { _ = os.Chmod(at, 0o755) })
	}
}

// A folder whose listing never appears in what sftp prints was not looked at,
// also when sftp ends well. It must not be missing from the copy without a word.
func TestSnapshotSFTPListingMissing(t *testing.T) {
	copySite := snapshotScript(t, "sftp")
	real, bin := needTool(t, "sftp"), t.TempDir()
	src, dst := filepath.Join(t.TempDir(), "site"), filepath.Join(t.TempDir(), "copy")
	emptySite(t, src)
	if err := os.Mkdir(filepath.Join(src, "wp-content", "plugins", "bare"), 0o755); err != nil {
		t.Fatal(err)
	}
	if out, ok := copySite(src, dst); !ok {
		t.Fatalf("%s", out)
	}
	writeFile(t, filepath.Join(bin, "sftp"), "#!/bin/bash\nset -o pipefail\n'"+real+"' \"$@\" | grep -v '^sftp> ls -ln .wp-content/plugins/bare'\n")
	if err := os.Chmod(filepath.Join(bin, "sftp"), 0o755); err != nil {
		t.Fatal(err)
	}
	out, ok := snapshotScript(t, "sftp", "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))(src, dst)
	if ok || !strings.Contains(out, "not listed: wp-content/plugins/bare") {
		t.Errorf("ok=%v\n%s", ok, out)
	}
}
