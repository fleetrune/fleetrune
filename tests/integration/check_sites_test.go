package integration

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// exampleScript returns a function that runs a script of examples/ with the
// built program first on PATH.
func exampleScript(t *testing.T, name string) func(env []string, args ...string) (string, int) {
	t.Helper()
	needScan(t)
	for _, tool := range []string{"bash", "rsync"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not installed")
		}
	}
	bin := t.TempDir()
	for name, program := range map[string]string{"fleetrune": scanBin, "fleetrune-upload": uploadBin} {
		if err := os.Symlink(program, filepath.Join(bin, name)); err != nil {
			t.Fatal(err)
		}
	}
	return func(env []string, args ...string) (string, int) {
		t.Helper()
		cmd := exec.Command("bash", append([]string{filepath.Join(repoRoot, "examples", name)}, args...)...)
		cmd.Env = append(append(cleanEnv(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH")), env...)
		out, err := cmd.CombinedOutput()
		if err != nil && cmd.ProcessState == nil {
			t.Fatal(err)
		}
		return string(out), cmd.ProcessState.ExitCode()
	}
}

// examples/check-sites.sh with the folder the guides describe: data/ as `fetch
// --source=all` writes it, and sites on this machine next to copied ones.
func TestCheckSitesExampleFolder(t *testing.T) {
	run := exampleScript(t, "check-sites.sh")
	base := filepath.Join(t.TempDir(), "fleetrune")
	writeFile(t, filepath.Join(base, "sites.txt"), "# mine\nlocal.example "+site("standard")) // no line end
	writeFile(t, filepath.Join(base, "hosting.txt"), "copied.example rsync "+site("bedrock")+"\n")
	if out, code := run(nil, base); code != 2 || !strings.Contains(out, "data/wordfence.json is missing") {
		t.Fatalf("without data: exit %d\n%s", code, out)
	}
	sampleData(t, filepath.Join(base, "data"), time.Hour)
	out, code := run(nil, base)
	if code != 1 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	day := time.Now().Format("2006-01-02")
	inventory := func(label string) map[string]any {
		raw, err := os.ReadFile(filepath.Join(base, "inventories", day, label+".json"))
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return decodeOne(t, string(raw))
	}
	inv := inventory("copied.example")
	if inv["composer_advisories"] == nil || inv["known_exploited"] == nil {
		t.Errorf("the copy was not checked with all the data:\n%s", mustJSON(inv))
	}
	if !strings.Contains(mustJSON(inv["findings"]), "vlucas/phpdotenv") {
		t.Error("the Composer packages of the copy were not checked")
	}
	if inventory("local.example")["label"] != "local.example" {
		t.Error("the site on this machine has another label")
	}

	// A second run on the same day leaves nothing of a site taken off the list.
	if err := os.Remove(filepath.Join(base, "hosting.txt")); err != nil {
		t.Fatal(err)
	}
	if out, code := run(nil, base); code != 1 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if _, err := os.Stat(filepath.Join(base, "inventories", day, "copied.example.json")); err == nil {
		t.Error("the result of a site that is no longer listed is still there")
	}
}

var dataDates = regexp.MustCompile(`"(fetched_at|feed_updated_at|released_at)": *"[^"]*"`)

// sampleData writes the three sample data files as `fetch --source=all
// --out-dir=DIR` would have done the given time ago.
func sampleData(t *testing.T, dir string, ago time.Duration) {
	t.Helper()
	at := time.Now().UTC().Add(-ago).Format(time.RFC3339)
	for from, to := range map[string]string{"sample-advisories": "wordfence", "sample-composer-advisories": "osv-packagist", "sample-exploited": "cisa-kev"} {
		raw, err := os.ReadFile(filepath.Join(repoRoot, "testdata", "advisories", from+".json"))
		if err != nil {
			t.Fatal(err)
		}
		if len(dataDates.FindAll(raw, -1)) < 2 {
			t.Fatalf("%s: dates not found", from)
		}
		writeFile(t, filepath.Join(dir, to+".json"), dataDates.ReplaceAllString(string(raw), `"$1":"`+at+`"`))
	}
}

// scan-all --missing reads hosting.txt as check-sites.sh does: the label is the first
// word, whatever spaces and tabs follow it. After a run, nothing is missing.
func TestCheckSitesMissingReadsTheSameLabels(t *testing.T) {
	run := exampleScript(t, "check-sites.sh")
	base := filepath.Join(t.TempDir(), "fleetrune")
	sampleData(t, filepath.Join(base, "data"), time.Hour)
	writeFile(t, filepath.Join(base, "sites.txt"), "local.example\t"+site("standard")+"\n")
	writeFile(t, filepath.Join(base, "hosting.txt"), "# LABEL HOW FROM\n  # indented\nmix rsync\t"+site("bedrock")+"\n"+
		"tabbed\t\trsync\t"+site("standard")+"\n  spaced.example   rsync   "+site("bedrock")+"/\n")
	if out, code := run(nil, base); code != 1 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	day := filepath.Join(base, "inventories", time.Now().Format("2006-01-02"))
	for _, label := range []string{"local.example", "mix", "tabbed", "spaced.example"} {
		if _, err := os.Stat(filepath.Join(day, label+".json")); err != nil {
			t.Errorf("check-sites.sh wrote no %s.json", label)
		}
	}
	missing := exec.Command(scanBin, "scan-all", "--missing", "--out="+day, "--sites-file="+filepath.Join(base, "sites.txt"), "--sites-file="+filepath.Join(base, "hosting.txt"))
	missing.Env = cleanEnv()
	out, err := missing.CombinedOutput()
	if err != nil || string(out) != "Every site on the list has a result in this folder: 4 sites.\n" {
		t.Errorf("%v\n%s", err, out)
	}
}

// A line of hosting.txt can give the copy of a site --core-dir and --content-dir.
// They go to snapshot-rsync.sh and to the scan of the copy, which nightly.sh
// compares; scan-all --missing still reads the label. Anything else is refused
// before the first copy, and nothing in the file is run.
func TestCheckSitesOptionsPerSite(t *testing.T) {
	run := exampleScript(t, "check-sites.sh")
	base := filepath.Join(t.TempDir(), "fleetrune")
	sampleData(t, filepath.Join(base, "data"), time.Hour)
	hosting := filepath.Join(base, "hosting.txt")
	writeFile(t, hosting, "plain rsync "+site("standard")+"\n"+
		"custom rsync --core-dir=wp --content-dir=content "+site("subdir")+"\n"+
		"tabbed\trsync\t--core-dir=wp\t--content-dir=content\t"+site("subdir")+"/\n")
	out, code := run(nil, base)
	if code != 0 && code != 1 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	day := filepath.Join(base, "inventories", time.Now().Format("2006-01-02"))
	for _, label := range []string{"custom", "tabbed"} {
		raw, err := os.ReadFile(filepath.Join(day, label+".json"))
		if err != nil {
			t.Fatalf("%s: %v\n%s", label, err, out)
		}
		wp, _ := decodeOne(t, string(raw))["wordpress"].(map[string]any)
		if wp["layout"] != "custom" || wp["version"] == nil {
			t.Errorf("%s: %v", label, wp)
		}
		if _, err := os.Stat(filepath.Join(base, "snapshots", label, "content", "plugins", "hello.php")); err != nil {
			t.Errorf("%s: the copy has no content/: %v", label, err)
		}
	}
	missing := exec.Command(scanBin, "scan-all", "--missing", "--out="+day, "--sites-file="+hosting)
	missing.Env = cleanEnv()
	if b, err := missing.CombinedOutput(); err != nil || string(b) != "Every site on the list has a result in this folder: 3 sites.\n" {
		t.Errorf("--missing: %v\n%s", err, b)
	}

	marker := filepath.Join(t.TempDir(), "ran")
	for line, want := range map[string]string{
		"x rsync --label=y " + site("standard"):                           "x: only --core-dir=PATH and --content-dir=PATH can come before FROM",
		"x rsync -n " + site("standard"):                                  "x: only --core-dir=PATH and --content-dir=PATH can come before FROM",
		"x sftp --core-dir=wp " + site("standard"):                        "x: --core-dir and --content-dir work only with rsync",
		"x rsync --core-dir=../y " + site("standard"):                     "x: --core-dir must be a relative path",
		"x rsync --content-dir=/etc " + site("standard"):                  "x: --content-dir must be a relative path",
		"x rsync --core-dir=wp/ " + site("standard"):                      "x: --core-dir must be a relative path",
		"x rsync --core-dir= " + site("standard"):                         "x: --core-dir must be a relative path",
		"x rsync --core-dir=a --core-dir=b " + site("standard"):           "x: --core-dir is there twice",
		"x rsync --core-dir=wp":                                           "x: write LABEL, then rsync or sftp, then HOST:PATH",
		"x rsync --core-dir=$(touch\t" + marker + ") " + site("standard"): "x: --core-dir must be a relative path",
		"x rsync --core-dir=`touch\t" + marker + "` " + site("standard"):  "x: --core-dir must be a relative path",
	} {
		writeFile(t, hosting, "plain rsync "+site("standard")+"\n"+line+"\n")
		if err := os.RemoveAll(filepath.Join(base, "snapshots")); err != nil {
			t.Fatal(err)
		}
		out, code := run(nil, base)
		if code != 2 || !strings.Contains(out, want) || strings.Contains(out, "copying") {
			t.Errorf("%q: exit %d, want 2 and %q before any copy\n%s", line, code, want, out)
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("a command in hosting.txt was run")
	}
}

// A site that could not be copied is reported as such, with a pointer to the error
// of the copy, not as a directory that is not there.
func TestCheckSitesFailedCopy(t *testing.T) {
	run := exampleScript(t, "check-sites.sh")
	base := filepath.Join(t.TempDir(), "fleetrune")
	sampleData(t, filepath.Join(base, "data"), time.Hour)
	writeFile(t, filepath.Join(base, "hosting.txt"), "plain rsync "+site("standard")+"\ngone rsync "+filepath.Join(base, "nowhere")+"\n")
	out, code := run(nil, base)
	if code != 4 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for _, want := range []string{"snapshot-rsync.sh: ", "\ngone: COPY FAILED\n", "fleetrune: error: gone: not scanned, because the copy of this site failed",
		"Why it failed is in the error of the copy, above the scan", "https://docs.fleetrune.com/troubleshooting/", "gone: not scanned (see the error above)"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	for _, not := range []string{"does not exist", "fleetrune scan ./example.com"} {
		if strings.Contains(out, not) {
			t.Errorf("%q in\n%s", not, out)
		}
	}
}

func TestCheckSitesCollectorOptions(t *testing.T) {
	run := exampleScript(t, "check-sites.sh")
	base := t.TempDir()
	sampleData(t, filepath.Join(base, "data"), time.Hour)
	env, key, log := collectorServer(t, site("subdir"))
	env = append(env, "OPENSSH="+needTool(t, "ssh"))
	config := key + ".config"
	writeFile(t, config, "Host shop\n    HostName example.org\n    Port 2222\n")
	list := filepath.Join(base, "hosting.txt")
	first := "plain rsync --core-dir=wp --content-dir=content --identity=" + key + " reader@example.com:./\n"
	for _, bad := range []string{
		"sftp --port=22", "sftp --ssh-config=/a", "rsync --port=22", "rsync --ssh-config=/a",
		"rsync --identity=/a --port=0", "rsync --port=65536 --identity=/a", "rsync --port=2 --port=1 --identity=/a",
		"rsync --identity=/a --ssh-config=", "rsync --ssh-config=../x --identity=/a",
		"rsync --ssh-config=/a --identity=/b --ssh-config=/b", "rsync --ssh-config=/a;id --identity=/b",
	} {
		writeFile(t, list, first+"bad "+bad+" reader@example.com:./\n")
		if out, code := run(env, base); code != 2 || strings.Contains(out, "copying") {
			t.Errorf("%s: exit %d\n%s", bad, code, out)
		}
	}
	writeFile(t, list, "shop rsync --ssh-config="+config+" --core-dir=wp --port=65535 --identity="+key+" --content-dir=content reader@shop:./\n"+first)
	if out, code := run(env, base); code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	raw, err := os.ReadFile(log)
	if err != nil || strings.Count(string(raw), "-F "+config) != 3 || strings.Count(string(raw), "-oPort=65535 ") != 3 ||
		!strings.Contains(string(raw), "-F /dev/null") {
		t.Fatalf("per-site settings: %v\n%s", err, raw)
	}
	raw, err = os.ReadFile(filepath.Join(base, "scan-list.txt"))
	if err != nil || strings.Contains(string(raw), key) || strings.Contains(string(raw), "--port") ||
		!strings.Contains(string(raw), "shop\t"+base+"/snapshots/shop\t--core-dir=wp --content-dir=content") {
		t.Fatalf("scan list: %v\n%s", err, raw)
	}
}

// The two services run these scripts under separate accounts. Even after a
// successful run a failed copy cannot put yesterday's site in the scan.
func TestCheckSitesCopyOnly(t *testing.T) {
	copySites := exampleScript(t, "check-sites.sh")
	nightly := exampleScript(t, "nightly.sh")
	base, scan := t.TempDir(), t.TempDir()
	sampleData(t, filepath.Join(base, "data"), time.Hour)
	for name, target := range map[string]string{"data": "data", "sites.txt": "snapshots/.sites.txt"} {
		if err := os.Symlink(filepath.Join(base, target), filepath.Join(scan, name)); err != nil {
			t.Fatal(err)
		}
	}
	env, key, _ := collectorServer(t, site("subdir"))
	list := filepath.Join(base, "hosting.txt")
	writeFile(t, list, "shop rsync --identity="+key+" --port=1 --client=florist --core-dir=wp --content-dir=content reader@example.com:./\n"+
		"other rsync "+site("bedrock")+"\n")
	for _, fault := range []string{"", "read"} {
		if out, code := copySites(append(env, "FAULT="+fault), "--copy-only", base); code != 0 {
			t.Fatalf("copy: %d %s", code, out)
		}
		if _, err := os.Stat(filepath.Join(base, "inventories")); !os.IsNotExist(err) {
			t.Error("collector started a scan")
		}
		raw, err := os.ReadFile(filepath.Join(scan, "sites.txt"))
		if err != nil || strings.Contains(string(raw), key) || strings.Contains(string(raw), "--port") ||
			!strings.Contains(string(raw), "--client=florist") || strings.Contains(string(raw), "--copy-failed") != (fault != "") {
			t.Fatalf("list: %v\n%s", err, raw)
		}
		want := 5 // the first report has new findings
		if fault != "" {
			want = 4
		}
		if out, code := nightly(nil, scan); code != want {
			t.Fatalf("nightly: %d, want %d\n%s", code, want, out)
		}
		day := filepath.Join(scan, "inventories", time.Now().Format("2006-01-02"))
		for _, label := range []string{"shop", "other"} {
			raw, err := os.ReadFile(filepath.Join(day, label+".json"))
			if label == "shop" && fault != "" {
				if !os.IsNotExist(err) {
					t.Error("scanned a stale copy")
				}
			} else if err != nil || decodeOne(t, string(raw))["composer_advisories"] == nil {
				t.Fatalf("%s: %v\n%s", label, err, raw)
			}
		}
	}
	writeFile(t, list, "bad rsync --port=0 reader@example.com:./\n")
	if out, code := copySites(env, "--copy-only", base); code != 2 {
		t.Fatalf("invalid list: %d %s", code, out)
	}
	if _, err := os.Stat(filepath.Join(scan, "sites.txt")); !os.IsNotExist(err) {
		t.Error("left an old list for the scanner")
	}
}

func TestCheckSitesCRLF(t *testing.T) {
	n := newNightly(t)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	env, key, calls := collectorServer(t, site("subdir"))
	file := filepath.Join(n.base, "checksums-6.7.1.json")
	writeFile(t, file, `{"checksums":{"wp-login.php":"d41d8cd98f00b204e9800998ecf8427e"}}`)
	writeFile(t, filepath.Join(n.base, "sites.txt"), "# local\r\n\r\nlocal\t"+site("standard")+"\t--core-checksums="+file+"\r\n")
	writeFile(t, filepath.Join(n.base, "hosting.txt"), "\r\n  # copied\r\nshop rsync --identity="+key+" --core-dir=wp --content-dir=content reader@example.com:./  \r\nother rsync "+site("bedrock")+"\r")
	n.check("Windows lists", env, 5, []string{"high,exploited,checksums", "wp-login.php"}, []string{"COPY FAILED"})
	checkCollectorCalls(t, key, calls, 3)
	raw, err := os.ReadFile(filepath.Join(n.base, "scan-list.txt"))
	if err != nil || strings.Contains(string(raw), "\r") || !strings.Contains(string(raw), "other\t") {
		t.Errorf("combined list: %v %q", err, raw)
	}
}

// A missing program for the last site stops the first copy too. Only the
// programs of the listed sites are needed.
func TestCheckSitesPrograms(t *testing.T) {
	run := exampleScript(t, "check-sites.sh")
	base, bin := t.TempDir(), t.TempDir()
	sampleData(t, filepath.Join(base, "data"), time.Hour)
	writeFile(t, filepath.Join(base, "sites.txt"), "local "+site("standard")+"\n")
	for _, tool := range strings.Fields("bash date dirname mkdir rm tr") {
		if err := os.Symlink(needTool(t, tool), filepath.Join(bin, tool)); err != nil {
			t.Fatal(err)
		}
	}
	env := []string{"PATH=" + bin, "FLEETRUNE=" + scanBin}
	if out, code := run(env, base); code != 1 {
		t.Errorf("local sites: exit %d\n%s", code, out)
	}
	for _, missing := range []string{"rsync", "ssh", "sftp"} {
		writeFile(t, filepath.Join(base, "hosting.txt"), "localcopy rsync "+site("standard")+"\nremote rsync example.com:site\nshared sftp example.org:site\n")
		out, code := run(env, base)
		if code != 2 || !strings.Contains(out, missing) || !strings.Contains(out, "PATH") || strings.Contains(out, "copying") {
			t.Errorf("without %s: exit %d\n%s", missing, code, out)
		}
		if err := os.Symlink(needTool(t, "false"), filepath.Join(bin, missing)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCheckSitesClient(t *testing.T) {
	run := exampleScript(t, "check-sites.sh")
	base := filepath.Join(t.TempDir(), "fleetrune")
	sampleData(t, filepath.Join(base, "data"), time.Hour)
	file := filepath.Join(base, "list.json")
	writeFile(t, file, `[{"name":"hello","status":"inactive"}]`)
	hosting := filepath.Join(base, "hosting.txt")
	writeFile(t, hosting, "shop rsync --wp-cli="+file+" --client=North_1 --core-dir=wp --content-dir=content "+site("subdir")+"\n")
	if out, code := run(nil, base); code != 0 && code != 1 {
		t.Fatal(out)
	}
	raw, err := os.ReadFile(filepath.Join(base, "inventories", time.Now().Format("2006-01-02"), "shop.json"))
	if err != nil || decodeOne(t, string(raw))["client"] != "North_1" || !strings.Contains(string(raw), `"active": false`) {
		t.Fatalf("%v: %s", err, raw)
	}
	if out, code := run(nil, "--copy-only", base); code != 0 {
		t.Fatal(out)
	}
	list, err := os.ReadFile(filepath.Join(base, "snapshots", ".sites.txt"))
	if err != nil || !strings.Contains(string(list), "--client=North_1") {
		t.Fatalf("%v: %s", err, list)
	}
	for _, bad := range []string{"--client=", "--client=-bad", "--client=.bad", "--client=a/b", "--client=a --client=b", "--client=" + strings.Repeat("a", 101), "--other"} {
		writeFile(t, hosting, "shop rsync "+bad+" "+site("standard")+"\n")
		if out, code := run(nil, base); code != 2 || strings.Contains(out, "copying") || !strings.Contains(out, "--client") {
			t.Errorf("%s: %d %s", bad, code, out)
		}
	}
}

func TestCheckSitesWPCLI(t *testing.T) {
	run := exampleScript(t, "check-sites.sh")
	base := filepath.Join(t.TempDir(), "fleetrune")
	sampleData(t, filepath.Join(base, "data"), time.Hour)
	file := filepath.Join(base, "list.json")
	writeFile(t, file, `[{"name":"hello","status":"inactive"}]`)
	hosting := filepath.Join(base, "hosting.txt")
	writeFile(t, hosting, "shop rsync --wp-cli="+file+" --core-dir=wp --content-dir=content "+site("subdir")+"\n")
	out, code := run(nil, base)
	if code != 0 && code != 1 {
		t.Fatalf("%d: %s", code, out)
	}
	raw, err := os.ReadFile(filepath.Join(base, "inventories", time.Now().Format("2006-01-02"), "shop.json"))
	if err != nil || !strings.Contains(string(raw), `"active": false`) {
		t.Fatalf("%v: %s", err, raw)
	}
	for _, bad := range []string{"--wp-cli=", "--wp-cli=--other", "--wp-cli=/one --wp-cli=/two", "--wp-cli=$(bad)"} {
		writeFile(t, hosting, "shop rsync "+bad+" "+site("standard")+"\n")
		if out, code := run(nil, base); code != 2 || strings.Contains(out, "copying shop") {
			t.Errorf("%s: %d %s", bad, code, out)
		}
	}
}
