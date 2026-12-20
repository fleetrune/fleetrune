package main

import (
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanClient(t *testing.T) {
	scanSupported(t)
	for _, bad := range []string{"", "../secret", "-secret", "a b", "a\u202esecret", strings.Repeat("x", 101)} {
		r := runCmd("scan", sites+"/bedrock", "--client="+bad)
		if r.code != exitUsage || r.stdout != "" || strings.Contains(r.stderr, "secret") {
			t.Errorf("%q: %+v", bad, r)
		}
	}
	r := runCmd("scan", sites+"/bedrock", "--client=North_2", "--format=json")
	if r.code != 0 || !strings.Contains(r.stdout, `"client": "North_2"`) || !strings.Contains(r.stdout, `"schema_version": "1.3"`) {
		t.Fatal(r)
	}
	path := tempFile(t, "a.json", r.stdout)
	for _, format := range []string{"text", "markdown"} {
		r := runCmd("report", path, "--format="+format)
		if r.code != 0 || !strings.Contains(r.stdout, "Client ID: North") {
			t.Error(r)
		}
	}
	r = runCmd("rematch", path, "--advisories="+sample, "--format=json")
	if r.code > 1 || !strings.Contains(r.stdout, `"client": "North_2"`) {
		t.Fatal(r)
	}
	for _, args := range [][]string{
		{"scan", sites + "/standard", "--client=a", "--client=b"},
		{"fleet", "summary", path, "--client="},
		{"fleet", "findings", path, "--client=a", "--client=b"},
		{"fleet", "updates", path, "--by=site"},
		{"report", path, "--client=a"},
		{"report", path, "--audience=client", "--client=a", "--out-dir=" + t.TempDir()},
		{"fleet", "updates", path, "--audience=client", "--by=client"},
	} {
		if r := runCmd(args...); r.code != exitUsage || r.stdout != "" {
			t.Errorf("%v: %+v", args, r)
		}
	}
}

func TestSitesClient(t *testing.T) {
	scanSupported(t)
	for _, opt := range []string{"--client=", "--client=../secret", "--client=a --client=b"} {
		_, err := readSitesFile(tempFile(t, "sites.txt", "site\t/srv/a\t"+opt+"\n"), "--sites-file", false)
		if err == nil || !strings.Contains(err.Error(), "line 1") || strings.Contains(err.Error(), "secret") {
			t.Errorf("%q: %v", opt, err)
		}
	}
	list := tempFile(t, "sites.txt", "custom\t"+sites+"/subdir\t--core-dir=wp --client=north --content-dir=content\r\nplain "+sites+"/bedrock\n")
	dir := t.TempDir()
	if r := runCmd("scan-all", "--sites-file="+list, "--out="+dir); r.code > 1 {
		t.Fatal(r)
	}
	for name, want := range map[string]string{"custom": `"client": "north"`, "plain": `"schema_version": "1.0"`} {
		b, err := os.ReadFile(filepath.Join(dir, name+".json"))
		if err != nil || !strings.Contains(string(b), want) || name == "plain" && strings.Contains(string(b), `"client"`) {
			t.Fatalf("%s: %v\n%s", name, err, b)
		}
	}
}

// Use the same label in both months, also when a site changes hands.
func clientFolder(t *testing.T, labels map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for label, client := range labels {
		args := []string{"scan", sites + "/bedrock", "--label=" + label, "--format=json", "--advisories=" + sample, "--releases=" + releaseSample}
		if client != "" {
			args = append(args, "--client="+client)
		}
		r := runCmd(args...)
		if r.code > 1 {
			t.Fatal(r)
		}
		if err := os.WriteFile(filepath.Join(dir, label+".json"), []byte(r.stdout), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestFleetClients(t *testing.T) {
	scanSupported(t)
	dir := clientFolder(t, map[string]string{"shop": "north", "news": "north", "garden": "south", "untagged": ""})
	for _, sub := range []string{"summary", "findings", "updates"} {
		args := []string{"fleet", sub, dir}
		r := runCmd(append(args, "--client=north", "--format=json")...)
		if r.code != 0 || !strings.Contains(r.stdout, "shop") || strings.Contains(r.stdout, "garden") {
			t.Fatal(sub, r)
		}
		if r := runCmd(append(args, "--client=North")...); r.code != exitFatal || r.stdout != "" {
			t.Fatal(sub, r)
		}
		for _, format := range []string{"text", "markdown", "json", "csv"} {
			r := runCmd(append(args, "--by=client", "--format="+format)...)
			if r.code != 0 || !strings.Contains(r.stdout, "north") || !strings.Contains(r.stdout, "south") || !strings.Contains(r.stdout, "untagged") {
				t.Fatal(sub, format, r)
			}
			switch format {
			case "json":
				var v struct {
					Groups []struct {
						Client string
						Sites  int
						View   json.RawMessage
					} `json:"by_client"`
				}
				if err := json.Unmarshal([]byte(r.stdout), &v); err != nil || len(v.Groups) != 3 || v.Groups[0].Client != "north" || v.Groups[0].Sites != 2 || strings.Contains(string(v.Groups[0].View), "garden") || v.Groups[2].Client != "" {
					t.Fatal(err, r)
				}
			case "csv":
				rows, err := csv.NewReader(strings.NewReader(r.stdout)).ReadAll()
				if err != nil || len(rows) < 4 || rows[0][0] != "client" || rows[1][0] != "north" || rows[1][1] != "2" || strings.Count(r.stdout, "client,client_sites,") != 1 {
					t.Fatal(err, r)
				}
			default:
				if !strings.Contains(r.stdout, "2 sites") || !strings.Contains(r.stdout, "No client ID") {
					t.Fatal(r)
				}
			}
		}
	}
	if r := runCmd("fleet", "findings", dir, "--client=north", "--fail-on=low", "--advisory=absent", "--by=client"); r.code != 5 || strings.Contains(r.stderr, "garden") {
		t.Fatal(r)
	}
}

func TestNamedClientReports(t *testing.T) {
	scanSupported(t)
	dir := clientFolder(t, map[string]string{"shop": "north", "news": "north", "garden": "North", "untagged": ""})
	old := clientFolder(t, map[string]string{"shop": "North", "garden": "North", "earlier": "north"})
	for _, cmd := range [][]string{{"report", dir}, {"fleet", "updates", dir}, {"fleet", "diff", old, dir}} {
		args := append(cmd, "--audience=client")
		r := runCmd(append(args, "--client=north")...)
		checkClient(t, r, "for north", "## shop", "## news")
		if strings.Contains(r.stdout, "garden") || strings.Contains(r.stdout, "untagged") {
			t.Fatal(r)
		}
		if cmd[1] == "diff" && (!strings.Contains(r.stdout, "## earlier") || !strings.Contains(r.stdout, "no earlier scan")) {
			t.Fatal(r)
		}
		if r := runCmd(args...); r.code != exitUsage || r.stdout != "" || !strings.Contains(r.stderr, "mixed client IDs") {
			t.Fatal("mixed report", r)
		}
		out := filepath.Join(t.TempDir(), "reports")
		r = runCmd(append(args, "--out-dir="+out)...)
		if r.code != 0 || !strings.Contains(r.stderr, "without a client ID") {
			t.Fatal(r)
		}
		files, err := os.ReadDir(out)
		if err != nil || len(files) != 2 {
			t.Fatal(files, err)
		}
		for _, f := range files {
			st, err := f.Info()
			if err != nil || st.Mode().Perm() != 0600 || filepath.Ext(f.Name()) != ".md" {
				t.Fatal(f, err)
			}
			data, err := os.ReadFile(filepath.Join(out, f.Name()))
			s := string(data)
			if err != nil || strings.Count(s, "## Sources and licences") != 1 || strings.Count(s, "Vulnerability data:") != 1 || strings.Contains(s, "untagged") || strings.Contains(s, "## news") != strings.Contains(s, "for north") || strings.Contains(s, "## garden") != strings.Contains(s, "for North") {
				t.Fatal(s, err)
			}
		}
		if r := runCmd(append(args, "--out-dir="+out)...); r.code == 0 {
			t.Fatal("overwrote reports", r)
		}
	}
}

func TestClientIDErrors(t *testing.T) {
	scanSupported(t)
	dir := clientFolder(t, map[string]string{"shop": "north", "plain": ""})
	shop, plain := filepath.Join(dir, "shop.json"), filepath.Join(dir, "plain.json")
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"report", plain, "--audience=client", "--client=north"}, "no inventory has a client ID"},
		{[]string{"fleet", "diff", shop, plain, "--audience=client"}, "the two inventories have different client IDs"},
	} {
		if r := runCmd(tc.args...); r.code != exitFatal || r.stdout != "" || !strings.Contains(r.stderr, tc.want) {
			t.Errorf("%v: %+v", tc.args, r)
		}
	}
}

func TestClientReportRefusals(t *testing.T) {
	scanSupported(t)
	dir := clientFolder(t, map[string]string{"shop": "north"})
	site := t.TempDir()
	if err := os.Mkdir(filepath.Join(site, "wp-content"), 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{filepath.Join(site, "reports"), filepath.Join(link, "reports"), link} {
		if r := runCmd("report", dir, "--audience=client", "--out-dir="+out); r.code == 0 || r.stdout != "" {
			t.Fatal(r)
		}
	}
	if _, err := os.Stat(filepath.Join(site, "reports")); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if r := runCmd("report", dir, "--audience=client", "--client=north"); r.code != 4 || r.stdout != "" {
		t.Fatal(r)
	}
}

func TestClientTotals(t *testing.T) {
	scanSupported(t)
	dir := clientFolder(t, map[string]string{"shop": "north", "gallery": "north", "news": "south"})
	for _, view := range []string{"findings", "summary", "updates"} {
		r := runCmd("fleet", view, dir, "--by=client", "--format=json")
		var v struct {
			Groups []struct{ Open, Updates *int } `json:"by_client"`
		}
		if err := json.Unmarshal([]byte(r.stdout), &v); err != nil || len(v.Groups) != 2 {
			t.Fatal(err, r)
		}
		first, second := v.Groups[0].Open, v.Groups[1].Open
		if view == "updates" {
			first, second = v.Groups[0].Updates, v.Groups[1].Updates
		}
		if first == nil || second == nil || *second == 0 || *first != 2*(*second) {
			t.Error(view, r)
		}
	}
	r := runCmd("fleet", "findings", dir, "--by=client", "--format=csv", "--advisory=absent")
	rows, err := csv.NewReader(strings.NewReader(r.stdout)).ReadAll()
	if err != nil || len(rows) != 3 || rows[1][2] != "0" || rows[1][5] != "" {
		t.Fatal(err, r)
	}
	old := clientFolder(t, map[string]string{"shop": "north", "gallery": "north", "news": "north"})
	for _, tc := range []struct {
		option string
		want   int
	}{{"--client=north", 0}, {"--client=south", 5}, {"--by=client", 5}} {
		r := runCmd("fleet", "updates", dir, "--since="+old, tc.option)
		if r.code != tc.want {
			t.Error(tc, r)
		}
	}
}

func TestClientReportParentLink(t *testing.T) {
	scanSupported(t)
	root := t.TempDir()
	for _, name := range []string{"wp-content", "notes"} {
		if err := os.Mkdir(filepath.Join(root, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(filepath.Join(root, "notes"), link); err != nil {
		t.Fatal(err)
	}
	dir := clientFolder(t, map[string]string{"shop": "north"})
	r := runCmd("report", dir, "--audience=client", "--out-dir="+link+"/../out")
	if _, err := os.Stat(filepath.Join(root, "out")); !os.IsNotExist(err) || r.code == 0 {
		t.Fatal("created a directory through a link", err, r)
	}
}

func TestClientReportOutputPath(t *testing.T) {
	for _, path := range []string{"", " ", "--no-color"} {
		fs := newFlags("report")
		var c clientFlags
		c.register(fs)
		if err := fs.Parse([]string{"--audience=client", "--out-dir", path}); err != nil {
			t.Fatal(err)
		}
		format := "markdown"
		if msg := c.check(fs, &format); !strings.Contains(msg, "--out-dir") {
			t.Errorf("path %q: %q", path, msg)
		}
	}
}

// A site in another group must not change the name used with --since.
func TestClientSiteNames(t *testing.T) {
	scanSupported(t)
	north := clientFolder(t, map[string]string{"shop": "north"})
	south := clientFolder(t, map[string]string{"shop": "south"})
	r := runCmd("fleet", "updates", north, south, "--client=south", "--since="+south)
	if r.code != 0 || strings.Contains(r.stdout, "shop (2)") {
		t.Fatal(r)
	}
	r = runCmd("fleet", "updates", north, south, "--audience=client", "--client=south")
	checkClient(t, r, "## shop")
	if strings.Contains(r.stdout, "shop (2)") {
		t.Fatal(r)
	}
}

func TestClientDisplayNames(t *testing.T) {
	scanSupported(t)
	dir := clientFolder(t, map[string]string{"shop": "north", "garden": "south"})
	names := tempFile(t, "names", "north\tGallery *north* <tag> @team\r\n")
	for _, cmd := range [][]string{{"report", dir}, {"fleet", "updates", dir}, {"fleet", "diff", clientFolder(t, map[string]string{"shop": "north"}), dir}} {
		out := filepath.Join(t.TempDir(), "reports")
		r := runCmd(append(cmd, "--audience=client", "--out-dir="+out, "--client-names="+names)...)
		if r.code != 0 || !strings.Contains(r.stdout, "0001-north.md") || !strings.Contains(r.stdout, "0002-south.md") {
			t.Errorf("%v: %+v", cmd, r)
			continue
		}
		for file, heading := range map[string]string{"0001-north.md": "Gallery \\*north\\* \\<tag\\>", "0002-south.md": "for south"} {
			data, err := os.ReadFile(filepath.Join(out, file))
			if err != nil || !strings.Contains(string(data), heading) || strings.Contains(string(data), "@team") {
				t.Errorf("%s: %v %s", file, err, data)
			}
		}
	}
	for _, data := range []string{"north\tOne\nnorth\tTwo", "bad/id\tx", "north\t\tsecret", "north\t\u202esecret", "north\t", "north\t" + strings.Repeat("x", 101), "north\t\xff", ""} {
		out := filepath.Join(t.TempDir(), "reports")
		r := runCmd("report", dir, "--audience=client", "--out-dir="+out, "--client-names="+tempFile(t, "names", data))
		if _, err := os.Stat(out); !os.IsNotExist(err) || r.code != exitUsage || strings.Contains(r.stderr, "secret") {
			t.Errorf("%q: %+v", data, r)
		}
	}
}

func TestClientHints(t *testing.T) {
	scanSupported(t)
	labels := map[string]string{"plain": ""}
	for _, name := range strings.Fields("a b c d e f g h i j last") {
		labels[name] = name
	}
	dir := clientFolder(t, labels)
	for _, cmd := range [][]string{{"report", dir, "--audience=client"}, {"fleet", "summary", dir}, {"fleet", "diff", clientFolder(t, labels), dir, "--audience=client"}} {
		r := runCmd(append(cmd, "--client=absent")...)
		if r.code != exitFatal || !strings.Contains(r.stderr, "Known client IDs: a, b, c, d, e, f, g, h, i, j") || strings.Contains(r.stderr, "last") {
			t.Errorf("%v: %+v", cmd, r)
		}
	}
}

func FuzzClientNames(f *testing.F) {
	f.Add("north\tGallery *north*\r\nsouth\tMuseum")
	f.Add("id\tOne\nid\tTwo")
	f.Add("bad/id\tx")
	f.Fuzz(func(t *testing.T, data string) {
		names, err := parseClientNames([]byte(data))
		if err != nil {
			return
		}
		if len(names) != strings.Count(strings.TrimSuffix(data, "\n"), "\n")+1 {
			t.Fatal("lost a line")
		}
		for id, name := range names {
			if id == "" || strings.ContainsAny(id, "/\\") || name == "" || strings.ContainsAny(name, "\r\n\t") {
				t.Fatal("invalid client or heading")
			}
		}
	})
}

func TestClientNamesFile(t *testing.T) {
	scanSupported(t)
	dir := clientFolder(t, map[string]string{"shop": "north"})
	file := tempFile(t, "names", "north\tGallery\n")
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "reports")
	for _, flags := range [][]string{
		{"--client-names=" + file},
		{"--out-dir=" + out, "--client-names=" + link},
		{"--out-dir=" + out, "--client-names=" + tempFile(t, "names", strings.Repeat("x", 1<<20+1))},
		{"--out-dir=" + out, "--client-names=" + file, "--client-names=" + file},
		{"--out-dir=" + out, "--client-names=" + file, "--client-name=Other"},
	} {
		r := runCmd(append([]string{"report", dir, "--audience=client"}, flags...)...)
		if _, err := os.Stat(out); !os.IsNotExist(err) || r.code != exitUsage || r.stdout != "" {
			t.Errorf("%v: %+v", flags, r)
		}
	}
}

func TestExpectedClients(t *testing.T) {
	scanSupported(t)
	dir := clientFolder(t, map[string]string{"shop": "north", "rose": "other"})
	list := tempFile(t, "sites", "shop\tmissing\t--client=north\nnews\tmissing\t--client=north\nrose\tprivate-dir\t--client=florist --copy-failed\n")
	for _, sub := range []string{"summary", "coverage", "findings", "updates"} {
		for _, format := range []string{"text", "markdown", "json", "csv"} {
			r := runCmd("fleet", sub, dir, "--by=client", "--sites="+list, "--format="+format)
			if r.code != exitPartial || !strings.Contains(r.stdout, "florist") || !strings.Contains(r.stdout, "news") || strings.Contains(r.stdout, "private-dir") {
				t.Fatalf("%s %s: %+v", sub, format, r)
			}
			switch format {
			case "json":
				var v struct {
					Groups []struct {
						Client        string
						Sites         int
						Open, Updates *int
						Missing       []string `json:"not_scanned"`
					} `json:"by_client"`
				}
				if err := json.Unmarshal([]byte(r.stdout), &v); err != nil || len(v.Groups) != 3 || v.Groups[0].Sites != 0 || v.Groups[0].Open != nil || v.Groups[0].Updates != nil || strings.Join(v.Groups[0].Missing, ",") != "rose" || strings.Join(v.Groups[1].Missing, ",") != "news" {
					t.Fatal(err, r)
				}
			case "csv":
				rows, err := csv.NewReader(strings.NewReader(r.stdout)).ReadAll()
				if err != nil || len(rows) < 4 || rows[0][5] != "not_scanned" || rows[1][5] != "rose" {
					t.Fatal(err, r)
				}
			default:
				if !strings.Contains(r.stdout, "rose: not scanned") || !strings.Contains(r.stdout, "news: not scanned") {
					t.Fatal(r)
				}
			}
		}
	}
	for _, sub := range []string{"summary", "coverage", "findings", "updates", "components"} {
		r := runCmd("fleet", sub, dir, "--client=florist", "--sites="+list)
		if r.code != exitPartial || !strings.Contains(r.stdout, "rose: not scanned") || !strings.Contains(r.stderr, "scan-all --missing") || strings.Contains(r.stdout+r.stderr, "north") {
			t.Error(sub, r)
		}
	}
	if r := runCmd("fleet", "summary", dir, "--client=absent"); r.code != exitFatal || !strings.Contains(r.stderr, "scan-all --missing") {
		t.Error(r)
	}
	if r := runCmd("fleet", "findings", dir, "--client=north", "--sites="+list, "--fail-on=low"); r.code != exitThreshold || !strings.Contains(r.stdout, "news: not scanned") {
		t.Error(r)
	}
}

func TestExpectedClientReports(t *testing.T) {
	scanSupported(t)
	old := clientFolder(t, map[string]string{"rose": "florist"})
	empty := t.TempDir()
	list := tempFile(t, "sites", "rose\tmissing\t--client=florist\nshop *two*\tprivate\t--client=florist\nshop\tmissing\t--client=north\n")
	for _, args := range [][]string{{"report", empty}, {"fleet", "updates", empty}, {"fleet", "diff", old, empty}} {
		r := runCmd(append(args, "--client=florist", "--sites="+list, "--audience=client")...)
		if r.code != exitPartial || !strings.Contains(r.stdout, `shop \*two\*`) || strings.Count(r.stdout, "rose") != 1 || !strings.Contains(r.stdout, "not scanned") || !strings.Contains(r.stderr, "scan-all --missing") {
			t.Error(args, r)
		}
		for _, bad := range []string{"north", "private", "fleetrune ", "No open findings"} {
			if strings.Contains(r.stdout, bad) {
				t.Error(args, r)
			}
		}
	}
	out := filepath.Join(t.TempDir(), "out")
	r := runCmd("report", empty, "--audience=client", "--sites="+list, "--out-dir="+out)
	data, err := os.ReadFile(filepath.Join(out, "0001-florist.md"))
	if err != nil || r.code != exitPartial || !strings.Contains(string(data), "rose: not scanned") {
		t.Fatal(r, err, string(data))
	}
	if r := runCmd("fleet", "summary", empty, "--sites="+list, "--by=client"); r.code != exitPartial || !strings.Contains(r.stdout, "rose: not scanned") {
		t.Fatal(r)
	}
}

func TestExpectedSitesRefusals(t *testing.T) {
	scanSupported(t)
	dir := clientFolder(t, map[string]string{"rose": "florist"})
	link := filepath.Join(t.TempDir(), "list")
	if err := os.Symlink(tempFile(t, "sites", "rose\tmissing\t--client=florist"), link); err != nil {
		t.Fatal(err)
	}
	for _, arg := range []string{"", link, tempFile(t, "sites", "rose\tmissing\t--client=../secret"), tempFile(t, "sites", "# empty")} {
		if r := runCmd("fleet", "summary", dir, "--sites="+arg); r.code != exitUsage || r.stdout != "" || strings.Contains(r.stderr, "secret") {
			t.Error(r)
		}
	}
}

func TestExpectedReportOutsideSites(t *testing.T) {
	scanSupported(t)
	dir := clientFolder(t, map[string]string{"shop": "north"})
	root := t.TempDir()
	list := tempFile(t, "sites", "shop\t"+root+"\t--client=north")
	out := filepath.Join(root, "reports")
	r := runCmd("report", dir, "--sites="+list, "--audience=client", "--out-dir="+out)
	if _, err := os.Stat(out); !os.IsNotExist(err) || r.code != exitFatal {
		t.Fatal(err, r)
	}
}

func TestExpectedSiteComparisons(t *testing.T) {
	scanSupported(t)
	dir := clientFolder(t, map[string]string{"shop": "north"})
	old := clientFolder(t, map[string]string{"shop": "north"})
	file := "shop\tmissing\t--client=north\n"
	list := "--sites=" + tempFile(t, "sites", file+"rose\tmissing\t--client=florist\n")
	for _, args := range [][]string{{"fleet", "updates", dir, "--since=" + old, "--by=client"}, {"fleet", "diff", old, dir}, {"fleet", "diff", old, t.TempDir()}, {"fleet", "find", "foo", dir}} {
		r := runCmd(append(args, list)...)
		if r.code != exitPartial || !strings.Contains(r.stdout, "rose: not scanned") {
			t.Error(args, r)
		}
	}
	for _, arg := range []string{list, "--sites=" + tempFile(t, "sites", file)} {
		r := runCmd("fleet", "summary", dir, "--client=north", "--by=client", "--format=csv", arg)
		if r.code != 0 || !strings.HasPrefix(r.stdout, "client,client_sites,client_open,client_accepted,client_updates,not_scanned,") || strings.Contains(r.stdout+r.stderr, "rose") {
			t.Error(r)
		}
	}
}

func TestExpectedSiteWithoutClient(t *testing.T) {
	scanSupported(t)
	dir := clientFolder(t, map[string]string{"shop": "north"})
	list := tempFile(t, "sites", "rose\tmissing\n")
	r := runCmd("report", dir, "--sites="+list, "--audience=client", "--out-dir="+t.TempDir())
	if r.code != exitPartial || !strings.Contains(r.stderr, "rose") || !strings.Contains(r.stderr, "scan-all --missing") {
		t.Error(r)
	}
}
