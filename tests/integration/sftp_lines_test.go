package integration

import (
	"fmt"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// listingLine is an entry as sftp prints it here: mode, links, owner, group,
// length, date, path.
var listingLine = regexp.MustCompile(`^(.)([^ ]{9})[^ ]? +([^ ]+ +[^ ]+ +[^ ]+) +([0-9]+) ([A-Z][a-z]{2} .{8}) (.*)$`)

// printListing copies what sftp prints, and writes the entries in another form.
// The type and the path stay as they are: a server that changes those says
// something else, and does not say it in another way. form is "KIND VALUE":
//
//	columns  for links, owner and group
//	mode     behind the mode
//	date     for the date
//	folders  for the length of folders
//	joined   without its date, and with the next line behind it
//	glued    without the blank before its path, and with the next line behind it
//	glued2   the same, and the next line has no mode
//	glued3   as glued, with something else for the date
//	broken   one entry of one list gets broken in some way; VALUE is the seed
//
// Only lines with the text "only" in them change.
func printListing(form, only string, in io.Reader, out io.Writer) {
	raw, _ := io.ReadAll(in)
	lines := strings.SplitAfter(string(raw), "\n")
	kind, value, _ := strings.Cut(form, " ")
	var entries []int
	for i, line := range lines {
		m := listingLine.FindStringSubmatch(strings.TrimSuffix(line, "\n"))
		if m == nil || !strings.Contains(line, only) {
			continue
		}
		entries = append(entries, i)
		mode, columns, size, date := m[1]+m[2], m[3], m[4], m[5]
		switch kind {
		case "columns":
			columns = value
		case "mode":
			mode += value
		case "date":
			date = value
		case "folders":
			if m[1] == "d" {
				size = value
			}
		}
		if kind == "joined" {
			lines[i] = fmt.Sprintf("%s %s %8s %s", mode, columns, size, m[6])
		} else if strings.HasPrefix(kind, "glued") {
			if kind == "glued3" {
				date = "-" // no blank before the path
			}
			lines[i] = fmt.Sprintf("%s %s %8s %s%s", mode, columns, size, date, m[6])
			if kind == "glued2" && i+1 < len(lines) {
				lines[i+1] = strings.TrimLeft(lines[i+1], "-dlrwx")
			}
		} else if kind != "broken" {
			lines[i] = fmt.Sprintf("%s %s %8s %s %s\n", mode, columns, size, date, m[6])
		}
	}
	if kind == "broken" && len(entries) > 0 {
		seed, _ := strconv.Atoi(value)
		r := rand.New(rand.NewSource(int64(seed)))
		i := entries[r.Intn(len(entries))]
		line := strings.TrimSuffix(lines[i], "\n")
		m := listingLine.FindStringSubmatchIndex(line)
		name := m[12] // the path begins here
		for n := 1 + r.Intn(3); n > 0; n-- {
			at := 1 + r.Intn(name-1)
			switch r.Intn(9) {
			case 0: // a part is missing
				to := at + r.Intn(name-at)
				line, name = line[:at]+line[to:], name-(to-at)
			case 1, 2: // something more
				more := []string{" ", "  ", "x", "é", "\t", "\\", "/", " 5 Dec 17  2020 ", " wp-content/plugins/", "0", ":", "\r"}[r.Intn(12)]
				line, name = line[:at]+more+line[at:], name+len(more)
			case 3: // a line end, also in the path
				at = 1 + r.Intn(len(line)-1)
				line = line[:at] + "\n" + line[at:]
				n = 1
			case 4: // another character
				line = line[:at] + string("?x 9-:"[r.Intn(6)]) + line[at+1:]
			case 5: // something in front
				more := []string{" ", "x", "\n", "total 5\n", "WARNING: "}[r.Intn(5)]
				line = more + line
				n = 1
			case 6: // the line end is missing
				if i+1 < len(lines) {
					line += strings.TrimSuffix(lines[i+1], "\n")
					lines[i+1] = ""
				}
				n = 1
			case 7: // something behind
				line += []string{"\n", "\n\n", "\nx", "\n -> y"}[r.Intn(4)]
				n = 1
			case 8: // twice
				line += "\n" + line
				n = 1
			}
			if name < 3 {
				break
			}
		}
		lines[i] = line + "\n"
	}
	_, _ = io.WriteString(out, strings.Join(lines, ""))
}

// copyForm copies base/site from a server whose sftp prints entries in this form.
func copyForm(t *testing.T, base, dst, form, only string) (string, bool) {
	t.Helper()
	env := jailedSFTP(t, base, "")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	inner := strings.TrimPrefix(strings.SplitN(env[0], string(os.PathListSeparator), 2)[0], "PATH=")
	bin := t.TempDir()
	writeFile(t, filepath.Join(bin, "sftp"), "#!/bin/bash\nset -o pipefail\n'"+inner+"/sftp' \"$@\" | '"+self+"' form\n")
	if err := os.Chmod(filepath.Join(bin, "sftp"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", filepath.Join(repoRoot, "examples", "snapshot-sftp.sh"), "--composer", "web1:site", dst)
	cmd.Env = append(append(os.Environ(), env...), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "FLEETRUNE_TEST_SFTP_FORM="+form, "FLEETRUNE_TEST_SFTP_ONLY="+only)
	out, err := cmd.CombinedOutput()
	return string(out), err == nil
}

// The script does not need owner and group, so it does not matter how a server
// writes them. A group of a Windows domain has a space in its name.
func TestSnapshotSFTPColumns(t *testing.T) {
	needScan(t)
	data := tableData(t)
	copied, stops := "copied", "stops"
	for _, tc := range []struct{ form, want string }{
		{"columns 1 0 0", copied}, {"columns ? 1002 7001", copied}, {"columns ? owner group", copied}, {"columns ? ? ?", copied}, {"columns 1 owner domain users", copied},
		{"columns ? AD user    domain users  ", copied}, {"columns ?   a   b  c    d e f  ", copied}, {`columns ? DOMAIN\me DOMAIN\domain users`, copied}, {"columns ? me@example.com domain users@example.com", copied},
		{"columns ? Müller Domänen-Benutzer", copied}, {`columns ? M\303\274ller Dom\303\244nen-Benutzer`, copied}, {"columns ? " + strings.Repeat("long name ", 400), copied}, {"columns       ", copied}, {"columns ", copied},
		{"columns ? a/b c/d", copied}, {"columns ? [x] *", copied}, {"columns ? 2020 10:00", copied}, {"columns ? 5 Dec 17", copied}, {"columns ? x 5 Dec 17  2020 y", stops},
		{"mode +", copied}, {"mode @", copied}, {"mode .", copied}, {"folders 4398046511104", copied}, {"folders 0", copied},
		{"date Dec 17  2020", copied}, {"date Jan  1 10:00", copied}, {"date Feb 29 23:59", copied},
		{"date Dec 17 10:00 EET", stops}, {"date Dec 17", stops}, {"date Dec 17 10:00 2020", stops},
		// Another form of the date can be refused, and nothing can be missing.
		{"date Dez 17  2020", "either"}, {"date 17. Dez 2020", "either"}, {"date déc. 17  2020", "either"}, {"date 2020-12-17 10:00", "either"}, {"date ", "either"}, {"date 12月 17 10:00", "either"},
		{"columns ? x 5 Dec 17  2020 ./y", "either"}, {"columns ? x 5 Dec 17  2020 wp-content/plugins/y", "either"},
	} {
		for _, only := range []string{"", "wp-content/plugins/one", "/one.php", "wp-content/themes", "style.css", "version.php", "wp-content\n"} {
			t.Run(tc.form[:min(len(tc.form), 40)]+"/"+strings.TrimSpace(only), func(t *testing.T) {
				t.Parallel()
				base, err := filepath.EvalSymlinks(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				src, dst := filepath.Join(base, "site"), filepath.Join(base, "copy")
				tableSite(t, src)
				out, ok := copyForm(t, base, dst, tc.form, only)
				if tc.want == copied && !ok || tc.want == stops && ok {
					t.Fatalf("ok=%v, want %s: %s", ok, tc.want, out)
				}
				if !ok {
					if !strings.Contains(out, "snapshot-sftp.sh: ") {
						t.Errorf("no reason given: %s", out)
					}
					return
				}
				live, _, _ := tableScan(t, src, data)
				if got, _, _ := tableScan(t, dst, data); got != live {
					t.Errorf("the scans differ:\nsite %s\ncopy %s\n%s", live, got, out)
				}
			})
		}
	}
}

// The rule itself: whatever a line looks like, every entry is in the copy, or
// the script stops.
func TestSnapshotSFTPBrokenLines(t *testing.T) {
	needScan(t)
	data := tableData(t)
	rounds := 200
	if s := os.Getenv("FLEETRUNE_SNAPSHOT_ROUNDS"); s != "" {
		if _, err := fmt.Sscan(s, &rounds); err != nil {
			t.Fatal(err)
		}
	}
	for seed := 0; seed < rounds; seed++ {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			base, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			src, dst := filepath.Join(base, "site"), filepath.Join(base, "copy")
			tableSite(t, src)
			out, ok := copyForm(t, base, dst, fmt.Sprintf("broken %d", seed), "")
			if !ok {
				if !strings.Contains(out, "snapshot-sftp.sh: ") {
					t.Errorf("no reason given: %s", out)
				}
				return
			}
			live, _, _ := tableScan(t, src, data)
			if got, _, _ := tableScan(t, dst, data); got != live {
				t.Errorf("the scans differ:\nsite %s\ncopy %s\n%s", live, got, out)
			}
		})
	}
}

// A name with a line end is one entry on two lines, and the script says what to
// look for. A name that looks like the end of the columns is no problem.
func TestSnapshotSFTPNamesRefused(t *testing.T) {
	needScan(t)
	for name, want := range map[string]string{
		"a\nb":                        "line end",
		"a\n":                         "line end",
		"wp-content/plugins/a\nb.php": "line end",
		"wp-content/plugins/one/a\n":  "line end",
		"wp-content/themes/\n\na":     "line end",
	} {
		base, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		src, dst := filepath.Join(base, "site"), filepath.Join(base, "copy")
		tableSite(t, src)
		writeFile(t, src+"/"+name, "x")
		out, ok := copyForm(t, base, dst, "mode .", "nothing")
		folder := "'wp-content/"
		if !strings.Contains(name, "/") {
			folder = "'site'"
		}
		if ok || !strings.Contains(out, want) || !strings.Contains(out, folder) {
			t.Errorf("%q: ok=%v, want %q and %q\n%s", name, ok, want, folder, out)
		}
	}
	// Two entries on one line, of which only the second is whole.
	for _, tc := range [][2]string{
		{"joined", "license.txt\n"}, {"joined", "wp-content/plugins/one\n"}, {"joined", "wp-content/themes/group/.\n"},
		{"glued", "composer.lock\n"}, {"glued", "wp-content/plugins/one\n"}, {"glued2", "composer.lock\n"}, {"glued3", "composer.lock\n"}, {"glued2", "wp-content/plugins/one\n"},
	} {
		form, only := tc[0], tc[1]
		base, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		tableSite(t, filepath.Join(base, "site"))
		if out, ok := copyForm(t, base, filepath.Join(base, "copy"), form, only); ok || !strings.Contains(out, "in the list of ") {
			t.Errorf("%s after %q: ok=%v\n%s", form, only, ok, out)
		}
	}
	// Where a name begins is known.
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	src, dst := filepath.Join(base, "site"), filepath.Join(base, "copy")
	tableSite(t, src)
	for _, name := range []string{"x 5 Dec 17  2020 y", "5 Dec 17  2020 Dec 17  2020 wp-content", "5 Dec 17  2020 x"} {
		writeFile(t, src+"/"+name, "x")
		writeFile(t, src+"/wp-content/plugins/"+name+"/a.php", pluginHeader("1.0"))
	}
	if out, ok := copyForm(t, base, dst, "mode .", "nothing"); !ok || scanResult(t, src) != scanResult(t, dst) {
		t.Errorf("ok=%v\n%s", ok, out)
	}
}
