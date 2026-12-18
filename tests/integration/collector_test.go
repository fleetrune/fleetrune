package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func collector(t *testing.T, env []string, args ...string) result {
	t.Helper()
	return runBin(t, needTool(t, "sh"), runOpts{env: append(cleanEnv(), env...)},
		append([]string{"examples/setup-collector.sh"}, args...)...)
}

func TestCollectorKey(t *testing.T) {
	needTool(t, "ssh-keygen")
	key := filepath.Join(t.TempDir(), "read")
	if r := collector(t, nil, "keygen", key); r.code != 0 {
		t.Fatalf("keygen: %s", r.out())
	}
	if info, err := os.Stat(key); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("private key: %v %v", info, err)
	}
	if r := collector(t, nil, "keygen", key); r.code != 1 {
		t.Error("did not refuse to replace a key")
	}
	pub := key + ".pub"
	raw, err := os.ReadFile(pub)
	if err != nil || !strings.HasPrefix(string(raw), "ssh-ed25519 ") {
		t.Fatalf("public key: %s %v", raw, err)
	}
	fields := strings.Fields(string(raw))
	end := " ssh-ed25519 " + fields[1] + "\n"
	first := `restrict,command="/usr/bin/rrsync -ro '/srv/my site'"` + end
	second := `restrict,command="/usr/bin/rrsync -ro '/srv/site-2'"` + end
	if r := collector(t, nil, "authorize", pub, "/srv/my site", "/srv/site-2"); r.code != 0 || r.stdout != first+second {
		t.Errorf("authorize: %d %q", r.code, r.out())
	}
	if r := collector(t, nil, "authorize", "--from=203.0.113.7", pub, "/srv/my site"); r.code != 0 || r.stdout != `from="203.0.113.7",`+first {
		t.Errorf("from: %d %q", r.code, r.out())
	}
	for _, site := range []string{"", "/", "//", ".", "site", "/a/..", "/./a", "/a//b", "/a/", "/a'b", "/a\"b", "/a\\b", "/a\nb", "/a\tb", "/a;id", "/$(id)", "/a*"} {
		if r := collector(t, nil, "authorize", pub, "/srv/ok", site); r.code != 2 || r.stdout != "" {
			t.Errorf("%q: %d %q", site, r.code, r.out())
		}
	}
	for _, from := range []string{"", "*", "999.1.1.1", "203.0.113.7\n", `x",command="id`} {
		if r := collector(t, nil, "authorize", "--from="+from, pub, "/srv/site"); r.code != 2 || r.stdout != "" {
			t.Errorf("from %q: %d %q", from, r.code, r.out())
		}
	}
	for _, bad := range []string{string(raw) + string(raw), "ssh-ed25519 bogus\n", "command=\"id\" " + string(raw)} {
		writeFile(t, pub, bad)
		if r := collector(t, nil, "authorize", pub, "/srv/site"); r.code != 2 || r.stdout != "" {
			t.Errorf("bad public key: %d %q", r.code, r.out())
		}
	}
}

// A local rsync at both ends. The stand-in for ssh permits only the read
// commands, or lets through one more request to test that verify notices.
func collectorServer(t *testing.T, root string) (env []string, key, log string) {
	t.Helper()
	bin := t.TempDir()
	key, log = filepath.Join(bin, "read"), filepath.Join(bin, "calls")
	writeFile(t, key, "synthetic\n")
	writeFile(t, filepath.Join(bin, "ssh"), `#!/bin/sh
echo "$*" >> "$CALLS"
for last do :; done
case "$last" in
  true) what=shell; why='SSH_ORIGINAL_COMMAND does not run rsync' ;;
  ../) what=outside; why='do not use .. in a path' ;;
  ./.fleetrune-probe) what=write; why='sending to read-only server is not allowed' ;;
  ./*)
    [ "$FAULT" != read ] || exit 255
    while [ "$#" -gt 0 ] && [ "$1" != --server ]; do shift; done
    [ "$#" -gt 0 ] && cd "$ROOT" || exit 1
    exec "$REAL" "$@" ;;
  *) exit 99 ;;
esac
[ "$FAULT" != "$what-offline" ] || exit 255
[ "$FAULT" != "$what" ] || exit 0
[ "$FAULT" != "$what-missing" ] || why="../: no such file or directory"
echo "rrsync error: $why" >&2
exit 1
`)
	if err := os.Chmod(filepath.Join(bin, "ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	return []string{"PATH=" + bin + ":" + filepath.Dir(scanBin) + ":" + os.Getenv("PATH"), "ROOT=" + root,
		"REAL=" + needTool(t, "rsync"), "CALLS=" + log, "RSYNC_RSH=false"}, key, log
}

func checkCollectorCalls(t *testing.T, key, log string, n int) string {
	t.Helper()
	raw, err := os.ReadFile(log)
	if err != nil || strings.Count(string(raw), "\n") != n {
		t.Fatalf("want %d ssh calls: %v\n%s", n, err, raw)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		for _, want := range []string{"-F /dev/null", "IdentityFile=" + key, "IdentitiesOnly=yes", "PreferredAuthentications=publickey", "BatchMode=yes", "StrictHostKeyChecking=yes", "example.com"} {
			if !strings.Contains(line, want) {
				t.Errorf("missing %q in %s", want, line)
			}
		}
	}
	return string(raw)
}

func TestCollectorVerify(t *testing.T) {
	env, key, log := collectorServer(t, site("bedrock"))
	verify := func(fault string) result {
		return collector(t, append(env, "FAULT="+fault), "verify", "--core-dir=web/wp", key, "reader@example.com")
	}
	if r := verify(""); r.code != 0 {
		t.Fatalf("verify: %d %s", r.code, r.out())
	}
	calls := checkCollectorCalls(t, key, log, 4)
	for _, want := range []string{"./web/wp/wp-includes/version.php", " -n", "./.fleetrune-probe", "../", " true"} {
		if !strings.Contains(calls, want) {
			t.Errorf("missing %q in %s", want, calls)
		}
	}
	for _, fault := range []string{"read", "write", "outside", "shell", "write-offline", "outside-offline", "shell-offline", "outside-missing"} {
		if r := verify(fault); r.code != 1 {
			t.Errorf("%s: %d %s", fault, r.code, r.out())
		}
	}
}

func TestCollectorVerifyArguments(t *testing.T) {
	env, key, log := collectorServer(t, site("standard"))
	for _, args := range [][]string{
		{key, "-oProxyCommand=id"}, {key, "user@example.com:site"}, {key, "reader@-oX"},
		{key + " -F /tmp/file", "reader@example.com"}, {"--core-dir=../wp", key, "reader@example.com"},
	} {
		if r := collector(t, env, append([]string{"verify"}, args...)...); r.code != 2 {
			t.Errorf("%q: %d %s", args, r.code, r.out())
		}
	}
	if _, err := os.Stat(log); !os.IsNotExist(err) {
		t.Error("ran ssh with invalid arguments")
	}
}

func TestCollectorHosting(t *testing.T) {
	run := exampleScript(t, "check-sites.sh")
	base := t.TempDir()
	sampleData(t, filepath.Join(base, "data"), time.Hour)
	env, key, log := collectorServer(t, site("subdir"))
	list := filepath.Join(base, "hosting.txt")
	old := "old rsync " + site("standard") + "\n"
	for _, bad := range []string{
		"sftp --identity=" + key + " reader@example.com:./",
		"rsync --identity= reader@example.com:./",
		"rsync --identity=/x;id reader@example.com:./",
		"rsync --identity=" + key + " --identity=" + key + " reader@example.com:./",
		"rsync --identity=" + key + " reader@example.com:/srv/site",
		"rsync --identity=" + key + " " + site("standard"),
	} {
		writeFile(t, list, old+"bad "+bad+"\n")
		if out, code := run(env, base); code != 2 || strings.Contains(out, "copying") {
			t.Errorf("%s: exit %d\n%s", bad, code, out)
		}
	}
	writeFile(t, list, old+"shop rsync --core-dir=wp --identity="+key+" --content-dir=content reader@example.com:./\n")
	if out, code := run(env, base); code != 1 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	checkCollectorCalls(t, key, log, 3)
	raw, err := os.ReadFile(filepath.Join(base, "scan-list.txt"))
	if err != nil || strings.Contains(string(raw), key) || !strings.Contains(string(raw), "shop\t"+base+"/snapshots/shop\t--core-dir=wp --content-dir=content") {
		t.Fatalf("scan list: %v\n%s", err, raw)
	}
	if out, code := run(append(env, "FAULT=read"), base); code != 4 || !strings.Contains(out, "shop: COPY FAILED") || !strings.Contains(out, "old: partial") {
		t.Errorf("failed copy: exit %d\n%s", code, out)
	}
}

func TestCollectorSnapshot(t *testing.T) {
	env, key, log := collectorServer(t, site("standard"))
	copySite := snapshotScript(t, "rsync", env...)
	dst := filepath.Join(t.TempDir(), "snapshot")
	for _, src := range []string{"reader@example.com:..", "reader@example.com:", "-oProxyCommand=x:", "reader@-oX:", "reader@example.com::module", site("standard")} {
		if _, ok := copySite(src, dst, "--identity="+key); ok {
			t.Errorf("accepted %q", src)
		}
	}
	if out, ok := copySite("reader@example.com:.", dst, "--identity="+key); !ok {
		t.Fatalf("snapshot: %s", out)
	}
	checkCollectorCalls(t, key, log, 3)
	if scanResult(t, dst) != scanResult(t, site("standard")) {
		t.Error("different scan of the copy")
	}
	if !strings.Contains(fleetrune(t, "help", "snapshots").stdout, "--identity=") {
		t.Error("no restricted key in help snapshots")
	}
}
