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
	local := strings.Replace(first, "/usr/bin/", "/usr/local/bin/", 1)
	if r := collector(t, nil, "authorize", "--rrsync=/usr/local/bin/rrsync", pub, "/srv/my site"); r.code != 0 || r.stdout != local {
		t.Errorf("rrsync: %d %q", r.code, r.out())
	}
	for _, path := range []string{"", "rrsync", "/", "/usr//rrsync", "/./rrsync", "/bin/../rrsync", "/bin/", "/bin/.", "/bin/..",
		"/bin/a b", "/bin/x;id", "/bin/$(id)", "/bin/x\ny", "/bin/x'", `/bin/x"`, "/bin/%u"} {
		if r := collector(t, nil, "authorize", "--rrsync="+path, pub, "/srv/shop"); r.code != 2 || r.stdout != "" {
			t.Errorf("rrsync %q: %d %q", path, r.code, r.out())
		}
	}
	for _, opt := range []string{"--from=192.0.2.1", "--rrsync=/bin/rrsync"} {
		if r := collector(t, nil, "authorize", opt, opt, pub, "/srv/shop"); r.code != 2 || r.stdout != "" {
			t.Errorf("duplicate %q: %d %q", opt, r.code, r.out())
		}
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
	t.Run("address lists", func(t *testing.T) {
		// A single IPv4 address worked before the script took lists.
		// Keep it working on a collector without a Python installation.
		if r := collector(t, fakeProgram(t, "python3", "exit 1"), "authorize", "--from=203.0.113.7", pub, "/srv/my site"); r.code != 0 || r.stdout != `from="203.0.113.7",`+first {
			t.Errorf("IPv4 without Python: %d %q", r.code, r.out())
		}
		for _, from := range []string{
			"192.0.2.0/24", "192.0.2.1/32", "2001:DB8::1", "::1", "2001:db8:0:1:2:3:4:5",
			"2001:db8::/32", "::ffff:192.0.2.7/128", "0.0.0.0/0", "::/0",
			"192.0.2.7,203.0.113.0/25,2001:db8::7,2001:db8:8000::/33",
		} {
			want := `from="` + from + `",` + local
			r := collector(t, nil, "authorize", "--rrsync=/usr/local/bin/rrsync", "--from="+from, pub, "/srv/my site")
			if r.code != 0 || r.stdout != want {
				t.Errorf("from %q: %d %q", from, r.code, r.out())
			}
		}
		for _, from := range []string{
			"example.org", "!192.0.2.1", "192.0.2.*", "192.0.02.1", "1.2.3", "1.2.3.4.5", "192.0.2.1/33",
			"192.0.2.1/24", "192.0.2.0/255.255.255.0", "192.0.2.0/024", "::/129", "::/-1", "::/+1", "::/64/1",
			"2001:db8::1/64", "::/", ":::", "a::b::c", "a:b:c:d:e:f:1", "a:b:c:d:e:f:1:2:3", "12345::",
			"::gg", "fe80::1%en0", "[::1]", "::ffff:999.2.3.4", ",::1", "::1,", "::1,,::2", "::1, ::2", "::1,host",
			"192.0.2.1,::1\n", "192.0.2.1,\"::1\""} {
			if r := collector(t, nil, "authorize", "--from="+from, pub, "/srv/site"); r.code != 2 || r.stdout != "" {
				t.Errorf("from %q: %d %q", from, r.code, r.out())
			}
		}
	})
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
if [ "$1" = -G ]; then exec "$OPENSSH" "$@"; fi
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
		for _, want := range []string{"-F /dev/null", "IdentityFile=" + key, "IdentitiesOnly=yes", "PreferredAuthentications=publickey", "BatchMode=yes", "StrictHostKeyChecking=yes",
			"ControlPath=none", "ControlMaster=no", "ControlPersist=no", "ForwardAgent=no", "CertificateFile=none", "example.com"} {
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

// Resolve the actual command sent to SSH with OpenSSH, without a connection.
// Most options take the first value. Each IdentityFile adds another key.
func TestCollectorSSHConfig(t *testing.T) {
	ssh := needTool(t, "ssh")
	env, key, log := collectorServer(t, site("bedrock"))
	env = append(env, "OPENSSH="+ssh)
	config := key + ".config"
	settings := `Host jump
    IdentityFile /keys/jump
Host shop
    HostName example.org
    Port 2200
    ProxyJump jump
    UserKnownHostsFile /keys/known
    ControlMaster auto
    ControlPath /keys/socket
    ControlPersist yes
    ForwardAgent yes
    BatchMode no
    IdentitiesOnly no
    StrictHostKeyChecking no
    PreferredAuthentications password
    ConnectTimeout 300
`
	verify := func() result {
		return collector(t, env, "verify", "--ssh-config="+config, "--core-dir=web/wp", "--port=2222", key, "reader@shop")
	}
	for _, other := range []string{"IdentityFile /keys/other", "CertificateFile /keys/other-cert.pub",
		"Match command true\n    IdentityFile /keys/other", "iNcLuDe=/keys/other-config", "ProxyCommand false", "KnownHostsCommand false"} {
		writeFile(t, config, settings+"    "+other+"\n")
		if r := verify(); r.code != 1 {
			t.Errorf("%s: %d %s", other, r.code, r.out())
		}
	}
	if _, err := os.Stat(log); !os.IsNotExist(err) {
		t.Fatal("connected with another identity")
	}
	writeFile(t, config, settings)
	if r := verify(); r.code != 0 {
		t.Fatalf("verify: %d %s", r.code, r.out())
	}
	raw, err := os.ReadFile(log)
	if err != nil || strings.Count(string(raw), "\n") != 4 {
		t.Fatalf("calls: %v\n%s", err, raw)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if !strings.Contains(line, "-F "+config) || !strings.Contains(line, "shop") || !strings.Contains(line, "2222") {
			t.Errorf("wrong connection: %s", line)
		}
	}
	last := strings.Split(strings.TrimSpace(string(raw)), "\n")[3]
	r := runBin(t, ssh, runOpts{}, append([]string{"-G"}, strings.Fields(last)...)...)
	if r.code != 0 {
		t.Fatal(r.out())
	}
	for _, want := range []string{"hostname example.org", "port 2222", "proxyjump jump", "userknownhostsfile /keys/known",
		"identityfile " + key, "identitiesonly yes", "batchmode yes", "preferredauthentications publickey",
		"forwardagent no", "controlpersist no", "connecttimeout 20"} {
		if !strings.Contains(r.stdout, want+"\n") {
			t.Errorf("missing %s in ssh -G", want)
		}
	}
	if strings.Contains(r.stdout, "/keys/socket") || strings.Contains(r.stdout, "/keys/jump") ||
		!strings.Contains(last, "ControlMaster=no") || !strings.Contains(last, "StrictHostKeyChecking=yes") {
		t.Errorf("unsafe connection: %s", last)
	}
	// Without an explicit port the file supplies it. No CLI option
	// should silently put the connection back on port 22.
	if r := collector(t, env, "verify", "--core-dir=web/wp", "--ssh-config="+config, key, "reader@shop"); r.code != 0 {
		t.Fatalf("config port: %d %s", r.code, r.out())
	}
	raw, err = os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	r = runBin(t, ssh, runOpts{}, append([]string{"-G"}, strings.Fields(lines[len(lines)-1])...)...)
	if r.code != 0 || !strings.Contains(r.stdout, "\nport 2200\n") {
		t.Errorf("config port: %d %s", r.code, r.out())
	}
}

func TestCollectorLoginArguments(t *testing.T) {
	env, key, log := collectorServer(t, site("standard"))
	run := exampleScript(t, "snapshot-rsync.sh")
	dest := filepath.Join(t.TempDir(), "shop")
	for _, opt := range []string{"--port=", "--port=0", "--port=01", "--port=65536", "--port=-1", "--port=+22",
		"--port=22 -oX", "--port=9999999999999999999999", "--port=22\n", "--ssh-config=", "--ssh-config=config",
		"--ssh-config=/keys/../file", "--ssh-config=/keys/..", "--ssh-config=/keys/.", "--ssh-config=/keys/a b", "--ssh-config=/keys/%h", "--ssh-config=/keys/a;id",
		"--port=1 --port=2", "--ssh-config=/a --ssh-config=/b"} {
		opts := []string{opt}
		if strings.Contains(opt, " --") {
			opts = strings.Fields(opt)
		}
		if r := collector(t, env, append(append([]string{"verify"}, opts...), key, "reader@example.com")...); r.code != 2 {
			t.Errorf("verify %q: %d %s", opt, r.code, r.out())
		}
		if out, code := run(env, append(append([]string{"--identity=" + key}, opts...), "reader@example.com:./", dest)...); code != 2 {
			t.Errorf("snapshot %q: %d %s", opt, code, out)
		}
	}
	for _, opt := range []string{"--port=1", "--ssh-config=" + key} {
		if out, code := run(env, opt, "reader@example.com:./", dest); code != 2 {
			t.Errorf("without identity: %d %s", code, out)
		}
	}
	if r := collector(t, env, "verify", "--ssh-config="+key+".missing", key, "reader@example.com"); r.code != 1 {
		t.Errorf("missing config: %d %s", r.code, r.out())
	}
	if _, err := os.Stat(log); !os.IsNotExist(err) {
		t.Error("ran ssh with invalid arguments")
	}
}

func TestCollectorHelp(t *testing.T) {
	for _, opt := range []string{"--port=", "--ssh-config=", "--rrsync=", "--from="} {
		if !strings.Contains(collector(t, nil, "--help").stdout, opt) || !strings.Contains(fleetrune(t, "help", "snapshots").stdout, opt) {
			t.Errorf("missing %s in collector help", opt)
		}
	}
}

func TestCollectorSchedules(t *testing.T) {
	for name, want := range map[string][]string{
		"collector.cron":                   {"30 3 * * *", "nightly.sh"},
		"systemd/fleetrune-snapshot.timer": {"OnCalendar=*-*-* 03:30:00", "Persistent=true"},
		"systemd/fleetrune-collect.service": {"User=fleetrune-collect", "check-sites.sh --copy-only /var/lib/fleetrune-collect",
			"ReadWritePaths=/var/lib/fleetrune-collect/snapshots\n"},
		"systemd/fleetrune-snapshot.service": {"User=fleetrune-scan", "Requires=fleetrune-collect.service", "After=fleetrune-collect.service",
			"nightly.sh /var/lib/fleetrune-scan/run", "PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX",
			"InaccessiblePaths=/var/lib/fleetrune-collect/.ssh", "ReadWritePaths=/var/lib/fleetrune-scan/run\n"},
	} {
		raw, err := os.ReadFile(filepath.Join(repoRoot, "examples", name))
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(name, ".service") {
			want = append(want, "NoNewPrivileges=yes", "ProtectSystem=strict", "PrivateTmp=yes", "ProtectHome=yes", "PrivateDevices=yes", "CapabilityBoundingSet=\n", "UMask=0077")
		}
		for _, s := range want {
			if !strings.Contains(string(raw), s) {
				t.Errorf("%s lacks %q", name, s)
			}
		}
	}
}
