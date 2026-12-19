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
	crlf := fields[0] + " " + fields[1] + "\r\n"
	writeFile(t, pub, crlf)
	if r := collector(t, nil, "authorize", pub, "/srv/my site"); r.code != 0 || r.stdout != first {
		t.Errorf("CRLF: %d %q", r.code, r.out())
	}
	for _, bad := range []string{crlf + crlf, string(raw) + string(raw), "ssh-ed25519 bogus\n", "command=\"id\" " + string(raw)} {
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
if [ "${SSH_AUTH_SOCK+set}" = set ]; then echo "$*" >> "$CALLS.agent"; fi
if [ "$OLD_SSH" = yes ]; then
  # Older clients stop at an unknown option. IgnoreUnknown cannot
  # cover an option the client has already read.
  ignore=
  for option do
    case "$option" in
      -oIgnoreUnknown=*) ignore=",${option#*=}," ;;
      -oKnownHostsCommand=*) case "$ignore" in *,knownhostscommand,*) ;; *) exit 255 ;; esac ;;
      -oSecurityKeyProvider=*) case "$ignore" in *,securitykeyprovider,*) ;; *) exit 255 ;; esac ;;
    esac
  done
  [ "$1" = -oIgnoreUnknown=knownhostscommand,securitykeyprovider ] || exit 255
fi
case " $* " in *" -G "*)
  echo "$*" >> "$CALLS.config"
  exec "$OPENSSH" "$@" ;;
esac
echo "$*" >> "$CALLS"
for last do :; done
case " $* " in
  *" -W 127.0.0.1:22 "*)
    case "$FAULT" in
      forward) exit 0 ;;
      forward-offline) exit 255 ;;
      forward-connect) echo "channel 0: open failed: connect failed: Connection refused" >&2; exit 255 ;;
      forward-banner) echo "SSH-2.0-test" ;;
      forward-hang) touch "$CALLS.hang"; exec "$REAL_SLEEP" 65 ;;
    esac
    echo "channel 12: open failed: administratively prohibited: open failed" >&2
    echo "stdio forwarding failed" >&2
    [ "$FAULT" != forward-jump ] || echo "kex_exchange_identification: Connection closed by remote host" >&2
    [ "$FAULT" != forward-success ] || exit 0
    exit 255 ;;
  *" -tt "*)
    [ "$FAULT" != tty ] || exit 0
    [ "$FAULT" != tty-offline ] || exit 255
    echo "PTY allocation request failed on channel 0" >&2
    exit 255 ;;
esac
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
if [ "$FAULT" = "$what-perl" ]; then
  echo "$MESSAGE" >&2
  exit 255
fi
if [ "$FAULT" = perl ]; then
  case "$what" in
    shell) why="true is not rsync" ;;
    outside) why="Do not use .. in any path!" ;;
    write) why="sending to read-only server not allowed" ;;
  esac
  echo "/usr/bin/rrsync: $why" >&2
  exit 255
fi
[ "$FAULT" != "$what-unrelated" ] || why="invalid command line: read-only file system outside the transfer"
[ "$FAULT" != "$what-missing" ] || why="../: no such file or directory"
echo "rrsync error: $why" >&2
[ "$FAULT" != "$what-transport" ] || exit 255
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
			"ControlPath=none", "ControlMaster=no", "ControlPersist=no", "ForwardAgent=no", "CertificateFile=none", "example.com",
			"PKCS11Provider=none", "KnownHostsCommand=none", "SecurityKeyProvider=internal"} {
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
	calls := checkCollectorCalls(t, key, log, 6)
	for _, want := range []string{"./web/wp/wp-includes/version.php", " -n", "./.fleetrune-probe", "../", " true", " -N -W 127.0.0.1:22 reader@example.com", " -tt reader@example.com true"} {
		if !strings.Contains(calls, want) {
			t.Errorf("missing %q in %s", want, calls)
		}
	}
	if r := verify("perl"); r.code != 0 {
		t.Errorf("Perl rrsync: %d %s", r.code, r.out())
	}
	for _, tt := range []struct {
		fault, message string
		want           int
	}{
		{"write-perl", "/usr/local/bin/rrsync sending to read-only server not allowed", 0},
		{"write-perl", "rrsync sending to read-only server not allowed", 0},
		{"outside-perl", "Do not use .. in any path!", 0},
		{"write-perl", "other rrsync sending to read-only server not allowed", 1},
		{"write-perl", "other/rrsync sending to read-only server not allowed", 1},
		{"write-perl", "rrsync sending to read-only server is not allowed", 1},
		{"write-perl", "rrsync sending to read-only server not allowed!", 1},
		{"write-perl", "sending to read-only server not allowed", 1},
		{"write-perl", "Do not use .. in any path!", 1},
		{"outside-perl", "warning: Do not use .. in any path!", 1},
		{"outside-perl", "Do not use .. in any path! extra", 1},
		{"outside-perl", "Do not use xx in any path!", 1},
		{"outside-perl", "do not use .. in any path!", 1},
		{"shell-perl", "Do not use .. in any path!", 1},
	} {
		r := collector(t, append(env, "FAULT="+tt.fault, "MESSAGE="+tt.message), "verify", "--core-dir=web/wp", key, "reader@example.com")
		if r.code != tt.want {
			t.Errorf("%s %q: %d %s", tt.fault, tt.message, r.code, r.out())
		}
	}
	for _, fault := range []string{"read", "write", "outside", "shell", "write-offline", "outside-offline", "shell-offline", "outside-missing",
		"write-unrelated", "outside-unrelated", "shell-unrelated", "shell-transport",
		"forward-jump", "forward", "forward-success", "forward-offline", "forward-connect", "forward-banner", "tty", "tty-offline"} {
		if r := verify(fault); r.code != 1 {
			t.Errorf("%s: %d %s", fault, r.code, r.out())
		}
	}
}

func TestCollectorVerifyTimeout(t *testing.T) {
	env, key, log := collectorServer(t, site("standard"))
	// Let only the watchdog finish early. A hung SSH outlives the test guard.
	sleep := filepath.Join(filepath.Dir(key), "sleep")
	writeFile(t, sleep, `#!/bin/sh
while [ ! -f "$CALLS.hang" ]; do "$REAL_SLEEP" 0.1; done
`)
	if err := os.Chmod(sleep, 0o700); err != nil {
		t.Fatal(err)
	}
	env = append(env, "REAL_SLEEP="+needTool(t, "sleep"), "FAULT=forward-hang")
	if r := collector(t, env, "verify", key, "reader@example.com"); r.code != 1 || !strings.Contains(r.out(), "forward") {
		t.Fatalf("hung forward: %d %s", r.code, r.out())
	}
	if _, err := os.Stat(log + ".hang"); err != nil {
		t.Fatal(err)
	}
}

func TestCollectorRsync(t *testing.T) {
	env, key, _ := collectorServer(t, site("standard"))
	path := key + "-rsync"
	writeFile(t, path, `#!/bin/sh
echo "$*" >> "$CALLS.rsync"
exec "$REAL" "$@"
`)
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	env = append(env, "FLEETRUNE_RSYNC="+path)
	if r := collector(t, env, "verify", key, "reader@example.com"); r.code != 0 {
		t.Fatal(r.out())
	}
	copySite := snapshotScript(t, "rsync", env...)
	if out, ok := copySite("reader@example.com:.", filepath.Join(t.TempDir(), "shop"), "--identity="+key); !ok {
		t.Fatal(out)
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(key), "calls.rsync"))
	if err != nil || strings.Count(string(raw), "\n") != 6 {
		t.Errorf("FLEETRUNE_RSYNC: %v\n%s", err, raw)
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

func TestCollectorSSHOptions(t *testing.T) {
	env, key, log := collectorServer(t, site("standard"))
	config := key + ".config"
	writeFile(t, config, "Host shop\n    HostName example.com\n")
	env = append(env, "OPENSSH="+needTool(t, "ssh"), "SSH_AUTH_SOCK="+key+".socket")
	for _, old := range []string{"no", "yes"} {
		login := append(env, "OLD_SSH="+old)
		if r := collector(t, login, "verify", "--ssh-config="+config, key, "reader@shop"); r.code != 0 {
			t.Errorf("old SSH %s, verify: %d %s", old, r.code, r.out())
		}
		copySite := snapshotScript(t, "rsync", login...)
		if out, ok := copySite("reader@example.com:.", filepath.Join(t.TempDir(), "shop"), "--identity="+key); !ok {
			t.Errorf("old SSH %s, copy: %s", old, out)
		}
	}
	if _, err := os.Stat(log + ".agent"); !os.IsNotExist(err) {
		t.Error("ssh inherited SSH_AUTH_SOCK")
	}
}

func TestCollectorJump(t *testing.T) {
	env, key, log := collectorServer(t, site("standard"))
	env = append(env, "OPENSSH="+needTool(t, "ssh"))
	config := key + ".config"
	verify := func(settings string) result {
		writeFile(t, config, settings)
		return collector(t, env, "verify", "--ssh-config="+config, key, "reader@shop")
	}
	const shop = "Host shop\n    ProxyJump jump\n"
	const jump = "Host jump\n"
	const identity = "    IdentityFile /keys/jump\n"
	const both = "    IdentitiesOnly yes\n    BatchMode yes\n"
	for _, tt := range []struct{ settings, want string }{
		{jump + identity + "    BatchMode yes\n" + shop, "IdentitiesOnly yes"},
		{shop + jump + identity + "    IdentitiesOnly yes\n", "BatchMode yes"},
		{jump + identity + "Host shop\n" + both, "IdentitiesOnly yes"},
		{identity + both + shop + jump + both, "IdentityFile"},
		{shop + both + jump, "BatchMode yes"},
		{jump + both + jump + identity + shop, "IdentitiesOnly yes"},
		{shop, "ProxyJump"},
		{shop + "Host Jump\n" + both, "ProxyJump"},
		{jump + both + "    ForwardAgent yes\n" + shop, "ForwardAgent no"},
		{shop + jump + "    IdentitiesOnly no\n    BatchMode yes\n", "IdentitiesOnly yes"},
		{shop + jump + "    BatchMode no\n    IdentitiesOnly yes\n", "BatchMode yes"},
		// Without its own key the jump offers ~/.ssh/id_* to the gateway.
		{shop + jump + both, "own IdentityFile"},
		{jump + identity + both + "Host jump2\n" + both + "Host jump\n    ProxyJump jump2\n" + both + identity + shop, "own IdentityFile"},
		{jump + identity + both + jump + both + shop, "own IdentityFile"},
	} {
		if r := verify(tt.settings); r.code != 1 || !strings.Contains(r.stderr, tt.want) {
			t.Errorf("%q: want refusal with %q, got %d %s", tt.settings, tt.want, r.code, r.out())
		}
	}
	for _, name := range []string{log + ".config", log} {
		if _, err := os.Stat(name); !os.IsNotExist(err) {
			t.Errorf("ran ssh with unsafe jump settings: %s", name)
		}
	}
	if r := verify(shop + jump + identity + "    \"IdentitiesOnly\" yes\n    batchmode=YES # no prompts\n"); r.code != 0 {
		t.Errorf("jump after destination: %d %s", r.code, r.out())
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
    HostName 2001:db8::1
    User relay
    IdentityFile /keys/jump
    IdentitiesOnly yes
    PreferredAuthentications publickey
    BatchMode yes
    StrictHostKeyChecking yes
    ForwardAgent no
Host shop
    "HoStNaMe" example.org
    Port=2200
    ProxyJump jump
    UserKnownHostsFile /keys/known
    ConnectTimeout 300
    ServerAliveInterval 15
    ServerAliveCountMax 2
`
	verify := func() result {
		return collector(t, env, "verify", "--ssh-config="+config, "--core-dir=web/wp", "--port=2222", key, "reader@shop")
	}
	// With both login settings present, ssh -G must still catch an extra key.
	writeFile(t, config, settings+"    IdentitiesOnly yes\n    BatchMode yes\n    IdentityFile /keys/other\n")
	if r := verify(); r.code != 1 || !strings.Contains(r.stderr, "use only the collection key") {
		t.Errorf("extra key: %d %s", r.code, r.out())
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
	for _, other := range []string{
		`"ProxyCommand" false`, `"KnownHostsCommand" false`, `"Match" exec "true"`,
		"\"Match\" command \"rsync*\"\n    IdentityFile /keys/other", "Match all", `"iNclUde"=/keys/more`,
		"PKCS11Provider /lib/key", "SecurityKeyProvider /lib/key", "IdentityAgent /keys/socket",
		"LocalCommand true", "RemoteCommand true", "ControlMaster auto", "ControlPath /keys/socket",
		"ControlPersist yes", "ForwardAgent yes", "BatchMode no", "IdentitiesOnly no",
		"StrictHostKeyChecking no", "PreferredAuthentications password", "IgnoreUnknown *",
		"IgnoreUnknown knownhostscommand,securitykeyprovider", "KnownHostsCommand none", "SecurityKeyProvider internal",
		"\t\"pRoXyCoMmAnD\" = false", `"mAtCh"=exec "true"`, "ProxyJump jump;true",
	} {
		writeFile(t, config, settings+"    "+other+"\n")
		writeFile(t, log+".config", "")
		if r := verify(); r.code != 1 {
			t.Errorf("%s: %d %s", other, r.code, r.out())
		}
		if raw, err := os.ReadFile(log + ".config"); err != nil || len(raw) != 0 {
			t.Errorf("ran ssh -G for %s: %v %s", other, err, raw)
		}
	}
	writeFile(t, config, settings)
	if r := verify(); r.code != 0 {
		t.Fatalf("verify: %d %s", r.code, r.out())
	}
	raw, err := os.ReadFile(log)
	if err != nil || strings.Count(string(raw), "\n") != 6 {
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
	if !strings.Contains(fleetrune(t, "help", "snapshots").stdout, "--content-dir=") {
		t.Error("no content directory option in help snapshots")
	}
	for _, opt := range []string{"--port=", "--ssh-config=", "--rrsync=", "--from=", "FLEETRUNE_RSYNC", "IdentitiesOnly yes", "BatchMode yes"} {
		if !strings.Contains(collector(t, nil, "--help").stdout, opt) || !strings.Contains(fleetrune(t, "help", "snapshots").stdout, opt) {
			t.Errorf("missing %s in collector help", opt)
		}
	}
}

func TestCollectorSchedules(t *testing.T) {
	for name, want := range map[string][]string{
		"collector.cron":                    {"0 2 * * *", "fetch-data.sh", "30 3 * * *", "nightly.sh"},
		"launchd/com.fleetrune.fetch.plist": {"$HOME/fleetrune/scripts/fetch-data.sh"},
		"systemd/fleetrune-snapshot.timer":  {"OnCalendar=*-*-* 03:30:00", "Persistent=true"},
		"systemd/fleetrune-collect.service": {"User=fleetrune-collect", "check-sites.sh --copy-only /var/lib/fleetrune-collect",
			"RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX", "ReadWritePaths=/var/lib/fleetrune-collect/snapshots\n"},
		"systemd/fleetrune-snapshot.service": {"User=fleetrune-scan", "Requires=fleetrune-collect.service", "After=fleetrune-collect.service",
			"nightly.sh /var/lib/fleetrune-scan/run", "PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX",
			"InaccessiblePaths=/var/lib/fleetrune-collect/.ssh", "ReadWritePaths=/var/lib/fleetrune-scan/run\n"},
	} {
		raw, err := os.ReadFile(filepath.Join(repoRoot, "examples", name))
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(name, ".service") {
			want = append(want, "NoNewPrivileges=yes", "ProtectSystem=strict", "PrivateTmp=yes", "ProtectHome=yes", "PrivateDevices=yes", "CapabilityBoundingSet=\n", "UMask=0077",
				"ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectControlGroups=yes", "SystemCallFilter=@system-service", "MemoryMax=512M", "TasksMax=64")
		}
		for _, s := range want {
			if !strings.Contains(string(raw), s) {
				t.Errorf("%s lacks %q", name, s)
			}
		}
	}
}
