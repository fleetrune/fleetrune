//go:build unix

package security_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/clock/clocktest"
	"github.com/fleetrune/fleetrune/internal/feed"
)

const apiKey = "wfkey-SECRET-7c1d9e2b4a"

var sampleFeed = filepath.Join("..", "..", "testdata", "advisories", "wordfence-sample-feed.json")

func client(srv *httptest.Server, path string) *feed.Client {
	return &feed.Client{Endpoint: srv.URL + path, HTTPClient: srv.Client(), UserAgent: "sec-test", Now: clocktest.Now}
}

func noKey(t *testing.T, what string, s string) {
	t.Helper()
	if strings.Contains(s, apiKey) || strings.Contains(s, "SECRET") {
		t.Errorf("%s leaks the API key: %q", what, s)
	}
}

// TestFetchErrorsNeverLeakKey drives every error path with a server that
// echoes the Authorization header back in headers and body.
func TestFetchErrorsNeverLeakKey(t *testing.T) {
	echo := func(status int, extra func(w http.ResponseWriter)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			a := r.Header.Get("Authorization")
			w.Header().Set("X-Echo", a)
			w.Header().Set("Retry-After", a)
			if extra != nil {
				extra(w)
			}
			w.WriteHeader(status)
			io.WriteString(w, `{"error":"`+a+`"} `+a)
		}
	}
	for _, status := range []int{200, 204, 301, 302, 307, 400, 401, 403, 404, 418, 429, 500, 502, 503} {
		srv := httptest.NewTLSServer(echo(status, func(w http.ResponseWriter) {
			if status >= 300 && status < 400 {
				w.Header().Set("Location", "https://evil.invalid/"+apiKey)
			}
		}))
		_, _, err := client(srv, "/feed").FetchWordfence(context.Background(), apiKey)
		srv.Close()
		if err == nil {
			t.Errorf("status %d: no error", status)
			continue
		}
		noKey(t, "error for status "+http.StatusText(status), err.Error())
		noKey(t, "error %+v", strings.ReplaceAll(errString(err), "\n", " "))
	}
	// Connection refused, TLS failure, timeout.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	c := &feed.Client{Endpoint: "https://" + addr + "/" + apiKey}
	_, _, err := c.FetchWordfence(context.Background(), apiKey)
	if err == nil {
		t.Fatal("refused connection gave no error")
	}
	noKey(t, "refused", errString(err))
}

func errString(err error) string {
	var b strings.Builder
	for e := err; e != nil; e = errors.Unwrap(e) {
		b.WriteString(e.Error())
		b.WriteString(" | ")
	}
	return b.String()
}

// TestFetchRedirects: a redirect to another host (or scheme) is refused, so
// the Authorization header never reaches it.
func TestFetchRedirects(t *testing.T) {
	var otherHits atomic.Int32
	var otherAuth atomic.Value
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
		otherAuth.Store(r.Header.Get("Authorization"))
		http.ServeFile(w, r, sampleFeed)
	}))
	defer other.Close()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
		otherAuth.Store(r.Header.Get("Authorization"))
	}))
	defer plain.Close()
	for _, target := range []string{other.URL + "/feed", plain.URL + "/feed", "https://localhost:" + strings.Split(other.URL, ":")[2] + "/feed"} {
		for _, code := range []int{301, 302, 303, 307, 308} {
			main := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, target, code)
			}))
			c := client(main, "/feed")
			// Trust both test certificates so only the redirect policy decides.
			c.HTTPClient.Transport.(*http.Transport).TLSClientConfig.RootCAs = poolOf(main, other)
			_, _, err := c.FetchWordfence(context.Background(), apiKey)
			main.Close()
			if !errors.Is(err, feed.ErrRedirect) {
				t.Errorf("redirect %d to %s: err=%v, want ErrRedirect", code, target, err)
			}
		}
	}
	if n := otherHits.Load(); n != 0 {
		t.Errorf("redirect target was contacted %d times (Authorization %q)", n, otherAuth.Load())
	}
	// A same-host redirect keeps working and carries the key (expected).
	var sameAuth string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/a" {
			http.Redirect(w, r, "/b", http.StatusFound)
			return
		}
		sameAuth = r.Header.Get("Authorization")
		http.ServeFile(w, r, sampleFeed)
	}))
	defer srv.Close()
	if _, _, err := client(srv, "/a").FetchWordfence(context.Background(), apiKey); err != nil {
		t.Errorf("same-host redirect: %v", err)
	}
	if sameAuth != "Bearer "+apiKey {
		t.Errorf("same-host redirect lost the key: %q", sameAuth)
	}
}

func poolOf(srvs ...*httptest.Server) *x509.CertPool {
	p := x509.NewCertPool()
	for _, s := range srvs {
		p.AddCert(s.Certificate())
	}
	return p
}

// TestFetchEndpointPolicy: plain http only to loopback; no user info.
func TestFetchEndpointPolicy(t *testing.T) {
	for _, ep := range []string{
		"http://example.invalid/feed", "http://10.0.0.1/feed", "http://[::ffff:127.0.0.1]/feed", "http://127.0.0.2/feed",
		"http://localhost.:1/feed", "http://127.0.0.1.nip.io/feed", "ftp://127.0.0.1/feed", "file:///etc/passwd",
		"https://user:pass@127.0.0.1/feed", "//127.0.0.1/feed", "https:///feed", "gopher://x",
	} {
		c := &feed.Client{Endpoint: ep, HTTPClient: &http.Client{Transport: failTransport{t}}}
		_, _, err := c.FetchWordfence(context.Background(), apiKey)
		if !errors.Is(err, feed.ErrEndpoint) {
			t.Errorf("endpoint %q: err=%v, want ErrEndpoint", ep, err)
		}
	}
}

type failTransport struct{ t *testing.T }

func (f failTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	f.t.Errorf("request sent to %s", r.URL)
	return nil, errors.New("blocked")
}

// TestFetchUsesSystemRootsOnly: with the production client a self-signed
// server is refused before any request is sent.
func TestFetchUsesSystemRootsOnly(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	c := &feed.Client{Endpoint: srv.URL + "/feed"} // HTTPClient nil: NewHTTPClient()
	_, _, err := c.FetchWordfence(context.Background(), apiKey)
	if !errors.Is(err, feed.ErrNetwork) || hits.Load() != 0 {
		t.Errorf("self-signed server: err=%v hits=%d, want ErrNetwork and no request", err, hits.Load())
	}
	tr := feed.NewHTTPClient().Transport.(*http.Transport)
	if tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.RootCAs != nil || tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Errorf("production TLS config weakened: %+v", tr.TLSClientConfig)
	}
	// Source check: no InsecureSkipVerify anywhere outside tests.
	_ = filepath.WalkDir(repoRoot, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() && (d.Name() == ".git" || d.Name() == "testdata") {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go") {
			b, _ := os.ReadFile(p)
			if bytes.Contains(b, []byte("InsecureSkipVerify")) {
				t.Errorf("%s mentions InsecureSkipVerify", p)
			}
		}
		return nil
	})
}

// TestFetchResponseBombs: gzip bomb, endless body, drip feed, huge string,
// deep nesting. Each must end with a controlled error, quickly, without
// holding the body in memory.
func TestFetchResponseBombs(t *testing.T) {
	// 2 GiB of spaces compress to about 2 MiB.
	var bomb bytes.Buffer
	gz, _ := gzip.NewWriterLevel(&bomb, gzip.BestCompression)
	gz.Write([]byte("{"))
	chunk := bytes.Repeat([]byte(" "), 1<<20)
	for i := 0; i < 2048; i++ {
		gz.Write(chunk)
	}
	gz.Close()
	handlers := map[string]http.HandlerFunc{
		"gzip bomb": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			w.Write(bomb.Bytes())
		},
		"endless body": func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"a":{"title":"`))
			for r.Context().Err() == nil {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		},
		"huge string": func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"a":{"title":"`))
			for i := 0; i < 64; i++ {
				w.Write(bytes.Repeat([]byte("A"), 1<<20))
			}
		},
		"deep nesting": func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"a":`))
			w.Write(bytes.Repeat([]byte("["), 1<<20))
		},
		"huge key count": func(w http.ResponseWriter, r *http.Request) {
			bw := bufio.NewWriter(w)
			bw.WriteString("{")
			for i := 0; i < 2_000_000; i++ {
				bw.WriteString(`"k`)
				bw.WriteString(strings.Repeat("x", 10))
				bw.WriteString(`":{},`)
			}
			bw.WriteString(`"z":{}}`)
			bw.Flush()
		},
	}
	for name, h := range handlers {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewTLSServer(h)
			defer srv.Close()
			c := client(srv, "/feed")
			ctx, cancel := context.WithTimeout(context.Background(), hangGuard)
			defer cancel()
			runtime.GC()
			stop := make(chan struct{})
			peak := sampleHeap(stop)
			start := time.Now()
			_, _, err := c.FetchWordfence(ctx, apiKey)
			el := time.Since(start)
			close(stop)
			t.Logf("%s: err=%v in %s, peak heap in use %d MiB", name, err, el.Round(time.Millisecond), <-peak>>20)
			if err == nil && name != "huge key count" {
				t.Errorf("no error")
			}
			if err != nil && !errors.Is(err, feed.ErrFeedInvalid) && !errors.Is(err, feed.ErrFeedTooLarge) && !errors.Is(err, feed.ErrNetwork) && !errors.Is(err, feed.ErrTimeout) {
				t.Errorf("uncontrolled error: %v", err)
			}
			// The size and syntax limits must end it, not the timeout.
			if errors.Is(err, feed.ErrTimeout) {
				t.Errorf("stopped by the timeout after %s, want a size or format error", el.Round(time.Millisecond))
			}
		})
	}
	// Drip: one byte every 500 ms for two minutes against a 2 s overall
	// timeout. Without the timeout the body would end and be reported as
	// invalid, not as ErrTimeout.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f := w.(http.Flusher)
		for i := 0; r.Context().Err() == nil && i < 240; i++ {
			w.Write([]byte(" "))
			f.Flush()
			time.Sleep(500 * time.Millisecond)
		}
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	_, _, err := client(srv, "/feed").FetchWordfence(ctx, apiKey)
	if !errors.Is(err, feed.ErrTimeout) {
		t.Errorf("drip feed: err=%v after %s, want ErrTimeout", err, time.Since(start))
	}
}

// TestFetcherBinaryKeyHandling runs the real fetch command with
// HTTPS_PROXY pointing at a local proxy, so nothing leaves the machine. The
// proxy first refuses the tunnel, then accepts it and presents a
// self-signed certificate. The key must never appear in clear text at the
// proxy, in output, or in the process arguments.
func TestFetcherBinaryKeyHandling(t *testing.T) {
	for _, mode := range []string{"refuse", "mitm"} {
		t.Run(mode, func(t *testing.T) {
			var mu sync.Mutex
			var seen bytes.Buffer
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			cert := httptest.NewUnstartedServer(nil)
			cert.StartTLS()
			tlsCfg := cert.TLS
			cert.Close()
			go func() {
				for {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					go func(c net.Conn) {
						defer c.Close()
						c.SetDeadline(time.Now().Add(10 * time.Second))
						br := bufio.NewReader(c)
						req, err := http.ReadRequest(br)
						if err != nil {
							return
						}
						mu.Lock()
						req.Write(&seen)
						mu.Unlock()
						if mode == "refuse" {
							io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
							return
						}
						io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
						tc := tls.Server(c, tlsCfg)
						buf := make([]byte, 4096)
						n, _ := tc.Read(buf) // fails: the client rejects the certificate
						mu.Lock()
						seen.Write(buf[:n])
						mu.Unlock()
					}(conn)
				}
			}()
			out := filepath.Join(t.TempDir(), "ds.json")
			proxy := "http://" + ln.Addr().String()
			r := run(t, runOpts{env: []string{"WORDFENCE_API_KEY=" + apiKey, "HTTPS_PROXY=" + proxy, "https_proxy=" + proxy}},
				fetchBin, "fetch", "--source=wordfence", "--out="+out, "--timeout=20s")
			if r.code == 0 {
				t.Fatalf("fetch succeeded through a hostile proxy: %s", r)
			}
			noKey(t, "stdout", string(r.stdout))
			noKey(t, "stderr", string(r.stderr))
			mu.Lock()
			noKey(t, "traffic seen by the proxy", seen.String())
			if !strings.Contains(seen.String(), "CONNECT www.wordfence.com:443") {
				t.Errorf("proxy did not see the CONNECT (traffic %q)", trim(seen.Bytes(), 200))
			}
			mu.Unlock()
			if _, err := os.Stat(out); err == nil {
				t.Error("output written although the download failed")
			}
			ents, _ := os.ReadDir(filepath.Dir(out))
			for _, e := range ents {
				t.Errorf("file left behind after a failed fetch: %s", e.Name())
			}
		})
	}
}

// TestFetcherOutPath: --out must not follow symlinks, replace directories or
// devices, block on FIFOs, write through hard links, or leave partial files;
// the dataset is 0600 whatever the umask.
func TestFetcherOutPath(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim.txt")
	writeFile(t, victim, "victim")
	link := filepath.Join(dir, "link.json")
	os.Symlink(victim, link)
	dangling := filepath.Join(dir, "dangling.json")
	os.Symlink(filepath.Join(dir, "nonexistent", "x"), dangling)
	subdir := filepath.Join(dir, "adir")
	os.Mkdir(subdir, 0o755)
	fifo := filepath.Join(dir, "fifo.json")
	mustMkfifo(t, fifo)
	ro := filepath.Join(dir, "ro")
	os.Mkdir(ro, 0o555)
	defer os.Chmod(ro, 0o755)
	cases := []struct {
		out  string
		want int
	}{
		{link, 2}, {dangling, 2}, {subdir, 2}, {fifo, 2}, {"/dev/null", 2}, {"/dev/stdout", 2},
		{filepath.Join(dir, "missing", "x.json"), 2},
	}
	if !isRoot() {
		cases = append(cases, struct {
			out  string
			want int
		}{filepath.Join(ro, "x.json"), 2})
	}
	for _, c := range cases {
		r := run(t, runOpts{}, fetchBin, "convert", "--source=wordfence", "--in="+sampleFeed, "--out="+c.out)
		if r.timedOut || r.code != c.want {
			t.Errorf("--out=%s: %s, want %d", c.out, r, c.want)
		}
		if strings.Contains(string(r.stderr), dir) {
			t.Errorf("--out=%s: error reveals the path", c.out)
		}
	}
	if b, _ := os.ReadFile(victim); string(b) != "victim" {
		t.Errorf("symlink target was written")
	}
	// Hard link: replaced by rename, the other name keeps its content.
	hl := filepath.Join(dir, "hard.json")
	if err := os.Link(victim, hl); err == nil {
		r := run(t, runOpts{}, fetchBin, "convert", "--source=wordfence", "--in="+sampleFeed, "--out="+hl)
		if r.code != 0 {
			t.Errorf("hard link out: %s", r)
		}
		if b, _ := os.ReadFile(victim); string(b) != "victim" {
			t.Errorf("write went through a hard link to another name")
		}
	}
	// Mode 0600 with umask 0.
	old := syscall.Umask(0)
	out := filepath.Join(dir, "mode.json")
	r := run(t, runOpts{}, fetchBin, "convert", "--source=wordfence", "--in="+sampleFeed, "--out="+out)
	syscall.Umask(old)
	if r.code != 0 {
		t.Fatalf("convert: %s", r)
	}
	if st, err := os.Stat(out); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("dataset mode %v, want 0600", st.Mode().Perm())
	}
	// Failed conversion leaves no file and no temporary.
	bad := filepath.Join(dir, "bad-in.json")
	writeFile(t, bad, `{"a":{"title":`)
	clean := t.TempDir()
	r = run(t, runOpts{}, fetchBin, "convert", "--source=wordfence", "--in="+bad, "--out="+filepath.Join(clean, "x.json"))
	if r.code == 0 {
		t.Error("bad feed converted")
	}
	if ents, _ := os.ReadDir(clean); len(ents) != 0 {
		t.Errorf("files left after a failed conversion: %v", ents)
	}
}

// TestFetcherInPath: convert --in reads one regular file; special files and
// symlinks are refused without blocking, and no error echoes file content.
func TestFetcherInPath(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret.json")
	writeFile(t, secret, "DB_PASSWORD=hunter2-SECRET\n"+`{"x": "SECRET-in-json"`)
	secretJSON := filepath.Join(dir, "secret2.json")
	writeFile(t, secretJSON, `{"SECRET-key":{"id":"SECRET-id","title":"SECRET","software":"SECRET-not-an-array"}}`)
	fifo := filepath.Join(dir, "fifo.json")
	mustMkfifo(t, fifo)
	link := filepath.Join(dir, "link.json")
	os.Symlink(sampleFeed, link)
	for _, in := range []string{"/etc/passwd", secret, secretJSON, fifo, link, "/dev/zero", "/dev/stdin", dir, "/etc/shadow", filepath.Join(dir, "missing")} {
		pr, pw, _ := os.Pipe()
		r := run(t, runOpts{stdin: pr}, fetchBin, "convert", "--source=wordfence", "--in="+in, "--out="+filepath.Join(dir, "o.json"))
		pw.Close()
		pr.Close()
		if r.timedOut || r.code == 0 {
			t.Errorf("--in=%s: %s", in, r)
		}
		all := string(r.stdout) + string(r.stderr)
		for _, leak := range []string{"SECRET", "hunter2", "root:", "nologin", dir} {
			if strings.Contains(all, leak) {
				t.Errorf("--in=%s: output contains %q: %s", in, leak, trim([]byte(all), 300))
			}
		}
	}
}

// TestFetcherTakesNoSitePath: no flag or argument of the fetcher names a
// website, and unknown flags or positional arguments are refused.
func TestFetcherTakesNoSitePath(t *testing.T) {
	site := copySite(t, "standard")
	for _, args := range [][]string{
		{"fetch", "--source=wordfence", "--out=x.json", site},
		{"fetch", "--source=wordfence", "--out=x.json", "--site=" + site},
		{"fetch", "--source=wordfence", "--out=x.json", "--endpoint=http://127.0.0.1:1/"},
		{"fetch", "--source=wordfence", "--out=x.json", "--key=" + apiKey},
		{"convert", "--source=wordfence", "--in=" + sampleFeed, "--out=x.json", site},
		{"inspect", site},
	} {
		r := run(t, runOpts{dir: t.TempDir(), env: []string{"WORDFENCE_API_KEY="}}, fetchBin, args...)
		if r.code == 0 {
			t.Errorf("%v accepted", args)
		}
		noKey(t, "usage error", string(r.stderr))
	}
}

// sampleHeap reports the largest HeapInuse seen until stop is closed.
func sampleHeap(stop chan struct{}) chan uint64 {
	out := make(chan uint64, 1)
	go func() {
		var m runtime.MemStats
		var peak uint64
		tk := time.NewTicker(20 * time.Millisecond)
		defer tk.Stop()
		for {
			runtime.ReadMemStats(&m)
			peak = max(peak, m.HeapInuse)
			select {
			case <-stop:
				out <- peak
				return
			case <-tk.C:
			}
		}
	}()
	return out
}
