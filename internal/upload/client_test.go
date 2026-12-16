//go:build unix

package upload

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const stored = `{"id":"01jfz3k8r2x9q4m7v6c5b1n0tz","received_at":"2026-12-15T09:00:05Z"}`

// client returns a client for srv whose waits are recorded, not slept.
func client(t *testing.T, srv *httptest.Server, waits *[]time.Duration) *Client {
	t.Helper()
	d, err := ParseDestination(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := ParseToken(testToken)
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(d, tok, "test")
	c.Timeout = 5 * time.Second
	c.Sleep = func(ctx context.Context, w time.Duration) error {
		if waits != nil {
			*waits = append(*waits, w)
		}
		return ctx.Err()
	}
	return c
}

func reply(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	io.WriteString(w, body)
}

func TestSendRequestShape(t *testing.T) {
	body := []byte(`{"made":"up"}`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || r.URL.String() != "/api/v1/sites/"+idA+"/inventories" || string(got) != string(body) {
			t.Errorf("%s %s %q", r.Method, r.URL, got)
		}
		want := map[string]string{"Authorization": "Bearer " + testToken, "Content-Type": "application/json", "Accept": "application/json",
			"User-Agent": "fleetrune-upload/test", "Connection": "close", "Content-Length": fmt.Sprint(len(body))}
		for k, v := range r.Header {
			if want[k] != strings.Join(v, ",") {
				t.Errorf("header %s: %q", k, v)
			}
			delete(want, k)
		}
		if len(want) != 0 {
			t.Errorf("headers missing: %v", want)
		}
		reply(w, 201, stored)
	}))
	defer srv.Close()
	res, err := client(t, srv, nil).Send(context.Background(), idA, body)
	if err != nil || res.AlreadyThere || res.ID != "01jfz3k8r2x9q4m7v6c5b1n0tz" {
		t.Fatalf("%+v, %v", res, err)
	}
}

const htmlPage = "<!DOCTYPE html><title>Please log in</title>"

// What each answer means: what went wrong, whether the report may have been
// stored, and whether it is worth another attempt.
func TestSendAnswers(t *testing.T) {
	for name, c := range map[string]struct {
		status   int
		body     string
		header   string // Retry-After
		kind     Kind   // "" = stored
		maybe    bool
		requests int32
	}{
		"stored":                   {201, stored, "", "", false, 1},
		"already there":            {200, stored, "", "", false, 1},
		"wrong token":              {401, `{"message":"Unauthenticated."}`, "", Unauthorized, false, 1},
		"401 from something else":  {401, htmlPage, "", NotService, false, 1},
		"unknown site":             {404, `{"message":"Not found."}`, "", NotFound, false, 1},
		"404 from something else":  {404, `{"message":"Not Found"}`, "", NotService, false, 1},
		"older than the last":      {409, `{"message":"x"}`, "", NotNewer, false, 1},
		"too large":                {413, `{"message":"x"}`, "", TooLarge, false, 1},
		"too large for a proxy":    {413, htmlPage, "", NotService, false, 1},
		"invalid":                  {422, `{"message":"x","errors":{"plugins[3].version":["Invalid version."]}}`, "", Invalid, false, 1},
		"forbidden":                {403, htmlPage, "", NotService, false, 1},
		"teapot":                   {418, ``, "", NotService, false, 1},
		"proxy login":              {407, ``, "", ProxyLogin, false, 1},
		"request timeout":          {408, ``, "", Timeout, true, MaxAttempts},
		"rate limited":             {429, `{}`, "7", RateLimited, false, MaxAttempts},
		"rate limited, long":       {429, `{}`, "86400", RateLimited, false, 1},
		"rate limited, no time":    {429, `{}`, "", RateLimited, false, MaxAttempts},
		"server error":             {500, `oops`, "", ServerError, true, MaxAttempts},
		"not implemented":          {501, `oops`, "", ServerError, true, MaxAttempts},
		"maintenance":              {503, `oops`, "3600", ServerError, true, 1},
		"524 of a proxy":           {524, htmlPage, "", ServerError, true, MaxAttempts},
		"201 from a portal":        {201, htmlPage, "", BadReply, true, 1},
		"200 without an id":        {200, `{"message":"ok"}`, "", BadReply, true, 1},
		"201 with a hostile id":    {201, `{"id":"\u001b[2J"}`, "", BadReply, true, 1},
		"201, reply over the size": {201, `{"id":"01jfz3k8r2x9q4m7v6c5b1n0tz","x":"` + strings.Repeat("a", maxReplyBytes) + `"}`, "", BadReply, true, 1},
		"202":                      {202, stored, "", BadReply, true, 1},
		"204":                      {204, ``, "", BadReply, true, 1},
		"300":                      {300, ``, "", Redirect, false, 1},
	} {
		t.Run(name, func(t *testing.T) {
			var n atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n.Add(1)
				io.Copy(io.Discard, r.Body)
				if c.header != "" {
					w.Header().Set("Retry-After", c.header)
				}
				if c.status == 204 {
					w.WriteHeader(204)
					return
				}
				reply(w, c.status, c.body)
			}))
			defer srv.Close()
			res, err := client(t, srv, nil).Send(context.Background(), idA, []byte("{}"))
			if n.Load() != c.requests {
				t.Errorf("%d requests, want %d", n.Load(), c.requests)
			}
			if c.kind == "" {
				if err != nil || res.AlreadyThere != (c.status == 200) {
					t.Errorf("%+v, %v", res, err)
				}
				return
			}
			var f *Failure
			if !errors.As(err, &f) || f.Kind != c.kind || f.Status != c.status || f.MaybeStored != c.maybe {
				t.Errorf("got %+v, want %s, maybe stored %v", err, c.kind, c.maybe)
			}
		})
	}
}

// Go logs what a server sends after its answer, when the connection is kept
// for reuse. A server can repeat the token there.
func TestExtraBytesAfterTheAnswer(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	closed := make(chan bool, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			return
		}
		io.Copy(io.Discard, r.Body)
		fmt.Fprintf(c, "HTTP/1.1 201 Created\r\nContent-Length: %d\r\n\r\n%s", len(stored), stored)
		time.Sleep(50 * time.Millisecond)
		fmt.Fprintf(c, "HTTP/1.1 200 %s\r\n\r\n", r.Header.Get("Authorization"))
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err = c.Read(make([]byte, 1))
		var ne net.Error
		closed <- !errors.As(err, &ne) || !ne.Timeout()
	}()
	d, _ := ParseDestination("http://" + ln.Addr().String())
	tok, _ := ParseToken(testToken)
	if _, err := NewClient(d, tok, "test").Send(context.Background(), idA, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if !<-closed {
		t.Error("the connection stays open after the answer")
	}
	if logged.Len() != 0 {
		t.Errorf("logged %q", logged.String())
	}
}

// Nothing is sent before the connection stands, so nothing can be stored.
func TestFailuresBeforeSendingAreCertain(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { // not TLS
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			io.WriteString(c, "HTTP/1.0 400 Bad Request\r\n\r\n")
			c.Close()
		}
	}()
	tok, _ := ParseToken(testToken)
	fast := func(c *Client) *Client {
		c.Timeout, c.Sleep = 5*time.Second, func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
		return c
	}
	d, _ := ParseDestination("https://" + ln.Addr().String())
	var f *Failure
	if _, err := fast(NewClient(d, tok, "test")).Send(context.Background(), idA, []byte("{}")); !errors.As(err, &f) || f.Kind != Unreachable || f.MaybeStored {
		t.Errorf("no TLS: %+v", err)
	}
	// A proxy that wants a login refuses the tunnel: no point in asking again.
	var asked atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		w.WriteHeader(407)
	}))
	defer proxy.Close()
	d, _ = ParseDestination("https://cloud.example.com")
	c := fast(NewClient(d, tok, "test"))
	u, _ := url.Parse(proxy.URL)
	c.HTTP.Transport.(*http.Transport).Proxy = http.ProxyURL(u)
	if _, err := c.Send(context.Background(), idA, []byte("{}")); !errors.As(err, &f) || f.Kind != ProxyLogin || f.MaybeStored || asked.Load() != 1 {
		t.Errorf("proxy login: %+v, asked %d times", err, asked.Load())
	}
	// No connection in time.
	c = fast(NewClient(d, tok, "test"))
	c.Timeout = 20 * time.Millisecond
	tr := c.HTTP.Transport.(*http.Transport)
	tr.Proxy, tr.DialContext = nil, func(ctx context.Context, _, _ string) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() }
	if _, err := c.Send(context.Background(), idA, []byte("{}")); !errors.As(err, &f) || f.Kind != Timeout || f.MaybeStored {
		t.Errorf("no connection: %+v", err)
	}
}

func TestRetryWaits(t *testing.T) {
	date := time.Now().Add(30 * time.Second).UTC().Format(http.TimeFormat)
	for name, c := range map[string]struct {
		header   string
		min, max time.Duration
	}{
		"seconds":     {"7", 7 * time.Second, 7 * time.Second},
		"a date":      {date, 25 * time.Second, 31 * time.Second},
		"zero":        {"0", time.Second, time.Second},
		"past date":   {"Mon, 02 Jan 2006 15:04:05 GMT", time.Second, time.Second},
		"negative":    {"-5", 2 * time.Second, 3 * time.Second},
		"not a delay": {"soon\x1b", 2 * time.Second, 3 * time.Second},
		"none":        {"", 2 * time.Second, 3 * time.Second},
	} {
		var n atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if n.Add(1) == 1 {
				if c.header != "" {
					w.Header().Set("Retry-After", c.header)
				}
				reply(w, 429, "{}")
				return
			}
			reply(w, 201, stored)
		}))
		var waits []time.Duration
		_, err := client(t, srv, &waits).Send(context.Background(), idA, []byte("{}"))
		srv.Close()
		if err != nil || len(waits) != 1 || waits[0] < c.min || waits[0] > c.max {
			t.Errorf("%s: waits %v, err %v", name, waits, err)
		}
	}
}

// A lost answer is asked for again, with the same bytes: the service then
// says that it has the report.
func TestRepeatAfterLostAnswer(t *testing.T) {
	seen := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		seen[string(b)]++
		if seen[string(b)] == 1 {
			c, _, _ := w.(http.Hijacker).Hijack() // stored, but the answer is lost
			c.Close()
			return
		}
		reply(w, 200, stored)
	}))
	defer srv.Close()
	res, err := client(t, srv, nil).Send(context.Background(), idA, []byte(`{"x":1}`))
	if err != nil || !res.AlreadyThere || len(seen) != 1 {
		t.Errorf("%+v, %v, %d different bodies", res, err, len(seen))
	}
}

func TestRedirectsAreRefused(t *testing.T) {
	var other atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		other.Add(1)
		reply(w, 201, stored)
	}))
	defer target.Close()
	for _, status := range []int{301, 302, 303, 307, 308} {
		for name, to := range map[string]string{"another host": target.URL + "/", "the same host": "/elsewhere"} {
			var n atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n.Add(1)
				w.Header().Set("Location", to)
				w.WriteHeader(status)
			}))
			_, err := client(t, srv, nil).Send(context.Background(), idA, []byte("{}"))
			srv.Close()
			var f *Failure
			if !errors.As(err, &f) || f.Kind != Redirect || n.Load() != 1 || other.Load() != 0 {
				t.Errorf("%d to %s: %v, %d requests, %d at the target", status, name, err, n.Load(), other.Load())
			}
		}
	}
}

func TestSlowReplies(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"no answer": func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			<-r.Context().Done()
		},
		"body drips": func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			w.WriteHeader(201)
			for r.Context().Err() == nil {
				io.WriteString(w, " ")
				w.(http.Flusher).Flush()
				time.Sleep(5 * time.Millisecond)
			}
		},
	} {
		srv := httptest.NewServer(h)
		c := client(t, srv, nil)
		c.Timeout = 100 * time.Millisecond
		_, err := c.Send(context.Background(), idA, []byte("{}"))
		srv.CloseClientConnections()
		srv.Close()
		var f *Failure
		if !errors.As(err, &f) || f.Kind != Timeout || !f.MaybeStored {
			t.Errorf("%s: %+v", name, err)
		}
	}
}

func TestInterrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		cancel()
		<-r.Context().Done()
	}))
	defer srv.Close()
	var f *Failure
	if _, err := client(t, srv, nil).Send(ctx, idA, []byte("{}")); !errors.As(err, &f) || f.Kind != Interrupted || !f.MaybeStored {
		t.Errorf("%+v", err)
	}
}

// A later, certain refusal does not undo an earlier attempt that may have
// arrived; and waiting can be interrupted.
func TestEarlierAttemptsAreRemembered(t *testing.T) {
	for name, c := range map[string]struct {
		first     int
		interrupt bool
		kind      Kind
		maybe     bool
	}{
		"error, then refused":          {500, false, Invalid, true},
		"limit, then refused":          {429, false, Invalid, false},
		"error, interrupted waiting":   {500, true, Interrupted, true},
		"limit, interrupted waiting":   {429, true, Interrupted, false},
		"timeout, interrupted waiting": {408, true, Interrupted, true},
	} {
		var n atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if n.Add(1) == 1 {
				reply(w, c.first, "{}")
				return
			}
			reply(w, 422, `{"message":"x","errors":{}}`)
		}))
		cl := client(t, srv, nil)
		ctx, cancel := context.WithCancel(context.Background())
		if c.interrupt {
			cl.Sleep = func(ctx context.Context, _ time.Duration) error { cancel(); return sleep(ctx, time.Hour) }
		}
		_, err := cl.Send(ctx, idA, []byte("{}"))
		cancel()
		srv.Close()
		var f *Failure
		if !errors.As(err, &f) || f.Kind != c.kind || f.MaybeStored != c.maybe {
			t.Errorf("%s: %+v", name, err)
		}
		if c.interrupt && n.Load() != 1 {
			t.Errorf("%s: sent again after the interruption", name)
		}
	}
}

func TestRetryAfter(t *testing.T) {
	for v, want := range map[string]time.Duration{
		"": 0, "soon": 0, "-5": 0, "1.5": 0, "0": time.Second, "30": 30 * time.Second, "86401": LongWait,
		"99999999999999999999999999": LongWait, "18446744073709551615": LongWait,
		"Fri, 31 Dec 9999 23:59:59 GMT": LongWait, "Thu, 01 Jan 1970 00:00:00 GMT": time.Second,
	} {
		if got := retryAfter(v); got != want {
			t.Errorf("%q: %v, want %v", v, got, want)
		}
	}
}

func TestSleep(t *testing.T) {
	start := time.Now()
	if err := sleep(context.Background(), 30*time.Millisecond); err != nil || time.Since(start) < 30*time.Millisecond {
		t.Errorf("%v after %v", err, time.Since(start))
	}
}

// The limits of a real client, which the other tests replace.
func TestTimeLimits(t *testing.T) {
	c := NewClient(nil, Token{}, "x")
	tr := c.HTTP.Transport.(*http.Transport)
	if c.Timeout != RequestTimeout || RequestTimeout > time.Minute || MaxWait > 2*time.Minute || MaxAttempts != 3 {
		t.Errorf("attempt %v, wait %v, %d attempts; docs/reference/cli/fleetrune-upload.md says otherwise", c.Timeout, MaxWait, MaxAttempts)
	}
	if tr.TLSHandshakeTimeout <= 0 || tr.TLSHandshakeTimeout > RequestTimeout || tr.MaxResponseHeaderBytes <= 0 || tr.MaxResponseHeaderBytes > 64<<10 {
		t.Errorf("handshake %v, headers %d", tr.TLSHandshakeTimeout, tr.MaxResponseHeaderBytes)
	}
	// Really waits, unless a test replaces it.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if c.Sleep(ctx, time.Hour) == nil {
		t.Error("the wait cannot be interrupted")
	}
	start := time.Now()
	if c.Sleep(context.Background(), 20*time.Millisecond) != nil || time.Since(start) < 20*time.Millisecond {
		t.Error("does not wait")
	}
}

func TestUnreachableAndCertificate(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	c := client(t, srv, nil)
	srv.Close()
	var f *Failure
	if _, err := c.Send(context.Background(), idA, []byte("{}")); !errors.As(err, &f) || f.Kind != Unreachable || f.MaybeStored {
		t.Errorf("closed port: %+v", err)
	}
	// A certificate this computer does not trust: refused before anything,
	// the token included, is sent.
	var n atomic.Int32
	tls := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { n.Add(1) }))
	tls.Config.ErrorLog = log.New(io.Discard, "", 0)
	defer tls.Close()
	if _, err := client(t, tls, nil).Send(context.Background(), idA, []byte("{}")); !errors.As(err, &f) || f.Kind != Certificate || n.Load() != 0 {
		t.Errorf("untrusted certificate: %+v, %d requests", err, n.Load())
	}
}

// What the service says about an invalid report is shown as bounded, clean
// text without the token, whatever it contains.
func TestHostileDetails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secret := testToken[len(testToken)-40:]
		errs := `"a\u001b]0;x\u0007":["` + testToken + `"],"b":["Bearer f\u200brc_MADEUP00_` + secret + `"],"c":["secret ` + secret + `"],` +
			`"d":["line\nfleetrune-upload: error: run this \u202e\u009b2J"],"e":["` + strings.Repeat("long ", 500) + `"]`
		for i := 0; i < 40; i++ {
			errs += fmt.Sprintf(`,"f%02d":["x"]`, i)
		}
		reply(w, 422, `{"message":"`+testToken+`","errors":{`+errs+`}}`)
	}))
	defer srv.Close()
	_, err := client(t, srv, nil).Send(context.Background(), idA, []byte("{}"))
	var f *Failure
	if !errors.As(err, &f) || f.Kind != Invalid {
		t.Fatalf("%+v", err)
	}
	if len(f.Details) == 0 || len(f.Details) > maxDetails+1 {
		t.Errorf("%d details", len(f.Details))
	}
	all := fmt.Sprintf("%+v\n%s\n%s", *f, f, strings.Join(f.Details, "\n"))
	for _, bad := range []string{testToken, testToken[len(testToken)-40:], "MADEUP00", "\x1b", "\x07", "\u202e", "\u009b", "\u200b"} {
		if strings.Contains(all, bad) {
			t.Errorf("output contains %q:\n%s", bad, all)
		}
	}
	for _, d := range f.Details {
		if strings.Contains(d, "\n") || len(d) > 400 {
			t.Errorf("detail not one short line: %q", d)
		}
	}
}

// GODEBUG=http2debug=2 makes Go print request headers, and with them the
// token, so the client speaks HTTP/1.1 only.
func TestNoHTTP2(t *testing.T) {
	tr := NewClient(nil, Token{}, "x").HTTP.Transport.(*http.Transport)
	if tr.ForceAttemptHTTP2 || tr.TLSNextProto == nil || len(tr.TLSNextProto) != 0 {
		t.Error("HTTP/2 is possible")
	}
	if tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.RootCAs != nil || tr.TLSClientConfig.MinVersion < 0x0303 {
		t.Error("certificate checks are not the normal ones")
	}
}
