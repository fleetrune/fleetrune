// Package upload sends inventories that an agency has approved to FleetRune
// Cloud, a hosted service: the HTTP client, the sites file that says which
// report belongs to which site, the token, and what can be left out of a
// report. It is used by cmd/fleetrune-upload only. The scanner must never
// import it (TestNoNetworkImports, scripts/guard.sh).
package upload

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/fleetrune/fleetrune/internal/clock"
	"github.com/fleetrune/fleetrune/internal/report/textfmt"
)

const (
	// MaxAttempts is how often one report is sent at most.
	MaxAttempts = 3
	// MaxWait is the longest wait before another attempt. When the service
	// asks for more, the attempt is given up instead.
	MaxWait = 2 * time.Minute
	// RequestTimeout covers one attempt, from connecting to the last byte of
	// the answer.
	RequestTimeout = time.Minute

	// LongWait is what a longer Retry-After is taken for.
	LongWait = 24 * time.Hour

	maxReplyBytes = 64 << 10
	maxDetails    = 5
	maxDetailLen  = 200 // characters of one path or message
)

// Destination is the service's address: a scheme, a host and perhaps a port.
type Destination struct{ scheme, host string }

func (d Destination) String() string { return d.scheme + "://" + d.host }

var (
	// ErrDestination never repeats the address: it could contain a password.
	ErrDestination = errors.New("must be an https address without a path, such as https://cloud.example.com (plain http only for this computer, such as http://127.0.0.1:8000)")

	reHost = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`)
)

// ParseDestination accepts https to any host, and plain http to a loopback
// address, where nobody can listen in. A host name is ASCII only, so that it
// is what it looks like.
func ParseDestination(raw string) (*Destination, error) {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Opaque != "" || (u.Path != "" && u.Path != "/") || strings.ContainsAny(raw, "?#") || strings.HasSuffix(u.Host, ":") {
		return nil, ErrDestination
	}
	name := strings.ToLower(u.Hostname())
	ip := net.ParseIP(name)
	if ip == nil && !reHost.MatchString(name) {
		return nil, ErrDestination
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return nil, ErrDestination
		}
	}
	loopback := name == "localhost" || ip != nil && ip.IsLoopback()
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback) {
		return nil, ErrDestination
	}
	return &Destination{scheme: u.Scheme, host: strings.ToLower(u.Host)}, nil
}

// Kind says why a report was not stored.
type Kind string

// Failure kinds.
const (
	Unauthorized Kind = "the service did not accept the token"
	NotFound     Kind = "the service has no such site for this token"
	NotNewer     Kind = "the service already has a report of this site that is as new or newer"
	TooLarge     Kind = "the service refused the report as too large"
	Invalid      Kind = "the service refused the report as invalid"
	RateLimited  Kind = "the service asked to send less often"
	ServerError  Kind = "the service reported an error of its own"
	NotService   Kind = "the answer is not one that FleetRune Cloud gives"
	BadReply     Kind = "the answer does not confirm that the report was stored"
	Redirect     Kind = "the service redirected to another address, which is never followed"
	ProxyLogin   Kind = "the proxy asks for a login"
	Certificate  Kind = "the certificate of the service could not be verified"
	Unreachable  Kind = "the service could not be reached"
	Network      Kind = "the connection to the service was lost"
	Timeout      Kind = "the service did not answer in time"
	Interrupted  Kind = "interrupted"
)

// Failure is the error of Send. It contains no token, no address and no raw
// text from the service.
type Failure struct {
	Kind   Kind
	Status int // HTTP status; 0 without an answer
	// Wait is how long the service asked to wait, when that was too long for
	// another attempt.
	Wait time.Duration
	// Details are the service's explanations of an invalid report: cleaned,
	// cut to size, without the token. Still untrusted text.
	Details []string
	// MaybeStored: the service may have stored the report although this
	// program cannot tell. Sending the same report again is safe.
	MaybeStored bool
}

func (f *Failure) Error() string {
	if f.Status != 0 {
		return fmt.Sprintf("%s (HTTP %d)", string(f.Kind), f.Status)
	}
	return string(f.Kind)
}

// Names reports whether the service gave a reason about this field of the
// report. Only advice may depend on it: the answer is untrusted.
func (f *Failure) Names(field string) bool {
	return slices.ContainsFunc(f.Details, func(d string) bool { return strings.HasPrefix(d, field+": ") })
}

// retryable: another attempt may succeed. Repeating is safe, because the
// service recognises the same bytes for the same site and stores them once.
func (f *Failure) retryable() bool {
	switch f.Kind {
	case RateLimited, ServerError, Unreachable, Network, Timeout:
		return true
	}
	return false
}

// Result is a report the service has.
type Result struct {
	ID           string // the service's id of the stored report
	AlreadyThere bool   // the same report had been stored before
}

// Client sends reports to one destination with one token.
type Client struct {
	dest      *Destination
	token     Token
	userAgent string

	// Replaced by tests.
	HTTP    *http.Client
	Timeout time.Duration
	Sleep   func(context.Context, time.Duration) error
}

// NewClient returns a client with the system's certificate checks, TLS 1.2
// or newer and the proxy settings of the environment (HTTPS_PROXY).
func NewClient(d *Destination, t Token, version string) *Client {
	return &Client{
		dest: d, token: t, userAgent: "fleetrune-upload/" + version, Timeout: RequestTimeout, Sleep: sleep,
		HTTP: &http.Client{
			// No redirect is followed, not even on the same host: the token
			// and the report go to the address the user chose, or nowhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: &http.Transport{
				Proxy:                  http.ProxyFromEnvironment,
				DialContext:            (&net.Dialer{Timeout: 30 * time.Second}).DialContext,
				TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
				TLSHandshakeTimeout:    30 * time.Second,
				MaxResponseHeaderBytes: 64 << 10,
				// One connection per request. On a kept one, Go logs what the
				// server sends after its answer, which can be the token.
				DisableKeepAlives:  true,
				DisableCompression: true, // the limit on answers is then a limit on bytes received
				// HTTP/1.1 only: GODEBUG=http2debug=2 would print the token.
				TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
				OnProxyConnectResponse: func(_ context.Context, _ *url.URL, _ *http.Request, r *http.Response) error {
					if r.StatusCode == http.StatusProxyAuthRequired {
						return errProxyLogin
					}
					return nil
				},
			},
		},
	}
}

var errProxyLogin = errors.New("proxy login")

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Send sends one report for one site, at most MaxAttempts times. The error
// is always a *Failure.
func (c *Client) Send(ctx context.Context, siteID string, body []byte) (Result, error) {
	maybe := false
	for attempt := 1; ; attempt++ {
		res, wait, f := c.once(ctx, siteID, body)
		if f == nil {
			return res, nil
		}
		if ctx.Err() != nil {
			f = &Failure{Kind: Interrupted, MaybeStored: f.MaybeStored}
		}
		// An attempt that failed for certain says nothing about the ones before.
		maybe = maybe || f.MaybeStored
		f.MaybeStored = maybe
		if wait > MaxWait {
			f.Wait = wait
			return Result{}, f
		}
		if !f.retryable() || attempt == MaxAttempts {
			return Result{}, f
		}
		if wait == 0 {
			// 2 s, then 8 s, and up to a second more, so that many machines
			// do not come back at the same moment.
			wait = time.Duration(2<<(2*(attempt-1)))*time.Second + rand.N(time.Second)
		}
		if c.Sleep(ctx, wait) != nil {
			return Result{}, &Failure{Kind: Interrupted, MaybeStored: maybe}
		}
	}
}

// once is one attempt. The duration is the service's Retry-After, or 0.
func (c *Client) once(ctx context.Context, siteID string, body []byte) (Result, time.Duration, *Failure) {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.dest.String()+"/api/v1/sites/"+siteID+"/inventories", bytes.NewReader(body))
	if err != nil {
		return Result{}, 0, &Failure{Kind: Unreachable}
	}
	// Before there is a connection, with TLS checked, nothing is sent.
	var sent atomic.Bool
	req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { sent.Store(true) }}))
	req.Header.Set("Authorization", "Bearer "+c.token.secret)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return Result{}, 0, &Failure{Kind: netKind(ctx, err, sent.Load()), MaybeStored: sent.Load()}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxReplyBytes+1))
	if len(data) > maxReplyBytes {
		data = nil // too much to be an answer of this service
	} else if err != nil {
		return Result{}, 0, &Failure{Kind: netKind(ctx, err, true), MaybeStored: true}
	}

	// Only the status, Retry-After, the id and the form of an error decide
	// anything below. Whatever else answers 2xx may have kept the report; a
	// refusal (4xx) or a redirect has not stored it.
	fail := func(k Kind) (Result, time.Duration, *Failure) {
		return Result{}, 0, &Failure{Kind: k, Status: resp.StatusCode}
	}
	msg, ours := errorMessage(data)
	switch s := resp.StatusCode; {
	case s == http.StatusOK, s == http.StatusCreated:
		var reply struct {
			ID string `json:"id"`
		}
		// A login page of a Wi-Fi network also answers 200.
		if json.Unmarshal(data, &reply) == nil && reULID.MatchString(reply.ID) {
			return Result{ID: strings.ToLower(reply.ID), AlreadyThere: s == http.StatusOK}, 0, nil
		}
		fallthrough
	case s < 300:
		return Result{}, 0, &Failure{Kind: BadReply, Status: s, MaybeStored: true}
	case s < 400:
		return fail(Redirect)
	case s == http.StatusProxyAuthRequired:
		return fail(ProxyLogin)
	case s == http.StatusRequestTimeout:
		return Result{}, 0, &Failure{Kind: Timeout, Status: s, MaybeStored: true}
	case s == http.StatusTooManyRequests: // also from something in front of the service
		return Result{}, retryAfter(resp.Header.Get("Retry-After")), &Failure{Kind: RateLimited, Status: s}
	case s >= 500:
		return Result{}, retryAfter(resp.Header.Get("Retry-After")), &Failure{Kind: ServerError, Status: s, MaybeStored: true}
	case !ours:
		return fail(NotService)
	case s == http.StatusUnauthorized:
		return fail(Unauthorized)
	case s == http.StatusNotFound && msg == unknownSite:
		return fail(NotFound)
	case s == http.StatusConflict:
		return fail(NotNewer)
	case s == http.StatusRequestEntityTooLarge:
		return fail(TooLarge)
	case s == http.StatusUnprocessableEntity:
		return Result{}, 0, &Failure{Kind: Invalid, Status: s, Details: c.details(data)}
	}
	return fail(NotService)
}

// unknownSite is the service's message for a site that the token may not
// send to. Any other 404 is about the address: many web services answer in
// the same form, with other words.
const unknownSite = "Not found."

// errorMessage reads the form of the service's errors, {"message": "..."}.
func errorMessage(data []byte) (string, bool) {
	var reply struct {
		Message *string `json:"message"`
	}
	if json.Unmarshal(data, &reply) != nil || reply.Message == nil {
		return "", false
	}
	return *reply.Message, true
}

// netKind names a failure without an answer. sent: there was a connection.
func netKind(ctx context.Context, err error, sent bool) Kind {
	var (
		cert      *tls.CertificateVerificationError
		authority x509.UnknownAuthorityError
		host      x509.HostnameError
		invalid   x509.CertificateInvalidError
		ne        net.Error
	)
	switch {
	case errors.Is(err, errProxyLogin):
		return ProxyLogin
	case errors.As(err, &cert), errors.As(err, &authority), errors.As(err, &host), errors.As(err, &invalid):
		return Certificate
	case errors.Is(err, context.DeadlineExceeded), ctx.Err() != nil, errors.As(err, &ne) && ne.Timeout():
		return Timeout
	case !sent:
		return Unreachable
	}
	return Network
}

// retryAfter reads a Retry-After header, seconds or a date. It is at least a
// second and at most LongWait, or 0 when the header is missing or makes no
// sense.
func retryAfter(v string) time.Duration {
	var d time.Duration
	if n, err := strconv.ParseUint(v, 10, 64); err == nil || errors.Is(err, strconv.ErrRange) {
		d = time.Duration(min(n, uint64(LongWait/time.Second))) * time.Second
	} else if t, err := http.ParseTime(v); err == nil {
		d = clock.Until(t)
	} else {
		return 0
	}
	return min(max(d, time.Second), LongWait)
}

// details turns {"errors": {"path": ["message"]}} into at most maxDetails
// lines and a count of the rest.
func (c *Client) details(data []byte) []string {
	var reply struct {
		Errors map[string][]string `json:"errors"`
	}
	if json.Unmarshal(data, &reply) != nil {
		return nil
	}
	var all []string
	for path, msgs := range reply.Errors {
		for _, m := range msgs {
			all = append(all, c.clean(path)+": "+c.clean(m))
		}
	}
	sort.Strings(all)
	if n := len(all) - maxDetails; n > 0 {
		all = append(all[:maxDetails], fmt.Sprintf("and %d more", n))
	}
	return all
}

// clean makes text from the service printable: one line without control or
// invisible characters, then without the token, then cut. In this order, so
// that neither an invisible character nor the cut can hide a token.
func (c *Client) clean(s string) string {
	s = strings.Join(strings.Fields(textfmt.Sanitize(s)), " ")
	s = c.token.hide(s)
	if r := []rune(s); len(r) > maxDetailLen {
		s = string(r[:maxDetailLen]) + "..."
	}
	return s
}
