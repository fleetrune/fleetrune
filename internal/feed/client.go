package feed

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/fleetrune/fleetrune/internal/clock"
	"github.com/fleetrune/fleetrune/internal/model"
)

// WordfenceProductionURL is the documented v3 production feed endpoint.
const WordfenceProductionURL = "https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production"

// Fetch errors. None of them contains the API key, a URL or response content.
var (
	ErrNoKey       = errors.New("WORDFENCE_API_KEY is not set")
	ErrKeyFormat   = errors.New("WORDFENCE_API_KEY is not a valid key (expected printable characters without spaces)")
	ErrAuth        = errors.New("the feed rejected the API key")
	ErrRateLimited = errors.New("the feed rate limit was reached")
	ErrServer      = errors.New("the feed server reported an error")
	ErrHTTPStatus  = errors.New("the feed answered with an unexpected HTTP status")
	ErrRedirect    = errors.New("the feed redirected to another location; refused")
	ErrTimeout     = errors.New("the download timed out")
	ErrNetwork     = errors.New("network error while downloading the feed")
	ErrEndpoint    = errors.New("feed endpoint must be an https URL")
)

// HTTPError adds the status (and, for 429 and server errors, a sanitized Retry-After) to one of
// the errors above.
type HTTPError struct {
	Kind       error
	Status     int
	RetryAfter string // "" or a sanitized value: seconds or an HTTP date
}

func (e *HTTPError) Error() string {
	s := e.Kind.Error() + " (HTTP " + strconv.Itoa(e.Status) + ")"
	if e.RetryAfter != "" {
		s += "; retry after " + e.RetryAfter
	}
	return s
}

func (e *HTTPError) Unwrap() error { return e.Kind }

// Client downloads feeds. The zero value uses the published locations and
// default timeouts.
//
// Endpoint, Endpoints and HTTPClient exist for tests (httptest servers). They are not
// reachable from the command line or the environment: a configurable
// endpoint would be a way to send the API key somewhere else. An endpoint must
// be https, except plain http to a loopback address.
type Client struct {
	Endpoint        string              // Wordfence; "" = WordfenceProductionURL
	Endpoints       map[string][]string // by source name, in place of Source.URLs
	HTTPClient      *http.Client        // nil = NewHTTPClient()
	UserAgent       string              // "fleetrune-advisories/<version>"
	MaxBytes        int64               // 0 = the source's limit
	Now             func() time.Time
	ReleaseProgress func(kind string, page, pages int) // after a directory page, if set
}

// NewHTTPClient returns the client used for real downloads: TLS 1.2+,
// connection and header timeouts, proxy from the standard environment
// variables (HTTPS_PROXY, NO_PROXY). The overall deadline comes from the
// context passed to Fetch.
func NewHTTPClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   30 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:    30 * time.Second,
			ResponseHeaderTimeout:  2 * time.Minute, // the full feed is assembled server-side
			ExpectContinueTimeout:  time.Second,
			MaxResponseHeaderBytes: 64 << 10,
			ForceAttemptHTTP2:      true,
		},
	}
}

// ValidateKey checks the key's shape without revealing it.
func ValidateKey(key string) error {
	if key == "" {
		return ErrNoKey
	}
	if len(key) > 1024 {
		return ErrKeyFormat
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x21 || key[i] > 0x7e {
			return ErrKeyFormat
		}
	}
	return nil
}

func checkEndpoint(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return nil, ErrEndpoint
	}
	switch u.Scheme {
	case "https":
		return u, nil
	case "http":
		if h := u.Hostname(); h == "127.0.0.1" || h == "::1" || h == "localhost" {
			return u, nil
		}
	}
	return nil, ErrEndpoint
}

// FetchWordfence downloads the Wordfence feed and converts it.
func (c *Client) FetchWordfence(ctx context.Context, apiKey string) (*model.AdvisoryDataset, Stats, error) {
	src, _ := SourceByName(SourceWordfence)
	doc, st, err := c.Fetch(ctx, src, apiKey)
	return doc.Advisories, st, err
}

// Fetch downloads one source and converts it. The request carries only a
// User-Agent, Accept and, for the source that needs it, the API key
// (Authorization header); nothing about any website (S-13 in
// docs/security/threat-model.md). When a source has a mirror, it is asked
// after the first location failed or sent something unusable.
func (c *Client) Fetch(ctx context.Context, src Source, apiKey string) (doc Document, st Stats, err error) {
	if src.Name == SourceReleases {
		return c.fetchReleases(ctx)
	}
	if !src.NeedsKey {
		apiKey = ""
	} else if err := ValidateKey(apiKey); err != nil {
		return Document{}, Stats{}, err
	}
	endpoints := src.URLs
	if e, ok := c.Endpoints[src.Name]; ok {
		endpoints = e
	} else if src.Name == SourceWordfence && c.Endpoint != "" {
		endpoints = []string{c.Endpoint}
	}
	err = ErrEndpoint
	for i, endpoint := range endpoints {
		// A first location that hangs must leave time for the mirror.
		one, cancel := ctx, context.CancelFunc(func() {})
		if end, ok := ctx.Deadline(); ok && i+1 < len(endpoints) {
			one, cancel = context.WithTimeout(ctx, clock.Until(end)/2)
		}
		doc, st, err = c.fetch(one, src, endpoint, apiKey)
		cancel()
		if err == nil || ctx.Err() != nil {
			break
		}
	}
	return doc, st, err
}

func (c *Client) fetch(ctx context.Context, src Source, endpoint, apiKey string) (Document, Stats, error) {
	u, err := checkEndpoint(endpoint)
	if err != nil {
		return Document{}, Stats{}, err
	}
	base := c.HTTPClient
	if base == nil {
		base = NewHTTPClient()
	}
	hc := *base
	hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		// Same scheme and host only, a few hops at most. Go would drop the
		// Authorization header on a cross-host redirect anyway; refusing is
		// clearer than an unexplained 401.
		if len(via) >= 3 || req.URL.Scheme != u.Scheme || req.URL.Host != u.Host {
			return ErrRedirect
		}
		return nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return Document{}, Stats{}, ErrEndpoint
	}
	if src.NeedsKey {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	req.Header.Set("Accept", src.accept)
	ua := c.UserAgent
	if ua == "" {
		ua = "fleetrune-advisories"
	}
	req.Header.Set("User-Agent", ua)

	resp, err := hc.Do(req)
	if err != nil {
		return Document{}, Stats{}, classifyNetErr(ctx, err)
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusOK:
	case src.NeedsKey && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden):
		return Document{}, Stats{}, &HTTPError{Kind: ErrAuth, Status: resp.StatusCode}
	case resp.StatusCode == http.StatusTooManyRequests:
		return Document{}, Stats{}, &HTTPError{Kind: ErrRateLimited, Status: resp.StatusCode, RetryAfter: retryAfter(resp.Header.Get("Retry-After"))}
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		// A redirect we refused, or one without a Location.
		return Document{}, Stats{}, &HTTPError{Kind: ErrRedirect, Status: resp.StatusCode}
	case resp.StatusCode >= 500:
		return Document{}, Stats{}, &HTTPError{Kind: ErrServer, Status: resp.StatusCode, RetryAfter: retryAfter(resp.Header.Get("Retry-After"))}
	default:
		return Document{}, Stats{}, &HTTPError{Kind: ErrHTTPStatus, Status: resp.StatusCode}
	}

	now := clock.Now
	if c.Now != nil {
		now = c.Now
	}
	body := &bodyReader{r: resp.Body}
	doc, st, err := src.Convert(body, ConvertOptions{FetchedAt: now(), MaxBytes: c.MaxBytes})
	if err != nil {
		// A connection cut or timed out inside the body can surface as an
		// unexpected EOF, which the converter cannot tell from truncated JSON.
		// When the context ends, net/http may even report a plain EOF.
		if errors.Is(err, ErrFeedInvalid) && (body.cut || (body.ended && ctx.Err() != nil)) {
			return Document{}, st, classifyNetErr(ctx, body.err)
		}
		if errors.Is(err, ErrFeedRead) {
			return Document{}, st, classifyNetErr(ctx, err)
		}
		return Document{}, st, err
	}
	return doc, st, nil
}

// bodyReader remembers whether the transfer itself broke off: the timeout or
// cancellation of the request, or a connection closed before the end of the
// body. Corrupt compressed data is a content error and does not count.
type bodyReader struct {
	r     io.Reader
	cut   bool  // broke off with an error
	ended bool  // returned any error, including io.EOF
	err   error // the last one
}

func (b *bodyReader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if err != nil {
		b.ended, b.err = true, err
		var ne net.Error
		b.cut = errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, context.DeadlineExceeded) ||
			errors.Is(err, context.Canceled) || errors.As(err, &ne)
	}
	return n, err
}

func classifyNetErr(ctx context.Context, err error) error {
	if errors.Is(err, ErrRedirect) {
		return ErrRedirect
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || ctx.Err() == context.DeadlineExceeded ||
		(errors.As(err, &ne) && ne.Timeout()) {
		return ErrTimeout
	}
	return ErrNetwork
}

// retryAfter returns the Retry-After value if it is delay-seconds or an
// HTTP date, else "". The header is server-controlled text shown on a
// terminal, so nothing else passes.
func retryAfter(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 64 {
		return ""
	}
	if n, err := strconv.Atoi(v); err == nil && n >= 0 && n < 1e7 {
		return strconv.Itoa(n) + " seconds"
	}
	if t, err := http.ParseTime(v); err == nil {
		return t.UTC().Format(time.RFC1123)
	}
	return ""
}
