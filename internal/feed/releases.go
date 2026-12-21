package feed

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/buildinfo"
	"github.com/fleetrune/fleetrune/internal/clock"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/releases"
)

// These are the public query APIs, never the per-site update requests.
const (
	SourceReleases    = "releases"
	wordpressAPI      = "https://api.wordpress.org/"
	pageDelay         = 200 * time.Millisecond
	maxRefreshPages   = 10
	maxPageBytes      = 4 << 20
	maxDirectoryBytes = 512 << 20
)

func directoryURL(kind string, page int) string {
	q := url.Values{"action": {"query_" + kind}, "request[page]": {strconv.Itoa(page)}, "request[per_page]": {strconv.Itoa(policy.ReleasePageSize)}}
	// Use the same order on every page. An update can still move a
	// component to the front while we read the directory.
	q.Set("request[browse]", "updated")
	for _, k := range strings.Fields("description short_description sections author author_profile homepage downloadlink download_link screenshot_url preview_url tags ratings rating num_ratings downloaded active_installs icons banners reviews versions screenshots contributors donate_link support_threads support_threads_resolved added") {
		q.Set("request[fields]["+k+"]", "0")
	}
	for _, k := range strings.Fields("slug version requires requires_php tested last_updated") {
		q.Set("request[fields]["+k+"]", "1")
	}
	return wordpressAPI + kind + "/info/1.2/?" + q.Encode()
}

// Use a copy so a later download in the same command keeps its own headers.
func (c Client) fetchReleases(ctx context.Context) (Document, Stats, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Hour)
	defer cancel()
	if c.HTTPClient == nil {
		c.HTTPClient = NewHTTPClient()
	}
	c.UserAgent = "FleetRune-advisories/" + buildinfo.Version + " (+https://fleetrune.com)"
	now := clock.Now
	if c.Now != nil {
		now = c.Now
	}
	started := now()
	remaining := int64(maxDirectoryBytes)
	data, err := c.releasePage(ctx, wordpressAPI+"core/version-check/1.7/", &remaining)
	if err != nil {
		return Document{}, Stats{}, err
	}
	core, err := coreOffers(data)
	if err != nil {
		return Document{}, Stats{}, err
	}
	f := &releases.File{Format: releases.Format, Version: releases.Version, Core: core, Sources: []releases.Source{{Name: "core", Records: 1, Complete: true}}}
	f.Plugins = map[string]releases.Entry{}
	f.Themes = map[string]releases.Entry{}
	for _, kind := range []string{"plugins", "themes"} {
		f.Sources = append(f.Sources, releases.Source{Name: kind, Directory: &releases.DirectoryCounts{}})
	}
	// A slug updated during the fetch can move from a page we have yet
	// to read to one we have passed. Recheck the front of both directories.
	budget := policy.MaxReleaseEntries
	for _, since := range []time.Time{{}, started} {
		for i, entries := range []map[string]releases.Entry{f.Plugins, f.Themes} {
			source := &f.Sources[i+1]
			budget += source.Directory.Results
			if err := c.fetchDirectory(ctx, source, entries, &remaining, budget, since); err != nil {
				return Document{}, Stats{}, err
			}
			budget -= source.Directory.Results
		}
	}
	f.GeneratedAt = now().UTC().Format(time.RFC3339)
	return Document{Releases: f}, Stats{Records: 1 + len(f.Plugins) + len(f.Themes)}, nil
}

func (c *Client) fetchDirectory(ctx context.Context, source *releases.Source, entries map[string]releases.Entry, remaining *int64, budget int, since time.Time) error {
	kind, counts := source.Name, source.Directory
	refresh := !since.IsZero()
	// Do not count the same page twice in the duplicate and invalid totals.
	rowCounts := source
	if refresh {
		rowCounts = &releases.Source{Directory: &releases.DirectoryCounts{}}
	}
	for page := 1; ; page++ {
		select {
		case <-ctx.Done():
			return classifyNetErr(ctx, ctx.Err())
		case <-time.After(pageDelay):
		}
		data, err := c.releasePage(ctx, directoryURL(kind, page), remaining)
		if err != nil {
			return err
		}
		var response struct {
			Info    struct{ Page, Pages, Results int }
			Plugins json.RawMessage
			Themes  json.RawMessage
		}
		if json.Unmarshal(data, &response) != nil {
			return ErrFeedInvalid
		}
		info := response.Info
		if info.Pages > policy.MaxReleasePages || info.Results > budget {
			return ErrFeedTooLarge
		}
		if info.Page != page || info.Pages < page || info.Results < info.Pages {
			return ErrFeedInvalid
		}
		// Follow the current page count. A falling total must not hide a gap.
		counts.Results = max(counts.Results, info.Results)
		rows := response.Plugins
		if kind == "themes" {
			rows = response.Themes
		}
		newest, err := directoryEntries(rows, entries, rowCounts)
		if err != nil {
			return fmt.Errorf("%s page %d: %w", kind, page, err)
		}
		if len(entries) > budget {
			return ErrFeedTooLarge
		}
		if !refresh && c.ReleaseProgress != nil {
			c.ReleaseProgress(kind, page, info.Pages)
		}
		if page == info.Pages || refresh && (page >= maxRefreshPages || !newest.After(since)) {
			break
		}
	}
	if len(entries) > counts.Results {
		return ErrFeedInvalid
	}
	source.Records = len(entries)
	source.Complete = source.Records == counts.Results
	if !source.Coverage().Covered() {
		return fmt.Errorf("%w: %s directory incomplete, %d of %d slugs (below 99%%), %d duplicates, %d invalid",
			ErrFeedInvalid, kind, len(entries), counts.Results, counts.Duplicates, counts.Invalid)
	}
	return nil
}

// releasePage uses the feed client's transport, status and error handling.
// Count decompressed bytes, including those from interrupted transfers.
func (c *Client) releasePage(ctx context.Context, endpoint string, remaining *int64) ([]byte, error) {
	var data []byte
	src := Source{accept: "application/json", convert: func(r io.Reader, o ConvertOptions) (Document, Stats, error) {
		var err error
		limited := &io.LimitedReader{R: r, N: *remaining + 1}
		data, err = readAll(limited, o.MaxBytes, min(maxPageBytes, *remaining))
		*remaining = limited.N - 1
		return Document{}, Stats{}, err
	}}
	for attempt := 0; ; attempt++ {
		if *remaining <= 0 {
			return nil, ErrFeedTooLarge
		}
		one, cancel := context.WithTimeout(ctx, 60*time.Second)
		_, _, err := c.fetch(one, src, endpoint, "")
		cancel()
		if err == nil {
			return data, nil
		}
		if attempt >= 2 || ctx.Err() != nil || !(errors.Is(err, ErrServer) || errors.Is(err, ErrRateLimited) || errors.Is(err, ErrTimeout) || errors.Is(err, ErrNetwork)) {
			return nil, err
		}
		wait := time.Second << attempt
		var he *HTTPError
		if errors.As(err, &he) && he.RetryAfter != "" {
			if date, e := time.Parse(time.RFC1123, he.RetryAfter); e == nil {
				wait = max(wait, clock.Until(date))
			} else if n, e := strconv.Atoi(strings.TrimSuffix(he.RetryAfter, " seconds")); e == nil {
				wait = max(wait, time.Duration(n)*time.Second)
			}
			if wait > time.Minute {
				return nil, err
			}
		}
		select {
		case <-ctx.Done():
			return nil, classifyNetErr(ctx, ctx.Err())
		case <-time.After(wait):
		}
	}
}

func coreOffers(data []byte) (releases.Core, error) {
	var response struct{ Offers, Branches json.RawMessage }
	var core releases.Core
	if json.Unmarshal(data, &response) != nil {
		return core, ErrFeedInvalid
	}
	core.Branches = map[string]string{}
	if len(response.Branches) > 0 {
		d := json.NewDecoder(bytes.NewReader(response.Branches))
		if t, err := d.Token(); err != nil || t != json.Delim('{') {
			return core, ErrFeedInvalid
		}
		for d.More() {
			key, err := d.Token()
			branch, _ := key.(string)
			var v string
			if err != nil || branch == "" || len(core.Branches) >= 256 || core.Branches[branch] != "" ||
				d.Decode(&v) != nil || model.CoreBranch(v) != branch {
				return core, ErrFeedInvalid
			}
			core.Branches[branch] = v
		}
	}
	err := eachRelease(response.Offers, 256, func(d *json.Decoder) bool {
		var offer struct{ Version, Current string }
		if d.Decode(&offer) != nil {
			return false
		}
		v := offer.Version
		if v == "" {
			v = offer.Current
		}
		branch := model.CoreBranch(v)
		if branch == "" {
			return false
		}
		if cmp, _ := advisory.CompareReleases(v, core.Branches[branch]); core.Branches[branch] == "" || cmp > 0 {
			core.Branches[branch] = v
		}
		return true
	})
	for _, v := range core.Branches {
		if n, _ := advisory.CompareReleases(v, core.Latest); core.Latest == "" || n > 0 {
			core.Latest = v
		}
	}
	return core, err
}

func eachRelease(data []byte, limit int, read func(*json.Decoder) bool) error {
	d := json.NewDecoder(bytes.NewReader(data))
	if t, err := d.Token(); err != nil || t != json.Delim('[') || !d.More() {
		return ErrFeedInvalid
	}
	for n := 0; d.More(); n++ {
		if n >= limit {
			return ErrFeedTooLarge
		}
		if !read(d) {
			return ErrFeedInvalid
		}
	}
	if t, err := d.Token(); err != nil || t != json.Delim(']') {
		return ErrFeedInvalid
	}
	return nil
}

func invalidReason(slug, version string, typeErr *json.UnmarshalTypeError) string {
	if typeErr != nil {
		switch typeErr.Field {
		case "slug":
			return releases.SlugType
		case "version":
			return releases.VersionType
		}
		return releases.RowType
	}
	switch {
	case slug == "":
		return releases.SlugEmpty
	case len(slug) > policy.MaxIdentifierLen:
		return releases.SlugLong
	case slug[0] == '.' || slug[0] == '-':
		return releases.SlugPrefix
	case !advisory.ValidIdentifier(slug):
		return releases.SlugCharacters
	case version == "":
		return releases.VersionEmpty
	case len(version) > policy.MaxVersionLen:
		return releases.VersionLong
	case !strings.ContainsAny(version, "0123456789"):
		return releases.VersionDigit
	default:
		return releases.VersionCharacters
	}
}

func directoryEntries(data []byte, entries map[string]releases.Entry, source *releases.Source) (time.Time, error) {
	var newest time.Time
	counts := source.Directory
	rows, invalid := 0, 0
	err := eachRelease(data, policy.ReleasePageSize, func(d *json.Decoder) bool {
		rows++
		var row struct {
			Slug             string `json:"slug"`
			Version          string `json:"version"`
			Requires, Tested json.RawMessage
			PHP              json.RawMessage `json:"requires_php"`
			Updated          json.RawMessage `json:"last_updated"`
		}
		err := d.Decode(&row)
		var typeErr *json.UnmarshalTypeError
		if err != nil && !errors.As(err, &typeErr) {
			return false
		}
		if err != nil || !advisory.ValidIdentifier(row.Slug) || !advisory.ValidVersion(row.Version) {
			invalid++
			if len(source.InvalidReasons) < releases.MaxInvalidReasons {
				reason := invalidReason(row.Slug, row.Version, typeErr)
				if !slices.Contains(source.InvalidReasons, reason) {
					source.InvalidReasons = append(source.InvalidReasons, reason)
				}
			}
			return true
		}
		var updated *string
		const layout = "2006-01-02 3:04pm GMT"
		var date string
		if json.Unmarshal(row.Updated, &date) == nil {
			// Parse accepts zero hours, leading zeroes and extra spaces.
			if t, err := time.Parse(layout, date); err == nil && t.Format(layout) == date {
				if t.After(newest) {
					newest = t
				}
				updated = model.Str(t.UTC().Format(time.RFC3339))
			}
		}
		slug := model.LowerASCII(row.Slug)
		if old, ok := entries[slug]; ok {
			counts.Duplicates++
			if cmp, _ := advisory.CompareReleases(row.Version, *old.Latest); cmp <= 0 {
				return true
			}
		}
		// Optional fields may be false or absent. Never copy free text.
		version := func(raw json.RawMessage) *string {
			var v string
			if json.Unmarshal(raw, &v) == nil && advisory.ValidVersion(v) {
				return &v
			}
			return nil
		}
		e := releases.Entry{Latest: model.Str(row.Version), RequiresWP: version(row.Requires), RequiresPHP: version(row.PHP), Tested: version(row.Tested)}
		e.LastUpdated = updated
		entries[slug] = e
		return true
	})
	if err != nil {
		return time.Time{}, err
	}
	if invalid*10 > rows {
		return time.Time{}, fmt.Errorf("%w: %d of %d rows invalid (over 10%%)", ErrFeedInvalid, invalid, rows)
	}
	counts.Invalid += invalid
	return newest, nil
}
