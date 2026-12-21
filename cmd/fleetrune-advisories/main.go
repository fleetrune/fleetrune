// Command fleetrune-advisories downloads vulnerability data and writes the
// normalized datasets that `fleetrune scan --advisories` reads.
//
// It is the only FleetRune program with network access. It takes no
// website path, reads no scan target and sends a source nothing but the
// request and, to Wordfence, the API key (S-11 and S-13 in docs/security/threat-model.md).
package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/buildinfo"
	"github.com/fleetrune/fleetrune/internal/clock"
	"github.com/fleetrune/fleetrune/internal/exploited"
	"github.com/fleetrune/fleetrune/internal/feed"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/pathid"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/releases"
	"github.com/fleetrune/fleetrune/internal/safeopen"
)

const (
	exitOK      = 0
	exitStale   = 1 // inspect --fail-if-stale: valid, but stale
	exitUsage   = 2
	exitAuth    = 3
	exitNetwork = 4 // network, feed server, reading --in, or writing to stdout
	exitInvalid = 5
	exitWrite   = 6 // the dataset could not be written to disk
)

const keyEnv = "WORDFENCE_API_KEY"

const usage = `fleetrune-advisories downloads public vulnerability and release data and writes it as files
that "fleetrune scan" reads offline.

It is the only FleetRune program that uses the network. It never reads
website files and sends a source only the request and, to Wordfence, the API
key.

Usage:
  fleetrune-advisories fetch   --source=NAME --out=FILE [--timeout=DURATION]
  fleetrune-advisories fetch   --source=NAME,NAME|all --out-dir=DIR
  fleetrune-advisories convert --source=NAME --in=FILE --out=FILE [--fetched-at=RFC3339]
  fleetrune-advisories inspect FILE [--max-age=7d] [--fail-if-stale]
  fleetrune-advisories --version | --help

Sources:
  wordfence      WordPress core, plugins and themes, from Wordfence
                 Intelligence. Needs a free API key.
  osv-packagist  Composer packages, from the GitHub Advisory Database and the
                 OpenSSF list of malicious packages, as exported by OSV. No key.
  cisa-kev       Which vulnerabilities are known to be exploited, from the
                 catalogue that CISA, a US government agency, publishes. No
                 key. Not a dataset of its own: scan --exploited marks findings
                 with it.

  releases       All public WordPress.org plugins and themes and core offers.
                 No key or site data. Fetch separately from all. No convert.
                 Schedule at most once a day. Allow several minutes. Progress
                 goes to stderr every 25 pages. Each directory needs at least
                 99% of its reported entries. After both downloads the fetcher
                 checks up to ten plugin pages and the first theme page again.

Commands:
  fetch     Download one or more sources and write a dataset for each. With
            --out-dir the files are DIR/wordfence.json and so on. When one
            source fails, its existing file stays as it was, the others are
            still written, and the exit code is that of the first failure.
            The Wordfence API key is read from the WORDFENCE_API_KEY
            environment variable only; it is never accepted as a flag, never
            printed, never written to a dataset and never sent to another
            source.
  convert   Make a dataset from a file you downloaded yourself, for air-gapped
            use: the Wordfence production feed (JSON), OSV's all.zip for
            Packagist, or CISA's known_exploited_vulnerabilities.json.
            Without --fetched-at, convert uses the file date (modification
            time, at most now). Copy with scp -p or rsync -t to keep it.
            The dataset stores the time only, so inspect cannot tell how
            it was set.
  inspect   Validate a dataset and print its source, timestamps, record counts
            by type and severity, and attribution. It is stale, as in
            "fleetrune scan", when it was fetched OR the feed was last updated
            more than --max-age ago (default 7d), or when either date is more
            than 24 hours in the future; inspect says which. A stale dataset
            is still valid: the exit code is 0, or 1 with --fail-if-stale.
            FILE may be a symbolic link to the dataset. A list from cisa-kev
            is stale when it was fetched more than --max-age ago or released
            more than 30 days ago. For releases, fetch and inspect show
            unique slugs, totals, coverage, duplicates and invalid rows.
            inspect also shows up to five reasons per directory for skipping
            rows. Age is from generated_at. A release file dated before
            2003-01-01 or more than 24 hours ahead is invalid.

Flags:
  --source=NAME        Source to use; for fetch also several, separated by
                       commas, or "all" (the three vulnerability sources).
  --out=FILE           Dataset to write. Written atomically with mode 0600;
                       an existing directory, symlink or device is refused.
  --out-dir=DIR        Directory for one dataset per source (fetch only). It
                       must exist.
  --in=FILE            File to convert (convert only). Must be a regular
                       file; a FIFO, device or symlink is refused.
  --fetched-at=RFC3339 Download time for convert, for example 2026-12-14T06:00:00Z.
                       Include the time zone. A future time is refused.
  --timeout=DURATION   Time per source, up to 1h. Default 30m for releases
                       across all pages, 5m for each other source. A value
                       you give applies to each source separately.
  --max-age=AGE        Staleness threshold for inspect (default 7d; e.g. 36h).
  --fail-if-stale      inspect ends with exit code 1 when the file is valid but
                       stale, so that a script need not read the Status line.

A download is limited in size: 1 GiB after decompression for wordfence, 64 MiB
for osv-packagist, which may unpack to 512 MiB, and 32 MiB for cisa-kev.
For releases the limit is 4 MiB per page and 512 MiB in total. The fetcher
waits 200 ms between pages. Over 10% invalid rows on one page stops the fetch.
Ctrl-C (or SIGTERM) stops cleanly. No partial dataset or temporary file is left behind.

Getting a Wordfence API key (free):
  Sign in at wordfence.com, open your account's Integrations section and
  create a Vulnerability Data Feed API key. The key is shown once. Use of the
  feed is subject to the Wordfence Intelligence Terms and Conditions; reports
  must carry the attribution stored in the dataset.

Examples: the first line (bash, zsh) waits for the key. Paste it and press
Enter. It is not shown and not in the shell history.
  read -rs WORDFENCE_API_KEY && export WORDFENCE_API_KEY
  mkdir -p -m 700 "$HOME/fleetrune" "$HOME/fleetrune/data"
  fleetrune-advisories fetch --source=all --out-dir="$HOME/fleetrune/data"
  unset WORDFENCE_API_KEY
  cd "$HOME/fleetrune"
  fleetrune-advisories inspect data/wordfence.json
  fleetrune scan /path/to/site --advisories=data/wordfence.json

A site managed with Composer, such as Bedrock, with both datasets:
  fleetrune scan /path/to/bedrock --include-composer \
    --advisories=data/wordfence.json --advisories=data/osv-packagist.json \
    --exploited=data/cisa-kev.json

One source, in a file of your choice:
  fleetrune-advisories fetch --source=wordfence --out=advisories.json

Air-gapped: download the feed on another machine, then:
  fleetrune-advisories convert --source=wordfence --in=production.json --out=advisories.json

Exit codes:
  0  success, also when inspect says STALE
  1  inspect --fail-if-stale: the file is valid, but STALE
  2  invalid usage (also: no command), or an input/output path that cannot be used
  3  API key missing, malformed or rejected
  4  network or feed server error (including rate limiting), reading --in
     failed, writing to stdout failed, or interrupted
  5  invalid or oversized feed or dataset
  6  writing the dataset failed (full disk, I/O error); the previous one is kept
`

// env is the process environment, injectable for tests. client lets tests
// point fetch at an httptest server; main never sets it, so the endpoint is
// not configurable from flags or the environment.
type env struct {
	getenv func(string) string
	stdout io.Writer
	stderr io.Writer
	now    func() time.Time
	client *feed.Client
	ctx    context.Context // cancelled on SIGINT/SIGTERM; nil = Background
	about  string          // the source a message is about, when there are several
}

func main() {
	// SIGINT/SIGTERM cancel the context instead of killing the process, so
	// the download stops and the dataset writer removes its temporary file.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// A closed pipe on stdout is a write error (exit code 4), not a silent
	// SIGPIPE death.
	signal.Ignore(syscall.SIGPIPE)
	code := run(os.Args[1:], env{getenv: os.Getenv, stdout: os.Stdout, stderr: os.Stderr, now: clock.Now, ctx: ctx})
	stop()
	os.Exit(code)
}

func run(args []string, e env) int {
	if e.ctx == nil {
		e.ctx = context.Background()
	}
	if len(args) == 0 {
		fmt.Fprint(e.stderr, usage)
		fmt.Fprintln(e.stderr, "fleetrune-advisories: error: a command is required: fetch, convert or inspect")
		return exitUsage
	}
	switch args[0] {
	case "-h", "-help", "--help", "help":
		return e.write(usage)
	case "-version", "--version", "version":
		return e.write("fleetrune-advisories " + buildinfo.Version + "\n")
	case "fetch":
		return cmdFetch(args[1:], e)
	case "convert":
		return cmdConvert(args[1:], e)
	case "inspect":
		return cmdInspect(args[1:], e)
	}
	return usageErr(e, "unknown command (use fetch, convert or inspect)")
}

// write sends s to stdout; a failed write (full disk, closed pipe) is exit
// code 4 so a truncated output is never taken for success.
func (e env) write(s string) int {
	if _, err := io.WriteString(e.stdout, s); err != nil {
		return fail(e, exitNetwork, "could not write the output", "")
	}
	return exitOK
}

// usageErr prints "fleetrune-advisories: error: <msg>" and where to read
// more; messages never print the exit code.
func usageErr(e env, msg string) int {
	return fail(e, exitUsage, msg, "Run 'fleetrune-advisories --help' for usage.")
}

func fail(e env, code int, msg string, hint string) int {
	if e.about != "" {
		msg = e.about + ": " + msg
	}
	fmt.Fprintf(e.stderr, "fleetrune-advisories: error: %s\n", msg)
	if hint != "" {
		fmt.Fprintf(e.stderr, "  %s\n", hint)
	}
	return code
}

// newFlags returns a flag set whose own error output is suppressed: flag's
// messages echo the offending argument, which could be a pasted secret.
func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func parse(fs *flag.FlagSet, args []string, e env) (bool, int) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return false, e.write(usage)
		}
		name, msg := flagMessage(err)
		if name == "--key" || name == "--api-key" {
			return false, fail(e, exitUsage, "invalid arguments for "+fs.Name()+": "+msg,
				"The Wordfence API key is read from the "+keyEnv+" environment variable only.")
		}
		return false, usageErr(e, "invalid arguments for "+fs.Name()+": "+msg)
	}
	if fs.NArg() != 0 && fs.Name() != "inspect" {
		return false, usageErr(e, fs.Name()+" takes no positional arguments")
	}
	return true, 0
}

var (
	quotedRE  = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
	flagErrRE = regexp.MustCompile(` -([A-Za-z0-9][A-Za-z0-9_-]{0,39})`)
)

// flagMessage says what is wrong with a flag, naming the flag (as --name) but
// never its value, which could be a pasted secret.
func flagMessage(err error) (name, msg string) {
	// The flag package quotes offending values; drop them before looking for
	// the flag name.
	text := quotedRE.ReplaceAllString(err.Error(), `""`)
	if m := flagErrRE.FindStringSubmatch(text); m != nil {
		name = "--" + m[1]
	}
	switch {
	case name == "":
		return "", "unknown flag or bad value"
	case strings.HasPrefix(text, "flag provided but not defined"):
		return name, "unknown flag " + name
	case strings.HasPrefix(text, "flag needs an argument"):
		return name, name + " needs a value (" + name + "=VALUE)"
	case strings.Contains(text, "invalid boolean value"):
		return name, name + " takes no value"
	}
	return name, "invalid value for " + name
}

// sourceNames lists the supported sources for messages.
func sourceNames() string {
	var names []string
	for _, s := range feed.Sources {
		names = append(names, s.Name)
	}
	return strings.Join(names, ", ")
}

// sources resolves --source. several allows a list and "all".
func sources(e env, value string, several bool) ([]feed.Source, int) {
	choices := sourceNames()
	if several {
		choices += ", releases, or all"
	}
	if value == "" {
		return nil, usageErr(e, "--source is required (supported: "+choices+")")
	}
	if several && value == "all" {
		return feed.Sources, 0
	}
	names := []string{value}
	if several {
		names = strings.Split(value, ",")
	}
	var out []feed.Source
	for _, name := range names {
		s, ok := feed.SourceByName(strings.TrimSpace(name))
		if !ok || !several && s.Name == feed.SourceReleases {
			return nil, usageErr(e, "unsupported --source (supported: "+choices+")")
		}
		for _, o := range out {
			if o.Name == s.Name {
				return nil, usageErr(e, "--source names "+s.Name+" twice")
			}
		}
		out = append(out, s)
	}
	return out, 0
}

// checkOut fails early, before any download, when the dataset file out cannot
// be written. option is the flag that named it.
func checkOut(e env, out, option string) (bool, int) {
	if out == "" {
		return false, usageErr(e, "--out is required")
	}
	if fi, err := os.Stat(filepath.Dir(out)); err != nil || !fi.IsDir() {
		return false, fail(e, exitUsage, feed.ErrOutputDir.Error(), "Create the directory first or choose another "+option+".")
	}
	if fi, err := os.Lstat(out); err == nil && !fi.Mode().IsRegular() {
		if option == "--out-dir" {
			return false, fail(e, exitUsage, displayName(out)+": "+feed.ErrOutputNotRegular.Error(), "Remove it or choose another --out-dir.")
		}
		return false, fail(e, exitUsage, feed.ErrOutputNotRegular.Error(), "Choose a file path for --out.")
	}
	return true, 0
}

func cmdFetch(args []string, e env) int {
	fs := newFlags("fetch")
	src := fs.String("source", "", "")
	out := fs.String("out", "", "")
	dir := fs.String("out-dir", "", "")
	timeout := fs.Duration("timeout", 0, "")
	if ok, code := parse(fs, args, e); !ok {
		return code
	}
	srcs, code := sources(e, *src, true)
	if srcs == nil {
		return code
	}
	var timeoutSet bool
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "timeout" {
			timeoutSet = true
		}
	})
	if timeoutSet && (*timeout <= 0 || *timeout > time.Hour) {
		return usageErr(e, "--timeout must be between 1s and 1h")
	}
	switch {
	case *out != "" && *dir != "":
		return usageErr(e, "--out and --out-dir cannot be used together")
	case *dir == "" && len(srcs) > 1:
		return usageErr(e, "several sources need --out-dir=DIR, which gets one file for each")
	}
	outs := make([]string, len(srcs))
	for i, s := range srcs {
		option := "--out"
		outs[i] = *out
		if *dir != "" {
			option, outs[i] = "--out-dir", filepath.Join(*dir, s.Name+".json")
		}
		if ok, code := checkOut(e, outs[i], option); !ok {
			return code
		}
	}
	if len(srcs) == 1 {
		return fetchOne(e, srcs[0], outs[0], *timeout)
	}

	// One source that fails must not cost the others, nor its own last file.
	code = exitOK
	var failed []string
	for i, s := range srcs {
		one := e
		one.about = s.Name
		if c := fetchOne(one, s, outs[i], *timeout); c != exitOK {
			failed = append(failed, s.Name)
			if code == exitOK {
				code = c
			}
		}
		if e.ctx.Err() != nil {
			return code
		}
	}
	if len(failed) > 0 {
		fmt.Fprintf(e.stderr, "fleetrune-advisories: %d of %d sources failed: %s. Their files, if any, are the ones from before.\n", len(failed), len(srcs), strings.Join(failed, ", "))
	}
	return code
}

// fetchOne downloads one source and writes its dataset to out.
func fetchOne(e env, src feed.Source, out string, timeout time.Duration) int {
	key := ""
	if src.NeedsKey {
		key = e.getenv(keyEnv)
		if err := feed.ValidateKey(key); err != nil {
			return fetchFail(e, err)
		}
	}
	c := e.client
	if c == nil {
		c = &feed.Client{}
	}
	c.UserAgent = "fleetrune-advisories/" + buildinfo.Version
	if c.Now == nil {
		c.Now = e.now
	}
	if timeout == 0 {
		timeout = 5 * time.Minute
		if src.Name == feed.SourceReleases {
			timeout = 30 * time.Minute
		}
	}
	if src.Name == feed.SourceReleases {
		client := *c
		client.ReleaseProgress = func(kind string, page, pages int) {
			if page%25 == 0 {
				fmt.Fprintf(e.stderr, "%s: page %d of %d\n", kind, page, pages)
			}
		}
		c = &client
	}
	ctx, cancel := context.WithTimeout(e.ctx, timeout)
	defer cancel()
	fmt.Fprintf(e.stderr, "Downloading %s...\n", src.Title)
	doc, st, err := c.Fetch(ctx, src, key)
	if err != nil {
		if e.ctx.Err() != nil {
			return fail(e, exitNetwork, "interrupted; nothing was written", "")
		}
		if src.Name == feed.SourceReleases && errors.Is(err, feed.ErrFeedInvalid) {
			return fail(e, exitInvalid, err.Error(), "The previous release file, if any, is unchanged. Try again later.")
		}
		return fetchFail(e, err)
	}
	if doc.Releases != nil {
		e.ctx = ctx
	}
	return writeOut(e, out, doc, st, "")
}

// time.Parse also accepts one-digit hours and offsets such as +00:60.
var downloadTime = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]([01]\d|2[0-3]):[0-5]\d)$`)

func cmdConvert(args []string, e env) int {
	fs := newFlags("convert")
	var fetched time.Time
	fs.Func("fetched-at", "", func(s string) error {
		at, err := time.Parse(time.RFC3339, s)
		if err != nil || !downloadTime.MatchString(s) || at.IsZero() || at.After(e.now()) || !fetched.IsZero() || at.UTC().Year() < 1 {
			return errors.New("invalid download time")
		}
		fetched = at.UTC()
		return nil
	})
	src := fs.String("source", "", "")
	in := fs.String("in", "", "")
	out := fs.String("out", "", "")
	if ok, code := parse(fs, args, e); !ok {
		return code
	}
	srcs, code := sources(e, *src, false)
	if srcs == nil {
		return code
	}
	if *in == "" {
		return usageErr(e, "--in is required")
	}
	if ok, code := checkOut(e, *out, "--out"); !ok {
		return code
	}
	// Non-blocking, no final symlink, checked on the open handle: a FIFO or
	// device swapped in cannot hang the command.
	f, fi, err := safeopen.Open(*in, 0)
	if err != nil {
		return fail(e, exitUsage, "--in is not a readable regular file", "")
	}
	defer f.Close()
	suffix := ""
	if fetched.IsZero() {
		fetched = fi.ModTime()
		if now := e.now(); fetched.After(now) {
			fetched = now
		}
		suffix = " (file date)"
	}
	doc, st, err := srcs[0].Convert(bufio.NewReaderSize(f, 1<<20), feed.ConvertOptions{FetchedAt: fetched})
	if err != nil {
		if errors.Is(err, feed.ErrFeedRead) {
			return fail(e, exitNetwork, "reading --in failed", "")
		}
		return fetchFail(e, err)
	}
	return writeOut(e, *out, doc, st, suffix)
}

// writeDataset is feed.WriteFile; tests replace it to
// simulate a full disk.
var writeDataset = feed.WriteFile

func writeOut(e env, out string, doc feed.Document, st feed.Stats, suffix string) int {
	if err := writeDataset(e.ctx, out, doc); err != nil {
		switch {
		case errors.Is(err, feed.ErrInterrupted):
			return fail(e, exitNetwork, err.Error(), "")
		case errors.Is(err, feed.ErrOutputNotRegular), errors.Is(err, feed.ErrOutputDir):
			return fail(e, exitUsage, err.Error(), "")
		case errors.Is(err, releases.ErrInvalid):
			return fail(e, exitInvalid, err.Error(), "")
		case errors.Is(err, advisory.ErrDatasetTooLarge):
			if doc.Releases != nil {
				return fail(e, exitInvalid, fmt.Sprintf("the release file exceeds %d MiB", policy.MaxReleaseBytes>>20), "")
			}
			return fail(e, exitInvalid, "the normalized dataset exceeds the scanner's limits ("+limitsText()+")", "")
		case errors.Is(err, advisory.ErrDatasetInvalid):
			return fail(e, exitInvalid, "the normalized dataset failed validation: "+err.Error(), "This is a bug; please report it.")
		}
		return fail(e, exitWrite, err.Error()+"; the previous dataset, if any, is unchanged", "Check free disk space and the permissions of the output directory.")
	}
	if f := doc.Releases; f != nil {
		var w bytes.Buffer
		fmt.Fprintf(&w, "Wrote %s: WordPress %s, %s plugins and %s themes, generated %s\n", displayName(out), f.Core.Latest, directoryCount(len(f.Plugins)), directoryCount(len(f.Themes)), f.GeneratedAt)
		releaseCounts(&w, f)
		return e.write(w.String())
	}
	if l := doc.Exploited; l != nil {
		return e.write(fmt.Sprintf("Wrote %s: %d vulnerabilities known to be exploited\nSource: %s, released %s, fetched %s\n", displayName(out), st.Records, l.Source, l.ReleasedAt, l.FetchedAt+suffix))
	}
	ds := doc.Advisories
	var b bytes.Buffer
	fmt.Fprintf(&b, "Wrote %s: %d records from %d advisories", displayName(out), st.Records, st.Advisories)
	if st.Skipped > 0 {
		fmt.Fprintf(&b, " (%d software entries skipped: unsupported type, slug or version)", st.Skipped)
	}
	if st.Withdrawn > 0 {
		fmt.Fprintf(&b, "; %d withdrawn left out", st.Withdrawn)
	}
	fmt.Fprintln(&b)
	upd := "unknown"
	if ds.FeedUpdatedAt != nil {
		upd = *ds.FeedUpdatedAt
	}
	fmt.Fprintf(&b, "Source: %s, feed updated %s, fetched %s\n", ds.Source, upd, ds.FetchedAt+suffix)
	fmt.Fprintln(&b, "Reports produced from this dataset carry the attribution stored in it.")
	if st.FixesDropped > 0 {
		who := "1 advisory lists"
		if st.RecordsWithDroppedFixes > 1 {
			who = fmt.Sprintf("%d advisories list", st.RecordsWithDroppedFixes)
		}
		fmt.Fprintf(e.stderr, "fleetrune-advisories: warning: %s more than %d fixed versions; the %d lowest were left out\n"+
			"  A site on an old branch of that software may be told a later fixed version than its own branch's.\n",
			who, advisory.MaxFixedVersions, st.FixesDropped)
	}
	if st.Incomplete > 0 {
		fmt.Fprintf(e.stderr, "fleetrune-advisories: note: %s with affected versions that cannot be compared; a scan says so where it concerns an installed package\n", records(st.Incomplete))
	}
	return e.write(b.String())
}

func fetchFail(e env, err error) int {
	var he *feed.HTTPError
	retry := ""
	if errors.As(err, &he) && he.RetryAfter != "" {
		retry = " The server asked to retry after " + he.RetryAfter + "."
	}
	switch {
	case errors.Is(err, feed.ErrNoKey):
		return fail(e, exitAuth, err.Error(),
			"Set it in the environment. To get a free key, sign in at wordfence.com, open your account's Integrations section and create a Vulnerability Data Feed API key.")
	case errors.Is(err, feed.ErrKeyFormat):
		return fail(e, exitAuth, err.Error(), "Copy the key again from your Wordfence account's Integrations section.")
	case errors.Is(err, feed.ErrAuth):
		return fail(e, exitAuth, err.Error(), "Check that WORDFENCE_API_KEY holds a current key; keys can be regenerated under Integrations.")
	case errors.Is(err, feed.ErrRateLimited):
		return fail(e, exitNetwork, err.Error(), "Wait before retrying; fetching once a day is enough."+retry)
	case errors.Is(err, feed.ErrTimeout):
		return fail(e, exitNetwork, err.Error(), "Increase --timeout, or check the connection and any proxy (HTTPS_PROXY).")
	case errors.Is(err, feed.ErrRedirect):
		return fail(e, exitNetwork, err.Error(), "A proxy or captive portal may be intercepting the request.")
	case errors.Is(err, feed.ErrServer), errors.Is(err, feed.ErrHTTPStatus):
		return fail(e, exitNetwork, err.Error(), "Try again later.")
	case errors.Is(err, feed.ErrNetwork):
		return fail(e, exitNetwork, err.Error(), "Check the connection, DNS and any proxy (HTTPS_PROXY).")
	case errors.Is(err, feed.ErrFeedTooLarge):
		return fail(e, exitInvalid, err.Error(), "")
	case errors.Is(err, feed.ErrFeedInvalid):
		return fail(e, exitInvalid, err.Error(), "The download may have been replaced by an error page or cut short.")
	case errors.Is(err, feed.ErrEndpoint):
		return fail(e, exitUsage, err.Error(), "")
	}
	return fail(e, exitNetwork, "download failed", "")
}

// Directory counts are bounded to six digits.
func directoryCount(n int) string {
	if n < 1000 {
		return strconv.Itoa(n)
	}
	return fmt.Sprintf("%d,%03d", n/1000, n%1000)
}

func releaseCounts(w *bytes.Buffer, f *releases.File) {
	for _, s := range f.Sources {
		d := s.Directory
		if d == nil {
			fmt.Fprintf(w, "  %-14s %d (complete)\n", s.Name, s.Records)
			continue
		}
		status := "complete"
		if !s.Complete {
			status = s.Coverage().Percent()
		}
		fmt.Fprintf(w, "  %-14s %s of %s (%s), %s duplicates, %s invalid\n", s.Name, directoryCount(s.Records), directoryCount(d.Results), status, directoryCount(d.Duplicates), directoryCount(d.Invalid))
	}
}

func cmdInspect(args []string, e env) int {
	fs := newFlags("inspect")
	maxAgeFlag := fs.String("max-age", "7d", "")
	failIfStale := fs.Bool("fail-if-stale", false, "")
	// Accept the flag after the file too ("inspect FILE --max-age=14d").
	var pos []string
	for len(args) > 0 {
		if ok, code := parse(fs, args, e); !ok {
			return code
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(pos) != 1 {
		return usageErr(e, "inspect takes exactly one dataset file")
	}
	maxAge, err := parseAge(*maxAgeFlag)
	if err != nil {
		return usageErr(e, "--max-age must be a positive duration such as 7d, 36h or 90m")
	}
	path := pos[0]
	var hdr advisory.Header
	byType := map[string]int{}
	bySev := map[string]int{}
	withFix, withCVE, malicious, incomplete := 0, 0, 0, 0
	// The path may be a symbolic link (advisories.json ->
	// advisories-2026-12-15.json), as for fleetrune scan --advisories.
	resolved, err := advisory.ResolvePath(path)
	if err != nil {
		return inspectOpenErr(e, displayName(path), err)
	}
	if releases.Recognise(resolved) {
		now := e.now()
		f, err := releases.Load(resolved, nil, now)
		if err != nil {
			return fail(e, exitInvalid, displayName(path)+": "+err.Error(), "Fetch the release data again.")
		}
		generated, _ := time.Parse(time.RFC3339, f.GeneratedAt)
		stale := f.Stale(now, maxAge)
		status := "current"
		if stale {
			status = "STALE: generated more than " + ageText(maxAge) + " ago. Fetch new release data."
		}
		var w bytes.Buffer
		fmt.Fprintf(&w, "File:          %s\nFormat:        %s %s\nGenerated:     %s (age %s)\nStatus:        %s\nWordPress:     %s\n", displayName(path), f.Format, f.Version, f.GeneratedAt, humanAge(now.Sub(generated)), status, f.Core.Latest)
		releaseCounts(&w, f)
		for _, s := range f.Sources {
			if len(s.InvalidReasons) > 0 {
				fmt.Fprintf(&w, "  %s skipped rows: %s\n", s.Name, strings.Join(s.InvalidReasons, ", "))
			}
		}
		fmt.Fprintln(&w, "Valid:         yes")
		return staleCode(e.write(w.String()), stale, *failIfStale)
	}
	if exploited.Recognise(fileStart(resolved)) {
		return inspectExploited(e, resolved, displayName(path), maxAge, *failIfStale)
	}
	n, err := advisory.ReadFile(resolved, advisory.Limits{}, func(h advisory.Header) error { hdr = h; return nil },
		func(r *model.AdvisoryRecord) error {
			byType[r.Type]++
			bySev[r.Severity]++
			if len(r.FixedVersions) > 0 {
				withFix++
			}
			if r.CVE != nil {
				withCVE++
			}
			if r.Malicious {
				malicious++
			}
			if r.Incomplete {
				incomplete++
			}
			return nil
		})
	name := displayName(path)
	if err != nil {
		switch {
		case errors.Is(err, advisory.ErrDatasetUnreadable):
			return inspectOpenErr(e, name, err)
		case errors.Is(err, advisory.ErrDatasetTooLarge):
			return fail(e, exitInvalid, name+": "+err.Error()+" (max "+limitsText()+")", "")
		}
		if advisory.IsTruncated(err) {
			return fail(e, exitInvalid, name+": the dataset file is incomplete: it ends in the middle (an interrupted download or copy?)",
				"Recreate it with fleetrune-advisories fetch (or convert) and copy the whole file again.")
		}
		if advisory.IsEmpty(err) {
			return fail(e, exitInvalid, name+": the dataset has no records, and the scanner refuses it",
				"Recreate it with fleetrune-advisories fetch (or convert).")
		}
		return fail(e, exitInvalid, name+": not a valid FleetRune advisory dataset: "+err.Error(),
			"Recreate it with fleetrune-advisories fetch (or convert); record numbers count from 1.")
	}
	var w bytes.Buffer
	fmt.Fprintf(&w, "File:          %s\n", name)
	fmt.Fprintf(&w, "Format:        %s %s\n", hdr.Format, hdr.Version)
	fmt.Fprintf(&w, "Source:        %s\n", hdr.Source)
	upd := "unknown"
	if hdr.FeedUpdatedAt != nil {
		upd = *hdr.FeedUpdatedAt
	}
	fmt.Fprintf(&w, "Feed updated:  %s\n", upd)
	now := e.now()
	fetched, _ := time.Parse(time.RFC3339, hdr.FetchedAt)
	fmt.Fprintf(&w, "Fetched:       %s (age %s)\n", hdr.FetchedAt, humanAge(now.Sub(fetched)))
	fmt.Fprintln(&w, "               convert without --fetched-at uses the modification time (file date).")
	limit := ageText(maxAge)
	staleness := advisory.Staleness(hdr, now, maxAge)
	switch staleness {
	case advisory.StaleFetch:
		fmt.Fprintf(&w, "Status:        STALE: fetched more than %s ago; fetch a new dataset\n", limit)
	case advisory.StaleFeed:
		fmt.Fprintf(&w, "Status:        STALE: the feed was last updated more than %s ago, although the file was fetched recently; the source may have stopped updating\n", limit)
	case advisory.StaleBoth:
		fmt.Fprintf(&w, "Status:        STALE: fetched, and the feed last updated, more than %s ago; fetch a new dataset\n", limit)
	case advisory.StaleFuture:
		fmt.Fprintf(&w, "Status:        STALE: dated more than 24 hours in the future, so its age is unknown; check the clock, or recreate the dataset\n")
	default:
		fmt.Fprintf(&w, "Status:        current (fetched and feed updated within %s)\n", limit)
	}
	fmt.Fprintf(&w, "Records:       %d (%d with CVE, %d with a fixed version)\n", n, withCVE, withFix)
	types := []string{model.ComponentCore, model.ComponentPlugin, model.ComponentTheme}
	if hdr.Covers == model.CoversComposer {
		types = []string{model.ComponentComposer}
		if malicious > 0 {
			fmt.Fprintf(&w, "Malicious:     %s about packages that are themselves the attack\n", records(malicious))
		}
		if incomplete > 0 {
			fmt.Fprintf(&w, "Incomplete:    %s with affected versions that cannot be compared\n", records(incomplete))
		}
	}
	fmt.Fprintln(&w, "By type:")
	for _, t := range types {
		fmt.Fprintf(&w, "  %-14s %d\n", t, byType[t])
	}
	fmt.Fprintln(&w, "By severity:")
	for _, s := range []string{model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow} {
		fmt.Fprintf(&w, "  %-14s %d\n", s, bySev[s])
	}
	// "unknown" in the data: no severity rating; reports call these
	// informational notices.
	fmt.Fprintf(&w, "  %-14s %d (no severity rating)\n", "informational", bySev[model.SeverityUnknown])
	fmt.Fprintln(&w, "Attribution:")
	// The reader has removed control characters; wrap for the terminal.
	for _, line := range wrap(hdr.Attribution, 76) {
		fmt.Fprintf(&w, "  %s\n", line)
	}
	fmt.Fprintln(&w, "Valid:         yes")
	return staleCode(e.write(w.String()), staleness != advisory.NotStale, *failIfStale)
}

// staleCode is the exit code of inspect: that of writing the report, unless
// --fail-if-stale asks for 1 for a stale file.
func staleCode(written int, stale, failIfStale bool) int {
	if written == exitOK && stale && failIfStale {
		return exitStale
	}
	return written
}

// fileStart reads just enough to recognise the format of a download.
func fileStart(path string) []byte {
	f, _, err := safeopen.Open(path, 0)
	if err != nil {
		return nil
	}
	defer f.Close()
	start := make([]byte, 256)
	n, _ := io.ReadFull(f, start)
	return start[:n]
}

func inspectExploited(e env, path, name string, maxAge time.Duration, failIfStale bool) int {
	f, err := exploited.Load(path, nil)
	if err != nil {
		return fail(e, exitInvalid, name+": "+err.Error(), "Recreate it with fleetrune-advisories fetch (or convert).")
	}
	now := e.now()
	ransomware, newest := 0, ""
	for _, x := range f.Entries {
		if x.Ransomware {
			ransomware++
		}
		newest = max(newest, x.DateAdded)
	}
	fetched, _ := time.Parse(time.RFC3339, f.FetchedAt)
	released := ageText(max(maxAge, policy.MaxExploitedReleaseAge))
	var status string
	staleness := exploited.Staleness(&f.ExploitedList, now, maxAge)
	switch staleness {
	case advisory.StaleFetch, advisory.StaleBoth:
		status = "STALE: fetched more than " + ageText(maxAge) + " ago; fetch a new list"
	case advisory.StaleFeed:
		status = "STALE: released more than " + released + " ago, although the file was fetched recently; the source may have stopped updating"
	case advisory.StaleFuture:
		status = "STALE: dated more than 24 hours in the future, so its age is unknown; check the clock, or recreate the list"
	default:
		status = "current (fetched within " + ageText(maxAge) + ", released within " + released + ")"
	}
	var w bytes.Buffer
	fmt.Fprintf(&w, "File:          %s\n", name)
	fmt.Fprintf(&w, "Format:        %s %s\n", f.Format, f.Version)
	fmt.Fprintf(&w, "Source:        %s\n", f.Source)
	fmt.Fprintf(&w, "Released:      %s\n", f.ReleasedAt)
	fmt.Fprintf(&w, "Fetched:       %s (age %s)\n", f.FetchedAt, humanAge(now.Sub(fetched)))
	fmt.Fprintln(&w, "               convert without --fetched-at uses the modification time (file date).")
	fmt.Fprintf(&w, "Status:        %s\n", status)
	fmt.Fprintf(&w, "Entries:       %d vulnerabilities known to be exploited, %d of them in ransomware campaigns\n", len(f.Entries), ransomware)
	fmt.Fprintf(&w, "Newest entry:  added %s\n", newest)
	fmt.Fprintln(&w, "Valid:         yes")
	return staleCode(e.write(w.String()), staleness != advisory.NotStale, failIfStale)
}

// records is "1 record" or "n records".
func records(n int) string {
	if n == 1 {
		return "1 record"
	}
	return strconv.Itoa(n) + " records"
}

// inspectOpenErr reports a dataset path that names no readable file.
func inspectOpenErr(e env, name string, err error) int {
	if errors.Is(err, advisory.ErrDatasetLinks) {
		return fail(e, exitUsage, fmt.Sprintf("%s: more than %d symbolic links in a row, or a loop", name, safeopen.MaxLinks),
			"Give the dataset file itself, or a link that leads straight to it.")
	}
	return fail(e, exitUsage, name+": cannot read the file (missing, not a regular file, or no permission)", "")
}

// parseAge parses --max-age: whole days with "d" (7d) or a Go duration
// (36h, 90m), positive and at most 10 years, like fleetrune scan
// --max-advisory-age.
func parseAge(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if d, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(d)
		if err != nil || n <= 0 || n > 3650 {
			return 0, errors.New("bad days")
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 || d > 3650*24*time.Hour {
		return 0, errors.New("bad duration")
	}
	return d, nil
}

func ageText(d time.Duration) string {
	if d%(24*time.Hour) == 0 {
		n := int(d / (24 * time.Hour))
		if n == 1 {
			return "1 day"
		}
		return strconv.Itoa(n) + " days"
	}
	unit := func(n int, one string) string {
		if n == 1 {
			return "1 " + one
		}
		return strconv.Itoa(n) + " " + one + "s"
	}
	switch {
	case d%time.Hour == 0:
		return unit(int(d/time.Hour), "hour")
	case d%time.Minute == 0:
		return unit(int(d/time.Minute), "minute")
	}
	return d.String()
}

func humanAge(d time.Duration) string {
	if d < 0 {
		return "in the future"
	}
	days := int(d / (24 * time.Hour))
	hours := int(d%(24*time.Hour)) / int(time.Hour)
	if days > 0 {
		return fmt.Sprintf("%dd %dh", days, hours)
	}
	return fmt.Sprintf("%dh %dm", hours, int(d%time.Hour)/int(time.Minute))
}

func wrap(s string, width int) []string {
	var lines []string
	line := ""
	for _, w := range strings.Fields(s) {
		if line != "" && len(line)+1+len(w) > width {
			lines = append(lines, line)
			line = ""
		}
		if line != "" {
			line += " "
		}
		line += w
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}

// limitsText describes the scanner's dataset limits from policy, so the
// message follows any change there.
func limitsText() string {
	return fmt.Sprintf("%d MiB, %d records", policy.MaxAdvisoryBytes>>20, policy.MaxAdvisoryRecords)
}

// displayName returns the file's base name with terminal control characters
// removed; file names are user input and may contain anything. The home
// directory is "~", because its base name is the account name.
func displayName(path string) string {
	if pathid.IsHome(path) {
		return "~"
	}
	n := advisory.SanitizeText(filepath.Base(path))
	if n == "" {
		return "(unnamed)"
	}
	return n
}
