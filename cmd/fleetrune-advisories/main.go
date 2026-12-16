// Command fleetrune-advisories downloads a vulnerability feed and writes the
// normalized advisory dataset that `fleetrune scan --advisories` reads.
//
// It is the only FleetRune executable with network access. It takes no
// website path, reads no scan target and sends the feed provider nothing but
// the API key and the request (S-11 and S-13 in docs/security/threat-model.md).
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
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/buildinfo"
	"github.com/fleetrune/fleetrune/internal/feed"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/pathid"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/safeopen"
)

const (
	exitOK      = 0
	exitUsage   = 2
	exitAuth    = 3
	exitNetwork = 4 // network, feed server, reading --in, or writing to stdout
	exitInvalid = 5
	exitWrite   = 6 // the dataset could not be written to disk
)

const keyEnv = "WORDFENCE_API_KEY"

const usage = `fleetrune-advisories downloads a vulnerability feed and writes a FleetRune
advisory dataset for offline matching with "fleetrune scan --advisories".

It is the only FleetRune program that uses the network. It never reads
website files and sends the feed provider only the API key and the request.

Usage:
  fleetrune-advisories fetch   --source=wordfence --out=FILE [--timeout=5m]
  fleetrune-advisories convert --source=wordfence --in=FEED.json --out=FILE
  fleetrune-advisories inspect FILE [--max-age=7d]
  fleetrune-advisories --version | --help

Commands:
  fetch     Download the Wordfence Intelligence production feed and write the
            dataset. The API key is read from the WORDFENCE_API_KEY environment
            variable only; it is never accepted as a flag, never printed and
            never written to the dataset.
  convert   Normalize a Wordfence feed file you downloaded yourself, for
            air-gapped use. fetched_at is taken from the file's modification
            time, so staleness reflects when it was downloaded.
  inspect   Validate a dataset and print its source, timestamps, record counts
            by type and severity, and attribution. It is stale, as in
            "fleetrune scan", when it was fetched OR the feed was last updated
            more than --max-age ago (default 7d), or when either date is more
            than 24 hours in the future; inspect says which. A stale dataset
            is still valid: the exit code is 0. FILE may be a symbolic link to
            the dataset.

Flags:
  --source=wordfence   Feed to use (only "wordfence" in this version).
  --out=FILE           Dataset to write. Written atomically with mode 0600;
                       an existing directory, symlink or device is refused.
  --in=FILE            Feed file to convert (convert only). Must be a regular
                       file; a FIFO, device or symlink is refused.
  --timeout=DURATION   Overall download limit (fetch only; default 5m, max 1h).
  --max-age=AGE        Staleness threshold for inspect (default 7d; e.g. 36h).

The download is limited to 1 GiB after decompression. Ctrl-C (or SIGTERM)
stops cleanly: no partial dataset or temporary file is left behind.

Getting a Wordfence API key (free):
  Sign in at wordfence.com, open your account's Integrations section and
  create a Vulnerability Data Feed API key. The key is shown once. Use of the
  feed is subject to the Wordfence Intelligence Terms and Conditions; reports
  must carry the attribution stored in the dataset.

Examples:
  read -rs WORDFENCE_API_KEY && export WORDFENCE_API_KEY   # paste the key, press Enter:
                          # not shown, not in the shell history
  fleetrune-advisories fetch --source=wordfence --out=advisories.json
  unset WORDFENCE_API_KEY
  fleetrune-advisories inspect advisories.json
  fleetrune scan ./wordpress --advisories=advisories.json

  # Air-gapped: download the feed on another machine, then
  fleetrune-advisories convert --source=wordfence --in=production.json --out=advisories.json

Exit codes:
  0  success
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
}

func main() {
	// SIGINT/SIGTERM cancel the context instead of killing the process, so
	// the download stops and the dataset writer removes its temporary file.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// A closed pipe on stdout is a write error (exit code 4), not a silent
	// SIGPIPE death.
	signal.Ignore(syscall.SIGPIPE)
	code := run(os.Args[1:], env{getenv: os.Getenv, stdout: os.Stdout, stderr: os.Stderr, now: time.Now, ctx: ctx})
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
		return false, usageErr(e, "invalid arguments for "+fs.Name()+" (unknown flag or bad value)")
	}
	if fs.NArg() != 0 && fs.Name() != "inspect" {
		return false, usageErr(e, fs.Name()+" takes no positional arguments")
	}
	return true, 0
}

func checkSource(e env, src string) (bool, int) {
	switch src {
	case feed.SourceWordfence:
		return true, 0
	case "":
		return false, usageErr(e, "--source is required (supported: wordfence)")
	}
	return false, usageErr(e, "unsupported --source (supported: wordfence)")
}

// checkOut fails early, before any download, when --out cannot be written.
func checkOut(e env, out string) (bool, int) {
	if out == "" {
		return false, usageErr(e, "--out is required")
	}
	if fi, err := os.Lstat(out); err == nil && !fi.Mode().IsRegular() {
		return false, fail(e, exitUsage, feed.ErrOutputNotRegular.Error(), "Choose a file path for --out.")
	}
	if fi, err := os.Stat(filepath.Dir(out)); err != nil || !fi.IsDir() {
		return false, fail(e, exitUsage, feed.ErrOutputDir.Error(), "Create the directory first or choose another --out.")
	}
	return true, 0
}

func cmdFetch(args []string, e env) int {
	fs := newFlags("fetch")
	src := fs.String("source", "", "")
	out := fs.String("out", "", "")
	timeout := fs.Duration("timeout", 5*time.Minute, "")
	if ok, code := parse(fs, args, e); !ok {
		return code
	}
	if ok, code := checkSource(e, *src); !ok {
		return code
	}
	if *timeout <= 0 || *timeout > time.Hour {
		return usageErr(e, "--timeout must be between 1s and 1h")
	}
	if ok, code := checkOut(e, *out); !ok {
		return code
	}
	key := e.getenv(keyEnv)
	if err := feed.ValidateKey(key); err != nil {
		return fetchFail(e, err)
	}

	c := e.client
	if c == nil {
		c = &feed.Client{}
	}
	c.UserAgent = "fleetrune-advisories/" + buildinfo.Version
	if c.Now == nil {
		c.Now = e.now
	}
	ctx, cancel := context.WithTimeout(e.ctx, *timeout)
	defer cancel()
	fmt.Fprintln(e.stderr, "Downloading the Wordfence Intelligence production feed...")
	ds, st, err := c.FetchWordfence(ctx, key)
	if err != nil {
		if e.ctx.Err() != nil {
			return fail(e, exitNetwork, "interrupted; nothing was written", "")
		}
		return fetchFail(e, err)
	}
	return writeOut(e, *out, ds, st)
}

func cmdConvert(args []string, e env) int {
	fs := newFlags("convert")
	src := fs.String("source", "", "")
	in := fs.String("in", "", "")
	out := fs.String("out", "", "")
	if ok, code := parse(fs, args, e); !ok {
		return code
	}
	if ok, code := checkSource(e, *src); !ok {
		return code
	}
	if *in == "" {
		return usageErr(e, "--in is required")
	}
	if ok, code := checkOut(e, *out); !ok {
		return code
	}
	// Non-blocking, no final symlink, checked on the open handle: a FIFO or
	// device swapped in cannot hang the command.
	f, fi, err := safeopen.Open(*in, 0)
	if err != nil {
		return fail(e, exitUsage, "--in is not a readable regular file", "")
	}
	defer f.Close()
	// The feed has no download timestamp; the file's mtime is the best
	// record of when it was fetched, and never later than now.
	fetched := fi.ModTime()
	if now := e.now(); fetched.After(now) {
		fetched = now
	}
	ds, st, err := feed.ConvertWordfence(bufio.NewReaderSize(f, 1<<20), feed.ConvertOptions{FetchedAt: fetched})
	if err != nil {
		if errors.Is(err, feed.ErrFeedRead) {
			return fail(e, exitNetwork, "reading --in failed", "")
		}
		return fetchFail(e, err)
	}
	return writeOut(e, *out, ds, st)
}

// writeDataset is feed.WriteDatasetFileContext; tests replace it to
// simulate a full disk.
var writeDataset = feed.WriteDatasetFileContext

func writeOut(e env, out string, ds *model.AdvisoryDataset, st feed.Stats) int {
	if err := writeDataset(e.ctx, out, ds); err != nil {
		switch {
		case errors.Is(err, feed.ErrInterrupted):
			return fail(e, exitNetwork, err.Error(), "")
		case errors.Is(err, feed.ErrOutputNotRegular), errors.Is(err, feed.ErrOutputDir):
			return fail(e, exitUsage, err.Error(), "")
		case errors.Is(err, advisory.ErrDatasetTooLarge):
			return fail(e, exitInvalid, "the normalized dataset exceeds the scanner's limits ("+limitsText()+")", "")
		case errors.Is(err, advisory.ErrDatasetInvalid):
			return fail(e, exitInvalid, "the normalized dataset failed validation: "+err.Error(), "This is a bug; please report it.")
		}
		return fail(e, exitWrite, err.Error()+"; the previous dataset, if any, is unchanged", "Check free disk space and the permissions of the output directory.")
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "Wrote %s: %d records from %d advisories", displayName(out), st.Records, st.Advisories)
	if st.Skipped > 0 {
		fmt.Fprintf(&b, " (%d software entries skipped: unsupported type, slug or version)", st.Skipped)
	}
	fmt.Fprintln(&b)
	upd := "unknown"
	if ds.FeedUpdatedAt != nil {
		upd = *ds.FeedUpdatedAt
	}
	fmt.Fprintf(&b, "Source: %s, feed updated %s, fetched %s\n", ds.Source, upd, ds.FetchedAt)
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

func cmdInspect(args []string, e env) int {
	fs := newFlags("inspect")
	maxAgeFlag := fs.String("max-age", "7d", "")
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
	withFix, withCVE := 0, 0
	// The path may be a symbolic link (advisories.json ->
	// advisories-2026-12-15.json), as for fleetrune scan --advisories.
	resolved, err := advisory.ResolvePath(path)
	if err != nil {
		return inspectOpenErr(e, displayName(path), err)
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
	limit := ageText(maxAge)
	switch advisory.Staleness(hdr, now, maxAge) {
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
	fmt.Fprintln(&w, "By type:")
	for _, t := range []string{model.ComponentCore, model.ComponentPlugin, model.ComponentTheme} {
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
	return e.write(w.String())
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
