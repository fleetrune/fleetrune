// Command fleetrune-upload sends inventories written by fleetrune to
// FleetRune Cloud, a hosted service.
//
// It shows what it would send and sends nothing unless it is told to with
// --send. It reads the reports it is given, never a website, and writes no
// files. It and fleetrune-advisories are the FleetRune programs with network
// access; the scanner has none.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/fleetrune/fleetrune/internal/buildinfo"
	"github.com/fleetrune/fleetrune/internal/report"
	"github.com/fleetrune/fleetrune/internal/safeopen"
	"github.com/fleetrune/fleetrune/internal/upload"
)

const (
	exitOK      = 0
	exitNotSent = 1 // at least one report needs attention; the others were handled
	exitUsage   = 2
	exitToken   = 3
	exitService = 4 // the service, the connection, an interruption or stdout
)

const tokenEnv = "FLEETRUNE_CLOUD_TOKEN"

const usage = `fleetrune-upload sends inventories written by fleetrune to FleetRune Cloud, a
hosted service in a private pilot. Accounts are by invitation.

Without --send it sends nothing: it checks the reports and shows what would be
sent, and where. It never reads website files. The scanner, fleetrune, has no
network access and does not need this program.

Usage:
  fleetrune-upload DIR         [--url=URL] --sites=FILE [--details | --send]
  fleetrune-upload REPORT.json [--url=URL] --site=ID    [--details | --send]
  fleetrune-upload DIR --sites-template
  fleetrune-upload REPORT.json --print-body
  fleetrune-upload --version | --help

DIR is a directory written by "fleetrune scan-all --out=DIR"; REPORT.json is
the output of "fleetrune scan --format=json". Upload the original scan.
Cloud does not yet store reports from fleetrune rematch.

Where to:
  --url=URL            Address of the service, without a path. https only;
                       plain http only to this computer, for tests.
                       Required only with --send.
  --site=ID            The site's id in FleetRune Cloud, for one report.
  --sites=FILE         Which report belongs to which site, one per line:
                         REPORT.json  SITE-ID  LABEL
                         REPORT.json  skip     LABEL
                       separated by tabs (or spaces). LABEL is the label in the
                       report: with another one, or with none here, the report
                       is not sent. Two lines may not have the same label.
                       Reports that are not in the file are never sent.
  --sites-template     Print such a file for DIR, to fill in the site ids.
                       Preview warns for each SITE-ID left to fill in.
                       With --send, one placeholder stops the whole run.

What to send:
  --remove-label       Leave out the label. If you gave the site none, scan-all
                       made it from directory names (bakery-public_html), so it
                       can be the name of a client or an account.
  --remove-client      Leave out the client ID (format 1.3 and later). It is
                       the name that --client gave the site in the scan, so
                       it can be the name of a client.
  --remove-composer    Leave out the Composer packages: the list, the findings
                       about them, which of them could not be checked, and
                       their names in other findings. The report then says that
                       they were not checked, and can change from partial to
                       complete; the preview says so. It keeps the number of
                       plugins and themes that composer.lock names and the scan
                       did not find, without their names.
  --include-composer   Send all of that. A report with a list of Composer
                       packages is not sent until you choose one of the two.
  --remove-reasons     Leave out the reasons of accepted findings. The report
                       still says which findings are accepted and until when,
                       with null in place of each reason.
  --include-reasons    Send the reasons as you wrote them in the accepted file.
                       A report that has any, also of an acceptance that has
                       expired or is suspended, is not sent until you choose
                       one of the two.
  --print-body         Print exactly what would be sent for REPORT.json.

  Plugins, themes and the findings about them cannot be left out: the report
  format cannot say that something was removed, so the site would look safer
  than it is.

Preview:
  --details            Show the full preview for each report, including reasons
                       and package details. Without it, one or two lines per
                       report. Only for a preview.

  With --core-checksums the full preview counts files outside the read rules,
  files too large to compare and files not read before a limit.
  With --releases the full preview counts available updates and shows the age of
  the release data at scan time. The comparisons and file name are sent.
  A missing optional composer.lock is reported even with --remove-composer.
  Formats 1.3 and 1.4 are sent as the scan wrote them, and need a FleetRune
  Cloud that reads them. The full preview shows the client ID, counts the
  activation states and the slugs without advisory records, and names the
  WP-CLI list, each further WordPress dataset and the Composer branches
  checked by hand with their end dates.
  Cloud has no site for a component scan. Upload a WordPress site scan instead.

Sending:
  --send               Send. Nothing else turns sending on: no environment
                       variable and no file does.
  --token-file=FILE    Read the token from FILE, which only its owner may be
                       able to read (chmod 600). Without it, the token comes
                       from the FLEETRUNE_CLOUD_TOKEN environment variable.
                       It is never accepted as a flag and never printed.

Sending a report again is safe: the service recognises it and stores it once.
A report is tried up to 3 times; redirects are never followed. The run ends at
the first answer that FleetRune Cloud would not give, so that a wrong address
does not get every report.

Examples:
  fleetrune-upload reports --sites-template > upload-list.txt   # then add the ids
  fleetrune-upload reports --url=https://cloud.example.com --sites=upload-list.txt
  fleetrune-upload reports --url=https://cloud.example.com --sites=upload-list.txt \
    --token-file="$HOME/.config/fleetrune/cloud-token" --send

Exit codes:
  0  every report was stored, was there already or is marked skip; in a
     preview, the address and SITE-ID placeholders may still be missing
  1  at least one report was not sent and needs your attention; the others
     were handled
  2  invalid usage, or a path or the sites file cannot be used; nothing sent
  3  the token is missing, malformed or not accepted
  4  the service could not be reached, reported an error or asked to wait too
     long, or something else answered at this address; or interrupted; or
     writing to stdout failed. Read the message, then run it again
`

// env is the process environment, injectable for tests.
type env struct {
	stdout, stderr io.Writer
	getenv         func(string) string
	stdoutTTY      bool
	ctx            context.Context                            // cancelled on SIGINT/SIGTERM
	sleep          func(context.Context, time.Duration) error // nil = really wait
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// A closed pipe on stdout is a write error (exit code 4), not a silent
	// SIGPIPE death.
	signal.Ignore(syscall.SIGPIPE)
	st, err := os.Stdout.Stat()
	code := run(os.Args[1:], env{stdout: os.Stdout, stderr: os.Stderr, getenv: os.Getenv, ctx: ctx,
		stdoutTTY: err == nil && st.Mode()&os.ModeCharDevice != 0})
	stop()
	os.Exit(code)
}

// request is a checked command line.
type request struct {
	path        string
	isDir       bool
	dest        *upload.Destination // nil = not given
	site        string              // --site
	sites       []upload.Site       // --sites
	hasSites    bool
	remove      upload.Removal
	composer    bool // --include-composer
	reasons     bool // --include-reasons
	send        bool
	details     bool
	printBody   bool
	template    bool
	tokenFile   string
	showVersion bool
}

// hintError is a usage error with a second line.
type hintError struct{ msg, hint string }

func (e *hintError) Error() string { return e.msg }

func run(args []string, e env) int {
	// Go's HTTP code logs some of what a server sends. Everything this program
	// prints goes through env.
	log.SetOutput(io.Discard)
	if len(args) == 0 {
		fmt.Fprint(e.stderr, usage)
		return fail(e, exitUsage, "a report or a directory of reports is required")
	}
	req, err := parse(args)
	var he *hintError
	switch {
	case errors.Is(err, flag.ErrHelp):
		return e.write(usage)
	case errors.As(err, &he):
		return fail(e, exitUsage, he.msg, he.hint)
	case err != nil:
		return fail(e, exitUsage, err.Error(), "Run 'fleetrune-upload --help' for usage.")
	case req.showVersion:
		return e.write("fleetrune-upload " + buildinfo.Version + "\n")
	case req.template:
		return sitesTemplate(e, req)
	case req.printBody:
		return printBody(e, req)
	}
	items, err := prepare(req)
	if err != nil {
		return fail(e, exitUsage, err.Error())
	}
	if req.send {
		return sendAll(e, req, items)
	}
	return preview(e, req, items)
}

func parse(args []string) (request, error) {
	var req request
	for _, a := range args {
		if upload.ContainsToken(a) {
			return req, &hintError{"there is a token on the command line, where other users and the shell history can see it",
				"Revoke that token and create a new one. Put it into " + tokenEnv + " or a --token-file."}
		}
	}
	fs := flag.NewFlagSet("fleetrune-upload", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // flag's own messages repeat the arguments
	var url, sites, token string
	values := map[string]*string{"url": &url, "site": &req.site, "sites": &sites, "token-file": &req.tokenFile, "token": &token}
	for name, p := range values {
		fs.StringVar(p, name, "", "")
	}
	var noPlugins, noThemes, noFindings bool
	for name, p := range map[string]*bool{"remove-label": &req.remove.Label, "remove-client": &req.remove.Client, "remove-composer": &req.remove.Composer, "include-composer": &req.composer,
		"remove-reasons": &req.remove.Reasons, "include-reasons": &req.reasons,
		"details": &req.details, "send": &req.send, "print-body": &req.printBody, "sites-template": &req.template, "version": &req.showVersion,
		"remove-plugins": &noPlugins, "remove-themes": &noThemes, "remove-findings": &noFindings} {
		fs.BoolVar(p, name, false, "")
	}
	var pos []string
	for rest := args; len(rest) > 0; { // flags may follow the path
		if err := fs.Parse(rest); errors.Is(err, flag.ErrHelp) {
			return req, err
		} else if err != nil {
			return req, errors.New("unknown flag or bad value")
		}
		if rest = fs.Args(); len(rest) > 0 {
			pos, rest = append(pos, rest[0]), rest[1:]
		}
	}
	if req.showVersion {
		return req, nil
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	for name, p := range values {
		if set[name] && (strings.TrimSpace(*p) == "" || strings.HasPrefix(*p, "-")) {
			return req, fmt.Errorf("--%s needs a value (--%s=VALUE)", name, name)
		}
	}
	switch {
	case set["token"]:
		return req, &hintError{"the token is never accepted as a flag", "Put it into " + tokenEnv + " or a --token-file."}
	case noPlugins, noThemes, noFindings:
		return req, &hintError{"plugins, themes and the findings about them cannot be left out",
			"The report format cannot say that something was removed, so the site would look safer than it is. Keep the whole report here instead: mark it skip in the --sites file."}
	case len(pos) == 0:
		return req, errors.New("a report or a directory of reports is required")
	case len(pos) > 1:
		return req, errors.New("give one report or one directory")
	case req.composer && req.remove.Composer:
		return req, errors.New("choose --include-composer or --remove-composer, not both")
	case req.reasons && req.remove.Reasons:
		return req, errors.New("choose --include-reasons or --remove-reasons, not both")
	case set["site"] && set["sites"]:
		return req, errors.New("choose --site or --sites, not both")
	}
	modes := 0
	for _, m := range []bool{req.send, req.printBody, req.template} {
		if m {
			modes++
		}
	}
	if modes > 0 && req.details {
		return req, errors.New("--details is for the preview only")
	}
	if modes > 1 {
		return req, errors.New("--send, --print-body and --sites-template cannot be combined")
	}
	req.path = pos[0]
	st, err := os.Stat(req.path)
	if err != nil {
		return req, errors.New(report.DisplayPath(req.path) + ": not found or not readable")
	}
	req.isDir = st.IsDir()
	switch {
	case req.isDir && set["site"]:
		return req, errors.New("--site is for one report; a directory needs --sites=FILE")
	case req.isDir && req.printBody:
		return req, errors.New("--print-body needs one report, not a directory")
	case !req.isDir && req.template:
		return req, errors.New("--sites-template needs a directory of reports")
	}
	if set["site"] {
		id, ok := upload.ParseSiteID(req.site)
		if !ok {
			return req, errors.New("--site must be the site id from FleetRune Cloud (26 letters and digits)")
		}
		req.site = id
	}
	if set["url"] {
		if req.dest, err = upload.ParseDestination(url); err != nil {
			return req, fmt.Errorf("--url %w", err)
		}
	}
	if set["sites"] {
		req.hasSites = true
		if req.sites, err = readSites(sites, !req.send && !req.printBody && !req.template); err != nil {
			return req, fmt.Errorf("--sites: %w", err)
		}
	}
	if req.send {
		switch {
		case req.dest == nil:
			return req, errors.New("--send needs --url=URL, the address of the service")
		case req.isDir && !req.hasSites:
			return req, errors.New("--send needs --sites=FILE, which says which report belongs to which site")
		case !req.isDir && !req.hasSites && req.site == "":
			return req, errors.New("--send needs --site=ID, the site this report belongs to")
		}
	}
	return req, nil
}

func readSites(path string, preview bool) ([]upload.Site, error) {
	f, _, err := safeopen.Open(path, upload.MaxSitesBytes)
	if err != nil {
		return nil, err // a sentinel without the path
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, upload.MaxSitesBytes+1))
	if err != nil || len(b) > upload.MaxSitesBytes {
		return nil, safeopen.ErrUnreadable
	}
	if preview {
		return upload.ParsePreviewSites(b)
	}
	return upload.ParseSites(b)
}

// readToken returns the token and 0, or an exit code.
func readToken(e env, req request) (upload.Token, int) {
	v := e.getenv(tokenEnv)
	if req.tokenFile == "" {
		if v == "" {
			return upload.Token{}, fail(e, exitToken, "no token: "+tokenEnv+" is not set and there is no --token-file",
				"Create a token for a collector in FleetRune Cloud.")
		}
		t, err := upload.ParseToken(v)
		if err != nil {
			return t, fail(e, exitToken, tokenEnv+" "+err.Error())
		}
		return t, 0
	}
	if v != "" {
		return upload.Token{}, fail(e, exitUsage, "there are both "+tokenEnv+" and --token-file; use one of them")
	}
	t, err := upload.ReadTokenFile(req.tokenFile)
	switch {
	case errors.Is(err, upload.ErrTokenFileMode):
		return t, fail(e, exitToken, "--token-file "+err.Error(), "Make it readable for you only: chmod 600 FILE")
	case err != nil:
		return t, fail(e, exitToken, "--token-file "+err.Error())
	}
	return t, 0
}

// write sends s to stdout; a failed write (full disk, closed pipe) is exit
// code 4, so a truncated output is never taken for success.
func (e env) write(s string) int {
	if _, err := io.WriteString(e.stdout, s); err != nil {
		return fail(e, exitService, "could not write the output")
	}
	return exitOK
}

func fail(e env, code int, msg string, hints ...string) int {
	fmt.Fprintf(e.stderr, "fleetrune-upload: error: %s\n", msg)
	for _, h := range hints {
		if h != "" {
			fmt.Fprintf(e.stderr, "  %s\n", h)
		}
	}
	return code
}
