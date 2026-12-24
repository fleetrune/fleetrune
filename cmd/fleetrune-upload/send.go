package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fleetrune/fleetrune/internal/buildinfo"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
	"github.com/fleetrune/fleetrune/internal/upload"
)

// maxServiceFailures ends a run after this many reports in a row that the
// service did not answer for. One bad report does not end it.
const maxServiceFailures = 3

// sendAll sends every report that is ready, one after the other.
func sendAll(e env, req request, items []*item) int {
	token, code := readToken(e, req)
	if code != 0 {
		return code
	}
	c := upload.NewClient(req.dest, token, buildinfo.Version)
	if e.sleep != nil {
		c.Sleep = e.sleep
	}
	say := func(format string, args ...any) bool { return e.write(fmt.Sprintf(format, args...)) == exitOK }
	if !say("Sending to %s\n", req.dest) {
		return exitService
	}
	code = exitOK
	worse := func(c int) {
		rank := map[int]int{exitOK: 0, exitNotSent: 1, exitService: 2, exitToken: 3}
		if rank[c] > rank[code] {
			code = c
		}
	}
	var stored, there, skipped, unclear, notSent, left, inARow int
	stopped := ""
	// First everything that stays here and why, so that it is seen even if
	// the run ends early.
	for _, it := range items {
		switch {
		case it.skip:
			skipped++
		case it.problem != "":
			notSent++
			worse(fail(e, exitNotSent, it.name+": not sent: "+it.problem, it.hint))
		case it.note != "":
			fmt.Fprintf(e.stderr, "fleetrune-upload: warning: %s: %s\n", it.name, it.note)
		}
	}
	for _, it := range items {
		if it.skip || it.problem != "" {
			continue
		}
		if stopped != "" {
			left++
			continue
		}
		l, err := load(it.path, req.remove)
		if err != nil || sha256.Sum256(l.body) != it.sum {
			notSent++
			worse(fail(e, exitNotSent, it.name+": not sent: the file changed while the program was running", "Run it again."))
			continue
		}
		res, err := c.Send(e.ctx, it.siteID, l.body)
		var f *upload.Failure
		if err == nil {
			inARow = 0
			what := "stored"
			if res.AlreadyThere {
				there++
				what = "already there"
			} else {
				stored++
			}
			if !say("%s -> site %s: %s\n", it.name, it.siteID, what) {
				return exitService
			}
			continue
		}
		if !errors.As(err, &f) {
			f = &upload.Failure{Kind: upload.BadReply, MaybeStored: true}
		}
		outcome, rc := "not sent", exitNotSent
		if f.MaybeStored {
			outcome = "not confirmed"
			unclear++
		} else {
			notSent++
		}
		hints := advice(f)
		// Other reasons have nothing to do with the format. Scanning with fewer
		// checks would not help, and the report would say less.
		switch v := it.inv.SchemaVersion; {
		case f.Kind == upload.Invalid && f.Names("schema_version") && model.HasFieldsOf(v, model.SchemaVersionSite):
			// An older Cloud refuses a format it does not know. The report
			// is never sent in an older format instead.
			hints = append([]string{"This FleetRune Cloud does not read report format " + v + " yet, so it stored nothing. Contact FleetRune support to have it updated, and send the report again then.",
				"This report has format " + v + ", because " + it.because + "."}, hints...)
		case f.Names("schema_version") && it.because != "":
			hints = append(hints, "This report has format "+v+", because "+it.because+". A scan with none of --accepted, --exploited, --core-checksums, --no-composer-dev and a Composer dataset has format 1.0.")
		}
		if f.Names("collected_at") {
			hints = append(hints, "The report says that it was scanned "+report.FormatTime(it.inv.CollectedAt)+". Check the clock of this computer, and of the one that made the scan if it was another. Then scan again.")
		}
		switch f.Kind {
		case upload.Unauthorized:
			rc, stopped = exitToken, "every other report would be refused too"
		case upload.NotService, upload.BadReply:
			rc, stopped = exitService, "the other reports would go to the same address"
		case upload.Redirect, upload.Certificate, upload.ProxyLogin:
			rc, stopped = exitService, "every other report would end the same way"
		case upload.RateLimited:
			rc, stopped = exitService, "the limit counts for every report"
		case upload.Interrupted:
			rc, stopped = exitService, "interrupted"
		case upload.Unreachable, upload.Network, upload.Timeout, upload.ServerError:
			rc = exitService
			if inARow++; inARow == maxServiceFailures || f.Wait > 0 {
				stopped = "the service does not seem to work now"
			}
		default:
			inARow = 0
		}
		worse(fail(e, rc, fmt.Sprintf("%s: %s: %s", it.name, outcome, f), hints...))
	}
	var b strings.Builder
	if stopped != "" && left > 0 {
		fmt.Fprintf(&b, "Stopped early: %s.\n", stopped)
	}
	fmt.Fprintf(&b, "%d stored, %d already there, %d not sent", stored, there, notSent+left)
	if unclear > 0 {
		fmt.Fprintf(&b, ", %d not confirmed", unclear)
	}
	if skipped > 0 {
		fmt.Fprintf(&b, ", %d skipped", skipped)
	}
	b.WriteString(".\n")
	if unclear > 0 {
		b.WriteString("Not confirmed: the service may have stored it. Sending again is safe; a report it has is not stored twice.\n")
	}
	if rc := e.write(b.String()); rc != exitOK {
		return rc
	}
	return code
}

// advice returns hint lines for a failure.
func advice(f *upload.Failure) []string {
	var h []string
	switch f.Kind {
	case upload.Unauthorized:
		h = []string{"Is it complete, not expired and not revoked? Create a new one for the collector if needed."}
	case upload.NotFound:
		h = []string{"Check the site id, that the site belongs to the collector of this token, and --url."}
	case upload.NotNewer:
		h = []string{"Scan the site again. The same scan cannot be sent again with other details left out."}
	case upload.Invalid:
		for _, d := range f.Details {
			h = append(h, "the service says: "+d)
		}
	case upload.Certificate:
		h = []string{"There is no way to turn this check off. Is --url right, and this computer's clock? A proxy may be intercepting the connection."}
	case upload.Redirect:
		h = []string{"Check --url. A proxy or a login page of the network may be answering instead."}
	case upload.NotService, upload.BadReply:
		h = []string{"Check --url. A proxy or another web server may be answering instead of the service.",
			"This report and the token went there. If it is not yours or FleetRune Cloud's, revoke the token."}
	case upload.ProxyLogin:
		h = []string{"Check HTTPS_PROXY. The service has not got the report."}
	case upload.Unreachable, upload.Network, upload.Timeout:
		h = []string{"Check --url, the connection and any proxy (HTTPS_PROXY)."}
	}
	if f.Wait > 0 {
		h = append(h, "The service asked to wait "+waitText(f.Wait)+".")
	}
	return h
}

// waitText rounds up to whole minutes or hours.
func waitText(d time.Duration) string {
	if d >= upload.LongWait {
		return "a day or longer"
	}
	if d < time.Hour {
		return plural(int((d+time.Minute-1)/time.Minute), "minute")
	}
	return plural(int((d+time.Hour-1)/time.Hour), "hour")
}
