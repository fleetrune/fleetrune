package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/fleetrune/fleetrune/internal/brief"
	"github.com/fleetrune/fleetrune/internal/buildinfo"
	"github.com/fleetrune/fleetrune/internal/fleet"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report"
	"github.com/fleetrune/fleetrune/internal/safeopen"
)

// The two commands around an AI assistant. The assistant often runs them itself
// and then reads stdout and stderr, so nothing that they print names a site, a
// file or a folder of inventories, also not in an error, unless --names-for or
// --names-from asks for the names.

// maxCounted is up to how many files of a folder the counts are exact.
const maxCounted = 100000

// loadQuietly loads inventories like the other fleet commands, but only counts
// what it could not read: also a symbolic link or a name such as a.JSON, which
// those commands name.
func loadQuietly(args []string) (in brief.Input) {
	var files []string
	for _, a := range args {
		if !isDir(a) {
			files = append(files, a)
			continue
		}
		l, ok := listJSON(a, maxCounted, maxCounted)
		if !ok || len(l.names) == 0 {
			in.NotRead++
		}
		in.NotRead += len(l.odd)
		there := make(map[string]bool, len(l.names))
		for _, n := range l.names {
			there[n] = true
			files = append(files, filepath.Join(a, n))
		}
		for _, n := range l.earlier {
			if !there[n] {
				in.EarlierOnly++
			}
		}
	}
	if over := len(files) - fleet.MaxFiles; over > 0 {
		in.NotRead += over - 1 // Load reports them as one
	}
	sites, errs := fleet.Load(files)
	in.Sites = sites
	in.NotRead += len(errs)
	return in
}

const (
	// briefTokens is when a brief is called large: more than this leaves little
	// room in the context of common assistants. 4 characters are about 1 token.
	briefTokens   = 70000
	charsPerToken = 4

	keepNames = "this output has the real site names. Keep it to yourself: do not give it to an AI service"
)

// refuseNames is the answer to a request for names without a terminal. The
// shell that an AI assistant runs commands in usually has none, so an assistant that
// tries this out, or is talked into it, does not get the names. It prevents an
// accident: an assistant that uses a pseudo-terminal passes, and a program that
// wants the names can read the inventories.
func refuseNames(e env, flag string) int {
	return fail(e, exitUsage, flag+" prints the names of sites, and does that only in a terminal",
		"An AI assistant that runs this command would get the names of your clients and send them to its provider.",
		"Run it yourself in a terminal window. Its output can go into a file: ... > FILE")
}

// cmdFleetBrief prints the export of package brief.
func cmdFleetBrief(args []string, e env) int {
	fs := newFlags("fleet brief")
	format := fs.String("format", "json", "")
	minFlag := fs.String("min-severity", "", "")
	namesFor := fs.String("names-for", "", "")
	fs.Bool("no-color", false, "") // accepted like everywhere in fleet; the output has no colour
	pos, err := parseArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return e.text(helpBrief)
		}
		return usageErr(e, flagError(err), "brief")
	}
	f, err := fleet.ParseFormat(*format)
	if err != nil || *format == "" || f != fleet.FormatJSON && f != fleet.FormatMarkdown {
		return usageErr(e, "--format must be json or markdown for fleet brief", "brief")
	}
	minSev := ""
	if flagSet(fs, "min-severity") {
		var ok bool
		if minSev, _, ok = parseMinSeverity(*minFlag); !ok {
			return usageErr(e, minSeverityValues, "brief")
		}
		if minSev == "informational" {
			minSev = model.SeverityUnknown
		}
	}
	switch {
	case flagSet(fs, "names-for") && *namesFor == "":
		return usageErr(e, "--names-for needs a value (--names-for=BRIEF.json)", "brief")
	case *namesFor != "" && (flagSet(fs, "format") || flagSet(fs, "min-severity")):
		return usageErr(e, "--names-for cannot be combined with --format or --min-severity: it prints only the list of names", "brief")
	case len(pos) == 0:
		return usageErr(e, "fleet brief needs at least one inventory file or directory", "brief")
	}

	if *namesFor != "" {
		if !e.attended {
			return refuseNames(e, "--names-for")
		}
		b, code := readBrief(e, *namesFor)
		if b == nil {
			return code
		}
		names, code := namesOf(e, b, pos)
		if names == nil {
			return code
		}
		fmt.Fprintf(e.stderr, "fleetrune: note: %s\n", keepNames)
		return e.write(b.NameList(names))
	}

	in := loadQuietly(pos)
	if len(in.Sites) == 0 {
		return noInventory(e)
	}
	in.MinSeverity, in.Now, in.Program = minSev, e.now(), buildinfo.Version
	b, _ := brief.Build(in)
	out, err := b.JSON()
	if err != nil {
		return fail(e, exitFatal, err.Error(), "Make it from fewer inventories, or with --min-severity=high.")
	}
	if f == fleet.FormatMarkdown {
		out = b.Markdown(in.Sites...)
	} else if line := fleet.CoverageLine(in.Sites); line != "" {
		fmt.Fprintf(e.stderr, "fleetrune: note: %s\n", line)
	}
	if code := e.write(out); code != exitOK {
		return code
	}
	if len(b.Coverage.Warnings) > 0 {
		var gaps []string
		for _, w := range b.Coverage.Warnings {
			gaps = append(gaps, fmt.Sprintf("%s (%s)", w.ID, report.FormatInt(w.Count)))
		}
		warn(e, "", "the brief does not answer for everything: "+strings.Join(gaps, ", ")+". Its part coverage says what each means")
	}
	fmt.Fprintf(e.stderr, "fleetrune: note: the brief has %s. One whose scan failed may have no inventory and is then not in it: fleetrune scan-all --missing compares your list with the folder\n", plural(b.Totals.Sites, "site", "sites"))
	if in.NotRead > 0 {
		fmt.Fprintln(e.stderr, "fleetrune: note: to see which files were not read and why, run fleetrune validate or fleet summary on the same folder. They print names")
	}
	if n := len(out) / charsPerToken; n > briefTokens {
		warn(e, "", fmt.Sprintf("the brief is large: about %s tokens. --min-severity=high makes a smaller one", report.FormatInt(n)))
	}
	if in.NotRead > 0 {
		return exitPartial
	}
	return exitOK
}

func noInventory(e env) int {
	return fail(e, exitFatal, "no inventory could be loaded",
		"Give files or folders with inventories (*.json). When they are in dated folders, give one of those.",
		"To see what is wrong with a file: fleetrune validate FILES-OR-DIRS. It prints names.")
}

// readBrief reads a brief; nil and an exit code when that fails.
func readBrief(e env, path string) (*brief.Brief, int) {
	data, err := readSmall(path, policy.MaxOutputBytes)
	var b *brief.Brief
	if err == nil {
		b, err = brief.Decode(data)
	}
	if err != nil {
		hints := []string{"Make a new one: fleetrune fleet brief INVENTORY-DIR > brief.json"}
		if errors.Is(err, safeopen.ErrNotExist) {
			hints = nil
		}
		return nil, fail(e, exitFatal, "the file given as the brief cannot be used: "+decodeReason(err), hints...)
	}
	return b, exitOK
}

// readSmall reads a regular file of at most max bytes.
func readSmall(path string, max int64) ([]byte, error) {
	f, _, err := safeopen.Open(path, max)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, safeopen.ErrUnreadable
	}
	return data, nil
}

// decodeReason cleans a message about a document. It can hold the name of an
// unknown field, which the decoder has already reduced.
func decodeReason(err error) string { return report.Sanitize(err.Error()) }

// namesOf finds the real names behind a brief: the inventories must make exactly
// the same brief again, so that every name gets the findings of its own site.
func namesOf(e env, b *brief.Brief, from []string) (brief.Names, int) {
	in := loadQuietly(from)
	if len(in.Sites) == 0 {
		return nil, noInventory(e)
	}
	made, err := time.Parse(time.DateOnly, b.MadeOn)
	if err != nil {
		return nil, fail(e, exitFatal, "the brief cannot be used: made_on is not a date")
	}
	in.MinSeverity, in.Now, in.Program = b.MinSeverity, made, b.MadeBy
	again, names := brief.Build(in)
	if again.ID != b.ID {
		hints := []string{"Give the same files or folders that the brief was made from. When they were scanned again since, make a new brief."}
		if b.MadeBy != buildinfo.Version {
			hints = append(hints, "The brief was made by FleetRune "+report.Sanitize(b.MadeBy)+", and this is "+buildinfo.Version+". Another version can make another brief.")
		}
		return nil, fail(e, exitFatal, "these inventories do not make this brief, so their names may belong to other sites", hints...)
	}
	return names, exitOK
}

// maxProblems bounds the differences that are printed.
const maxProblems = 50

// cmdCheckAnswer compares an answer with its brief.
func cmdCheckAnswer(args []string, e env) int {
	fs := newFlags("fleet check-answer")
	format := fs.String("format", "text", "")
	noColor := fs.Bool("no-color", false, "")
	list := fs.Bool("work-list", false, "")
	client := fs.Bool("for-client", false, "")
	var namesFrom listFlag
	fs.Var(&namesFrom, "names-from", "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return e.text(helpBrief)
		}
		return usageErr(e, flagError(err), "brief")
	}
	f, err := fleet.ParseFormat(*format)
	switch {
	case err != nil || *format == "" || f != fleet.FormatText && f != fleet.FormatMarkdown:
		return usageErr(e, "--format must be text or markdown for fleet check-answer", "brief")
	case namesFrom.blank():
		return usageErr(e, "--names-from needs a value (--names-from=INVENTORY-DIR)", "brief")
	case *client && (*list || flagSet(fs, "format")):
		return usageErr(e, "--for-client cannot be combined with --work-list or --format: it prints a draft in Markdown", "brief")
	case len(pos) != 2:
		return usageErr(e, "fleet check-answer takes exactly two files: the brief and the answer", "brief")
	}
	*list = *list || len(namesFrom) > 0
	if !*list && flagSet(fs, "format") {
		return usageErr(e, "--format is about the work list: add --work-list or --names-from=INVENTORY-DIR", "brief")
	}

	if len(namesFrom) > 0 && !e.attended {
		return refuseNames(e, "--names-from")
	}
	b, code := readBrief(e, pos[0])
	if b == nil {
		return code
	}
	var a *brief.Answer
	name := "the file given as the answer"
	var data []byte
	if pos[1] == "-" {
		// An assistant that may not write files can still have its answer checked.
		name = "the answer on standard input"
		if data, err = io.ReadAll(io.LimitReader(e.stdin, brief.MaxAnswerBytes+1)); err != nil {
			err = safeopen.ErrUnreadable
		}
	} else {
		data, err = readSmall(pos[1], brief.MaxAnswerBytes)
	}
	if err == nil {
		a, err = brief.DecodeAnswer(data)
	}
	if err != nil {
		return fail(e, exitFatal, name+" cannot be used: "+decodeReason(err), "Its format: fleetrune schema answer")
	}
	if problems := brief.Check(b, a); len(problems) > 0 {
		shown := problems[:min(len(problems), maxProblems)]
		if more := len(problems) - len(shown); more > 0 {
			shown = append(slices.Clone(shown), report.FormatInt(more)+" more")
		}
		for i, p := range shown {
			shown[i] = "- " + report.Sanitize(p)
		}
		return fail(e, exitFatal, "the answer does not match the brief ("+plural(len(problems), "problem", "problems")+"):", shown...)
	}

	t := b.Totals
	verdict := fmt.Sprintf("The answer matches brief %s: %s with every open finding of the brief (%s, open %s) on %s, and %s.\n"+
		"Checked: IDs, counts, versions and that nothing is left out. Not checked: whether the advice is good.\n",
		b.ID, plural(len(a.Batches), "batch", "batches"), plural(t.Findings, "finding", "findings"), plural(t.Open, "time", "times"),
		plural(t.SitesWithOpen, "site", "sites"), coverageVerdict(len(b.Coverage.Warnings)))
	if t.Notices > 0 {
		verdict += "Also checked: " + plural(t.Notices, "informational notice", "informational notices") + ".\n"
	}
	if b.MinSeverity != model.SeverityUnknown {
		verdict += fmt.Sprintf("The brief was made with --min-severity=%s and leaves out %s below that.\n", b.MinSeverity, plural(t.LeftOut, "open finding", "open findings"))
	}
	doubts := brief.Doubts(b, a)
	if !*list && !*client {
		code := e.write([]byte(verdict))
		for _, d := range doubts {
			warn(e, "", "probably bad advice, "+report.Sanitize(d))
		}
		return code
	}
	var names brief.Names
	if len(namesFrom) > 0 {
		if names, code = namesOf(e, b, namesFrom); names == nil {
			return code
		}
	}
	if *client {
		return clientReport(e, b, a, names, verdict, doubts)
	}
	opts := report.Options{Width: termWidth(e.getenv), Now: e.now(), Color: useColor(e.stdoutTTY, *noColor, e.getenv)}
	if code := e.write(brief.WorkList(b, a, names, f == fleet.FormatMarkdown, opts)); code != exitOK {
		return code
	}
	io.WriteString(e.stderr, verdict)
	if n := len(doubts); n > 0 {
		warn(e, "", "probably bad advice in "+plural(n, "place", "places")+". The work list names them at the top")
	}
	if names != nil {
		fmt.Fprintf(e.stderr, "fleetrune: note: %s\n", keepNames)
	}
	return exitOK
}

// clientReport prints the draft for a client. What only the developer has to know
// goes to stderr.
func clientReport(e env, b *brief.Brief, a *brief.Answer, names brief.Names, verdict string, doubts []string) int {
	out, internal, err := brief.ClientReport(b, a, names)
	if err != nil {
		var r *brief.RefusedError
		if errors.As(err, &r) {
			return fail(e, exitFatal, report.Sanitize(r.Problem), r.Hint)
		}
		return fail(e, exitFatal, report.Sanitize(err.Error()))
	}
	if code := e.write(out); code != exitOK {
		return code
	}
	io.WriteString(e.stderr, verdict)
	for _, d := range doubts {
		warn(e, "", "probably bad advice, "+report.Sanitize(d))
	}
	if len(internal) > 0 {
		warn(e, "", "not in the draft, because it is about your own work: "+strings.Join(internal, ", "))
	}
	if n := b.Totals.Accepted; n > 0 {
		warn(e, "", "not in the tables of the draft: "+plural(n, "accepted finding", "accepted findings")+"; the draft gives only their number, "+
			"in a line that says they were assessed separately. Delete it if the client should not know. "+
			"The texts were searched for their IDs, for their names (one-word names only next to a version or a word such as plugin), and for \"accepted\" next to a risk or a finding, not for other words about them")
	}
	ended := 0
	for _, f := range b.Findings {
		for _, in := range f.Installed {
			if in.AcceptanceExpired != "" || in.AcceptanceSuspended {
				ended++
				break
			}
		}
	}
	if ended > 0 {
		warn(e, "", "not said in the draft: "+plural(ended, "finding was accepted earlier and counts again", "findings were accepted earlier and count again")+". See --work-list")
	}
	if names != nil {
		fmt.Fprintln(e.stderr, "fleetrune: note: this draft has the real name of the site. Do not give it to an AI service")
	}
	fmt.Fprintln(e.stderr, "fleetrune: note: an AI assistant wrote the order and the texts of this draft. Read it before you send it")
	return exitOK
}

func coverageVerdict(n int) string {
	switch n {
	case 0:
		return "the brief has no coverage warnings"
	case 1:
		return "the coverage warning"
	}
	return "all " + report.FormatInt(n) + " coverage warnings"
}
