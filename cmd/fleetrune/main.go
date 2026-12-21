// Command fleetrune is the offline, read-only WordPress inventory scanner and
// the fleet views over the inventories it writes.
//
// It contains no network or subprocess code (cmd/fleetrune/imports_test.go
// enforces it). The advisory dataset it matches against is downloaded by the
// separate fleetrune-advisories program.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/fleetrune/fleetrune/internal/buildinfo"
	"github.com/fleetrune/fleetrune/internal/clock"
	"github.com/fleetrune/fleetrune/internal/report"
	tf "github.com/fleetrune/fleetrune/internal/report/textfmt"
)

// Exit codes (docs/reference/exit-codes.md). When a scan is partial and --fail-on is hit
// too, exitThreshold wins; scan-all combines its sites as 5 > 4 > 6 > 1 > 0.
const (
	exitOK         = 0
	exitPartial    = 1
	exitUsage      = 2
	exitLayout     = 3
	exitStale      = 3
	exitFatal      = 4
	exitThreshold  = 5
	exitIncomplete = 6
	defaultWidth   = 100
	minWidth       = 40
	maxWidth       = 300
)

// env is the process environment, injectable for tests.
type env struct {
	stdin          io.Reader // read only when an argument is "-"
	stdout, stderr io.Writer
	getenv         func(string) string
	// stdoutTTY and stderrTTY report whether the streams are character
	// devices (terminals).
	stdoutTTY, stderrTTY bool
	// attended: stdout or stderr is a terminal, so somebody started this by
	// hand, also when one of them goes into a file.
	attended bool
	now      func() time.Time
}

func main() {
	// A closed pipe on stdout (fleetrune ... | head) is a write error like
	// any other: exit code 4 with a message, never a silent SIGPIPE death
	// that a script could miss.
	signal.Ignore(syscall.SIGPIPE)
	e := env{
		stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr, getenv: os.Getenv,
		stdoutTTY: isCharDevice(os.Stdout), stderrTTY: isCharDevice(os.Stderr),
		attended: isTerminal(os.Stdout) || isTerminal(os.Stderr),
		now:      clock.Now,
	}
	os.Exit(run(os.Args[1:], e))
}

func isCharDevice(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func run(args []string, e env) int {
	if len(args) == 0 {
		return e.text(overview)
	}
	switch args[0] {
	case "accept":
		return cmdAccept(args[1:], e)
	case "scan":
		return cmdScan(args[1:], e)
	case "scan-all":
		return cmdScanAll(args[1:], e)
	case "rematch":
		return cmdRematch(args[1:], e)
	case "report":
		return cmdReport(args[1:], e)
	case "fleet":
		return cmdFleet(args[1:], e)
	case "validate":
		return cmdValidate(args[1:], e)
	case "schema":
		return cmdSchema(args[1:], e)
	case "version", "--version", "-version", "-v":
		if len(args) > 1 {
			return usageErr(e, "version takes no arguments", "")
		}
		return e.write([]byte(fmt.Sprintf("fleetrune %s (%s %s/%s)\n", buildinfo.Version, runtime.Version(), runtime.GOOS, runtime.GOARCH)))
	case "help", "--help", "-help", "-h":
		return cmdHelp(args[1:], e)
	}
	if strings.HasPrefix(args[0], "-") {
		return usageErr(e, "unknown flag "+flagName(args[0])+" (flags go after the command, e.g. fleetrune scan DIR --format=json)", "")
	}
	msg := "unknown command " + quoteArg(args[0])
	if s := commandHint(args[0]); s != "" {
		return fail(e, exitUsage, msg, s, "Run 'fleetrune help' for the list of commands.")
	}
	return usageErr(e, msg, "")
}

// ---------------------------------------------------------------- messages

// Every message on stderr has the form
//
//	fleetrune: error: <message>
//	  <hint>
//
// (or "warning:"). Messages never print the exit code: scripts read it from
// the process, people from 'fleetrune help exit-codes'.

// usageErr prints a usage error and where to read more.
func usageErr(e env, msg, helpTopic string) int {
	if helpTopic == "" {
		return fail(e, exitUsage, msg, "Run 'fleetrune help' for the list of commands.")
	}
	return fail(e, exitUsage, msg, "Run 'fleetrune help "+helpTopic+"' for usage.")
}

// fail prints an error with optional hint lines and returns code.
func fail(e env, code int, msg string, hints ...string) int {
	fmt.Fprintf(e.stderr, "fleetrune: error: %s\n", msg)
	for _, h := range hints {
		fmt.Fprintf(e.stderr, "  %s\n", h)
	}
	return code
}

// warn prints a warning; subject (a sanitized site label or directory base
// name) is prefixed when given.
func warn(e env, subject, msg string) {
	if subject != "" {
		msg = subject + ": " + msg
	}
	fmt.Fprintf(e.stderr, "fleetrune: warning: %s\n", msg)
}

// write sends b to stdout and turns a failed write (a full disk, a closed
// pipe) into exit code 4, so a truncated output file never looks like a
// success.
func (e env) write(b []byte) int {
	if _, err := e.stdout.Write(b); err != nil {
		return fail(e, exitFatal, "could not write the output")
	}
	return exitOK
}

// text writes a help or explanation page, reflowed to COLUMNS when the
// terminal is narrower than the page.
func (e env) text(s string) int {
	return e.write([]byte(reflow(s, termWidth(e.getenv))))
}

func reflow(s string, width int) string { return tf.Reflow(s, width, literalLine) }

// literalLine reports help lines that must never be broken or joined:
// commands and configuration a reader copies (a broken shell line would
// run something else).
func literalLine(t string) bool {
	for _, p := range []string{"fleetrune ", "fleetrune-advisories ", "rsync ", "docker ", "sudo ", "export ", "mkdir ", "read -rs ", "unset ", "WORDFENCE_API_KEY",
		"code=", "out=", "advisories=", "for site in", "done", "name=", "--mount ",
		"ghcr.io/", "scan /site", "user@", "> ", "- name:", "- uses:", "- fleetrune", "- >", "run:", "env:", "with:", "script:",
		"artifacts:", "when:", "paths:", "wordpress-vulns:", "go ", "strace ", "Binary:", "Source:", "/srv/", "$HOME", "\"$",
		"jq ", "{", "}", "]", `"format"`, `"version"`, `"accepted"`, `"advisory_id"`, `"component_type"`, `"slug"`, `"reason"`, `"expires"`, `"accept_exploited"`,
		"--advisories=\"", "--advisories=$", "--exploited=\"", "--exploited=$", "--accepted=\"", "--fail-on=exploited", "--fail-on=high,exploited"} {
		if strings.HasPrefix(t, p) {
			return true
		}
	}
	return strings.HasSuffix(t, "\\")
}

var flagNameRE = regexp.MustCompile(`^-{1,2}[A-Za-z0-9][A-Za-z0-9_-]{0,39}`)

// flagName returns a safe display form of an offending flag argument: only
// the name part (never a value, which could be a pasted secret), restricted
// to flag-name characters.
func flagName(arg string) string {
	if m := flagNameRE.FindString(arg); m != "" {
		return "--" + strings.TrimLeft(m, "-")
	}
	return "(unprintable flag)"
}

// quoteArg returns a short, sanitized, quoted form of a user argument. An
// absolute path (a forgotten "scan", say) is shown by its base name.
func quoteArg(s string) string {
	if filepath.IsAbs(s) {
		s = displayPath(s)
	}
	s = report.Sanitize(s)
	if r := []rune(s); len(r) > 40 {
		s = string(r[:40]) + "…"
	}
	return strconv.Quote(s)
}

// displayPath shows a user-supplied path without revealing an absolute
// location: relative paths as given, absolute ones by base name.
// Keep both ends of an overlong argument without copying it into the log.
func displayPath(p string) string {
	s := report.DisplayPath(p)
	const keep = 256
	if r := []rune(s); len(r) > 2*keep {
		return string(r[:keep]) + "…" + string(r[len(r)-keep:])
	}
	return s
}

// shellArg returns p if it can be pasted into a shell command as is, else
// the placeholder DIR. Used in suggested commands.
func shellArg(p string) string {
	if p == "" || filepath.IsAbs(p) || len(p) > 80 || strings.Trim(p, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-/+@:,") != "" {
		return "DIR"
	}
	return p
}

// ---------------------------------------------------------------- flags

// newFlags returns a flag set that never prints: flag's own messages echo
// arguments verbatim.
func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	return fs
}

// listFlag is a flag that may be given more than once. An empty value is
// kept, so that the command can refuse it.
type listFlag []string

func (l *listFlag) String() string { return "" }

func (l *listFlag) Set(s string) error {
	*l = append(*l, s)
	return nil
}

// blank reports whether a value was left empty.
func (l listFlag) blank() bool {
	return slices.ContainsFunc(l, func(s string) bool { return strings.TrimSpace(s) == "" })
}

// parseArgs parses flags that may appear before, between or after
// positional arguments (flag.Parse stops at the first positional). After a
// literal "--" everything is positional.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, suggestFlag(fs, err)
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, checkTilde(fs, pos)
		}
		if consumed := len(args) - len(rest); consumed > 0 && args[consumed-1] == "--" && !isValueOf(fs, args, consumed-1) {
			pos = append(pos, rest...)
			return pos, checkTilde(fs, pos)
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

// isValueOf reports whether args[i] was consumed as the value of the
// preceding non-boolean flag ("--label --").
func isValueOf(fs *flag.FlagSet, args []string, i int) bool {
	if i == 0 || strings.Contains(args[i-1], "=") || !strings.HasPrefix(args[i-1], "-") {
		return false
	}
	f := fs.Lookup(strings.TrimLeft(args[i-1], "-"))
	if f == nil {
		return false
	}
	b, ok := f.Value.(interface{ IsBoolFlag() bool })
	return !ok || !b.IsBoolFlag()
}

var (
	quotedRE  = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
	flagErrRE = regexp.MustCompile(` -([A-Za-z0-9][A-Za-z0-9_-]{0,39})`)
)

// flagError turns a flag package error into a controlled message that names
// the flag but never echoes a value.
func flagError(err error) string {
	var ae *argError
	if errors.As(err, &ae) {
		return ae.msg
	}
	// The flag package quotes offending values; drop them before looking
	// for the flag name.
	msg := quotedRE.ReplaceAllString(err.Error(), `""`)
	name := ""
	if m := flagErrRE.FindStringSubmatch(msg); m != nil {
		name = "--" + m[1]
	}
	switch {
	case strings.HasPrefix(msg, "flag provided but not defined"):
		if name == "" {
			return "unknown flag"
		}
		return "unknown flag " + name
	case strings.HasPrefix(msg, "flag needs an argument"):
		return name + " needs a value (" + name + "=VALUE)"
	case strings.Contains(msg, "invalid boolean value"):
		if name == "--include-composer" {
			return "use --include-composer or --include-composer=if-present"
		}
		return name + " takes no value"
	}
	if name != "" {
		return "invalid value for " + name
	}
	return "invalid arguments"
}

// ---------------------------------------------------------------- output

// useColor decides on ANSI colour: only for a terminal, and only when
// neither --no-color, NO_COLOR nor TERM=dumb says otherwise. The environment
// can switch colour off, never on.
func useColor(stdoutTTY, noColorFlag bool, getenv func(string) string) bool {
	if !stdoutTTY || noColorFlag {
		return false
	}
	// no-color.org: NO_COLOR present and not empty disables colour.
	if getenv("NO_COLOR") != "" {
		return false
	}
	return getenv("TERM") != "dumb"
}

// termWidth is COLUMNS when it is a sane integer, else the default.
func termWidth(getenv func(string) string) int {
	v := strings.TrimSpace(getenv("COLUMNS"))
	if n, err := strconv.Atoi(v); err == nil && n >= minWidth && n <= maxWidth {
		return n
	}
	return defaultWidth
}

// parseAge parses --max-advisory-age: a Go duration (36h, 90m) or whole days
// with a "d" suffix (7d). Zero is refused: the scanner reads 0 as "default",
// which a user typing 0 would not expect.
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
