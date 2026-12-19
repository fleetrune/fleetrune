package main

import (
	"fmt"
	"strings"

	"github.com/fleetrune/fleetrune/internal/fleet"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
)

// threshold holds the conditions in --fail-on. Incomplete coverage gives 6, the others 5.
// The zero value is no --fail-on.
type threshold struct {
	severity   string // "" = none
	exploited  bool
	checksums  bool
	incomplete bool
}

const (
	diffFailOnValues     = "--fail-on must be low, medium, high or critical (informational notices never count), exploited or checksums, such as high,exploited,checksums"
	failOnValues         = diffFailOnValues + "; scan, scan-all and fleet findings also take incomplete"
	failOnNeedsDataset   = "--fail-on needs --advisories=FILE: without a dataset there is nothing to fail on (see 'fleetrune help advisories')"
	failOnNeedsChecksums = "--fail-on with checksums needs --core-checksums=FILE or DIR"
	failOnNeedsList      = "--fail-on with exploited needs --exploited=FILE: without the list nothing is known to be exploited (see 'fleetrune help exploited')"
	needsDataset         = " needs --advisories=FILE: without a dataset there are no findings to "
	noDevNeedsComposer   = "--no-composer-dev needs --include-composer: without it composer.lock is not read"
)

// parseThreshold parses a --fail-on value.
func parseThreshold(s string) (threshold, bool) {
	var t threshold
	for _, v := range strings.Split(s, ",") {
		switch v {
		case model.SeverityLow, model.SeverityMedium, model.SeverityHigh, model.SeverityCritical:
			if t.severity != "" {
				return threshold{}, false
			}
			t.severity = v
		case "incomplete":
			if t.incomplete {
				return threshold{}, false
			}
			t.incomplete = true
		case "checksums":
			if t.checksums {
				return threshold{}, false
			}
			t.checksums = true
		case "exploited":
			if t.exploited {
				return threshold{}, false
			}
			t.exploited = true
		default:
			return threshold{}, false
		}
	}
	return t, true
}

const minSeverityValues = "--min-severity must be informational, low, medium, high, critical or exploited, or a level and exploited, such as high,exploited"

// parseMinSeverity takes the finding thresholds and informational. It returns the severity for the fleet views, which show what
// is known to be exploited at every level, so high,exploited is the same as high.
// given is the value itself, for the messages.
func parseMinSeverity(s string) (min, given string, ok bool) {
	if s == "informational" {
		return s, s, true
	}
	t, ok := parseThreshold(s)
	if t.checksums || t.incomplete {
		return "", "", false
	}
	if ok && t.severity == "" {
		return fleet.MinExploited, t.String(), true
	}
	return t.severity, t.String(), ok
}

func (t threshold) findings() bool { return t.exploited || t.severity != "" }

// warnIncomplete reports gaps even when a finding wins over them.
func (t threshold) warnIncomplete(e env, inv *model.Inventory, subject string) bool {
	if !t.incomplete {
		return false
	}
	gaps := report.CoverageGaps(inv)
	for _, why := range gaps {
		warn(e, subject, "--fail-on="+t.String()+": "+report.Sanitize(why))
	}
	return len(gaps) > 0
}

// met reports whether f counts. Findings without a rating ("unknown") rank
// below low, so only exploited can count them.
func (t threshold) met(f model.Finding) bool {
	return t.severity != "" && model.SeverityRank(f.Severity) >= model.SeverityRank(t.severity) || t.exploited && f.KnownExploited != nil
}

func (t threshold) count(fs []model.Finding) int {
	n := 0
	for _, f := range fs {
		if t.met(f) {
			n++
		}
	}
	return n
}

// String is the flag's value, the severity first.
func (t threshold) String() string {
	var v []string
	if t.severity != "" {
		v = append(v, t.severity)
	}
	if t.exploited {
		v = append(v, "exploited")
	}
	if t.checksums {
		v = append(v, "checksums")
	}
	if t.incomplete {
		v = append(v, "incomplete")
	}
	return strings.Join(v, ",")
}

// phrase describes the findings that count: "at or above high or known to be
// exploited".
func (t threshold) phrase() string {
	var v []string
	if t.severity != "" {
		v = append(v, "at or above "+t.severity)
	}
	if t.exploited {
		v = append(v, "known to be exploited")
	}
	return strings.Join(v, " or ")
}

// text says what --fail-on counted, and what it left out because it is
// accepted; "" when there is nothing to say.
func (t threshold) text(open, accepted int, one, many string) string {
	s := ""
	if t.exploited && strings.HasPrefix(one, "possible") {
		// "possible known vulnerabilities known to be exploited" reads badly.
		one, many = "finding", "findings"
	}
	switch {
	case open > 0:
		s = fmt.Sprintf("--fail-on=%s: %s %s", t, plural(open, one, many), t.phrase())
		if accepted > 0 {
			s += fmt.Sprintf("; %s accepted and not counted", report.FormatInt(accepted))
		}
	case accepted > 0:
		s = fmt.Sprintf("--fail-on=%s: none open %s; %s accepted and not counted", t, t.phrase(), report.FormatInt(accepted))
	}
	return s
}
