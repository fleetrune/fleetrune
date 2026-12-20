package upload

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/fleetrune/fleetrune/internal/report/textfmt"
)

// MaxSitesBytes bounds the sites file.
const MaxSitesBytes = 1 << 20

// Site is one line of the sites file: which report belongs to which site.
type Site struct {
	File  string // name of the report in the directory, such as shop.json
	ID    string // the service's site id, lower case; "" with Skip or a preview placeholder
	Label string // the label the report must have; "" = not checked
	Skip  bool   // "skip": never send this report
	Line  int
}

// reULID is the form of the service's ids.
var reULID = regexp.MustCompile(`^[0-7][0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{25}$`)

// ParseSiteID returns the id in lower case.
func ParseSiteID(s string) (string, bool) { return strings.ToLower(s), reULID.MatchString(s) }

// UsableName reports whether a report's file name can stand in a sites file.
func UsableName(s string) bool {
	return strings.HasSuffix(s, ".json") && len(s) <= 255 && utf8.ValidString(s) && textfmt.Sanitize(s) == s &&
		strings.TrimSpace(s) == s && !strings.HasPrefix(s, "#") && !strings.HasPrefix(s, ".") && !strings.ContainsAny(s, `/\`)
}

// ParseSites reads "FILE SITE-ID [LABEL]" and "FILE skip [LABEL]" lines. Columns are
// separated by tabs, or by spaces in a line without a tab. Blank lines and
// lines starting with # are ignored. Any doubtful line refuses the whole
// file: a wrong line would show one client's report under another site.
// Messages name the line, never its content.
func ParseSites(data []byte) ([]Site, error) {
	return parseSites(data, false)
}

// ParsePreviewSites also accepts the exact placeholder from --sites-template.
// Leave its ID empty, so it can never serve as a destination.
func ParsePreviewSites(data []byte) ([]Site, error) {
	return parseSites(data, true)
}

func parseSites(data []byte, preview bool) ([]Site, error) {
	var out []Site
	files, ids, labels := map[string]int{}, map[string]int{}, map[string]int{}
	for i, line := range strings.Split(strings.TrimPrefix(string(data), "\ufeff"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		n := i + 1
		if !utf8.ValidString(line) || textfmt.Sanitize(strings.ReplaceAll(line, "\t", " ")) != strings.ReplaceAll(line, "\t", " ") {
			return nil, fmt.Errorf("line %d: invalid or invisible characters", n)
		}
		sep := " "
		if strings.Contains(line, "\t") {
			sep = "\t"
		}
		file, rest, _ := strings.Cut(line, sep)
		id, label, _ := strings.Cut(strings.TrimSpace(rest), sep)
		s := Site{File: strings.TrimSpace(file), Label: strings.TrimSpace(label), Line: n}
		id = strings.TrimSpace(id)
		if !UsableName(s.File) {
			return nil, fmt.Errorf("line %d: the first column must be the name of a report, such as acme.json, without a directory", n)
		}
		// Letter case does not tell files apart on every disk.
		if first := files[strings.ToLower(s.File)]; first != 0 {
			return nil, fmt.Errorf("line %d: the same report as line %d", n, first)
		}
		files[strings.ToLower(s.File)] = n
		if s.Label != "" {
			if first := labels[s.Label]; first != 0 {
				return nil, fmt.Errorf("line %d: the same label as line %d, so a mixed-up file would not be noticed; give every site a label of its own and scan again", n, first)
			}
			labels[s.Label] = n
		}
		if id == "skip" || preview && id == "SITE-ID" {
			s.Skip = id == "skip"
			out = append(out, s)
			continue
		}
		var ok bool
		if s.ID, ok = ParseSiteID(id); !ok {
			return nil, fmt.Errorf("line %d: the second column must be the site id from FleetRune Cloud (26 letters and digits), or skip", n)
		}
		if first := ids[s.ID]; first != 0 {
			return nil, fmt.Errorf("line %d: the same site id as line %d", n, first)
		}
		ids[s.ID] = n
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil, errors.New("names no site")
	}
	return out, nil
}
