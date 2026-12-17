package brief

import (
	"regexp"
	"strings"
)

// What a text of an answer names, and how it is found. Everything here works on
// text that went through fold.
//
// A text is read as tokens. A token is a run of letters and digits, "chunks",
// joined by the characters that versions and IDs have inside, and it always goes
// as far as it can: what cannot be explained stays in the token, which is then
// not in the brief and refused. Nothing is dropped from its end in silence, with
// one exception: a chunk of letters only that is no word of a version is taken
// for English, as in "6.7.2-related" and "GHSA-0000-0000-0001-related".
//
// Dashes:
//   - A hyphen joins. fold writes the non-breaking one and the minus as "-".
//   - An em dash is punctuation and ends a token.
//   - An en dash is both. It joins where an ID needs another chunk (site\u201301),
//     and between an ID and as many digits as it ends with, which is a range
//     (site-01\u201304). Elsewhere it is punctuation (site-01\u20133 findings), and in
//     a version it may also be a hyphen, if that makes a version of the brief.
//   - After either dash a word of a version with a number (\u2014rc2) still belongs to
//     the version: no sentence goes on like that.
//
// Version: numbers with a point between them, then any of
//   - letters or digits directly after it (1.0b2, 2.0.1x),
//   - one of -+._~ and a chunk with a digit (-pl3, .patch9, -57700), or one that is
//     a word of versions (-beta), or letters, one of -._ and digits (-rc.2),
//   - one of +_~ and any chunk: English does not join words with them.
//
// After -+_~ a number with a point of its own starts the next version (1.0-2.0).
//
// ID: its kind (idKinds), then chunks as each kind has them, then all chunks with
// a digit that a hyphen joins. An ID does not start inside a word (normal-2026), and site-, f-
// and b- not after a hyphen either (off-site-1).

const (
	enDash = "\u2013"
	emDash = "\u2014"
)

// fold writes other hyphens, and the wide forms of letters, digits and points,
// as the ordinary characters that they look like, one for one: an assistant
// writes "site\u201101" by accident, and then nothing would recognise it. All
// long dashes become the em dash.
func fold(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 0x2010 && r <= 0x2012, r == 0x2212, r == 0xfe63:
			return '-'
		case r == 0x2015, r == 0xfe58, r >= 0x2e3a && r <= 0x2e3b:
			return 0x2014
		case r == 0x2024:
			return '.'
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xff00 + 0x20
		}
		return r
	}, s)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlnum(c byte) bool { return isDigit(c) || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

func hasDigit(s string) bool { return strings.ContainsAny(s, "0123456789") }
func onlyDigits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

// chunkAt returns the letters and digits that s has at i.
func chunkAt(s string, i int) string {
	end := i
	for end < len(s) && isAlnum(s[end]) {
		end++
	}
	return s[i:end]
}

// found is an ID in a text: s[from:to], written with ordinary hyphens.
type found struct {
	from, to int
	id       string
}

// idKinds has the number of chunks of each kind of ID after its name.
var idKinds = map[string]int{"cve": 2, "mal": 2, "osv": 2, "ghsa": 3, "pksa": 3, "site": 1, "f": 1, "b": 1}

// idsIn finds what is an ID or looks like a wrong one.
func idsIn(s string) []found {
	var out []found
	last := 0 // the end of the ID before
	for i := 0; i < len(s); i++ {
		word := chunkAt(s, i)
		if word == "" {
			continue
		}
		// The long names are found after other letters too: "[31mCVE-2026-1".
		for _, kind := range []string{"cve", "ghsa", "pksa"} {
			if strings.HasSuffix(strings.ToLower(word), kind) {
				i += len(word) - len(kind)
				word = kind
			}
		}
		if end := idAt(s, i, i == last || i == last+1); end > i {
			out = append(out, found{i, end, strings.ReplaceAll(s[i:end], enDash, "-")})
			last = end
			i = end - 1
			continue
		}
		i += len(word) - 1
	}
	return out
}

// idAt returns the end of the ID that starts with the chunk at i, 0 when there is
// none. Next to another ID the hyphen before it does not matter.
func idAt(s string, i int, next bool) int {
	word := chunkAt(s, i)
	kind := strings.ToLower(word)
	need, uuid := idKinds[kind], false
	if need == 0 {
		if len(word) < 6 || len(word) > 10 {
			return 0
		}
		need, uuid = 4, true
	}
	if need == 1 && !next && i > 1 && s[i-1] == '-' && isAlnum(s[i-2]) {
		return 0
	}
	end, got := i+len(word), 0
	for end < len(s) {
		dash := ""
		for _, d := range []string{"-", enDash} {
			if strings.HasPrefix(s[end:], d) {
				dash = d
			}
		}
		if dash == "" {
			break
		}
		chunk := chunkAt(s, end+len(dash))
		ok := hasDigit(chunk)
		switch {
		case got >= need && dash == enDash:
			tail := s[i:end]
			n := len(tail) - len(strings.TrimRight(tail, "0123456789"))
			ok = n > 1 && n == len(chunk) && onlyDigits(chunk)
		case got >= need:
		case uuid && got == 3:
			ok = len(chunk) >= 8
		case uuid:
			ok = len(chunk) >= 3 && len(chunk) <= 5
		case need == 3:
			ok = ok || len(chunk) == 4
		case kind == "site":
			// "On this site\u20132 findings are open": no site has one digit.
			ok = ok && (dash == "-" || len(chunk) > 1)
		case need == 1:
			// Right ones have 8 or 16 characters after f-, and 12 after b-. Without a
			// digit they have to fit, as "b-facade" could be a word.
			off := 12
			if kind == "f" && len(chunk) < 12 {
				off = 8
			} else if kind == "f" {
				off = 16
			}
			off = max(len(chunk)-off, off-len(chunk))
			ok = ok && off < 2 || off == 0 && isHex(chunk)
		}
		if !ok {
			break
		}
		got++
		end += len(dash) + len(chunk)
	}
	if got == 0 || uuid && got < need || got < need && !hasDigit(s[i:end]) || uuid && !hasDigit(s[i:end]) {
		return 0
	}
	return end
}

func isHex(s string) bool { return strings.Trim(strings.ToLower(s), "0123456789abcdef") == "" }

var (
	// Numbers with a point in them.
	reTextNumbers = regexp.MustCompile(`[0-9]+(\.[0-9]+)+`)
	// Words that make a version another one. safeVersion lets fewer through.
	reVersionWord = regexp.MustCompile(`(?i)^((` + versionWords + `){1,2}|final|preview|snapshot|nightly|lts)$`)
	// The same with a number, after a dash.
	reVersionTail = regexp.MustCompile(`(?i)^(` + versionWords + `)[-._]?[0-9]+([^0-9a-z]|$)`)
	reJoin        = regexp.MustCompile(`(?i)^(to|and|or|through)$`)
	// A number with a point, as the start of another version.
	reNextVersion = regexp.MustCompile(`^[vV]?[0-9]+\.[0-9]`)
)

// versionEnd returns the end of the version whose numbers end at i, when its
// first en dashes are read as hyphens, as many as hyphens says.
func versionEnd(s string, i, hyphens int) int {
	i += len(chunkAt(s, i))
	for i < len(s) {
		rest, sep := s[i+1:], s[i:i+1]
		for _, dash := range []string{enDash, emDash} {
			if after, ok := strings.CutPrefix(s[i:], dash); ok && (hyphens > 0 && dash == enDash || reVersionTail.MatchString(after)) {
				rest, sep = after, dash
				hyphens--
			}
		}
		if len(sep) == 1 && !strings.Contains("-+._~", sep) {
			break
		}
		chunk := chunkAt(rest, 0)
		if chunk == "" || sep != "." && reNextVersion.MatchString(rest) {
			break
		}
		if !strings.Contains("+_~", sep) && !hasDigit(chunk) && !reVersionWord.MatchString(chunk) {
			// Letters and then a number, such as -fix-1, but not "1.0-to-2024".
			more := rest[len(chunk):]
			if reJoin.MatchString(chunk) || more == "" || !strings.Contains("-._", more[:1]) || !onlyDigits(chunkAt(more, 1)) || reNextVersion.MatchString(more[1:]) {
				break
			}
		}
		i += len(sep) + len(chunk)
	}
	return i
}

// otherVersions lists the versions in a text that are not among known, and other
// numbers with a point in them unless they are clearly something else.
func otherVersions(s string, known map[string]bool, server bool) []string {
	var out []string
	for i := 0; i < len(s); {
		at := reTextNumbers.FindStringIndex(s[i:])
		if at == nil {
			break
		}
		from, numbers := i+at[0], i+at[1]
		i = versionEnd(s, numbers, 0)
		if known[strings.ToLower(s[from:i])] || isQuantity(s, from) || i == numbers && !server && isServerVersion(s, from, i) {
			continue
		}
		ok := false
		for n, end := 1, 0; !ok && n <= strings.Count(s[from:min(len(s), from+80)], enDash); n++ {
			if end = versionEnd(s, numbers, n); known[strings.ToLower(strings.ReplaceAll(s[from:end], enDash, "-"))] {
				i, ok = end, true
			}
		}
		if !ok {
			out = append(out, s[from:i])
		}
	}
	return out
}

// Numbers with a point that are no version of a component. Each needs the unit
// or the name directly beside it, and is refused wherever a sentence about a
// component could read the same: "update Forms to 2.4 days before the sale".
var (
	reSize      = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,2}[ \x{a0}\x{202f}]?(%|([KMGT]i?B|kB|percent)\b)`)
	reTime      = regexp.MustCompile(`^[0-9]{1,3}\.[0-9]{1,2}([ \x{a0}\x{202f}]?h|[ \x{a0}\x{202f}-](hours?|minutes?|days?|weeks?))\b`)
	reTimeFirst = regexp.MustCompile(`(?i)\b(takes?|about|around|roughly|approximately|within|another|allow|plan|reserve|spend)[ \x{a0}]$`)
	reTimeThen  = regexp.MustCompile(`(?i)^[ \x{a0}]+(before|after|later|earlier|ago|prior|ahead|from|in|or|and|to)\b`)

	reServer     = regexp.MustCompile(`\b(PHP[ \x{a0}]?[5-8]\.[0-9]{1,2}|MySQL[ \x{a0}]?[589]\.[0-9]{1,2}|MariaDB[ \x{a0}]?1[0-2]\.[0-9]{1,2})(\.[0-9]{1,2})?$`)
	reServerName = regexp.MustCompile(`php|sql|maria`)
	// Another name before it, as in "Update Insert PHP 8.2".
	reNameFirst = regexp.MustCompile(`[0-9A-Za-z][ \x{a0}]+[A-Z][0-9A-Za-z]*[ \x{a0}-]+$`)
)

// isQuantity tells that the number at i is a size, a share or a length of time.
func isQuantity(s string, i int) bool {
	if i > 0 && (isAlnum(s[i-1]) || strings.Contains("-+._~^=<>@/", s[i-1:i])) {
		return false
	}
	if reSize.MatchString(s[i:]) {
		return true
	}
	t := reTime.FindString(s[i:])
	return t != "" && reTimeFirst.MatchString(s[max(0, i-20):i]) && !reTimeThen.MatchString(s[i+len(t):])
}

// isServerVersion tells that s[from:to] is a version of PHP, MySQL or MariaDB.
// With a component of such a name in the brief it could be that one's, so then
// nothing asks.
func isServerVersion(s string, from, to int) bool {
	s, from = s[max(0, from-80):to], min(from, 80)
	at := reServer.FindStringIndex(s)
	return at != nil && at[0] < from && !reNameFirst.MatchString(s[:at[0]])
}

// looksNamed tells that the name of a component has something in it that would be
// read as a version or an ID, as in menu-2.5-addon.
func looksNamed(slug string) bool {
	return hasDigit(slug) && (reTextNumbers.MatchString(slug) || len(idsIn(slug)) > 0) && !onlyDigits(strings.ReplaceAll(slug, ".", ""))
}

// withoutNames takes out such names where they stand alone: in forms-2.5.9 the
// name forms-2.5 does not. It looks twice, because two names in a row share the
// space between them.
func withoutNames(s string, w words) string {
	for _, slug := range w.names {
		if !w.ids[slug] {
			name := regexp.MustCompile(`(?i)(^|[^0-9a-z._-])` + regexp.QuoteMeta(slug) + `([.+]*(?:[^0-9a-z_.+-]|$))`)
			s = name.ReplaceAllString(name.ReplaceAllString(s, "$1 $2"), "$1 $2")
		}
	}
	return s
}

var (
	reScheme = regexp.MustCompile(`(?i)://|\bwww\.|\b(https?|ftp|mailto|javascript):\S|\bfile:/|\btel:[+0-9]`)
	// A host with a path, or after the @ of a mail address.
	reHost = regexp.MustCompile(`(?i)([^\s@]@)?\b([a-z0-9_~+-]+(\.[a-z0-9_~+-]+)*\.(xn--[a-z0-9-]+|[a-z]{2,}))\b(:[0-9]+/|/)?`)
	// What looks like a host and is none: a file in a site, whose ending no domain
	// has, and a version.
	reNoHost = regexp.MustCompile(`(?i)\.(css|html|ini|js|json|lock|log|php|sql|txt|xml|yaml|yml)$|^v?[0-9]+(\.[0-9]+)+([-.]?(` + versionWords + `|[0-9]+))+$`)
)

// hasAddress tells that a text has a web address, also without a scheme when a
// path follows, or a mail address.
func hasAddress(s string) bool {
	if reScheme.MatchString(s) {
		return true
	}
	for _, m := range reHost.FindAllStringSubmatch(s, -1) {
		if (m[1] != "" || m[5] != "") && !reNoHost.MatchString(m[2]) {
			return true
		}
	}
	return false
}
