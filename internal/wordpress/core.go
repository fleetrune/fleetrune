package wordpress

import (
	"bytes"
	"strings"

	"github.com/fleetrune/fleetrune/internal/fsread"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

// coreResult classifies what parseCoreVersion saw.
type coreResult int

const (
	coreFound   coreResult = iota // one consistent, valid literal assignment
	coreMissing                   // no assignment to $wp_version at all
	coreUnknown                   // assignments exist but are dynamic, ambiguous or outside the grammar
)

func (s *scanner) scanCore(core string) (*string, model.Check) {
	var t tally
	data, truncated, err := s.fs.ReadHead(fsread.Join(core, policy.CoreVersionFile), policy.MaxCoreVersionBytes)
	if err != nil {
		t.fail(reasonFor(err))
		return nil, t.check(model.CheckCore)
	}
	if truncated {
		// The real file is about 1.5 KiB. A file past the limit could reassign
		// $wp_version after the part we read, so the head is not trusted.
		t.add(model.ReasonLimitReached)
		return nil, t.check(model.CheckCore)
	}
	v, res := parseCoreVersion(data)
	switch res {
	case coreFound:
		switch loc, res := parseCoreLiteral(data, "wp_local_package", policy.CoreLocale); res {
		case coreFound:
			s.locale = loc
		case coreMissing:
			s.locale = "en_US"
		}
		return model.Str(v), t.check(model.CheckCore)
	case coreMissing:
		t.add(model.ReasonMalformed)
	default:
		s.hints.InvalidCore = true
		t.add(model.ReasonUnknownVersion)
	}
	return nil, t.check(model.CheckCore)
}

// parseCoreVersion extracts the literal value of $wp_version from the source
// of wp-includes/version.php without evaluating anything.
//
// It is a small PHP lexer, not a regular expression, so that text inside
// comments, strings, heredocs and inline HTML is never mistaken for code.
// It tracks every write to $wp_version, not just the first:
//
//   - A write counts only if it is `$wp_version = '<literal>';` as a
//     statement of its own at the top level (not inside braces, parentheses
//     or brackets, not after `if (...)` or `else`).
//   - Any other write (compound assignment, concatenation, a variable,
//     a function call, an interpolating double-quoted string, increment,
//     index write, conditional assignment) makes the result unknown, because
//     the value at run time could differ from any literal we saw.
//   - Several top-level literal writes must agree; otherwise unknown.
//
// So in the normal case the first top-level literal assignment wins, and
// whenever a later statement could change it the answer is unknown. Not
// recognised (documented residual risk): variable variables (`${'wp_version'}`), $GLOBALS writes, references
// and destructuring or foreach targets. The real file uses none of these.
func parseCoreVersion(src []byte) (string, coreResult) {
	return parseCoreLiteral(src, "wp_version", validVersion)
}

func parseCoreLiteral(src []byte, name string, valid func(string) bool) (string, coreResult) {
	var (
		n      = len(src)
		i      int
		inPHP  bool
		depth  int
		prev   byte // last significant code byte; ';' at statement start
		prev2  byte
		writes int
		bad    bool
		have   bool
		value  string
	)
	push := func(c byte) { prev2, prev = prev, c }
	for i < n {
		if !inPHP {
			j := bytes.Index(src[i:], []byte("<?"))
			if j < 0 {
				break
			}
			i += j + 2
			prev, prev2 = ';', 0
			switch {
			case i+3 <= n && strings.EqualFold(string(src[i:i+3]), "php"):
				i += 3
			case i < n && src[i] == '=':
				// "<?=" starts an echo expression, not a statement.
				i++
				prev = '='
			}
			inPHP = true
			continue
		}
		c := src[i]
		switch {
		case c == '?' && i+1 < n && src[i+1] == '>':
			// A closing tag ends the statement and returns to inline HTML.
			inPHP = false
			i += 2
			push(';')
		case c == '#' || (c == '/' && i+1 < n && src[i+1] == '/'):
			i = skipLineComment(src, i)
		case c == '/' && i+1 < n && src[i+1] == '*':
			i = skipBlockComment(src, i)
		case c == '\'' || c == '"' || c == '`':
			i = skipQuoted(src, i)
			push('s')
		case c == '<' && bytes.HasPrefix(src[i:], []byte("<<<")):
			if end, ok := skipHeredoc(src, i); ok {
				i = end
				push('s')
			} else {
				i += 3
				push('<')
			}
		case isPHPSpace(c):
			i++
		case c == '$':
			start := i + 1
			end := start
			for end < n && isIdentByte(src[end]) {
				end++
			}
			if string(src[start:end]) == name {
				incDec := (prev == '+' && prev2 == '+') || (prev == '-' && prev2 == '-')
				use, lit := classifyUse(src, end)
				if incDec && use == useRead {
					use = useWrite
				}
				switch use {
				case useLiteral:
					writes++
					stmtStart := prev == ';' || prev == '}'
					switch {
					case depth != 0 || !stmtStart || incDec:
						bad = true
					case have && lit != value:
						bad = true
					default:
						value, have = lit, true
					}
				case useWrite:
					writes++
					bad = true
				}
			}
			// The literal and ';' that follow are lexed normally.
			i = end
			push('v')
		case isIdentByte(c):
			start := i
			for i < n && isIdentByte(src[i]) {
				i++
			}
			if strings.EqualFold(string(src[start:i]), "__halt_compiler") {
				// Everything after __halt_compiler() is raw data, not code.
				i = n
			}
			push('w')
		default:
			switch c {
			case '{', '(', '[':
				depth++
			case '}', ')', ']':
				if depth > 0 {
					depth--
				}
			}
			push(c)
			i++
		}
	}
	switch {
	case writes == 0:
		return "", coreMissing
	case bad || !have || !valid(value):
		return "", coreUnknown
	}
	return value, coreFound
}

type useKind int

const (
	useRead useKind = iota
	useLiteral
	useWrite
)

var compoundAssign = []string{"**=", "??=", "<<=", ">>=", ".=", "+=", "-=", "*=", "/=", "%=", "|=", "&=", "^=", "++", "--"}

// classifyUse looks at what follows "$wp_version" (ending at i).
func classifyUse(src []byte, i int) (useKind, string) {
	i = skipTrivia(src, i)
	if i >= len(src) {
		return useRead, ""
	}
	rest := src[i:]
	for _, op := range compoundAssign {
		if bytes.HasPrefix(rest, []byte(op)) {
			return useWrite, ""
		}
	}
	if rest[0] == '[' {
		// Index writes change the string; reads are not expected in version.php.
		return useWrite, ""
	}
	if rest[0] != '=' || (len(rest) > 1 && (rest[1] == '=' || rest[1] == '>')) {
		return useRead, ""
	}
	j := skipTrivia(src, i+1)
	lit, end, ok := plainLiteral(src, j)
	if !ok {
		return useWrite, ""
	}
	k := skipTrivia(src, end)
	if k >= len(src) || src[k] != ';' {
		// Concatenation, ternary, closing tag or anything else.
		return useWrite, ""
	}
	return useLiteral, lit
}

// plainLiteral reads a quoted string at i that needs no interpretation: no
// escapes, and for double quotes no interpolation.
func plainLiteral(src []byte, i int) (string, int, bool) {
	if i >= len(src) || (src[i] != '\'' && src[i] != '"') {
		return "", i, false
	}
	q := src[i]
	for j := i + 1; j < len(src); j++ {
		switch c := src[j]; {
		case c == q:
			return string(src[i+1 : j]), j + 1, true
		case c == '\\', q == '"' && c == '$':
			return "", j, false
		}
	}
	return "", len(src), false
}

func isPHPSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'
}

// isIdentByte matches PHP identifier bytes: [A-Za-z0-9_\x80-\xff].
func isIdentByte(c byte) bool {
	return isAlnum(c) || c == '_' || c >= 0x80
}

// skipTrivia skips whitespace and comments. It stops at a closing tag.
func skipTrivia(src []byte, i int) int {
	for i < len(src) {
		c := src[i]
		switch {
		case isPHPSpace(c):
			i++
		case c == '#' || (c == '/' && i+1 < len(src) && src[i+1] == '/'):
			i = skipLineComment(src, i)
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			i = skipBlockComment(src, i)
		default:
			return i
		}
	}
	return i
}

// skipLineComment skips a // or # comment. As in PHP, it ends at a newline or
// just before a closing tag.
func skipLineComment(src []byte, i int) int {
	for i < len(src) {
		if src[i] == '\n' {
			return i + 1
		}
		if src[i] == '?' && i+1 < len(src) && src[i+1] == '>' {
			return i
		}
		i++
	}
	return i
}

func skipBlockComment(src []byte, i int) int {
	j := bytes.Index(src[i+2:], []byte("*/"))
	if j < 0 {
		return len(src)
	}
	return i + 2 + j + 2
}

// skipQuoted skips a '...', "..." or `...` string, honouring backslash escapes.
func skipQuoted(src []byte, i int) int {
	q := src[i]
	for j := i + 1; j < len(src); j++ {
		switch src[j] {
		case '\\':
			j++
		case q:
			return j + 1
		}
	}
	return len(src)
}

// skipHeredoc skips a heredoc or nowdoc starting at "<<<". It reports false if
// the bytes do not form a heredoc opener. The closing identifier may be
// indented (PHP 7.3+).
func skipHeredoc(src []byte, i int) (int, bool) {
	j := i + 3
	for j < len(src) && (src[j] == ' ' || src[j] == '\t') {
		j++
	}
	quote := byte(0)
	if j < len(src) && (src[j] == '\'' || src[j] == '"') {
		quote = src[j]
		j++
	}
	start := j
	for j < len(src) && isIdentByte(src[j]) {
		j++
	}
	if j == start || (src[start] >= '0' && src[start] <= '9') {
		return 0, false
	}
	label := src[start:j]
	if quote != 0 {
		if j >= len(src) || src[j] != quote {
			return 0, false
		}
		j++
	}
	if j < len(src) && src[j] == '\r' {
		j++
	}
	if j >= len(src) || src[j] != '\n' {
		return 0, false
	}
	j++
	for j < len(src) {
		k := j
		for k < len(src) && (src[k] == ' ' || src[k] == '\t') {
			k++
		}
		if bytes.HasPrefix(src[k:], label) {
			e := k + len(label)
			if e >= len(src) || !isIdentByte(src[e]) {
				return e, true
			}
		}
		nl := bytes.IndexByte(src[j:], '\n')
		if nl < 0 {
			return len(src), true
		}
		j += nl + 1
	}
	return len(src), true
}
