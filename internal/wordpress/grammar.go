package wordpress

import (
	"strings"

	"github.com/fleetrune/fleetrune/internal/policy"
)

// Every string this package exports has passed one of these validators. They
// are ASCII-only on purpose: no control characters, escape sequences, spaces
// or non-UTF-8 bytes can reach the inventory through them.

func isAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// validIdentifier implements the contract's identifier grammar:
// [A-Za-z0-9._-], 1 to policy.MaxIdentifierLen bytes, not starting with '.' or '-'.
func validIdentifier(s string) bool {
	if len(s) == 0 || len(s) > policy.MaxIdentifierLen || s[0] == '.' || s[0] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isAlnum(c) && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// validVersion implements the contract's version grammar: 1 to
// policy.MaxVersionLen bytes of [A-Za-z0-9.+_~-] containing at least one digit.
func validVersion(s string) bool {
	if len(s) == 0 || len(s) > policy.MaxVersionLen {
		return false
	}
	digit := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			digit = true
		case isAlnum(c), c == '.', c == '+', c == '_', c == '~', c == '-':
		default:
			return false
		}
	}
	return digit
}

// validThemeSlug accepts an identifier, or two identifiers joined by one '/'.
// The two-element form exists because WordPress registers themes one level
// deeper (themes/<group>/<theme>/style.css) under the stylesheet name
// "<group>/<theme>", and child themes name such a parent the same way in
// their Template header. The total length is bounded like any identifier.
func validThemeSlug(s string) bool {
	if len(s) > policy.MaxIdentifierLen {
		return false
	}
	first, rest, nested := strings.Cut(s, "/")
	if !nested {
		return validIdentifier(s)
	}
	return validIdentifier(first) && validIdentifier(rest)
}
