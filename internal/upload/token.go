package upload

import (
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/fleetrune/fleetrune/internal/safeopen"
)

// Token is a collector token. Printing one, in any format, prints "(token)".
type Token struct{ secret string }

// Format implements fmt.Formatter.
func (Token) Format(f fmt.State, _ rune) { io.WriteString(f, "(token)") }

// Token errors. They never contain the token or a path.
var (
	ErrTokenShape     = errors.New("does not hold a FleetRune Cloud token (frc_, 8 characters, _ and 40 characters)")
	ErrTokenFile      = errors.New("is not a readable regular file (a symbolic link is not followed)")
	ErrTokenFileMode  = errors.New("can be read or changed by other users")
	ErrTokenFileOwner = errors.New("belongs to another user")
	ErrTokenFileOS    = errors.New("cannot be checked for safe permissions on this operating system")
)

var (
	reToken = regexp.MustCompile(`^frc_[A-Za-z0-9]{8}_[A-Za-z0-9]{40}$`)
	// reTokenLike finds a token, or the start of one, inside other text.
	reTokenLike = regexp.MustCompile(`frc_[A-Za-z0-9_]+`)
	reTokenPart = regexp.MustCompile(`frc_[A-Za-z0-9]{8}_[A-Za-z0-9]{8}`)
)

// ContainsToken reports whether s holds a token or most of one.
func ContainsToken(s string) bool { return reTokenPart.MatchString(s) }

// ParseToken checks the shape, so that a key of another service put in the
// wrong place is not sent.
func ParseToken(s string) (Token, error) {
	if !reToken.MatchString(s) {
		return Token{}, ErrTokenShape
	}
	return Token{s}, nil
}

// hide replaces the token, its secret part and anything shaped like a token.
func (t Token) hide(s string) string {
	if len(t.secret) > 40 {
		s = strings.ReplaceAll(s, t.secret, "(token)")
		s = strings.ReplaceAll(s, t.secret[len(t.secret)-40:], "(token)")
	}
	return reTokenLike.ReplaceAllString(s, "(token)")
}

const maxTokenFile = 1024

// ReadTokenFile reads a token from a file that only its owner can read. The
// checks use the opened file, so it cannot be swapped in between.
func ReadTokenFile(path string) (Token, error) {
	f, fi, err := safeopen.Open(path, maxTokenFile)
	if err != nil {
		return Token{}, ErrTokenFile
	}
	defer f.Close()
	if err := checkPrivate(fi); err != nil {
		return Token{}, err
	}
	b, err := io.ReadAll(io.LimitReader(f, maxTokenFile+1))
	if err != nil || len(b) > maxTokenFile {
		return Token{}, ErrTokenFile
	}
	return ParseToken(strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r"))
}
