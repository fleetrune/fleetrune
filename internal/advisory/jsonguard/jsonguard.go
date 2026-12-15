// Package jsonguard bounds a JSON byte stream before encoding/json sees it.
//
// encoding/json's Decoder buffers a whole token (and, for Decode, a whole
// value) in memory. A hostile file can therefore make it allocate a single
// 60 MiB string, or recurse into thousands of nested arrays, before any field
// validation runs. Reader scans the raw bytes with a small state machine and
// fails the read as soon as a string literal, a bare literal, the nesting depth,
// one nested value or the whole stream exceeds its limit. The decoder then
// never holds more than a bounded amount of data.
//
// The guard does not validate JSON; it only tracks enough syntax (strings,
// escapes, brackets) to measure. Malformed input is left for the decoder to
// reject.
package jsonguard

import (
	"errors"
	"io"
)

// Errors returned by Reader. They carry no input data.
var (
	ErrTooLarge = errors.New("jsonguard: stream exceeds size limit")
	ErrTooDeep  = errors.New("jsonguard: nesting exceeds depth limit")
	ErrTooLong  = errors.New("jsonguard: literal exceeds length limit")
	ErrValue    = errors.New("jsonguard: nested value exceeds size limit")
)

// Limits configures a Reader. A zero field disables that limit.
type Limits struct {
	MaxBytes  int64 // total bytes in the stream
	MaxDepth  int   // nesting of objects and arrays
	MaxString int   // raw bytes of one string literal, quotes and escapes included
	MaxScalar int   // bytes of one number, true, false or null literal
	// MaxSpace bounds a run of consecutive whitespace bytes outside strings.
	// encoding/json's Decoder keeps leading whitespace in its buffer while it
	// looks for the next token, so an unbounded run costs about twice its
	// length in memory.
	MaxSpace      int
	ValueDepth    int   // depth at which MaxValueBytes is measured (1 = inside the root)
	MaxValueBytes int64 // raw bytes of one value nested at depth >= ValueDepth
}

// Reader wraps an io.Reader and enforces Limits on the bytes it passes on.
type Reader struct {
	r   io.Reader
	lim Limits
	err error

	total      int64
	depth      int
	inString   bool
	escape     bool
	strLen     int
	scalarLen  int
	spaceRun   int
	valueBytes int64
}

// New returns a guarded reader.
func New(r io.Reader, lim Limits) *Reader { return &Reader{r: r, lim: lim} }

// BytesRead reports how many bytes have passed the guard.
func (g *Reader) BytesRead() int64 { return g.total }

func (g *Reader) Read(p []byte) (int, error) {
	if g.err != nil {
		return 0, g.err
	}
	if g.lim.MaxBytes > 0 {
		// Read at most one byte beyond the limit so an exactly-sized stream passes
		// and an oversized one is detected without reading it all.
		room := g.lim.MaxBytes - g.total + 1
		if room <= 0 {
			g.err = ErrTooLarge
			return 0, g.err
		}
		if int64(len(p)) > room {
			p = p[:room]
		}
	}
	n, err := g.r.Read(p)
	for i := 0; i < n; i++ {
		if e := g.step(p[i]); e != nil {
			g.err = e
			// Hand back the bytes before the violation; the decoder sees the error next.
			if i == 0 {
				return 0, e
			}
			return i, nil
		}
	}
	if err != nil {
		g.err = err
	}
	return n, err
}

func (g *Reader) step(c byte) error {
	g.total++
	if g.lim.MaxBytes > 0 && g.total > g.lim.MaxBytes {
		return ErrTooLarge
	}
	if g.lim.MaxValueBytes > 0 && g.lim.ValueDepth > 0 && g.depth >= g.lim.ValueDepth {
		g.valueBytes++
		if g.valueBytes > g.lim.MaxValueBytes {
			return ErrValue
		}
	}
	if g.inString {
		g.strLen++
		if g.lim.MaxString > 0 && g.strLen > g.lim.MaxString {
			return ErrTooLong
		}
		switch {
		case g.escape:
			g.escape = false
		case c == '\\':
			g.escape = true
		case c == '"':
			g.inString = false
		}
		return nil
	}
	if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
		g.spaceRun++
		if g.lim.MaxSpace > 0 && g.spaceRun > g.lim.MaxSpace {
			return ErrTooLong
		}
	} else {
		g.spaceRun = 0
	}
	switch c {
	case '"':
		g.inString = true
		g.strLen = 1
		g.scalarLen = 0
	case '{', '[':
		g.scalarLen = 0
		g.depth++
		if g.lim.MaxDepth > 0 && g.depth > g.lim.MaxDepth {
			return ErrTooDeep
		}
	case '}', ']':
		g.scalarLen = 0
		if g.depth > 0 {
			g.depth--
		}
		if g.depth < g.lim.ValueDepth {
			g.valueBytes = 0
		}
	case ',', ':', ' ', '\t', '\r', '\n':
		g.scalarLen = 0
		if g.depth < g.lim.ValueDepth {
			g.valueBytes = 0
		}
	default:
		g.scalarLen++
		if g.lim.MaxScalar > 0 && g.scalarLen > g.lim.MaxScalar {
			return ErrTooLong
		}
	}
	return nil
}
