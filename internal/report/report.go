// Package report validates, serializes and renders a single-site inventory.
//
// JSON is the machine contract (schemas/inventory-v1.json). Text is what a
// developer reads in a terminal; markdown is a section an agency can paste
// into a ticket or a monthly maintenance report. Every renderer validates
// first and refuses to emit an invalid inventory.
package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/clock"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/pathid"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report/textfmt"
)

// Format is an output format.
type Format string

// Formats.
const (
	FormatText     Format = "text"
	FormatJSON     Format = "json"
	FormatMarkdown Format = "markdown"
)

// ParseFormat parses a --format value. "md" is accepted for markdown.
func ParseFormat(s string) (Format, error) {
	switch s {
	case "text", "":
		return FormatText, nil
	case "json":
		return FormatJSON, nil
	case "markdown", "md":
		return FormatMarkdown, nil
	}
	return "", fmt.Errorf("unknown format (use text, json or markdown)")
}

// Options control human-readable output. JSON ignores them.
type Options struct {
	// ShownAttribution records notices already printed in this output.
	// Only set for a series of reports on one stream.
	ShownAttribution map[string]bool
	RefreshDirs      RefreshDirs
	Color            bool // emit ANSI colour; the caller decides (TTY, NO_COLOR)
	Width            int  // terminal width in cells; 0 means 100
	// Now is the reference time for "age" columns in fleet views; zero means
	// clock.Now(). Single-site reports measure dataset age against the scan
	// time instead, so they are reproducible.
	Now time.Time
	// AllFindings details every finding in the text report instead of at
	// most maxShownPerComponent per component. Markdown always has them all.
	AllFindings bool
	// Updates are the versions to update to that the matcher found. Without
	// them the action table knows only those in the inventory: update_to, and
	// in schema 1.2 update_advice. It words every other one "at least".
	Updates []advisory.UpdateTarget
	// AsOf, when it is set, is the day on which a saved inventory is read:
	// acceptances that have run out since the scan count as expired.
	AsOf time.Time
}

// updates are those that an inventory of schema 1.2 holds, the same as the scan
// found, else Updates.
func (o Options) updates(inv *model.Inventory) []advisory.UpdateTarget {
	if inv.Advised() {
		return advisory.SavedTargets(inv.Findings)
	}
	return o.Updates
}

func (o Options) asOf(inv *model.Inventory) *model.Inventory {
	if o.AsOf.IsZero() {
		return inv
	}
	return AsOf(inv, o.AsOf)
}

// DefaultWidth is used when Options.Width is 0.
const DefaultWidth = 100

// MinWidth is the narrowest layout attempted.
const MinWidth = 40

// EffectiveWidth returns the width to lay out for.
func (o Options) EffectiveWidth() int {
	switch {
	case o.Width == 0:
		return DefaultWidth
	case o.Width < MinWidth:
		return MinWidth
	}
	return o.Width
}

// EffectiveNow returns Now, or the current time when it is zero.
func (o Options) EffectiveNow() time.Time {
	if o.Now.IsZero() {
		return clock.Now().UTC()
	}
	return o.Now.UTC()
}

// ErrOutputTooLarge is returned when the serialized inventory would exceed
// policy.MaxOutputBytes.
var ErrOutputTooLarge = fmt.Errorf("inventory output would exceed the %d MiB limit", policy.MaxOutputBytes>>20)

// Render validates inv and writes it in format f. Nothing is written when
// validation or rendering fails.
func Render(w io.Writer, inv *model.Inventory, f Format, opts Options) error {
	if err := Validate(inv); err != nil {
		return err
	}
	var out []byte
	switch f {
	case FormatJSON:
		b, err := MarshalJSON(inv)
		if err != nil {
			return err
		}
		out = b
	case FormatText:
		out = []byte(renderText(opts.asOf(inv), opts))
	case FormatMarkdown:
		out = []byte(renderMarkdown(opts.asOf(inv), opts))
	default:
		return fmt.Errorf("unknown format")
	}
	_, err := w.Write(out)
	return err
}

// MarshalJSON serializes inv as the canonical inventory document: two-space
// indent, HTML escaping off, trailing newline, at most policy.MaxOutputBytes.
// It does not validate; Render does.
func MarshalJSON(v any) ([]byte, error) {
	if inv, ok := v.(*model.Inventory); ok && !inv.Extended() {
		v = asV10(inv)
	} else if ok && !inv.Advised() {
		v = asV11(inv)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("could not serialize output")
	}
	out := escapeInvisible(buf.Bytes())
	if len(out) > policy.MaxOutputBytes {
		return nil, ErrOutputTooLarge
	}
	return out, nil
}

// escapeInvisible rewrites DEL, C1 controls and Unicode format characters
// (bidi controls, zero-width characters, BOM, tag characters) as \u escapes.
// encoding/json leaves them raw, and JSON printed to a terminal is still
// terminal output. They can only occur inside strings (the document's
// structure is ASCII), so the result decodes to the same values.
func escapeInvisible(b []byte) []byte {
	clean := true
	for _, c := range b {
		if c >= 0x7f {
			clean = false
			break
		}
	}
	if clean {
		return b
	}
	var out bytes.Buffer
	out.Grow(len(b) + 64)
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		if r == 0x7f || (r >= 0x80 && r <= 0x9f) || (size > 1 && unicode.Is(unicode.Cf, r)) {
			if r > 0xffff {
				hi, lo := utf16.EncodeRune(r)
				fmt.Fprintf(&out, "\\u%04x\\u%04x", hi, lo)
			} else {
				fmt.Fprintf(&out, "\\u%04x", r)
			}
		} else {
			out.Write(b[i : i+size])
		}
		i += size
	}
	return out.Bytes()
}

// Sanitize removes terminal control characters, invalid UTF-8, bidi controls
// and zero-width characters from s. See textfmt.Sanitize.
func Sanitize(s string) string { return textfmt.Sanitize(s) }

// DisplayPath shows a user-supplied path without revealing an absolute
// location (which would name the user's home directory or the server):
// relative paths as given, absolute ones by base name, sanitized. The home
// directory itself is "~", because its base name is the account name.
func DisplayPath(p string) string {
	if filepath.IsAbs(p) {
		if pathid.IsHome(p) {
			return "~"
		}
		p = filepath.Base(p)
	}
	p = Sanitize(p)
	if p == "" {
		return "(unnamed)"
	}
	return p
}
