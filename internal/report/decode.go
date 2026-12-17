package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

// Errors returned by Decode besides *ValidationError.
var (
	ErrTooLarge    = fmt.Errorf("inventory is larger than the %d MiB limit", policy.MaxOutputBytes>>20)
	ErrInvalidJSON = errors.New("not valid JSON")
	ErrRead        = errors.New("could not read inventory")
)

// Decode reads exactly one inventory document from r. It is strict where
// encoding/json is lenient: keys must match the schema exactly (no case
// folding), duplicate keys and unknown keys are rejected, every key must be
// present, null is accepted only for nullable fields, and nothing but
// whitespace may follow the document. The input is bounded by
// policy.MaxOutputBytes and the result passes Validate.
//
// update_to is left out of an inventory that FleetRune 0.2.0 wrote: it can name a
// version that the data listed as vulnerable (see uncheckedTargets).
func Decode(r io.Reader) (*model.Inventory, error) {
	data, err := io.ReadAll(io.LimitReader(r, policy.MaxOutputBytes+1))
	if err != nil {
		return nil, ErrRead
	}
	if len(data) > policy.MaxOutputBytes {
		return nil, ErrTooLarge
	}
	// Which fields must be there depends on the version. Any other version
	// is read as the oldest one and refused by Validate or for its fields.
	version := model.SchemaVersion
	var head struct {
		SchemaVersion json.RawMessage `json:"schema_version"`
	}
	if json.Unmarshal(data, &head) == nil && string(head.SchemaVersion) == `"`+model.SchemaVersionExtended+`"` {
		version = model.SchemaVersionExtended
	}
	var inv model.Inventory
	if err := decodeStrict(data, &inv, version, "inventory document"); err != nil {
		return nil, err
	}
	if inv.Extended() != (version == model.SchemaVersionExtended) {
		// The version was written with escapes, so the wrong set of fields
		// was checked. No FleetRune writes it like that.
		return nil, bad("schema_version", "unsupported schema version")
	}
	if err := Validate(&inv); err != nil {
		return nil, err
	}
	if uncheckedTargets(inv.ScannerVersion) {
		for i := range inv.Findings {
			inv.Findings[i].UpdateTo = nil
		}
	}
	return &inv, nil
}

// uncheckedTargets reports whether the program of that version compared the version
// to update to only with the records that matched the installed version. The
// views then treat it like one that no scan has checked: "at least".
func uncheckedTargets(version string) bool {
	return version == "0.2.0" || strings.HasPrefix(version, "0.2.0-rc.")
}

// DecodeStrict decodes exactly one JSON document into the struct v points
// to, with the strictness of Decode. Every field must be present and not
// null, except that a pointer may be null, a slice may be null (the caller
// tells by nil), and a field tagged optional:"true" may be left out but not
// be null; a string tagged nullable:"true" may be null, read as "", but not be
// empty. doc names the document in an error about trailing data. The
// caller bounds the size of data.
func DecodeStrict(data []byte, v any, doc string) error { return decodeStrict(data, v, "", doc) }

func decodeStrict(data []byte, v any, version, doc string) error {
	if err := checkShape(data, reflect.TypeOf(v).Elem(), version, doc); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		// checkShape accepted the structure, so this is a value that does
		// not fit its Go type (an integer overflow, for example).
		return &ValidationError{Reason: "value out of range for its type"}
	}
	return nil
}

// checkShape walks the token stream against a Go type.
func checkShape(data []byte, t reflect.Type, version, doc string) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	s := shaper{dec: dec, version: version}
	if err := s.value(t, ""); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return &ValidationError{Reason: "unexpected data after the " + doc}
		}
		return s.syntax(err)
	}
	return nil
}

type shaper struct {
	dec     *json.Decoder
	version string // fields tagged since:"..." exist only in that version
}

func (s *shaper) syntax(err error) error {
	var se *json.SyntaxError
	if errors.As(err, &se) {
		return fmt.Errorf("%w (at byte %d)", ErrInvalidJSON, se.Offset)
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("%w (unexpected end of input)", ErrInvalidJSON)
	}
	return ErrInvalidJSON
}

func (s *shaper) value(t reflect.Type, path string) error {
	tok, err := s.dec.Token()
	if err != nil {
		return s.syntax(err)
	}
	return s.tok(tok, t, path)
}

func kindName(t reflect.Type) string {
	switch t.Kind() {
	case reflect.Struct:
		return "an object"
	case reflect.Slice:
		return "an array"
	case reflect.String:
		return "a string"
	case reflect.Int:
		return "an integer"
	case reflect.Float64:
		return "a number"
	case reflect.Bool:
		return "a boolean"
	}
	return "a value"
}

func (s *shaper) tok(tok json.Token, t reflect.Type, path string) error {
	wrongType := func() error { return bad(path, "must be "+kindName(t)) }
	if t.Kind() == reflect.Pointer {
		if tok == nil {
			return nil
		}
		t = t.Elem()
	} else if tok == nil && t.Kind() != reflect.Slice {
		return bad(path, "must not be null")
	}
	switch t.Kind() {
	case reflect.Slice:
		if tok == nil {
			return nil
		}
		if d, ok := tok.(json.Delim); !ok || d != '[' {
			return wrongType()
		}
		for i := 0; s.dec.More(); i++ {
			if err := s.value(t.Elem(), fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
		_, err := s.dec.Token() // ']'
		if err != nil {
			return s.syntax(err)
		}
		return nil
	case reflect.Struct:
		if d, ok := tok.(json.Delim); !ok || d != '{' {
			return wrongType()
		}
		fields := s.fields(t, path)
		seen := make(map[string]bool, len(fields))
		for s.dec.More() {
			kt, err := s.dec.Token()
			if err != nil {
				return s.syntax(err)
			}
			key, _ := kt.(string)
			f, known := fields[key]
			if !known {
				// The key is attacker-controlled: name it only in a
				// reduced, bounded form (safe characters, 40 at most).
				return bad(path, "unknown field "+safeFieldName(key))
			}
			fp := joinPath(path, key)
			if seen[key] {
				return bad(fp, "duplicate field")
			}
			seen[key] = true
			tok, err := s.dec.Token()
			if err != nil {
				return s.syntax(err)
			}
			if tok == nil && isOptional(f) {
				return bad(fp, "must not be null; leave the field out instead")
			}
			if f.Tag.Get("nullable") == "true" {
				if tok == nil {
					continue
				}
				if tok == "" {
					return bad(fp, "must not be empty; null says that there is none")
				}
			}
			if err := s.tok(tok, f.Type, fp); err != nil {
				return err
			}
		}
		if _, err := s.dec.Token(); err != nil { // '}'
			return s.syntax(err)
		}
		for _, name := range fieldOrder(t) {
			if f, ok := fields[name]; ok && !seen[name] && !isOptional(f) {
				return bad(joinPath(path, name), "missing required field")
			}
		}
		return nil
	case reflect.String:
		if _, ok := tok.(string); !ok {
			return wrongType()
		}
	case reflect.Int:
		n, ok := tok.(json.Number)
		if !ok {
			return wrongType()
		}
		if _, err := n.Int64(); err != nil {
			return wrongType()
		}
	case reflect.Float64:
		n, ok := tok.(json.Number)
		if !ok {
			return wrongType()
		}
		if _, err := n.Float64(); err != nil {
			return bad(path, "number out of range")
		}
	case reflect.Bool:
		if _, ok := tok.(bool); !ok {
			return wrongType()
		}
	default:
		return wrongType()
	}
	return nil
}

func joinPath(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

// jsonName returns the JSON key of a struct field.
func jsonName(f reflect.StructField) string {
	name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
	if name == "" {
		return f.Name
	}
	return name
}

// fields returns the fields of t that exist in the document's version. One
// tagged within:"name" exists only below that field of the document.
func (s *shaper) fields(t reflect.Type, path string) map[string]reflect.StructField {
	m := make(map[string]reflect.StructField, t.NumField())
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if in := f.Tag.Get("within"); in != "" && !strings.HasPrefix(path, in+".") {
			continue
		}
		if since := f.Tag.Get("since"); since == "" || since == s.version {
			m[jsonName(f)] = f
		}
	}
	return m
}

func isOptional(f reflect.StructField) bool { return f.Tag.Get("optional") == "true" }

func fieldOrder(t reflect.Type) []string {
	names := make([]string, t.NumField())
	for i := range names {
		names[i] = jsonName(t.Field(i))
	}
	return names
}

// safeFieldName renders an unknown, attacker-controlled key for an error
// message: only [A-Za-z0-9_.-] are kept (others become '?'), at most 40 of
// them, quoted. Terminal escapes, bidi controls and path separators can
// therefore never reach the output.
func safeFieldName(k string) string {
	const max = 40
	var b strings.Builder
	n := 0
	for _, r := range k {
		if n == max {
			b.WriteString("...")
			break
		}
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '.', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('?')
		}
		n++
	}
	return `"` + b.String() + `"`
}
