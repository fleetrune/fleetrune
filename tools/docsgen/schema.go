package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// maxPattern is the longest pattern shown in a table, in characters. Longer
// ones would make the table unreadable; the cell then points to the schema.
const maxPattern = 80

// object is a JSON object that keeps its members in file order, so that the
// tables list fields in the order of the schema.
type object struct {
	keys []string
	vals map[string]any
}

func (o *object) get(key string) any { return o.vals[key] }

func (o *object) has(key string) bool { _, ok := o.vals[key]; return ok }

func (o *object) str(key string) string { s, _ := o.vals[key].(string); return s }

// decodeOrdered reads one JSON value. Objects become *object, arrays []any and
// numbers json.Number.
func decodeOrdered(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := decodeValue(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("data after the JSON document")
	}
	return v, nil
}

func decodeValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch tok {
	case json.Delim('{'):
		o := &object{vals: map[string]any{}}
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return nil, err
			}
			k := key.(string) // the decoder accepts only strings here
			if o.has(k) {
				return nil, fmt.Errorf("duplicate member %q", k)
			}
			if o.vals[k], err = decodeValue(dec); err != nil {
				return nil, err
			}
			o.keys = append(o.keys, k)
		}
		_, err := dec.Token()
		return o, err
	case json.Delim('['):
		list := []any{}
		for dec.More() {
			v, err := decodeValue(dec)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
		}
		_, err := dec.Token()
		return list, err
	}
	return tok, nil
}

// field is what the tables show about one value.
type field struct {
	types    []string // JSON types without null, unless null is the only one
	nullable bool
	limits   []string
	desc     string
	object   *object // the schema of the object, or of the array's items
	isArray  bool
}

// schemaFields renders one table for the document and one for every object
// inside it. A keyword it cannot show is an error, never left out silently.
func schemaFields(data []byte) (string, error) {
	v, err := decodeOrdered(data)
	if err != nil {
		return "", err
	}
	root, ok := v.(*object)
	if !ok {
		return "", errors.New("the schema is not an object")
	}
	if err := knownKeywords(root, "$schema", "$id", "title", "$defs"); err != nil {
		return "", err
	}
	w := &schemaWriter{root: root}
	if err := w.table("", root, nil); err != nil {
		return "", err
	}
	return w.out.String() + "\n", nil
}

type schemaWriter struct {
	root *object
	out  strings.Builder
}

// table writes the table of the object at path, then those of the objects
// below it, depth first. above holds the enclosing objects.
func (w *schemaWriter) table(path string, o *object, above []*object) error {
	if slices.Contains(above, o) {
		return fmt.Errorf("%s: recursive schemas are not supported", path)
	}
	above = append(slices.Clone(above), o)
	props, ok := o.get("properties").(*object)
	if !ok || len(props.keys) == 0 {
		return fmt.Errorf("%s: an object without properties is not supported", orRoot(path))
	}
	required := map[string]bool{}
	for _, r := range list(o.get("required")) {
		name, _ := r.(string)
		if !props.has(name) {
			return fmt.Errorf("%s: required field %v has no definition", orRoot(path), r)
		}
		required[name] = true
	}

	var intro []string
	if path != "" {
		intro = append(intro, "Fields of "+code(path)+".")
	}
	if d := o.str("description"); d != "" {
		intro = append(intro, prose(d))
	}
	if o.get("additionalProperties") == false {
		intro = append(intro, "No other fields are allowed.")
	}
	fmt.Fprintf(&w.out, "\n%s\n\n| Field | Type | Required | Limits | Description |\n| --- | --- | --- | --- | --- |\n", strings.Join(intro, " "))

	type child struct {
		path string
		o    *object
	}
	var children []child
	for _, name := range props.keys {
		full := name
		if path != "" {
			full = path + "." + name
		}
		f, err := w.describe(props.get(name))
		if err != nil {
			return fmt.Errorf("%s: %w", full, err)
		}
		req := "no"
		if required[name] {
			req = "yes"
		}
		typ := strings.Join(f.types, " or ")
		if f.nullable {
			req += ", nullable"
		}
		fmt.Fprintf(&w.out, "| %s | %s | %s | %s | %s |\n", cell(code(full)), cell(typ), req, cell(strings.Join(f.limits, "; ")), cell(prose(f.desc)))
		if f.object != nil {
			if f.isArray {
				full += "[]"
			}
			children = append(children, child{full, f.object})
		}
	}
	rule, err := conditional(path, o)
	if err != nil {
		return fmt.Errorf("%s: %w", orRoot(path), err)
	}
	w.out.WriteString(rule)
	for _, c := range children {
		if err := w.table(c.path, c.o, above); err != nil {
			return err
		}
	}
	return nil
}

func orRoot(path string) string {
	if path == "" {
		return "document"
	}
	return path
}

// conditional renders "if one field has this value, then another has that",
// and an else. A then or else that says more than constant values must carry
// a description, which is shown instead.
//
// A list of conditions (allOf) is shown one by one. A condition that says more
// than conditional can show must carry a description, which is shown instead.
func conditional(path string, o *object) (string, error) {
	if o.has("allOf") {
		list, _ := o.get("allOf").([]any)
		var out strings.Builder
		for _, v := range list {
			part, _ := v.(*object)
			if part == nil || !part.has("if") {
				return "", errors.New("unsupported \"allOf\"")
			}
			if d := part.str("description"); d != "" {
				out.WriteString("\n" + prose(d) + "\n")
				continue
			}
			s, err := conditional(path, part)
			if err != nil {
				return "", err
			}
			out.WriteString(s)
		}
		return out.String(), nil
	}
	if !o.has("if") && !o.has("then") && !o.has("else") {
		return "", nil
	}
	var parts [3][]string
	for i, key := range []string{"if", "then", "else"} {
		part, _ := o.get(key).(*object)
		if key == "else" && !o.has(key) {
			continue
		}
		if part != nil && key != "if" && part.str("description") != "" && part.has("properties") &&
			!slices.ContainsFunc(part.keys, func(k string) bool { return k != "description" && k != "properties" && k != "required" }) {
			parts[i] = []string{prose(part.str("description"))}
			continue
		}
		if part == nil || len(part.keys) != 1 {
			return "", fmt.Errorf("unsupported %q", key)
		}
		props, _ := part.get("properties").(*object)
		if props == nil {
			return "", fmt.Errorf("unsupported %q", key)
		}
		for _, name := range props.keys {
			p, _ := props.get(name).(*object)
			if p == nil || len(p.keys) != 1 || !p.has("const") {
				return "", fmt.Errorf("unsupported %q", key)
			}
			parts[i] = append(parts[i], code(strings.TrimPrefix(path+"."+name, "."))+" is "+code(literal(p.get("const"))))
		}
	}
	s := "\nWhen " + strings.Join(parts[0], " and ") + ", " + strings.Join(parts[1], " and ")
	if len(parts[2]) > 0 {
		s += "; otherwise " + strings.Join(parts[2], " and ")
	}
	return s + ".\n", nil
}

// describe summarises the schema of one value, following references.
func (w *schemaWriter) describe(v any) (field, error) {
	var f field
	s, ok := v.(*object)
	if !ok {
		return f, fmt.Errorf("unsupported schema %v", v)
	}
	if err := knownKeywords(s); err != nil {
		return f, err
	}

	if s.has("$ref") {
		// Only a description may stand next to $ref; anything else would
		// have to be merged with the target.
		for _, k := range s.keys {
			if k != "$ref" && k != "description" && k != "$comment" {
				return f, fmt.Errorf("%q next to $ref is not supported", k)
			}
		}
		target, err := w.resolve(s.str("$ref"))
		if err != nil {
			return f, err
		}
		if f, err = w.describe(target); err != nil {
			return f, fmt.Errorf("%s: %w", s.str("$ref"), err)
		}
		if d := s.str("description"); d != "" {
			f.desc = d
		}
		return f, nil
	}
	if s.has("anyOf") {
		return w.describeAnyOf(s)
	}

	f.desc = s.str("description")
	if err := f.setTypes(s); err != nil {
		return f, err
	}
	isType := func(t string) bool { return slices.Contains(f.types, t) }
	if isType("object") {
		if len(f.types) > 1 {
			return f, errors.New("an object or another type is not supported")
		}
		f.object = s
		f.desc = "" // shown above the object's own table
		return f, nil
	}
	if s.has("if") || s.has("then") || s.has("else") || s.has("allOf") {
		return f, errors.New("allOf, if, then and else are supported only in objects")
	}
	if isType("array") {
		if len(f.types) > 1 {
			return f, errors.New("an array or another type is not supported")
		}
		return f, w.describeArray(s, &f)
	}
	f.limits = limits(s)
	return f, nil
}

// setTypes reads type, or infers it from const and enum.
func (f *field) setTypes(s *object) error {
	var types []string
	switch t := s.get("type").(type) {
	case string:
		types = []string{t}
	case []any:
		for _, e := range t {
			name, _ := e.(string)
			types = append(types, name)
		}
	case nil:
		values := list(s.get("enum"))
		if s.has("const") {
			values = []any{s.get("const")}
		}
		for _, v := range values {
			name := ""
			switch v.(type) {
			case string:
				name = "string"
			case json.Number:
				name = "number"
			case bool:
				name = "boolean"
			case nil:
				name = "null"
			}
			if !slices.Contains(types, name) {
				types = append(types, name)
			}
		}
	}
	for _, t := range types {
		switch t {
		case "string", "number", "integer", "boolean", "object", "array":
			f.types = append(f.types, t)
		case "null":
			f.nullable = true
		default:
			return fmt.Errorf("unsupported type %q", t)
		}
	}
	if len(f.types) == 0 {
		if !f.nullable {
			return errors.New("no type")
		}
		f.types = []string{"null"}
	}
	return nil
}

func (w *schemaWriter) describeArray(s *object, f *field) error {
	f.isArray = true
	f.limits = limits(s)
	var item field
	var err error
	if s.has("prefixItems") {
		item, err = w.describePrefix(s, f)
	} else {
		item, err = w.describe(s.get("items"))
	}
	if err != nil {
		return fmt.Errorf("items: %w", err)
	}
	if item.isArray || item.nullable {
		return errors.New("items: arrays in arrays and null items are not supported")
	}
	f.types = []string{"array of " + strings.Join(item.types, " or ")}
	f.object = item.object
	if len(item.limits) > 0 {
		f.limits = append(f.limits, "each item: "+strings.Join(item.limits, ", "))
	}
	return nil
}

// describePrefix handles a fixed list whose entries share one definition and
// differ in the value of constant fields.
func (w *schemaWriter) describePrefix(s *object, f *field) (field, error) {
	var none field
	if s.get("items") != false {
		return none, errors.New("prefixItems without \"items\": false is not supported")
	}
	ref := ""
	var names []string
	order := map[string][]string{}
	for i, e := range list(s.get("prefixItems")) {
		o, _ := e.(*object)
		if o == nil || len(o.keys) != 2 || o.str("$ref") == "" || (i > 0 && o.str("$ref") != ref) {
			return none, errors.New("unsupported prefixItems")
		}
		ref = o.str("$ref")
		props, _ := o.get("properties").(*object)
		if props == nil {
			return none, errors.New("unsupported prefixItems")
		}
		for _, name := range props.keys {
			p, _ := props.get(name).(*object)
			if p == nil || len(p.keys) != 1 || !p.has("const") {
				return none, errors.New("unsupported prefixItems")
			}
			if i == 0 {
				names = append(names, name)
			}
			order[name] = append(order[name], code(literal(p.get("const"))))
		}
	}
	for _, name := range names {
		f.limits = append(f.limits, code(name)+" in this order: "+strings.Join(order[name], ", "))
	}
	target, err := w.resolve(ref)
	if err != nil {
		return none, err
	}
	return w.describe(target)
}

func (w *schemaWriter) describeAnyOf(s *object) (field, error) {
	var f field
	for _, k := range s.keys {
		if k != "anyOf" && k != "description" && k != "$comment" {
			return f, fmt.Errorf("%q next to anyOf is not supported", k)
		}
	}
	var options []field
	for _, e := range list(s.get("anyOf")) {
		opt, err := w.describe(e)
		if err != nil {
			return f, err
		}
		if slices.Equal(opt.types, []string{"null"}) {
			f.nullable = true
			continue
		}
		options = append(options, opt)
	}
	switch {
	case len(options) == 0:
		return f, errors.New("anyOf without a value")
	case len(options) == 1:
		options[0].nullable = options[0].nullable || f.nullable
		f = options[0]
	default:
		var limits []string
		for _, opt := range options {
			if opt.object != nil || opt.isArray || len(opt.limits) == 0 {
				return f, errors.New("unsupported anyOf")
			}
			f.nullable = f.nullable || opt.nullable
			for _, t := range opt.types {
				if !slices.Contains(f.types, t) {
					f.types = append(f.types, t)
				}
			}
			limits = append(limits, strings.TrimPrefix(strings.Join(opt.limits, ", "), "always "))
		}
		f.limits = []string{strings.Join(limits, ", or ")}
	}
	if d := s.str("description"); d != "" {
		f.desc = d
	}
	return f, nil
}

func (w *schemaWriter) resolve(ref string) (*object, error) {
	name, ok := strings.CutPrefix(ref, "#/$defs/")
	defs, _ := w.root.get("$defs").(*object)
	if !ok || defs == nil {
		return nil, fmt.Errorf("unsupported $ref %q", ref)
	}
	target, _ := defs.get(name).(*object)
	if target == nil {
		return nil, fmt.Errorf("$ref %q has no definition", ref)
	}
	if target.has("$ref") {
		return nil, fmt.Errorf("$ref %q leads to another $ref, which is not supported", ref)
	}
	return target, nil
}

var keywords = []string{
	"$comment", "$ref", "additionalProperties", "allOf", "anyOf", "const", "description", "else", "enum", "format", "if", "items",
	"maxItems", "maxLength", "maximum", "minItems", "minLength", "minimum", "pattern", "prefixItems", "properties",
	"required", "then", "type", "uniqueItems", "not",
}

func knownKeywords(s *object, more ...string) error {
	for _, k := range s.keys {
		if !slices.Contains(keywords, k) && !slices.Contains(more, k) {
			return fmt.Errorf("unsupported schema keyword %q; teach tools/docsgen how to show it", k)
		}
	}
	if s.has("not") {
		n, _ := s.get("not").(*object)
		if n == nil || len(n.keys) != 1 || n.str("pattern") == "" && !n.has("anyOf") && !n.has("const") {
			return errors.New("unsupported exclusion")
		}
		for _, v := range list(n.get("anyOf")) {
			part, ok := v.(*object)
			if !ok {
				return errors.New("expected an exclusion rule")
			}
			if err := knownKeywords(part); err != nil {
				return err
			}
		}
	}
	if v, ok := s.vals["additionalProperties"]; ok {
		if _, isBool := v.(bool); !isBool {
			return errors.New("additionalProperties with a schema is not supported")
		}
	}
	return nil
}

// limits lists the constraints of one schema, without those of its items.
func limits(s *object) []string {
	var out []string
	add := func(text string) {
		if text != "" {
			out = append(out, text)
		}
	}
	if s.has("const") {
		add("always " + code(literal(s.get("const"))))
	}
	var values []string
	for _, v := range list(s.get("enum")) {
		if v != nil { // null is in the Required column
			values = append(values, code(literal(v)))
		}
	}
	if len(values) > 0 {
		add("one of " + strings.Join(values, ", "))
	}
	add(span(s, "minLength", "maxLength", "character"))
	add(span(s, "minItems", "maxItems", "item"))
	if s.get("uniqueItems") == true {
		add("unique items")
	}
	if n, ok := s.get("not").(*object); ok {
		if n.has("pattern") {
			add("excluded pattern, see the schema file")
		} else {
			add("exclusions in the schema file")
		}
	}
	add(span(s, "minimum", "maximum", ""))
	if f := s.str("format"); f != "" {
		add("format " + code(f))
	}
	if p := s.str("pattern"); len([]rune(p)) > maxPattern {
		add("a long pattern, see the schema file")
	} else if p != "" {
		add("pattern " + code(p))
	}
	return out
}

// span words a lower and an upper limit: "1 to 64 characters".
func span(s *object, minKey, maxKey, unit string) string {
	lo, hasLo := s.get(minKey).(json.Number)
	hi, hasHi := s.get(maxKey).(json.Number)
	last, text := hi, ""
	switch {
	case hasLo && hasHi && lo == hi:
		text = "exactly " + hi.String()
	case hasLo && hasHi:
		text = lo.String() + " to " + hi.String()
	case hasHi:
		text = "at most " + hi.String()
	case hasLo:
		last, text = lo, "at least "+lo.String()
	default:
		return ""
	}
	if unit == "" {
		return text
	}
	if last != "1" {
		unit += "s"
	}
	return text + " " + unit
}

func list(v any) []any { l, _ := v.([]any); return l }

// literal writes a constant as in JSON.
func literal(v any) string {
	if v == nil {
		return "null"
	}
	if s, ok := v.(string); ok {
		if s == "" {
			return `""`
		}
		return s
	}
	return fmt.Sprint(v)
}

// code returns s as inline code. Characters a reader cannot see or tell apart
// are written as \u{...}.
func code(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < ' ' || r > '~' {
			b.WriteString(`\u{` + strings.ToUpper(strconv.FormatInt(int64(r), 16)) + `}`)
			continue
		}
		b.WriteRune(r)
	}
	s = b.String()
	ticks := "`"
	for strings.Contains(s, ticks) {
		ticks += "`"
	}
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") {
		s = " " + s + " "
	}
	return ticks + s + ticks
}

var (
	flagWord  = regexp.MustCompile(`(^|[\s(])(--[a-z][a-z-]*)`)
	mdSpecial = regexp.MustCompile("[\\\\`*_\\[\\]<>&~]")
)

// prose returns plain schema text as Markdown: special characters are escaped,
// so "<group>/<theme>" is not taken for HTML, and flags become inline code, so
// "--label" keeps both its hyphens.
func prose(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	var b strings.Builder
	pos := 0
	escape := func(t string) string { return mdSpecial.ReplaceAllString(t, `\$0`) }
	for _, m := range flagWord.FindAllStringSubmatchIndex(s, -1) {
		b.WriteString(escape(s[pos:m[4]]))
		b.WriteString(code(s[m[4]:m[5]]))
		pos = m[5]
	}
	b.WriteString(escape(s[pos:]))
	return b.String()
}

// cell escapes the column separator. In a table this is needed even inside
// inline code, where the backslash is not shown.
func cell(s string) string { return strings.ReplaceAll(s, "|", `\|`) }
