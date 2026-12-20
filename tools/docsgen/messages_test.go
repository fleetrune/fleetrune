package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Every message quoted in the tables of these pages must be in the programs.
// The first column of a table with the heading Message or Warning holds
// messages in backticks. A value that a program fills in can be anything; the
// words around it must be those of string literals in the source, so a message
// that was reworded or removed fails here.
func TestQuotedMessagesExist(t *testing.T) {
	root := filepath.Join("..", "..")
	pieces := messagePieces(t, root)
	total := 0
	for _, page := range []string{"docs/troubleshooting.md", "docs/guides/upload-to-cloud.md"} {
		data, err := os.ReadFile(filepath.Join(root, page))
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range quotedMessages(string(data)) {
			total++
			if share := covered(q.text, pieces); share < 0.7 {
				t.Errorf("%s:%d: no program prints %q (%.0f%% of it is in the source)", page, q.line, q.text, share*100)
			}
		}
	}
	if total < 100 {
		t.Errorf("only %d messages found; did the tables change?", total)
	}
	// The check itself: a message that no longer exists is found.
	if share := covered("feed content is not valid Wordfence feed JSON", pieces); share >= 0.7 {
		t.Errorf("an old message passes with %.0f%%", share*100)
	}
}

type quoted struct {
	line int
	text string
}

func quotedMessages(page string) []quoted {
	var out []quoted
	span := regexp.MustCompile("`([^`]+)`")
	in := false
	for i, l := range strings.Split(page, "\n") {
		if !strings.HasPrefix(l, "|") {
			in = false
			continue
		}
		cell := strings.Split(strings.ReplaceAll(l[1:], `\|`, "\x00"), "|")[0]
		switch strings.TrimSpace(cell) {
		case "Message says", "Message", "Warning", "Skip reason", "Other skip reasons", "You see":
			in = true
			continue
		}
		if !in {
			continue
		}
		for _, m := range span.FindAllStringSubmatch(cell, -1) {
			out = append(out, quoted{i + 1, strings.ReplaceAll(m[1], "\x00", "|")})
		}
	}
	return out
}

// messagePieces returns the fixed text of every string in the programs, cut
// where a value is filled in.
func messagePieces(t *testing.T, root string) []string {
	t.Helper()
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		for _, p := range substitution.Split(s, -1) {
			if p = strings.TrimSpace(p); len(p) >= 4 && !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	walkPrograms(t, root, func(_ string, _ *token.FileSet, file *ast.File) {
		ast.Inspect(file, func(n ast.Node) bool {
			if e, ok := n.(ast.Expr); ok {
				if s, ok := textOf(e); ok {
					add(s)
					return false
				}
			}
			return true
		})
	})
	return out
}

func walkPrograms(t *testing.T, root string, visit func(string, *token.FileSet, *ast.File)) {
	t.Helper()
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			set := token.NewFileSet()
			file, err := parser.ParseFile(set, path, nil, 0)
			if err != nil {
				return err
			}
			visit(filepath.ToSlash(path), set, file)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// textOf returns the text of a string literal, or of several joined with +.
func textOf(e ast.Expr) (string, bool) {
	switch e := e.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(e.Value)
		return s, err == nil
	case *ast.BinaryExpr:
		x, okx := textOf(e.X)
		y, oky := textOf(e.Y)
		return x + y, e.Op == token.ADD && okx && oky
	}
	return "", false
}

// filledIn matches what a program or the page puts into a message: flags, quoted
// values, numbers, and the placeholders of the documentation.
var filledIn = regexp.MustCompile(`--[a-z-]+(=\S+)?|"[^"]*"|[0-9][0-9,]*|\b(SITE|FILE|N)\b|\(?\.\.\.\)?|<[a-z]+>`)

// covered returns the share of the letters of text, apart from filled-in
// values, that belong to a piece found in it.
func covered(text string, pieces []string) float64 {
	mark := make([]bool, len(text))
	for _, p := range pieces {
		if i := strings.Index(text, p); i >= 0 && (len(p) >= 8 || len(p) >= len(text)/2) {
			for j := range p {
				mark[i+j] = true
			}
		}
	}
	// The words between two filled-in values can also be a part of a longer
	// text: the page may shorten a message.
	given := make([]bool, len(text))
	from := 0
	for _, m := range append(filledIn.FindAllStringIndex(text, -1), []int{len(text), len(text)}) {
		words := strings.Trim(text[from:m[0]], " ,:;.()/")
		for _, p := range pieces {
			if words != "" && strings.Contains(p, words) {
				for j := from; j < m[0]; j++ {
					mark[j] = true
				}
				break
			}
		}
		for j := m[0]; j < m[1]; j++ {
			given[j] = true
		}
		from = m[1]
	}
	letters, hit := 0, 0
	for i := range text {
		if text[i] == ' ' || given[i] {
			continue
		}
		letters++
		if mark[i] {
			hit++
		}
	}
	if letters == 0 {
		return 1
	}
	return float64(hit) / float64(letters)
}
