package clock_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Check every platform, including files left out of this build.
func TestClockImports(t *testing.T) {
	root := filepath.Join("..", "..")
	files := token.NewFileSet()
	for _, dir := range []string{"cmd", "internal", "schemas", "tools"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			if filepath.Dir(path) == filepath.Join(root, "internal", "clock") {
				return nil
			}
			f, err := parser.ParseFile(files, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			checkTime(t, files, f)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func checkTime(t *testing.T, files *token.FileSet, f *ast.File) {
	for _, imp := range f.Imports {
		if pkg, _ := strconv.Unquote(imp.Path.Value); pkg != "time" {
			continue
		}
		name := "time"
		if imp.Name != nil {
			name = imp.Name.Name
		}
		if name == "." {
			t.Errorf("%s: do not dot-import time", files.Position(imp.Pos()))
		}
		for s := range ast.Preorder(f) {
			sel, ok := s.(*ast.SelectorExpr)
			if !ok {
				continue
			}
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == name {
				switch sel.Sel.Name {
				case "Now", "Since", "Until":
					t.Errorf("%s: use internal/clock for time.%s", files.Position(sel.Pos()), sel.Sel.Name)
				}
			}
		}
	}
}
