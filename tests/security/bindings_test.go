package security_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestWindowsBindings checks the unsafe exception in TestNoCgoOrUnsafeInScannerSources.
// A call by DLL export name does not appear by that name in the link graph.
func TestWindowsBindings(t *testing.T) {
	checkWindowsBindings(t)
}

func checkWindowsBindings(t *testing.T) {
	t.Helper()
	want := map[string]bool{
		"ntdll.dll": true, "kernel32.dll": true,
		"NtCreateFile": true, "QueryDosDeviceW": true,
		"GetVolumeInformationByHandleW": true, "GetFinalPathNameByHandleW": true,
	}
	files, err := filepath.Glob("../../internal/fsread/*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		binding := filepath.Base(path) == "nt_windows.go"
		for _, imp := range f.Imports {
			if name, _ := strconv.Unquote(imp.Path.Value); name == "unsafe" && (!binding || imp.Name != nil) {
				t.Errorf("%s: unexpected unsafe import", path)
			}
		}
		ast.PreorderStack(f, nil, func(n ast.Node, stack []ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "unsafe" {
				switch sel.Sel.Name {
				case "Sizeof", "Offsetof", "Alignof":
				case "Pointer":
					// Only uintptr(unsafe.Pointer(...)) in the argument list of Call.
					if len(stack) < 3 || callName(stack[len(stack)-2]) != "uintptr" || callName(stack[len(stack)-3]) != "Call" {
						t.Errorf("%s: unsafe.Pointer outside a system call", path)
					}
				default:
					t.Errorf("%s: unexpected unsafe.%s", path, sel.Sel.Name)
				}
			}
			switch sel.Sel.Name {
			case "GetLongPathName":
				t.Errorf("%s: expand short names on the checked handle", path)
			case "NewLazyDLL", "NewProc":
				call, ok := stack[len(stack)-1].(*ast.CallExpr)
				if !binding || !ok || call.Fun != sel || len(call.Args) != 1 {
					t.Errorf("%s: unexpected %s", path, sel.Sel.Name)
					return true
				}
				lit, ok := call.Args[0].(*ast.BasicLit)
				var name string
				if ok {
					name, _ = strconv.Unquote(lit.Value)
				}
				if !want[name] {
					t.Errorf("%s: unexpected argument to %s", path, sel.Sel.Name)
				} else {
					delete(want, name)
				}
			case "LoadDLL", "MustLoadDLL", "FindProc", "MustFindProc", "LoadLibrary", "GetProcAddress":
				t.Errorf("%s: unexpected %s", path, sel.Sel.Name)
			}
			return true
		})
	}
	for name := range want {
		t.Errorf("missing Windows binding for %s", name)
	}
}

func callName(n ast.Node) string {
	if call, ok := n.(*ast.CallExpr); ok {
		switch f := call.Fun.(type) {
		case *ast.Ident:
			return f.Name
		case *ast.SelectorExpr:
			return f.Sel.Name
		}
	}
	return ""
}
