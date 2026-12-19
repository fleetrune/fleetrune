//go:build unix

package security_test

import (
	"bufio"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestScannerLinkGraph checks what the scanner binary can reach, using the
// linker's own dependency dump (-ldflags=-dumpdep) for linux and darwin.
// Unlike the package-level import guard in cmd/fleetrune/imports_test.go,
// this sees raw syscalls through golang.org/x/sys/unix, cgo, and files
// selected by build tags, because it inspects the linked program.
//
// Forbidden reachable symbols: anything in net, os/exec, plugin, and the
// raw socket/connect/exec/fork entry points of syscall and x/sys/unix.
// Filesystem-changing symbols (os.Mkdir, os.Rename, syscall.Renameat, ...)
// are allowed only where every path to them from the program passes
// through internal/outdir, the one package that writes (fleetrune
// scan-all's --out directory). The check walks the call graph backwards,
// so a wrapper the compiler inlined (os.Rename -> os.rename ->
// syscall.Renameat) does not hide a caller.
func TestScannerLinkGraph(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the scanner twice")
	}
	network := regexp.MustCompile(`^(net\.|net/|os/exec\.|plugin\.|crypto/tls\.|` +
		`syscall\.(Socket|Connect|Sendto|Sendmsg|Exec|ForkExec|StartProcess|forkExec|Bind|Listen)\b|` +
		`golang\.org/x/sys/unix\.(Socket|Connect|Sendto|Sendmsg|Exec|Bind|Listen|Fork|Vfork)[a-z]*\b|` +
		`os\.StartProcess\b)`)
	fsWrite := regexp.MustCompile(`^(` +
		`golang\.org/x/sys/unix\.(Mknod|Unlink|Rename|Mkdir|Rmdir|Chmod|Fchmod|Chown|Fchown|Lchown|Truncate|Ftruncate|Symlink|Link|Setxattr|Removexattr|Utimes|Futimes)[a-zA-Z0-9]*\b|` +
		`syscall\.(Mknod|Unlink|Rename|Mkdir|Rmdir|Chmod|Fchmod|Chown|Fchown|Lchown|Truncate|Ftruncate|Symlink|Link|Utimes|Futimes)[a-zA-Z0-9]*\b|` +
		`os\.(Create|WriteFile|Remove|RemoveAll|Rename|Mkdir|MkdirAll|Chmod|Chown|Lchown|Chtimes|Truncate|Symlink|Link|CreateTemp|MkdirTemp|rename|removeAll|mkdirAll)\b|` +
		`os\.\(\*File\)\.(Chmod|Chown|Truncate)\b|` +
		`os\.\(\*Root\)\.(Create|OpenFile|WriteFile|Remove|RemoveAll|Rename|Mkdir|MkdirAll|Chmod|Chown|Lchown|Chtimes|Symlink|Link)\b|` +
		// The os.Root write methods are often inlined into their caller,
		// leaving only these helpers in the call graph.
		`os\.root(Remove|RemoveAll|Rename|Mkdir|MkdirAll|Chmod|Chown|Lchown|Chtimes|Symlink|Link)\b|` +
		`internal/syscall/unix\.(Unlinkat|Renameat|Mkdirat|Fchmodat|Fchownat|Symlinkat|Linkat)\b)`)
	// Compiler metadata attached to a function symbol, not code.
	dataSym := regexp.MustCompile(`\.(arginfo\d+|argliveinfo|args_stackmap|stkobj|opendefer|wrapinfo)$`)
	// Reachable only through dead paths of stdlib functions the scanner
	// calls; each was traced and is unreachable at run time. The backward
	// walk stops at these.
	allowed := map[string]string{
		"os.Chmod":         "os.OpenFile -> openFileNolog -> setStickyBit, only with O_CREATE|ModeSticky (darwin/BSD)",
		"os.(*File).Chmod": "os.OpenFile -> openFileNolog -> setStickyBit, only with O_CREATE|ModeSticky (darwin/BSD)",
	}
	const outdirPkg = "github.com/fleetrune/fleetrune/internal/outdir."
	isOutdir := func(sym string) bool {
		return strings.HasPrefix(sym, outdirPkg) || strings.HasPrefix(sym, "github.com/fleetrune/fleetrune/internal/outdir.(")
	}
	type target struct{ goos, pkg string }
	for _, tg := range []target{{"linux", "./cmd/fleetrune"}, {"darwin", "./cmd/fleetrune"}, {"linux", "./cmd/fleetrune-advisories"}, {"linux", "./cmd/fleetrune-upload"}} {
		goos := tg.goos
		control := tg.pkg != "./cmd/fleetrune"
		t.Run(goos+"/"+filepath.Base(tg.pkg), func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "fr")
			cmd := exec.Command("go", "build", "-buildvcs=false", "-o", out, "-ldflags=-dumpdep", tg.pkg)
			cmd.Dir = repoRoot
			cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=arm64", "CGO_ENABLED=0")
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err := cmd.Run(); err != nil {
				t.Fatalf("build: %v\n%s", err, trim(stderr.Bytes(), 2000))
			}
			callers := map[string][]string{}
			sc := bufio.NewScanner(&stderr)
			sc.Buffer(nil, 1<<20)
			n := 0
			for sc.Scan() {
				// Lines look like "from -> to".
				from, to, ok := strings.Cut(sc.Text(), " -> ")
				if !ok {
					continue
				}
				n++
				from = strings.TrimSuffix(from, " <ABIInternal>")
				to = strings.TrimSuffix(to, " <ABIInternal>")
				callers[to] = append(callers[to], from)
			}
			if n < 1000 {
				t.Fatalf("dumpdep produced only %d edges; is -dumpdep still supported?", n)
			}
			// outsideOutdir returns a caller chain from the program's own
			// code (main or a fleetrune package other than internal/outdir)
			// to sym that does not pass through internal/outdir or an
			// allowed dead path, or nil if there is none.
			outsideOutdir := func(sym string) []string {
				prev := map[string]string{sym: ""}
				queue := []string{sym}
				for len(queue) > 0 {
					cur := queue[0]
					queue = queue[1:]
					if cur != sym && (strings.HasPrefix(cur, "main.") || strings.HasPrefix(cur, "github.com/fleetrune/fleetrune/")) {
						var chain []string
						for c := cur; c != ""; c = prev[c] {
							chain = append(chain, c)
						}
						return chain
					}
					for _, c := range callers[cur] {
						if _, seen := prev[c]; seen || isOutdir(c) || allowed[c] != "" {
							continue
						}
						prev[c] = cur
						queue = append(queue, c)
					}
				}
				return nil
			}
			var forbiddenSyms, writeSyms []string
			for to := range callers {
				switch {
				case dataSym.MatchString(to):
				case network.MatchString(to):
					forbiddenSyms = append(forbiddenSyms, to)
				case fsWrite.MatchString(to):
					writeSyms = append(writeSyms, to)
				}
			}
			if control {
				// Positive control: the programs with network code must trip the same filter.
				if len(forbiddenSyms) < 10 {
					t.Fatalf("filter found only %d forbidden symbols in %s; the check is broken", len(forbiddenSyms), tg.pkg)
				}
				t.Logf("control: %d forbidden symbols reachable in %s, as expected", len(forbiddenSyms), tg.pkg)
				return
			}
			for _, sym := range forbiddenSyms {
				from := callers[sym]
				t.Errorf("%s reachable from %v", sym, from[:min(3, len(from))])
			}
			viaOutdir := 0
			for _, sym := range writeSyms {
				if why, ok := allowed[sym]; ok {
					t.Logf("allowed: %s (%s)", sym, why)
					continue
				}
				if chain := outsideOutdir(sym); chain != nil {
					t.Errorf("%s reachable outside internal/outdir: %s", sym, strings.Join(chain, " -> "))
					continue
				}
				viaOutdir++
				t.Logf("allowed: %s, reached only through internal/outdir (or an allowed dead path)", sym)
			}
			// Positive control: scan-all's writer is linked, so the outdir
			// rule above is really exercised (mkdir, create, rename, remove).
			if viaOutdir < 4 {
				t.Errorf("only %d filesystem-write symbols reached through internal/outdir; the check is not looking at the scan-all writer", viaOutdir)
			}
		})
	}
}

// TestNoCgoOrUnsafeInScannerSources checks for cgo, unsafe, reflect, plugin
// and go:linkname. The two narrow exceptions are checked below. Test
// files are excluded from the build, so build tags or _test.go imports
// cannot sneak code into the binary that this misses.
func TestNoCgoOrUnsafeInScannerSources(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows", "freebsd"} {
		cmd := exec.Command("go", "list", "-deps", "-f", `{{if not .Standard}}{{.ImportPath}} {{join .CgoFiles ","}} | {{join .Imports ","}}{{end}}`, "./cmd/fleetrune")
		cmd.Dir = repoRoot
		cmd.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=1")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: %v", goos, err)
		}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			pkg, rest, _ := strings.Cut(line, " ")
			cgo, imports, _ := strings.Cut(rest, " | ")
			if strings.TrimSpace(cgo) != "" {
				t.Errorf("%s: %s has cgo files %s", goos, pkg, cgo)
			}
			if !strings.HasPrefix(pkg, "github.com/fleetrune/") {
				continue
			}
			for _, imp := range strings.Split(imports, ",") {
				switch imp {
				case "reflect":
					// internal/report uses reflect.Type to walk the inventory
					// schema in its strict decoder (decode.go); read-only type
					// introspection, no Value.Set or method calls by name.
					if pkg != "github.com/fleetrune/fleetrune/internal/report" {
						t.Errorf("%s: %s imports reflect", goos, pkg)
					}
				case "unsafe":
					if goos == "windows" && pkg == "github.com/fleetrune/fleetrune/internal/fsread" {
						checkWindowsBindings(t)
					} else {
						t.Errorf("%s: %s imports unsafe", goos, pkg)
					}
				case "plugin", "C", "net", "net/http", "os/exec", "syscall/js":
					t.Errorf("%s: %s imports %s", goos, pkg, imp)
				}
			}
		}
	}
	// go:linkname in the module's non-test sources.
	filepath.WalkDir(repoRoot, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "testdata" || d.Name() == "tests") {
			return filepath.SkipDir
		}
		if strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go") {
			b, _ := os.ReadFile(p)
			if bytes.Contains(b, []byte("go:linkname")) || bytes.Contains(b, []byte("import \"C\"")) {
				t.Errorf("%s uses go:linkname or cgo", p)
			}
		}
		return nil
	})
}
