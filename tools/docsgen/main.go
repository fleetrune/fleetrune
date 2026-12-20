// Command docsgen fills the generated blocks in docs/ with the real help
// output of the programs and with field tables made from schemas/*.json.
//
// A block is a pair of comment lines in a Markdown file:
//
//	<!-- BEGIN GENERATED: help scan -->
//	<!-- END GENERATED -->
//
// Everything between the two lines is replaced. Block names:
//
//	help [COMMAND|TOPIC]                                 fleetrune help ...
//	advisories-help                                      fleetrune-advisories --help
//	upload-help                                          fleetrune-upload --help
//	scan --explain | --list-checks | --list-data-fields  fleetrune scan ...
//	skill-checksums                                      SHA-256 of the skill and its references
//	fleet-fields                                         tables from the fleet views
//	schema-fields inventory|advisories|exploited|accepted  tables from schemas/*-v1.json
//
// docsgen also fails when a command or topic named by `fleetrune help`, the
// help of the other two programs, or one of the schemas has no block in docs/.
//
// It also writes the number of the current release, which site/hugo.toml names,
// into the commands and samples of README.md, docs/ and examples/ (versions.go).
//
// It is a development tool: neither released binary imports it.
//
// Usage: go run ./tools/docsgen [-check] [-root DIR] [-docs DIR]
//
// Exit status: 0 up to date (or written), 1 stale blocks or version numbers
// with -check, or missing blocks, 2 a bad marker, an unknown name or another error. Nothing
// is written when any file has an error.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	modulePath = "github.com/fleetrune/fleetrune"
	// docsVersion is built into the binaries docsgen runs, so their output is
	// the same at every commit. It must never show up in a block.
	docsVersion = "0.0.0-docsgen"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("docsgen", flag.ContinueOnError)
	fl.SetOutput(stderr)
	check := fl.Bool("check", false, "write nothing; exit 1 and show a short diff when a block is stale")
	root := fl.String("root", ".", "repository root")
	docs := fl.String("docs", "", "directory with the Markdown files (default ROOT/docs)")
	if err := fl.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fl.NArg() > 0 {
		fmt.Fprintf(stderr, "docsgen: unexpected argument %q\n", fl.Arg(0))
		return 2
	}
	if *docs == "" {
		*docs = filepath.Join(*root, "docs")
	}

	tmp, err := os.MkdirTemp("", "docsgen-")
	if err != nil {
		fmt.Fprintln(stderr, "docsgen:", err)
		return 2
	}
	defer os.RemoveAll(tmp)
	if err := buildBinaries(*root, tmp); err != nil {
		fmt.Fprintln(stderr, "docsgen:", err)
		return 2
	}
	g := &generator{
		skill: os.DirFS(filepath.Join(*root, "skills", "fleetrune")),
		run:   func(bin string, args ...string) (string, error) { return runBinary(tmp, bin, args...) },
		schema: func(name string) ([]byte, error) {
			return os.ReadFile(filepath.Join(*root, "schemas", schemaFile(name)))
		},
	}
	status := process(g, *docs, *check, stdout, stderr)
	return max(status, versions(*root, *check, stdout, stderr))
}

// The released brief-v1.json still describes 1.0 alone.
func schemaFile(name string) string {
	if name == "brief" {
		return "brief-v1.1.json"
	}
	return name + "-v1.json"
}

// buildBinaries builds the programs into dir with the fixed version.
func buildBinaries(root, dir string) error {
	goTool := os.Getenv("GO")
	if goTool == "" {
		goTool = "go"
	}
	for _, pkg := range []string{"./cmd/fleetrune", "./cmd/fleetrune-advisories", "./cmd/fleetrune-upload", "./tools/docsgen/fleetfields"} {
		name := filepath.Base(pkg)
		cmd := exec.Command(goTool, "build", "-trimpath", "-buildvcs=false",
			"-ldflags", "-X "+modulePath+"/internal/buildinfo.Version="+docsVersion,
			"-o", filepath.Join(dir, name), pkg)
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("build %s: %w\n%s", name, err, out)
		}
	}
	return nil
}

// runBinary runs one of the built programs in an environment that holds only
// the two variables that fix the layout of its output.
func runBinary(dir, bin string, args ...string) (string, error) {
	cmd := exec.Command(filepath.Join(dir, bin), args...)
	cmd.Dir = dir
	cmd.Env = []string{"COLUMNS=100", "NO_COLOR=1"}
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		first, _, _ := strings.Cut(errOut.String(), "\n")
		return "", fmt.Errorf("%s %s: %w: %s", bin, strings.Join(args, " "), err, first)
	}
	return out.String(), nil
}

type change struct {
	path     string
	mode     fs.FileMode
	old, new []byte
}

// process updates or checks every Markdown file below docs and then the
// coverage. It returns the exit status.
func process(g *generator, docs string, check bool, stdout, stderr io.Writer) int {
	var (
		files   int
		changes []change
		failed  bool
		stale   []string
		seen    = map[string]bool{}
	)
	err := filepath.WalkDir(docs, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() || filepath.Ext(path) != ".md" {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files++
		blocks, errs := findBlocks(string(data))
		var contents []string
		for _, b := range blocks {
			seen[b.name] = true
			content, err := g.generate(b.name)
			if err != nil {
				errs = append(errs, lineError{b.line, err.Error()})
			}
			contents = append(contents, content)
		}
		if len(errs) > 0 {
			failed = true
			for _, e := range errs {
				fmt.Fprintf(stderr, "docsgen: %s:%d: %s\n", path, e.line, e.msg)
			}
			return nil
		}
		for i, b := range blocks {
			if b.content != contents[i] {
				stale = append(stale, fmt.Sprintf("%s:%d: block %q is stale\n%s", path, b.line, b.name, shortDiff(b.content, contents[i])))
			}
		}
		if updated := []byte(replaceBlocks(string(data), blocks, contents)); !bytes.Equal(data, updated) {
			changes = append(changes, change{path, info.Mode().Perm(), data, updated})
		}
		return nil
	})
	if err != nil {
		fmt.Fprintln(stderr, "docsgen:", err)
		return 2
	}
	if failed {
		fmt.Fprintln(stderr, "docsgen: nothing written")
		return 2
	}

	status := 0
	if check {
		for _, s := range stale {
			fmt.Fprint(stderr, "docsgen: ", s)
		}
		if len(stale) > 0 {
			fmt.Fprintln(stderr, "docsgen: run `make docs-gen` and commit the result")
			status = 1
		}
	} else {
		for _, c := range changes {
			if err := writeAtomic(c); err != nil {
				fmt.Fprintln(stderr, "docsgen:", err)
				return 2
			}
			fmt.Fprintln(stdout, "docsgen: updated", c.path)
		}
	}

	required, err := g.required()
	if err != nil {
		fmt.Fprintln(stderr, "docsgen:", err)
		return 2
	}
	for _, name := range required {
		if !seen[name] {
			fmt.Fprintf(stderr, "docsgen: no block %q in %s\n", name, docs)
			status = 1
		}
	}
	if status == 0 {
		fmt.Fprintf(stdout, "docsgen: %d files, %d different blocks, all up to date; %d required blocks present\n", files, len(seen), len(required))
	}
	return status
}

// writeAtomic replaces c.path through a temporary file in the same directory,
// unless somebody changed the file since it was read.
func writeAtomic(c change) error {
	tmp, err := os.CreateTemp(filepath.Dir(c.path), ".docsgen-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // fails after the rename, which is fine
	_, err = tmp.Write(c.new)
	if err == nil {
		err = tmp.Chmod(c.mode)
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	now, err := os.ReadFile(c.path)
	if err != nil {
		return err
	}
	if !bytes.Equal(now, c.old) {
		return fmt.Errorf("%s changed while docsgen was running; run it again", c.path)
	}
	return os.Rename(tmp.Name(), c.path)
}
