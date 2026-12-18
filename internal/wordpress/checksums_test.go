package wordpress

import (
	"fmt"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/checksums"
	"github.com/fleetrune/fleetrune/internal/fsread"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

type checksumFS struct {
	fsread.FS
	calls []string
	err   error
}

func (f *checksumFS) ReadAll(path string, max int64) ([]byte, error) {
	f.calls = append(f.calls, path)
	if f.err != nil {
		return nil, f.err
	}
	return f.FS.ReadAll(path, max)
}

func TestChecksumBudget(t *testing.T) {
	var entries strings.Builder
	fs := &checksumFS{FS: &fsread.MemFS{Files: map[string]string{"wp-admin/b.php": "ok", "wp-admin/c.php": "ok", "wp-admin/d.php": "ok"}}}
	for i := 0; i < policy.MaxChecksumPaths+1; i++ {
		fmt.Fprintf(&entries, `"wp-includes/%03d.php":"d41d8cd98f00b204e9800998ecf8427e",`, i)
	}
	for _, letter := range "dcb" {
		fmt.Fprintf(&entries, `"wp-admin/%c.php":"d41d8cd98f00b204e9800998ecf8427e",`, letter)
	}
	data := `{"checksums":{` + strings.TrimSuffix(entries.String(), ",") + `}}`
	file, err := checksums.Parse([]byte(data), "6.9.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []*string{nil, model.Str("6.9-RC1"), model.Str("6.10")} {
		x, c := VerifyChecksums(fs, Result{CoreDir: ".", WordPress: model.WordPress{Version: v}}, &checksums.Source{Files: []*checksums.File{file}})
		if len(fs.calls) != 0 || x != nil || c.Status != model.CheckPartial {
			t.Fatal("read for another or unknown release")
		}
	}
	x, c := verifyChecksums(fs, ".", file, 4)
	if len(fs.calls) != 2 || x.Compared != 2 || x.Different != 2 || c.Status != model.CheckPartial {
		t.Fatalf("%v %+v %+v", fs.calls, x, c)
	}
	if x.TooLarge != 0 || x.NotRead != policy.MaxChecksumPaths+2 || len(x.NotReadPaths) != x.NotRead || x.NotReadPaths[0] != "wp-admin/d.php" || x.AllExamined {
		t.Errorf("budget: %+v", x)
	}
	x, c = verifyChecksums(fs, ".", file, 100)
	if x.Missing != policy.MaxChecksumPaths+1 || len(x.MissingPaths) != policy.MaxChecksumPaths+1 ||
		x.MissingPaths[0] != "wp-includes/000.php" || x.DifferentPaths[0] != "wp-admin/b.php" || c.Status != model.CheckOK {
		t.Fatalf("%+v %+v", x, c)
	}
}

func TestChecksumRefusedFiles(t *testing.T) {
	files := &checksums.File{Version: "6.9", Entries: []checksums.Entry{
		{Path: "wp-admin/a.php"}, {Path: "wp-admin/b.php"}, {Path: "wp-admin/c.php"},
	}}
	fs := &fsread.MemFS{
		Special: map[string]bool{"wp-admin/a.php": true},
		Denied:  map[string]bool{"wp-admin/b.php": true},
		Files:   map[string]string{"wp-admin/c.php": "changed"},
	}
	x, c := verifyChecksums(fs, ".", files, 100)
	if c.Status != model.CheckPartial || *c.Reason != model.ReasonMultipleReasons ||
		x.Compared != 1 || x.Different != 1 || x.Missing != 0 || len(c.Skipped) != 2 ||
		c.Skipped[0].Reason != model.ReasonSpecialFile || c.Skipped[1].Reason != model.ReasonUnreadable {
		t.Fatalf("%+v %+v", x, c)
	}
	for _, err := range []error{fsread.ErrDeadline, fsread.ErrIO, fsread.ErrTooLarge} {
		stopped := &checksumFS{err: err}
		x, c = verifyChecksums(stopped, ".", files, 100)
		want := 3
		if err == fsread.ErrDeadline {
			want = 1
		}
		if len(stopped.calls) != want || x.Compared != 0 || c.Status != model.CheckPartial {
			t.Errorf("%v: %v %+v %+v", err, stopped.calls, x, c)
		}
	}
}

func TestOversizedCostsNothing(t *testing.T) {
	fs := &fsread.MemFS{Files: map[string]string{"wp-admin/a.php": "too long", "wp-admin/b.php": "ok"}}
	files := &checksums.File{Version: "6.9", Entries: []checksums.Entry{{Path: "wp-admin/a.php"}, {Path: "wp-admin/b.php"}}}
	x, c := verifyChecksums(fs, ".", files, 2)
	if x.Compared != 1 || x.Different != 1 || x.TooLarge != 1 || len(x.TooLargePaths) != 1 || x.TooLargePaths[0] != "wp-admin/a.php" || c.Status != model.CheckPartial {
		t.Fatalf("%+v %+v", x, c)
	}
}
