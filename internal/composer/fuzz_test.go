package composer

import (
	"testing"

	"github.com/fleetrune/fleetrune/internal/fsread"
	"github.com/fleetrune/fleetrune/internal/model"
)

func FuzzComposerLock(f *testing.F) {
	for _, s := range []string{
		realLock, `{}`, `[]`, `null`, `{"packages": null}`, `{"packages": [{"name": "a/b", "version": "dev-x/y"}]}`,
		`{"packages-dev": [{"name": "a/b", "version": "\u001b[31m1"}]}`, "{\"packages\": [{\"name\": \"a/\xff\"}]}",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		got, check := Scan(&fsread.MemFS{Files: map[string]string{"composer.lock": string(data)}})
		if check.ID != model.CheckComposer {
			t.Fatalf("check id %q", check.ID)
		}
		if check.Status == model.CheckFailed && got != nil {
			t.Fatalf("failed check with packages")
		}
		if check.Status != model.CheckFailed && got == nil {
			t.Fatalf("non-failed check with nil packages")
		}
		assertValid(t, got)
	})
}
