//go:build unix

package upload

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// testToken has the right shape and is not a credential of anything.
var testToken = "frc_" + "MADEUP00" + "_" + strings.Repeat("NotARealTokenAtAll00", 2)

func TestParseToken(t *testing.T) {
	if _, err := ParseToken(testToken); err != nil {
		t.Fatal(err)
	}
	for _, in := range []string{"", " " + testToken, testToken + "\n", testToken + "x", testToken[:40], "Bearer " + testToken, "frc_x_y", "other-service-key"} {
		_, err := ParseToken(in)
		if err == nil {
			t.Errorf("%q accepted", in)
		} else if len(in) > 8 && strings.Contains(err.Error(), in[4:8]) {
			t.Errorf("message repeats the token: %v", err)
		}
	}
}

func TestTokenNeverPrints(t *testing.T) {
	tok, _ := ParseToken(testToken)
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		for _, v := range []any{tok, &tok, struct{ T Token }{tok}, []Token{tok}} {
			if s := fmt.Sprintf(verb, v); strings.Contains(s, "MADEUP") || strings.Contains(s, "4d4144") {
				t.Errorf("%s prints the token: %s", verb, s)
			}
		}
	}
}

func TestReadTokenFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, p := range []string{write("ok", testToken+"\n", 0o600), write("ro", testToken, 0o400), write("crlf", testToken+"\r\n", 0o600)} {
		if _, err := ReadTokenFile(p); err != nil {
			t.Errorf("%s: %v", filepath.Base(p), err)
		}
	}
	link := filepath.Join(dir, "link")
	os.Symlink(filepath.Join(dir, "ok"), link)
	fifo := filepath.Join(dir, "fifo")
	syscall.Mkfifo(fifo, 0o600)
	for name, c := range map[string]struct {
		path string
		want error
	}{
		"group can read":  {write("g", testToken, 0o640), ErrTokenFileMode},
		"others can read": {write("o", testToken, 0o604), ErrTokenFileMode},
		"group can write": {write("gw", testToken, 0o620), ErrTokenFileMode},
		"symlink":         {link, ErrTokenFile},
		"fifo":            {fifo, ErrTokenFile},
		"directory":       {dir, ErrTokenFile},
		"missing":         {filepath.Join(dir, "none"), ErrTokenFile},
		"two lines":       {write("two", testToken+"\n"+testToken+"\n", 0o600), ErrTokenShape},
		"empty":           {write("empty", "", 0o600), ErrTokenShape},
		"huge":            {write("huge", strings.Repeat("x", 1<<20), 0o600), ErrTokenFile},
	} {
		_, err := ReadTokenFile(c.path)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
		if err != nil && (strings.Contains(err.Error(), "MADEUP") || strings.Contains(err.Error(), dir)) {
			t.Errorf("%s: message has the token or the path: %v", name, err)
		}
	}
}
