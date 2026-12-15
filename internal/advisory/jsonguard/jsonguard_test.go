package jsonguard

import (
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func readAll(s string, lim Limits) error {
	_, err := io.ReadAll(iotest.OneByteReader(New(strings.NewReader(s), lim)))
	if err == nil {
		_, err = io.ReadAll(New(strings.NewReader(s), lim))
	}
	return err
}

func TestLimits(t *testing.T) {
	cases := []struct {
		name string
		in   string
		lim  Limits
		want error
	}{
		{"ok", `{"a":[1,"x\"y"]}`, Limits{MaxBytes: 100, MaxDepth: 2, MaxString: 8, MaxScalar: 1}, nil},
		{"exact size", `[1]`, Limits{MaxBytes: 3}, nil},
		{"size", `[1]`, Limits{MaxBytes: 2}, ErrTooLarge},
		{"depth", `[[[]]]`, Limits{MaxDepth: 2}, ErrTooDeep},
		{"depth ok", `[[]][[]]`, Limits{MaxDepth: 2}, nil},
		{"brackets in string do not count", `["[[[[["]`, Limits{MaxDepth: 1}, nil},
		{"escaped quote keeps string open", `["ab\"cdef"]`, Limits{MaxString: 6}, ErrTooLong},
		{"string", `["abcdefgh"]`, Limits{MaxString: 9}, ErrTooLong},
		{"string exact", `["abcdefg"]`, Limits{MaxString: 9}, nil},
		{"scalar", `[123456]`, Limits{MaxScalar: 5}, ErrTooLong},
		{"scalar reset by comma", `[12345,12345]`, Limits{MaxScalar: 5}, nil},
		{"value", `{"a":{"b":"cccccccccc"}}`, Limits{ValueDepth: 2, MaxValueBytes: 10}, ErrValue},
		{"value resets", `{"a":{"b":1},"c":{"d":2},"e":{"f":3}}`, Limits{ValueDepth: 2, MaxValueBytes: 7}, nil},
		{"unbalanced close", `]]]]`, Limits{MaxDepth: 1}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := readAll(tc.in, tc.lim); !errors.Is(err, tc.want) && !(tc.want == nil && err == nil) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestStickyError(t *testing.T) {
	g := New(strings.NewReader(`["abcdef"]`), Limits{MaxString: 3})
	buf := make([]byte, 64)
	n, err := g.Read(buf)
	if err != nil || n != 4 { // `["ab` passes; "c" is the 4th string byte
		t.Fatalf("first read n=%d err=%v; want the bytes before the violation", n, err)
	}
	for i := 0; i < 2; i++ {
		if _, err := g.Read(buf); !errors.Is(err, ErrTooLong) {
			t.Fatalf("read %d: err = %v", i, err)
		}
	}
}

func TestNeverReadsFarPastLimit(t *testing.T) {
	src := &countReader{r: strings.NewReader(strings.Repeat(" ", 1<<20))}
	_, err := io.ReadAll(New(src, Limits{MaxBytes: 100}))
	if !errors.Is(err, ErrTooLarge) || src.n > 101 {
		t.Fatalf("err=%v read=%d", err, src.n)
	}
}

type countReader struct {
	r io.Reader
	n int
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// TestMaxSpace: a run of insignificant whitespace longer than MaxSpace is
// refused; whitespace inside strings does not count, and runs are
// measured separately.
func TestMaxSpace(t *testing.T) {
	lim := Limits{MaxSpace: 8, MaxString: 1 << 10}
	for _, tc := range []struct {
		in   string
		want error
	}{
		{`[` + strings.Repeat(" ", 8) + `1]`, nil},
		{`[` + strings.Repeat(" ", 9) + `1]`, ErrTooLong},
		{`[` + strings.Repeat("\n", 5) + strings.Repeat("\t", 4) + `1]`, ErrTooLong},
		{`["` + strings.Repeat(" ", 100) + `"]`, nil},
		{`[1,` + strings.Repeat(" ", 8) + `2,` + strings.Repeat(" ", 8) + `3]`, nil},
	} {
		if err := readAll(tc.in, lim); !errors.Is(err, tc.want) && !(tc.want == nil && err == nil) {
			t.Errorf("%q: err = %v, want %v", tc.in, err, tc.want)
		}
	}
}
