package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsBindings(t *testing.T) {
	dir := t.TempDir()
	t.Chdir("../..")
	if err := prepare(dir); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "sys", "windows", "types_windows.go"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte(`"net"`)) || bytes.Contains(b, []byte("SocketAddress) IP(")) || !bytes.Contains(b, []byte("type OBJECT_ATTRIBUTES struct")) {
		t.Fatal("expected the file bindings without SocketAddress.IP")
	}
	if _, err := fileTypes(append(b, ' ')); err == nil {
		t.Fatal("accepted changed source")
	}
}
