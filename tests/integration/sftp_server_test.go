package integration

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// serveSFTP is a read-only SFTP server (version 3) on in and out, for the
// faults that the server of OpenSSH cannot be made to have. As on shared
// hosting, it locks its clients into a folder: root is their "/", an absolute
// link starts there again, and nothing leads out of it.
//
// fault is "KIND /PATH" or empty:
//
//	untyped  the server does not say what the entry of this path is
//	halfway  the listing of the folder, or the content of the file, ends with an
//	         error after the first part
//	dropped  the same, and the connection ends with it
//	hidden   the listing of its folder does not have this path
//	short    the content of the file ends early, without an error
//	sizeless the server does not say how long this file is
//	dotless  no listing has "." and ".."; the path does not matter
//	upward   no listing has "."
//	extra    the listing of its folder also has this path, which is not on the
//	         disk: a folder, or a file if it ends in .php
//
// Like the server of OpenSSH, it leaves out of a listing what it may not look at,
// without a word. In a folder that can be read and not entered that is everything.
func serveSFTP(root, fault string, in io.Reader, out io.Writer) {
	kind, at, _ := strings.Cut(fault, " ")
	s := &sftpServer{root: root, kind: kind, at: at, out: bufio.NewWriter(out), open: map[string]*sftpHandle{}}
	r := bufio.NewReader(in)
	for {
		var size uint32
		if binary.Read(r, binary.BigEndian, &size) != nil || size == 0 || size > 1<<20 {
			return
		}
		b := make([]byte, size)
		if _, err := io.ReadFull(r, b); err != nil {
			return
		}
		if !s.answer(b[0], sftpPacket(b[1:])) || s.out.Flush() != nil {
			return
		}
	}
}

const sftpOK, sftpEOF, sftpNoFile, sftpDenied, sftpFailure = 0, 1, 2, 3, 4

type sftpPacket []byte

func (p *sftpPacket) u32() uint32 {
	if len(*p) < 4 {
		return 0
	}
	v := binary.BigEndian.Uint32(*p)
	*p = (*p)[4:]
	return v
}

func (p *sftpPacket) str() string {
	n := int(p.u32())
	if n > len(*p) {
		n = len(*p)
	}
	v := string((*p)[:n])
	*p = (*p)[n:]
	return v
}

func (p *sftpPacket) add(vs ...any) {
	for _, v := range vs {
		switch v := v.(type) {
		case byte:
			*p = append(*p, v)
		case uint32:
			*p = binary.BigEndian.AppendUint32(*p, v)
		case uint64:
			*p = binary.BigEndian.AppendUint64(*p, v)
		case string:
			*p = append(binary.BigEndian.AppendUint32(*p, uint32(len(v))), v...)
		}
	}
}

type sftpHandle struct {
	file  *os.File
	path  string // in the jail
	names []string
	read  bool
}

type sftpServer struct {
	root, kind, at string
	out            *bufio.Writer
	open           map[string]*sftpHandle
	last           int
}

func (s *sftpServer) send(typ byte, vs ...any) bool {
	p := sftpPacket{typ}
	p.add(vs...)
	_ = binary.Write(s.out, binary.BigEndian, uint32(len(p)))
	_, err := s.out.Write(p)
	return err == nil
}

func (s *sftpServer) status(id uint32, err error) bool {
	code := uint32(sftpFailure)
	switch {
	case err == nil:
		code = sftpOK
	case err == io.EOF:
		code = sftpEOF
	case os.IsNotExist(err):
		code = sftpNoFile
	case os.IsPermission(err):
		code = sftpDenied
	}
	return s.send(101, id, code, fmt.Sprintf("status %d", code), "")
}

// real is the place of a path outside the jail. It follows links as the jail
// sees them; the last part only if follow is set.
func (s *sftpServer) real(p string, follow bool) (string, error) {
	todo, done := strings.Split(path.Clean("/"+p), "/"), "/"
	for links := 0; len(todo) > 0; {
		part := todo[0]
		todo = todo[1:]
		if part == "" || part == "." {
			continue
		}
		next := path.Join(done, part) // ".." ends at the root
		file := filepath.Join(s.root, next)
		info, err := os.Lstat(file)
		if err != nil {
			return file, err
		}
		if info.Mode()&os.ModeSymlink == 0 || len(todo) == 0 && !follow {
			done = next
			continue
		}
		if links++; links > 20 {
			return file, fmt.Errorf("too many links")
		}
		to, err := os.Readlink(file)
		if err != nil {
			return file, err
		}
		if path.IsAbs(to) {
			done = "/"
		}
		todo = append(strings.Split(to, "/"), todo...)
	}
	return filepath.Join(s.root, done), nil
}

// attrs describes a file. Without the fault the mode has the type in it.
func (s *sftpServer) attrs(info os.FileInfo, jailed string) []any {
	at := uint32(info.ModTime().Unix())
	if s.kind == "untyped" && jailed == s.at {
		return []any{uint32(1 | 8), uint64(info.Size()), at, at}
	}
	if s.kind == "sizeless" && jailed == s.at {
		return []any{uint32(4 | 8), uint32(info.Mode().Perm()) | 0o100000, at, at}
	}
	mode := uint32(info.Mode().Perm())
	switch info.Mode().Type() {
	case 0:
		mode |= 0o100000
	case os.ModeDir:
		mode |= 0o040000
	case os.ModeSymlink:
		mode |= 0o120000
	case os.ModeNamedPipe:
		mode |= 0o010000
	default:
		mode |= 0o060000
	}
	return []any{uint32(1 | 4 | 8), uint64(info.Size()), mode, at, at}
}

// stops handles the second read of a path whose listing or content breaks off.
func (s *sftpServer) stops(id uint32, h *sftpHandle) (answered, goOn bool) {
	if h.path != s.at || !h.read || s.kind != "halfway" && s.kind != "dropped" {
		return false, true
	}
	if s.kind == "dropped" {
		return true, false
	}
	return true, s.status(id, fmt.Errorf("failure"))
}

func (s *sftpServer) answer(typ byte, p sftpPacket) bool {
	id := p.u32()
	if typ == 1 { // INIT; id is the version
		return s.send(2, uint32(3))
	}
	name := p.str()
	switch typ {
	case 3, 11: // OPEN, OPENDIR
		file, err := s.real(name, true)
		if err != nil {
			return s.status(id, err)
		}
		f, err := os.Open(file)
		if err != nil {
			return s.status(id, err)
		}
		h := &sftpHandle{file: f, path: path.Clean("/" + name)}
		if typ == 11 {
			if h.names, err = f.Readdirnames(-1); err != nil {
				return s.status(id, err)
			}
			sort.Strings(h.names)
			if s.kind != "dotless" {
				h.names = append([]string{".."}, h.names...)
			}
			if s.kind != "dotless" && s.kind != "upward" {
				h.names = append([]string{"."}, h.names...)
			}
		}
		s.last++
		key := fmt.Sprint(s.last)
		s.open[key] = h
		return s.send(102, id, key)
	case 4: // CLOSE
		if h := s.open[name]; h != nil {
			_ = h.file.Close()
			delete(s.open, name)
		}
		return s.status(id, nil)
	case 5: // READ
		h := s.open[name]
		if h == nil {
			return s.status(id, os.ErrNotExist)
		}
		if answered, goOn := s.stops(id, h); answered {
			return goOn
		}
		at := int64(p.u32())<<32 | int64(p.u32())
		b := make([]byte, min(int(p.u32()), 1<<15))
		if s.at == h.path && s.kind == "short" && at > 0 {
			return s.status(id, io.EOF)
		}
		if s.at == h.path && (s.kind == "halfway" || s.kind == "dropped" || s.kind == "short") {
			b = b[:4]
		}
		n, err := h.file.ReadAt(b, at)
		h.read = true
		if n == 0 {
			return s.status(id, err)
		}
		return s.send(103, id, string(b[:n]))
	case 12: // READDIR
		h := s.open[name]
		if h == nil {
			return s.status(id, os.ErrNotExist)
		}
		if answered, goOn := s.stops(id, h); answered {
			return goOn
		}
		names := h.names
		if s.kind == "extra" && path.Dir(s.at) == h.path && !h.read {
			names = append(names, path.Base(s.at))
		}
		if s.at == h.path && (s.kind == "halfway" || s.kind == "dropped") {
			if names = names[:len(names)/2]; len(names) == 0 { // an empty answer would be the end
				h.read = true
				_, goOn := s.stops(id, h)
				return goOn
			}
		} else if h.read {
			return s.status(id, io.EOF)
		}
		h.read, h.names = true, nil
		var list []any
		count := uint32(0)
		for _, n := range names {
			info, err := os.Lstat(h.file.Name() + "/" + n)
			if s.kind == "extra" && path.Join(h.path, n) == s.at {
				like := s.root // any folder
				if strings.HasSuffix(n, ".php") {
					like, _ = os.Executable() // any file
				}
				info, err = os.Stat(like)
			}
			if err != nil || s.kind == "hidden" && n != "." && n != ".." && path.Join(h.path, n) == s.at {
				continue
			}
			count++
			list = append(append(list, n, n), s.attrs(info, path.Join(h.path, n))...)
		}
		if count == 0 {
			return s.status(id, io.EOF)
		}
		return s.send(104, append([]any{id, count}, list...)...)
	case 7, 17, 8: // LSTAT, STAT, FSTAT
		if h := s.open[name]; typ == 8 && h != nil {
			name = h.path
		}
		file, err := s.real(name, typ != 7)
		if err != nil {
			return s.status(id, err)
		}
		info, err := os.Lstat(file)
		if err != nil {
			return s.status(id, err)
		}
		return s.send(105, append([]any{id}, s.attrs(info, path.Clean("/"+name))...)...)
	case 16: // REALPATH
		file, err := s.real(name, true)
		if err != nil {
			return s.status(id, err)
		}
		rel, err := filepath.Rel(s.root, file)
		if err != nil {
			return s.status(id, err)
		}
		full := path.Join("/", filepath.ToSlash(rel))
		return s.send(104, id, uint32(1), full, full, uint32(0))
	}
	return s.send(101, id, uint32(8), "not supported", "")
}

// jailedSFTP puts an sftp in front of the PATH that connects to serveSFTP, with
// root as the folder the clients are locked into.
func jailedSFTP(t *testing.T, root, fault string) []string {
	t.Helper()
	real := needTool(t, "sftp")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	// The script calls it with -oBatchMode=no -b BATCH HOST.
	writeFile(t, filepath.Join(bin, "sftp"), "#!/bin/sh\nexec \""+real+"\" -D \""+self+"\" -b \"$3\"\n")
	if err := os.Chmod(filepath.Join(bin, "sftp"), 0o755); err != nil {
		t.Fatal(err)
	}
	// With the race detector this program waits a second before it ends, and it
	// is started many times as the server.
	return []string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"), "FLEETRUNE_TEST_SFTP_ROOT=" + root, "FLEETRUNE_TEST_SFTP_FAULT=" + fault, "GORACE=atexit_sleep_ms=0"}
}
