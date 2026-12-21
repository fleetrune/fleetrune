//go:build linux || darwin || windows

package fsread

import (
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"syscall"

	"github.com/fleetrune/fleetrune/internal/clock"
	"github.com/fleetrune/fleetrune/internal/policy"
)

const (
	readChunk = 1 << 20 // largest single read
	dirBatch  = 256     // names requested per directory read
)

var errClosed = fmt.Errorf("fsread: root is closed: %w", ErrIO)

func entryBudget(opts Options) int {
	budget := opts.MaxDirEntries
	if budget <= 0 || budget > policy.MaxDirEntries {
		budget = policy.MaxDirEntries
	}

	return budget
}

// Close releases the root handle. Later calls return an error matching ErrIO.
func (r *Root) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	if err := closeHandle(r.fd); err != nil {
		return ErrIO
	}
	return nil
}

// begin runs the checks every operation starts with. On success the caller
// must call the returned function when done.
func (r *Root) begin(rel string) (func(), error) {
	r.mu.RLock()
	if r.closed {
		r.mu.RUnlock()
		return nil, errClosed
	}
	if err := r.checkDeadline(); err != nil {
		r.mu.RUnlock()
		return nil, err
	}
	if !ValidRel(rel) {
		r.mu.RUnlock()
		return nil, ErrUnsafePath
	}
	return r.mu.RUnlock, nil
}

func (r *Root) checkDeadline() error {
	if clock.Expired(r.deadline) {
		return ErrDeadline
	}
	return nil
}

// Kind implements FS.
func (r *Root) Kind(rel string) (Kind, error) {
	done, err := r.begin(rel)
	if err != nil {
		return KindOther, err
	}
	defer done()
	return r.kind(rel)
}

// ReadHead implements FS.
func (r *Root) ReadHead(rel string, max int64) ([]byte, bool, error) {
	done, err := r.begin(rel)
	if err != nil {
		return nil, false, err
	}
	defer done()
	if max < 0 {
		max = 0
	}
	fd, _, err := r.openRegular(rel)
	if err != nil {
		return nil, false, err
	}
	defer closeHandle(fd)
	data, err := r.readBounded(fd, plusOne(max))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > max {
		return data[:max:max], true, nil
	}
	return data, false, nil
}

// ReadAll implements FS.
func (r *Root) ReadAll(rel string, max int64) ([]byte, error) {
	done, err := r.begin(rel)
	if err != nil {
		return nil, err
	}
	defer done()
	if max < 0 {
		max = 0
	}
	fd, size, err := r.openRegular(rel)
	if err != nil {
		return nil, err
	}
	defer closeHandle(fd)
	if size > max {
		return nil, &SizeError{Size: size}
	}
	// The file may grow after fstat, so the read itself is bounded too.
	data, err := r.readBounded(fd, plusOne(max))
	if int64(len(data)) > max {
		err = &SizeError{Size: int64(len(data))}
	}
	if err != nil {
		if len(data) > 0 {
			return nil, &readError{err, int64(len(data))}
		}
		return nil, err
	}
	return data, nil
}

// ReadDir implements FS.
func (r *Root) ReadDir(rel string) ([]Entry, error) {
	done, err := r.begin(rel)
	if err != nil {
		return nil, err
	}
	defer done()

	f, err := r.openDir(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []Entry
	for {
		if err := r.checkDeadline(); err != nil {
			return nil, err
		}
		// With no budget left, ask for one name to learn whether the
		// listing is complete or cut short.
		n := min(r.remaining(), dirBatch)
		if n == 0 {
			n = 1
		}
		var limited bool
		var rerr error
		out, limited, rerr = r.readBatch(f, n, out)
		if limited {
			sortEntries(out)
			return out, ErrLimit
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return nil, ErrIO
		}
	}
	sortEntries(out)
	return out, nil
}

func (r *Root) remaining() int {
	r.bmu.Lock()
	defer r.bmu.Unlock()
	return r.budget - r.used
}

// reserve takes up to n entries from the budget and returns how many it got.
func (r *Root) reserve(n int) int {
	r.bmu.Lock()
	defer r.bmu.Unlock()
	n = min(n, r.budget-r.used)
	r.used += n
	return n
}

func sortEntries(es []Entry) {
	slices.SortFunc(es, func(a, b Entry) int { return strings.Compare(a.Name, b.Name) })
}

// readBounded reads from fd until EOF or until limit bytes are held, never
// asking the kernel for more than limit bytes in total.
func (r *Root) readBounded(fd fileHandle, limit int64) ([]byte, error) {
	buf := make([]byte, 0, min(limit, 64<<10))
	for int64(len(buf)) < limit {
		if err := r.checkDeadline(); err != nil {
			return buf, err
		}
		if len(buf) == cap(buf) {
			buf = slices.Grow(buf, int(min(int64(cap(buf)), limit-int64(len(buf)))))
		}
		want := min(int64(cap(buf)-len(buf)), limit-int64(len(buf)), readChunk)
		n, err := readHandle(fd, buf[len(buf):len(buf)+int(want)])
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return buf, ErrIO
		}
		if n <= 0 {
			break
		}
		buf = buf[:len(buf)+n]
	}
	return buf, nil
}

func plusOne(n int64) int64 {
	if n == math.MaxInt64 {
		return n
	}
	return n + 1
}
