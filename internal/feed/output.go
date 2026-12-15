package feed

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/model"
)

// Output errors. They name no path; the caller knows which path it passed.
var (
	ErrOutputNotRegular = errors.New("output path exists and is not a regular file (directory, symlink or device); refusing to replace it")
	ErrOutputDir        = errors.New("output directory does not exist or is not writable")
	ErrOutputWrite      = errors.New("writing the output file failed")
	ErrInterrupted      = errors.New("interrupted before the dataset was complete; nothing was written")
)

// ctxWriter fails every write once ctx is done, so an interrupt (SIGINT or
// SIGTERM, caught by the caller with signal.NotifyContext) stops the write
// and the deferred cleanup removes the temporary file.
type ctxWriter struct {
	ctx context.Context
	w   io.Writer
}

func (c ctxWriter) Write(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.w.Write(p)
}

// WriteDatasetFile writes ds to path atomically: it writes a temporary file
// in the same directory with mode 0600, syncs it and renames it over path,
// so a reader never sees a half-written dataset and a failed run leaves the
// previous file intact. An existing path must be a regular file. Dataset
// validation errors from advisory.Write are returned unchanged.
func WriteDatasetFile(path string, ds *model.AdvisoryDataset) error {
	return WriteDatasetFileContext(context.Background(), path, ds)
}

// WriteDatasetFileContext is WriteDatasetFile that gives up, removes its
// temporary file and returns ErrInterrupted when ctx is cancelled before the
// rename.
func WriteDatasetFileContext(ctx context.Context, path string, ds *model.AdvisoryDataset) (err error) {
	if fi, err := os.Lstat(path); err == nil {
		if !fi.Mode().IsRegular() {
			return ErrOutputNotRegular
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return ErrOutputDir
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".fleetrune-advisories-*.tmp")
	if err != nil {
		return ErrOutputDir
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmpName)
		}
	}()
	// CreateTemp already uses 0600; Chmod guards against an unusual umask
	// handling and documents the intent.
	if err := tmp.Chmod(0o600); err != nil {
		return ErrOutputWrite
	}
	if err := advisory.Write(ctxWriter{ctx, tmp}, ds); err != nil {
		if ctx.Err() != nil {
			return ErrInterrupted
		}
		if errors.Is(err, advisory.ErrDatasetWrite) {
			return ErrOutputWrite
		}
		return err
	}
	if err := tmp.Sync(); err != nil {
		return ErrOutputWrite
	}
	if err := tmp.Close(); err != nil {
		return ErrOutputWrite
	}
	if ctx.Err() != nil {
		return ErrInterrupted
	}
	// Re-check right before the rename: replacing a directory or symlink
	// that appeared meanwhile is still refused.
	if fi, err := os.Lstat(path); err == nil && !fi.Mode().IsRegular() {
		os.Remove(tmpName)
		return ErrOutputNotRegular
	}
	if err := os.Rename(tmpName, path); err != nil {
		return ErrOutputWrite
	}
	return nil
}
