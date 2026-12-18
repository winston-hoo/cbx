// Package fileio holds filesystem helpers: atomic output and filename safety.
package fileio

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// ErrOutputExists is returned when the destination exists and overwrite is false.
var ErrOutputExists = errors.New("output file already exists")

// AtomicFile writes to a random temp file in a chosen directory and renames it
// into place only on Commit success. Abort removes the temp file.
type AtomicFile struct {
	dir  string
	tmp  string
	f    *os.File
	done bool
}

// NewAtomic opens a temporary file inside dir.
func NewAtomic(dir string) (*AtomicFile, error) {
	var rnd [8]byte
	if _, err := io.ReadFull(rand.Reader, rnd[:]); err != nil {
		return nil, err
	}
	tmp := filepath.Join(dir, fmt.Sprintf(".cbx-%s.tmp", hex.EncodeToString(rnd[:])))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	return &AtomicFile{dir: dir, tmp: tmp, f: f}, nil
}

// Write implements io.Writer.
func (a *AtomicFile) Write(p []byte) (int, error) { return a.f.Write(p) }

// TempPath returns the temp file path (for tests and diagnostics).
func (a *AtomicFile) TempPath() string { return a.tmp }

// File returns the underlying temporary file so callers that need random
// access (ReadAt/WriteAt/Truncate) can operate on it before Commit.
func (a *AtomicFile) File() *os.File { return a.f }

// Commit flushes, closes and moves the temp file onto dest. Unless overwrite
// is true, an existing destination is never replaced.
func (a *AtomicFile) Commit(dest string, overwrite bool) error {
	if a.done {
		return errors.New("atomic file already finalised")
	}
	if !overwrite {
		if _, err := os.Lstat(dest); err == nil {
			a.Abort()
			return ErrOutputExists
		} else if !errors.Is(err, os.ErrNotExist) {
			a.Abort()
			return err
		}
	}
	if err := a.f.Sync(); err != nil {
		a.Abort()
		return err
	}
	if err := a.f.Close(); err != nil {
		os.Remove(a.tmp)
		a.done = true
		return err
	}
	if err := os.Rename(a.tmp, dest); err != nil {
		// Windows cannot rename onto an existing file. Move the old
		// destination aside and restore it if the second rename fails.
		if overwrite && runtime.GOOS == "windows" {
			if _, serr := os.Lstat(dest); serr == nil {
				backup := a.tmp + ".bak"
				if rerr := os.Rename(dest, backup); rerr == nil {
					if rerr2 := os.Rename(a.tmp, dest); rerr2 != nil {
						os.Rename(backup, dest)
						os.Remove(a.tmp)
						a.done = true
						return rerr2
					}
					os.Remove(backup)
					a.done = true
					return nil
				}
			}
		}
		os.Remove(a.tmp)
		a.done = true
		return err
	}
	a.done = true
	return nil
}

// Abort closes and removes the temp file. Safe to call after Commit.
func (a *AtomicFile) Abort() {
	if a.done {
		return
	}
	a.done = true
	if a.f != nil {
		a.f.Close()
	}
	os.Remove(a.tmp)
}

// SamePath reports whether two paths refer to the same clean absolute name.
func SamePath(a, b string) bool {
	aa, err1 := filepath.Abs(a)
	bb, err2 := filepath.Abs(b)
	if err1 == nil && err2 == nil {
		a, b = aa, bb
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

// SanitizeFilename makes a metadata filename safe to use as a base name.
// It never allows path separators, traversal, or Windows-reserved characters.
func SanitizeFilename(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	// filepath.Base on Windows already splits on both separators; on other
	// platforms the explicit "/" replacement keeps behaviour identical.
	name = filepath.Base(name)
	var b strings.Builder
	for _, r := range name {
		switch {
		case r < 0x20, r == ':', r == '*', r == '?', r == '"', r == '<', r == '>', r == '|':
			b.WriteRune('_')
		default:
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	out = strings.TrimRight(out, ". ")
	if out == "" || out == "." || out == ".." {
		return ""
	}
	// Reserved DOS device names (CON, PRN, AUX, NUL, COM1-9, LPT1-9).
	upper := strings.ToUpper(out)
	if dot := strings.IndexByte(upper, '.'); dot >= 0 {
		upper = upper[:dot]
	}
	switch upper {
	case "CON", "PRN", "AUX", "NUL":
		return "_" + out
	}
	if len(upper) == 4 && (strings.HasPrefix(upper, "COM") || strings.HasPrefix(upper, "LPT")) && upper[3] >= '1' && upper[3] <= '9' {
		return "_" + out
	}
	return out
}
