// Package atomicfile replaces files in one step, so that a failed or
// interrupted write cannot damage the file that was there before.
package atomicfile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// Write writes data to path through a temporary file in the same folder.
//
// Permissions match os.WriteFile: a new file gets perm (less the umask) and an
// existing file keeps its own. Symbolic links are followed, and anything that
// is not a regular file, such as a pipe or /dev/null, is written directly.
func Write(path string, data []byte, perm os.FileMode) error {
	return write(path, perm, func(f *os.File) error {
		_, err := f.Write(data)
		return err
	})
}

func write(path string, perm os.FileMode, fill func(*os.File) error) (err error) {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		target, err := filepath.EvalSymlinks(path)
		if errors.Is(err, fs.ErrNotExist) {
			// A dangling link, or a link to an unnamed pipe as in
			// /dev/stdout: there is no file to protect.
			return writeDirect(path, perm, fill)
		}
		if err != nil {
			return err
		}
		path = target
	}

	old, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		old = nil
	case err != nil:
		return err
	case !old.Mode().IsRegular():
		return writeDirect(path, perm, fill)
	default:
		// Renaming needs no write access to the file itself. Check it here so
		// that read-only files stay protected.
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		f.Close()
		perm = 0o600 // until copyAccess applies the existing permissions
	}

	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(path), ".netforge-"+hex.EncodeToString(suffix)+".tmp")
	// os.CreateTemp ignores the umask, so create the file here.
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			f.Close() // harmless if already closed
			os.Remove(tmp)
		}
	}()

	if err := fill(f); err != nil {
		return err
	}
	if old != nil {
		if err := copyAccess(f, old); err != nil {
			return err
		}
	}
	// Without this, a power failure could leave the new name on an empty file.
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if old != nil {
		return replace(tmp, path)
	}
	return os.Rename(tmp, path)
}

func writeDirect(path string, perm os.FileMode, fill func(*os.File) error) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if err := fill(f); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
