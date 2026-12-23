// Package atomicfile replaces files in one step, so that a failed or
// interrupted write cannot damage the file that was there before.
package atomicfile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// File is a file to write.
type File struct {
	Path string
	Data []byte
	Perm os.FileMode
}

// Write writes data to path through a temporary file in the same folder.
//
// Permissions match os.WriteFile: a new file gets perm (less the umask) and an
// existing file keeps its own. Symbolic links are followed, and anything that
// is not a regular file, such as a pipe or /dev/null, is written directly.
func Write(path string, data []byte, perm os.FileMode) error {
	return WriteAll(File{path, data, perm})
}

// WriteAll writes files that belong together, such as a certificate and its
// key. It prepares all of them before it replaces the first, so a problem with
// one normally leaves every file unchanged. They are replaced in the order
// given.
func WriteAll(files ...File) error {
	staged := make([]*stagedFile, 0, len(files))
	defer func() {
		for _, s := range staged {
			s.discard()
		}
	}()
	for _, f := range files {
		s, err := stage(f)
		if err != nil {
			return err
		}
		staged = append(staged, s)
	}
	for i, s := range staged {
		if err := s.commit(); err != nil {
			if i > 0 {
				return fmt.Errorf("%w (%s was already written)", err, files[i-1].Path)
			}
			return err
		}
	}
	return nil
}

// stagedFile is a file whose new contents are ready but not yet in place.
type stagedFile struct {
	path     string
	existing bool

	// tmp holds the contents. It is empty for a target that is not a regular
	// file, and once there is nothing to clean up.
	tmp string

	// direct and data are set for targets that are not regular files.
	direct *os.File
	data   []byte
}

// fill writes the contents of a file. Tests replace it.
var fill = func(f *os.File, data []byte) error {
	_, err := f.Write(data)
	return err
}

func stage(file File) (*stagedFile, error) {
	path := file.Path
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		target, err := filepath.EvalSymlinks(path)
		if errors.Is(err, fs.ErrNotExist) {
			// A dangling link, or a link to an unnamed pipe as in
			// /dev/stdout: there is no file to protect.
			return stageDirect(file)
		}
		if err != nil {
			return nil, err
		}
		path = target
	}

	old, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		old = nil
	case err != nil:
		return nil, err
	case !old.Mode().IsRegular():
		return stageDirect(file)
	default:
		// Replacing a file needs no write access to the file itself. Check it
		// here so that read-only files stay protected.
		if err := checkReplaceable(path); err != nil {
			return nil, err
		}
	}

	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return nil, err
	}
	tmp := filepath.Join(filepath.Dir(path), ".netforge-"+hex.EncodeToString(suffix)+".tmp")
	f, err := createTemp(tmp, old != nil, file.Perm)
	if err != nil {
		return nil, err
	}
	s := &stagedFile{path: path, existing: old != nil, tmp: tmp}
	if err := finish(f, file.Data, old); err != nil {
		f.Close() // harmless if already closed
		s.discard()
		return nil, err
	}
	return s, nil
}

// createTemp creates the temporary file. One that replaces an existing file is
// private to the user until it takes over that file's permissions, because they
// may be stricter than the folder's. A new file gets its final permissions at
// once; os.CreateTemp would ignore the umask.
func createTemp(tmp string, existing bool, perm os.FileMode) (*os.File, error) {
	if existing {
		return createPrivate(tmp)
	}
	return os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
}

func finish(f *os.File, data []byte, old os.FileInfo) error {
	if err := fill(f, data); err != nil {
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
	return f.Close()
}

func stageDirect(file File) (*stagedFile, error) {
	f, err := os.OpenFile(file.Path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, file.Perm)
	if err != nil {
		return nil, err
	}
	return &stagedFile{path: file.Path, direct: f, data: file.Data}, nil
}

func (s *stagedFile) commit() error {
	if s.direct != nil {
		if err := fill(s.direct, s.data); err != nil {
			return err // discard closes the file
		}
		err := s.direct.Close()
		s.direct = nil
		return err
	}
	var err error
	if s.existing {
		err = replace(s.tmp, s.path)
	} else {
		err = os.Rename(s.tmp, s.path)
	}
	if err == nil || errors.As(err, new(*keptError)) {
		s.tmp = ""
	}
	return err
}

// discard removes what commit did not use.
func (s *stagedFile) discard() {
	if s.direct != nil {
		s.direct.Close()
	}
	if s.tmp != "" {
		os.Remove(s.tmp)
	}
}

// keptError reports that the old file is gone and the new contents are only in
// the temporary file, which therefore must not be removed.
type keptError struct {
	tmp, path string
	err       error
}

func (e *keptError) Error() string {
	return fmt.Sprintf("cannot rename the finished output to %s: %v; it is kept in %s", e.path, e.err, e.tmp)
}

func (e *keptError) Unwrap() error { return e.err }
