//go:build unix

package atomicfile

import (
	"fmt"
	"os"
	"syscall"
)

// copyAccess gives f the owner and mode of the file it will replace. The owner
// matters when root, for example through sudo, rewrites another user's file.
func copyAccess(f *os.File, old os.FileInfo) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	want, ok1 := old.Sys().(*syscall.Stat_t)
	have, ok2 := info.Sys().(*syscall.Stat_t)
	if ok1 && ok2 && (want.Uid != have.Uid || want.Gid != have.Gid) {
		if err := f.Chown(int(want.Uid), int(want.Gid)); err != nil {
			return fmt.Errorf("cannot keep the owner of the existing file: %w", err)
		}
	}
	return f.Chmod(old.Mode().Perm())
}

func replace(tmp, path string) error { return os.Rename(tmp, path) }
