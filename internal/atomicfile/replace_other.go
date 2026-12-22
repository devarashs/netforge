//go:build !unix && !windows

package atomicfile

import "os"

func copyAccess(f *os.File, old os.FileInfo) error { return f.Chmod(old.Mode().Perm()) }

func replace(tmp, path string) error { return os.Rename(tmp, path) }
