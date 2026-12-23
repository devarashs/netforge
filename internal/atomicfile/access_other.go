//go:build !unix && !windows

package atomicfile

import "os"

func copyAccess(f *os.File, old os.FileInfo) error { return f.Chmod(old.Mode().Perm()) }
