//go:build !windows

package atomicfile

import "os"

// checkReplaceable returns an error if the user may not write to path.
func checkReplaceable(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	return f.Close()
}

func createPrivate(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

func replace(tmp, path string) error { return os.Rename(tmp, path) }
