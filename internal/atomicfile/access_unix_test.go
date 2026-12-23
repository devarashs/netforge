//go:build unix

package atomicfile

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestWritePermissions(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0o027))
	dir := t.TempDir()
	path := filepath.Join(dir, "out")
	check := func(want os.FileMode) {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("mode = %o, want %o", got, want)
		}
	}

	if err := Write(path, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	check(0o640) // 644 less the umask

	for _, mode := range []os.FileMode{0o600, 0o666} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if err := Write(path, []byte("replaced"), 0o644); err != nil {
			t.Fatal(err)
		}
		check(mode)
	}
}
