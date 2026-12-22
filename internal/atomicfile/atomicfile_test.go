package atomicfile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// checkDir checks that dir holds exactly the given files and contents, which
// also shows that no temporary file was left behind.
func checkDir(t *testing.T, dir string, want map[string]string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if _, ok := want[e.Name()]; !ok {
			t.Errorf("unexpected file %s", e.Name())
		}
	}
	for name, content := range want {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Error(err)
		} else if string(got) != content {
			t.Errorf("%s = %q, want %q", name, got, content)
		}
	}
}

func put(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestWrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out")
	for _, content := range []string{"first, longer content", "second", ""} {
		if err := Write(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		checkDir(t, dir, map[string]string{"out": content})
	}
}

func TestWriteRelativePath(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := Write("out", []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	checkDir(t, dir, map[string]string{"out": "new"})
}

func TestFailedWriteChangesNothing(t *testing.T) {
	full := errors.New("disk full")
	fill := func(f *os.File) error {
		if _, err := f.WriteString("partial"); err != nil {
			t.Error(err)
		}
		return full
	}
	dir := t.TempDir()
	if err := write(filepath.Join(dir, "new"), 0o600, fill); !errors.Is(err, full) {
		t.Errorf("err = %v, want %v", err, full)
	}
	checkDir(t, dir, nil)

	put(t, filepath.Join(dir, "old"), "keep me")
	if err := write(filepath.Join(dir, "old"), 0o600, fill); !errors.Is(err, full) {
		t.Errorf("err = %v, want %v", err, full)
	}
	checkDir(t, dir, map[string]string{"old": "keep me"})
}

func TestWriteReadOnlyFile(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can write read-only files")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "out")
	put(t, path, "keep me")
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(path, 0o600)
	if err := Write(path, []byte("new"), 0o600); err == nil {
		t.Error("a read-only file was replaced")
	}
	checkDir(t, dir, map[string]string{"out": "keep me"})
}

func TestWriteThroughSymlink(t *testing.T) {
	dir := t.TempDir()
	target, link := filepath.Join(dir, "target"), filepath.Join(dir, "link")
	if err := os.Symlink("target", link); err != nil {
		t.Skipf("cannot create symbolic links: %v", err)
	}
	for _, content := range []string{"through a dangling link", "through a valid link"} {
		if err := Write(link, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		checkDir(t, dir, map[string]string{"target": content, "link": content})
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link to %s was replaced", target)
	}
}

func TestWriteToDevice(t *testing.T) {
	if err := Write(os.DevNull, []byte("discard"), 0o600); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(os.DevNull); err != nil || info.Mode().IsRegular() {
		t.Errorf("%s is no longer a device (%v)", os.DevNull, err)
	}
}

func TestWriteErrors(t *testing.T) {
	dir := t.TempDir()
	if err := Write(dir, nil, 0o600); err == nil {
		t.Error("writing to a folder succeeded")
	}
	if err := Write(filepath.Join(dir, "missing", "out"), nil, 0o600); err == nil {
		t.Error("writing into a missing folder succeeded")
	}
	checkDir(t, dir, nil)
}
