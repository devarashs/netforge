package atomicfile

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func icacls(t *testing.T, path string, args ...string) string {
	t.Helper()
	out, err := exec.Command("icacls", append([]string{path}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("icacls: %v\n%s", err, out)
	}
	// icacls indents by the length of the path.
	return strings.Join(strings.Fields(strings.ReplaceAll(string(out), path, "")), " ")
}

// everyone (S-1-1-0) stands in for other users in the rules of a folder.
const everyone = "*S-1-1-0"

// sharedDir returns a folder whose files are open to everyone.
func sharedDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	icacls(t, dir, "/grant", everyone+":(OI)(CI)F")
	return dir
}

func TestWriteKeepsAccessRules(t *testing.T) {
	for name, change := range map[string][]string{
		"inherited":  nil,
		"own rules":  {"/grant", everyone + ":R"},
		"restricted": {"/inheritance:r", "/grant", os.Getenv("USERNAME") + ":F"},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(sharedDir(t), "out")
			put(t, path, "old")
			if change != nil {
				icacls(t, path, change...)
			}
			want := icacls(t, path)
			if err := Write(path, []byte("new"), 0o600); err != nil {
				t.Fatal(err)
			}
			if got := icacls(t, path); got != want {
				t.Errorf("access rules changed from\n%s\nto\n%s", want, got)
			}
		})
	}
}

// A new file must get the folder's rules, as with os.WriteFile.
func TestNewFileInheritsAccessRules(t *testing.T) {
	dir := sharedDir(t)
	plain, path := filepath.Join(dir, "plain"), filepath.Join(dir, "out")
	put(t, plain, "")
	if err := Write(path, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, want := icacls(t, path), icacls(t, plain); got != want {
		t.Errorf("access rules are\n%s\nwant\n%s", got, want)
	}
}

func TestTemporaryFileIsPrivate(t *testing.T) {
	path := filepath.Join(sharedDir(t), "out")
	put(t, path, "old")
	var rules string
	setFill(t, func(f *os.File, data []byte) error {
		rules = icacls(t, f.Name())
		_, err := f.Write(data)
		return err
	})
	if err := Write(path, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(rules, ":("); n != 1 || !strings.Contains(strings.ToLower(rules), strings.ToLower(os.Getenv("USERNAME"))+":(f)") {
		t.Errorf("want one rule, for the current user; got\n%s", rules)
	}
}

func TestWriteFileInUse(t *testing.T) {
	dir := t.TempDir()
	first, path := filepath.Join(dir, "first"), filepath.Join(dir, "out")
	put(t, first, "keep me too")
	put(t, path, "keep me")
	// Go opens files without delete sharing, so this blocks the replacement.
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := WriteAll(File{first, []byte("new"), 0o600}, File{path, []byte("new"), 0o600}); err == nil {
		t.Error("replaced a file that is in use")
	}
	checkDir(t, dir, map[string]string{"first": "keep me too", "out": "keep me"})
}

// setReplace makes ReplaceFileW fail, after removing the old file if remove is
// set, and makes the rename that follows return renameErr.
func setReplace(t *testing.T, remove bool, renameErr error) {
	t.Helper()
	oldReplace, oldRename := replaceFile, rename
	t.Cleanup(func() { replaceFile, rename = oldReplace, oldRename })
	replaceFile = func(_, path string) error {
		if remove {
			if err := os.Remove(path); err != nil {
				t.Error(err)
			}
		}
		return errors.New("replace failed")
	}
	if renameErr != nil {
		rename = func(string, string) error { return renameErr }
	}
}

func TestReplaceFailureKeepsOldFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out")
	put(t, path, "keep me")
	setReplace(t, false, nil)
	if err := Write(path, []byte("new"), 0o600); err == nil {
		t.Error("expected an error")
	}
	checkDir(t, dir, map[string]string{"out": "keep me"})
}

func TestReplaceFailureFallsBackToRename(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out")
	put(t, path, "old")
	setReplace(t, true, nil)
	if err := Write(path, []byte("new"), 0o600); err != nil {
		t.Error(err)
	}
	checkDir(t, dir, map[string]string{"out": "new"})
}

func TestOnlyCopyIsKept(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out")
	put(t, path, "old")
	renameErr := errors.New("rename failed")
	setReplace(t, true, renameErr)
	err := Write(path, []byte("new"), 0o600)
	if !errors.Is(err, renameErr) {
		t.Fatalf("err = %v, want %v", err, renameErr)
	}
	left, _ := filepath.Glob(filepath.Join(dir, ".netforge-*.tmp"))
	if len(left) != 1 || !strings.Contains(err.Error(), left[0]) {
		t.Fatalf("files left: %q; the error must name the one: %v", left, err)
	}
	if data, _ := os.ReadFile(left[0]); string(data) != "new" {
		t.Errorf("the kept file holds %q", data)
	}
}
