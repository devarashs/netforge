package atomicfile

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestWriteKeepsAccessRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out")
	put(t, path, "old")
	icacls := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("icacls", append([]string{path}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("icacls: %v\n%s", err, out)
		}
		return string(out)
	}
	inherited := icacls()
	// Everyone (S-1-1-0) is a stand-in: any rule that the folder does not
	// have will do.
	icacls("/inheritance:r", "/grant", "*S-1-1-0:F")
	want := icacls()
	if want == inherited {
		t.Fatal("the access rules did not change")
	}
	if err := Write(path, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := icacls(); got != want {
		t.Errorf("access rules changed from\n%s\nto\n%s", want, got)
	}
}

func TestWriteFileInUse(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out")
	put(t, path, "keep me")
	// Go opens files without delete sharing, so this blocks the replacement.
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := Write(path, []byte("new"), 0o600); err == nil {
		t.Error("replaced a file that is in use")
	}
	checkDir(t, dir, map[string]string{"out": "keep me"})
}
