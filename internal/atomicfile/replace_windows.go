package atomicfile

import (
	"os"
	"syscall"
	"unsafe"
)

var replaceFileW = syscall.NewLazyDLL("kernel32.dll").NewProc("ReplaceFileW")

// errUnableToMoveReplacement means that the old file is gone but the
// replacement still has its temporary name.
const errUnableToMoveReplacement = syscall.Errno(1176)

// copyAccess does nothing: ReplaceFileW keeps the existing access rules.
func copyAccess(*os.File, os.FileInfo) error { return nil }

// replace uses ReplaceFileW because a plain rename would swap the existing
// file's access control list for the one inherited from the folder.
func replace(tmp, path string) error {
	from, err := syscall.UTF16PtrFromString(tmp)
	if err != nil {
		return err
	}
	to, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	ok, _, err := replaceFileW.Call(uintptr(unsafe.Pointer(to)), uintptr(unsafe.Pointer(from)), 0, 0, 0, 0)
	if ok != 0 {
		return nil
	}
	if err == errUnableToMoveReplacement {
		return os.Rename(tmp, path)
	}
	return &os.PathError{Op: "replace", Path: path, Err: err}
}
