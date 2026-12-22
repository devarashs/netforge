package atomicfile

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
	"unsafe"
)

var (
	replaceFileW = syscall.NewLazyDLL("kernel32.dll").NewProc("ReplaceFileW")
	parseSDDL    = syscall.NewLazyDLL("advapi32.dll").NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")

	// Tests replace these to simulate failures.
	replaceFile = callReplaceFile
	rename      = os.Rename
)

const accessDelete = 0x00010000 // DELETE

func createFile(path string, access, share uint32, sa *syscall.SecurityAttributes, mode uint32) (*os.File, error) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := syscall.CreateFile(name, access, share, sa, mode, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

// checkReplaceable returns an error if the user may not write to path, or if
// another program has it open in a way that prevents replacing it.
func checkReplaceable(path string) error {
	share := uint32(syscall.FILE_SHARE_READ | syscall.FILE_SHARE_WRITE | syscall.FILE_SHARE_DELETE)
	f, err := createFile(path, syscall.GENERIC_WRITE|accessDelete, share, nil, syscall.OPEN_EXISTING)
	if err != nil {
		return err
	}
	return f.Close()
}

// createPrivate creates a file that only the current user can open, whatever
// the folder's inherited rules say.
func createPrivate(path string) (*os.File, error) {
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return nil, err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return nil, err
	}
	sid, err := user.User.Sid.String()
	if err != nil {
		return nil, err
	}
	// A protected list (P: nothing inherited) with one entry: full access (FA)
	// for the user.
	sddl, err := syscall.UTF16PtrFromString("D:P(A;;FA;;;" + sid + ")")
	if err != nil {
		return nil, err
	}
	var descriptor uintptr
	const revision = 1 // SDDL_REVISION_1
	ok, _, err := parseSDDL.Call(uintptr(unsafe.Pointer(sddl)), revision, uintptr(unsafe.Pointer(&descriptor)), 0)
	if ok == 0 {
		return nil, os.NewSyscallError("ConvertStringSecurityDescriptorToSecurityDescriptor", err)
	}
	defer syscall.LocalFree(syscall.Handle(descriptor))

	sa := &syscall.SecurityAttributes{SecurityDescriptor: descriptor}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	return createFile(path, syscall.GENERIC_WRITE, syscall.FILE_SHARE_READ, sa, syscall.CREATE_NEW)
}

// copyAccess does nothing: ReplaceFileW keeps the existing access rules.
func copyAccess(*os.File, os.FileInfo) error { return nil }

// replace uses ReplaceFileW because a plain rename would drop the existing
// file's access rules.
func replace(tmp, path string) error {
	err := replaceFile(tmp, path)
	if err == nil {
		return nil
	}
	// ReplaceFileW can fail after it has removed the old file. The new one then
	// still has its temporary name, and is the only copy left.
	if _, statErr := os.Lstat(path); !errors.Is(statErr, fs.ErrNotExist) {
		return &os.PathError{Op: "replace", Path: path, Err: err}
	}
	if err := rename(tmp, path); err != nil {
		return &keptError{tmp: tmp, path: path, err: err}
	}
	return nil
}

func callReplaceFile(tmp, path string) error {
	from, err := syscall.UTF16PtrFromString(tmp)
	if err != nil {
		return err
	}
	to, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	ok, _, err := replaceFileW.Call(uintptr(unsafe.Pointer(to)), uintptr(unsafe.Pointer(from)), 0, 0, 0, 0)
	if ok == 0 {
		return err
	}
	return nil
}
