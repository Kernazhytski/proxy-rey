package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Each lease belongs to this process's WFP session. Windows drops it even if
// the process is killed before Go can run its deferred cleanup.
func openGuardLease(index int) (func(), error) {
	root, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(root, "ProxyRey")
	exe, err := os.Executable()
	if err != nil || !strings.EqualFold(exe, filepath.Join(dir, "ProxyRey.Core.exe")) {
		return nil, fmt.Errorf("защита доступна только в установленном ProxyRey")
	}
	lib, err := windows.LoadDLL(filepath.Join(dir, "ProxyReyGuardCtl.dll"))
	if err != nil {
		return nil, err
	}
	open, err := lib.FindProc("PrOpenLease")
	if err != nil {
		lib.Release()
		return nil, err
	}
	closeLease, err := lib.FindProc("PrCloseLease")
	if err != nil {
		lib.Release()
		return nil, err
	}
	var handle windows.Handle
	code, _, _ := open.Call(uintptr(index), uintptr(unsafe.Pointer(&handle)))
	if code != 0 {
		lib.Release()
		return nil, fmt.Errorf("Windows не открыла защищённый транспорт (0x%08x)", code)
	}
	return func() { closeLease.Call(uintptr(handle)); lib.Release() }, nil
}
