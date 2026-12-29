//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

// reportFatal shows a message box, because the Windows build is linked with
// -H=windowsgui and therefore has no console: a startup failure written to
// stderr would be a double-click that does nothing at all.
func reportFatal(err error) {
	messageBox, e := syscall.UTF16PtrFromString("osprey could not start:\n\n" + err.Error())
	if e != nil {
		return
	}
	title, e := syscall.UTF16PtrFromString("Osprey")
	if e != nil {
		return
	}
	const mbIconError = 0x00000010
	user32 := syscall.NewLazyDLL("user32.dll")
	user32.NewProc("MessageBoxW").Call(
		0,
		uintptr(unsafe.Pointer(messageBox)),
		uintptr(unsafe.Pointer(title)),
		mbIconError,
	)
}
