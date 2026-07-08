//go:build windows

package keyfinder

import (
	"fmt"
	"syscall"
	"unsafe"
)

// getSystemMemoryPct returns the actual system-wide physical RAM usage percentage.
// Uses Windows GlobalMemoryStatusEx syscall (same as C# PerformanceCounter).
func getSystemMemoryPct() float64 {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	globalMemoryStatusEx := kernel32.NewProc("GlobalMemoryStatusEx")

	type memoryStatusEx struct {
		dwLength                uint32
		dwMemoryLoad            uint32
		ullTotalPhys            uint64
		ullAvailPhys            uint64
		ullTotalPageFile        uint64
		ullAvailPageFile        uint64
		ullTotalVirtual         uint64
		ullAvailVirtual         uint64
		ullAvailExtendedVirtual uint64
	}

	var ms memoryStatusEx
	ms.dwLength = uint32(unsafe.Sizeof(ms))

	ret, _, _ := globalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&ms)))
	if ret == 0 {
		return 50.0 // fallback if syscall fails
	}

	_ = fmt.Sprintf // keep fmt import used
	return float64(ms.dwMemoryLoad)
}
