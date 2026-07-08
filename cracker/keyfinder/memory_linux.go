//go:build !windows

package keyfinder

import (
	"os"
	"strconv"
	"strings"
)

// getSystemMemoryPct returns the actual system-wide physical RAM usage percentage.
// On Linux, reads /proc/meminfo for real values.
func getSystemMemoryPct() float64 {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 50.0 // safe default
	}
	lines := strings.Split(string(data), "\n")
	var totalKB, availKB int64
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		val, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			totalKB = val
		case "MemAvailable:":
			availKB = val
		}
	}
	if totalKB <= 0 {
		return 50.0
	}
	usedKB := totalKB - availKB
	return float64(usedKB) / float64(totalKB) * 100.0
}
