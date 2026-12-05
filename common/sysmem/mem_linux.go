//go:build linux

package sysmem

import (
	"os"
	"strconv"
	"strings"
)

func readProcMemTotal() uint64 {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0
		}
		kb, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return 0
		}
		return kb * 1024
	}
	return 0
}

func readCgroupMemoryLimit() uint64 {
	const unlimitedThreshold = uint64(1) << 50 // >= 1 PiB effectively unlimited
	for _, path := range []string{
		"/sys/fs/cgroup/memory.max",
		"/sys/fs/cgroup/memory/memory.limit_in_bytes",
		"/sys/fs/cgroup/memory.limit_in_bytes",
	} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		s := strings.TrimSpace(string(data))
		if s == "" || s == "max" {
			continue
		}
		val, err := strconv.ParseUint(s, 10, 64)
		if err != nil || val == 0 || val >= unlimitedThreshold {
			continue
		}
		return val
	}
	return 0
}

// TotalBytes returns the effective physical memory available to this host or container on Linux.
func TotalBytes() uint64 {
	procMem := readProcMemTotal()
	cgMem := readCgroupMemoryLimit()
	if cgMem > 0 && (procMem == 0 || cgMem < procMem) {
		return cgMem
	}
	return procMem
}

