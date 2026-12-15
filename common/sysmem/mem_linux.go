//go:build linux

package sysmem

import "os"

func readProcMemTotal() uint64 {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	return parseProcMemTotal(string(data))
}

func readCgroupMemoryLimit() uint64 {
	procCgroup, _ := os.ReadFile("/proc/self/cgroup")
	return detectCgroupMemoryLimit("/sys/fs/cgroup", string(procCgroup))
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
