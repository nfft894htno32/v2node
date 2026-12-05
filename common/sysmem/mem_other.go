//go:build !linux

package sysmem

// TotalBytes returns 0 on non-Linux platforms where /proc/meminfo is absent.
func TotalBytes() uint64 {
	return 0
}
