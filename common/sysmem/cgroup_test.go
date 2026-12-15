package sysmem

import (
	"os"
	"path/filepath"
	"testing"
)

func writeCgroupTestFile(t *testing.T, fullPath, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(fullPath), 0755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(fullPath), err)
	}
	if err := os.WriteFile(fullPath, []byte(content), 0644); err != nil {
		t.Fatalf("write %s: %v", fullPath, err)
	}
}

func TestCgroupV2SystemdServiceAndParentSliceMinimum(t *testing.T) {
	root := t.TempDir()
	// Simulate systemd cgroup v2 where root has no memory.max, parent slice has 512 MiB,
	// and leaf v2node.service has 256 MiB.
	writeCgroupTestFile(t, filepath.Join(root, "system.slice", "memory.max"), "536870912\n")
	writeCgroupTestFile(t, filepath.Join(root, "system.slice", "v2node.service", "memory.max"), "268435456\n")

	procSelf := "0::/system.slice/v2node.service\n"
	got := detectCgroupMemoryLimit(root, procSelf)
	if got != 268435456 {
		t.Fatalf("expected leaf cgroup v2 limit 268435456, got %d", got)
	}

	// Now simulate LXC / parent slice limit (384 MiB) when child service has "max".
	root2 := t.TempDir()
	writeCgroupTestFile(t, filepath.Join(root2, "lxc.payload.vps1", "memory.max"), "402653184\n")
	writeCgroupTestFile(t, filepath.Join(root2, "lxc.payload.vps1", "system.slice", "memory.max"), "max\n")
	writeCgroupTestFile(t, filepath.Join(root2, "lxc.payload.vps1", "system.slice", "v2node.service", "memory.max"), "max\n")

	got2 := detectCgroupMemoryLimit(root2, "0::/lxc.payload.vps1/system.slice/v2node.service\n")
	if got2 != 402653184 {
		t.Fatalf("expected ancestor LXC slice limit 402653184, got %d", got2)
	}
}

func TestCgroupV1SliceAndContainerMountFallback(t *testing.T) {
	// Verify SplitN(..., ":", 3) preserves colons inside cgroup unit paths and strips " (deleted)".
	v2Rel, hasV2, v1Rel, hasV1 := parseCgroupSelfPaths(
		"11:devices:/system.slice\n6:cpu,memory:/system.slice/v2node@127.0.0.1:443.service (deleted)\n0::/system.slice/v2node.service\n",
	)
	if !hasV2 || v2Rel != "system.slice/v2node.service" {
		t.Fatalf("unexpected v2 path: hasV2=%v v2Rel=%q", hasV2, v2Rel)
	}
	if !hasV1 || v1Rel != "system.slice/v2node@127.0.0.1:443.service" {
		t.Fatalf("unexpected v1 path: hasV1=%v v1Rel=%q", hasV1, v1Rel)
	}

	// 1. Host / non-namespaced cgroup v1 slice limit under /sys/fs/cgroup/memory/<rel>/memory.limit_in_bytes
	root := t.TempDir()
	writeCgroupTestFile(t, filepath.Join(root, "memory", "memory.limit_in_bytes"), "9223372036854771712\n")
	writeCgroupTestFile(t, filepath.Join(root, "memory", "system.slice", "v2node@1.service", "memory.limit_in_bytes"), "536870912\n")

	procSelf := "11:devices:/system.slice\n6:cpu,memory:/system.slice/v2node@1.service\n"
	got := detectCgroupMemoryLimit(root, procSelf)
	if got != 536870912 {
		t.Fatalf("expected cgroup v1 slice limit 536870912, got %d", got)
	}

	// 2. Docker container on cgroup v1 host where /proc/self/cgroup shows /docker/<id>
	//    but /sys/fs/cgroup/memory is bind-mounted directly at the container root.
	rootDocker := t.TempDir()
	writeCgroupTestFile(t, filepath.Join(rootDocker, "memory", "memory.limit_in_bytes"), "134217728\n")
	gotDocker := detectCgroupMemoryLimit(rootDocker, "8:memory:/docker/0123456789abcdef\n")
	if gotDocker != 134217728 {
		t.Fatalf("expected cgroup v1 container root fallback 134217728, got %d", gotDocker)
	}
}

func TestUnlimitedCgroupAndProcMemTotalParsing(t *testing.T) {
	root := t.TempDir()
	writeCgroupTestFile(t, filepath.Join(root, "system.slice", "v2node.service", "memory.max"), "max\n")
	if got := detectCgroupMemoryLimit(root, "0::/system.slice/v2node.service\n"); got != 0 {
		t.Fatalf("expected 0 for unlimited cgroup v2, got %d", got)
	}

	memBytes := parseProcMemTotal("MemTotal:        1048576 kB\nMemFree:          512000 kB\n")
	if memBytes != 1048576*1024 {
		t.Fatalf("expected MemTotal=%d, got %d", 1048576*1024, memBytes)
	}
}
