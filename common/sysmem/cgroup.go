package sysmem

import (
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

const cgroupUnlimitedThreshold = uint64(1) << 50 // >= 1 PiB effectively unlimited

func parseProcMemTotal(content string) uint64 {
	for _, line := range strings.Split(content, "\n") {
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

func cleanCgroupRelPath(cgPath string) string {
	cgPath = strings.TrimSpace(cgPath)
	cgPath = strings.TrimSuffix(cgPath, " (deleted)")
	cgPath = strings.TrimSpace(cgPath)
	if cgPath == "" || cgPath == "/" {
		return ""
	}
	cleaned := path.Clean("/" + cgPath)
	cleaned = strings.TrimPrefix(cleaned, "/")
	if cleaned == "." || cleaned == "" {
		return ""
	}
	return cleaned
}

func parseCgroupSelfPaths(content string) (v2Rel string, hasV2 bool, v1MemRel string, hasV1Mem bool) {
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		hierID, controllers, cgPath := parts[0], parts[1], parts[2]
		if hierID == "0" && controllers == "" {
			v2Rel = cleanCgroupRelPath(cgPath)
			hasV2 = true
			continue
		}
		if controllers == "" {
			continue
		}
		for _, ctrl := range strings.Split(controllers, ",") {
			if strings.TrimSpace(ctrl) == "memory" {
				v1MemRel = cleanCgroupRelPath(cgPath)
				hasV1Mem = true
				break
			}
		}
	}
	return v2Rel, hasV2, v1MemRel, hasV1Mem
}

func cgroupAncestorDirs(baseDir, relSlashPath string) []string {
	if baseDir == "" {
		return nil
	}
	baseDir = filepath.Clean(baseDir)
	rel := cleanCgroupRelPath(relSlashPath)
	if rel == "" {
		return []string{baseDir}
	}
	segs := strings.Split(rel, "/")
	dirs := make([]string, 0, len(segs)+1)
	for i := len(segs); i >= 1; i-- {
		elems := make([]string, 0, i+1)
		elems = append(elems, baseDir)
		elems = append(elems, segs[:i]...)
		dirs = append(dirs, filepath.Join(elems...))
	}
	dirs = append(dirs, baseDir)
	return dirs
}

func parseCgroupLimitValue(raw string) (uint64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "max" {
		return 0, false
	}
	val, err := strconv.ParseUint(s, 10, 64)
	if err != nil || val == 0 || val >= cgroupUnlimitedThreshold {
		return 0, false
	}
	return val, true
}

func minHierarchyLimit(baseDir, relSlashPath, limitFileName string) uint64 {
	var minLimit uint64
	for _, dir := range cgroupAncestorDirs(baseDir, relSlashPath) {
		data, err := os.ReadFile(filepath.Join(dir, limitFileName))
		if err != nil {
			continue
		}
		val, ok := parseCgroupLimitValue(string(data))
		if !ok {
			continue
		}
		if minLimit == 0 || val < minLimit {
			minLimit = val
		}
	}
	return minLimit
}

func detectCgroupMemoryLimit(cgroupRoot string, procSelfCgroup string) uint64 {
	if cgroupRoot == "" {
		return 0
	}
	v2Rel, hasV2, v1Rel, hasV1 := parseCgroupSelfPaths(procSelfCgroup)
	var best uint64
	consider := func(v uint64) {
		if v > 0 && (best == 0 || v < best) {
			best = v
		}
	}

	if hasV2 {
		consider(minHierarchyLimit(cgroupRoot, v2Rel, "memory.max"))
		consider(minHierarchyLimit(filepath.Join(cgroupRoot, "unified"), v2Rel, "memory.max"))
	}
	if hasV1 {
		consider(minHierarchyLimit(filepath.Join(cgroupRoot, "memory"), v1Rel, "memory.limit_in_bytes"))
		consider(minHierarchyLimit(cgroupRoot, v1Rel, "memory.limit_in_bytes"))
	}
	if !hasV2 {
		consider(minHierarchyLimit(cgroupRoot, "", "memory.max"))
	}
	if !hasV1 {
		consider(minHierarchyLimit(filepath.Join(cgroupRoot, "memory"), "", "memory.limit_in_bytes"))
		consider(minHierarchyLimit(cgroupRoot, "", "memory.limit_in_bytes"))
	}
	return best
}
