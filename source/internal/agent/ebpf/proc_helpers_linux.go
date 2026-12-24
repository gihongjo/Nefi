//go:build linux

package ebpf

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const (
	hostCgroupRootEnv   = "NEFI_HOST_CGROUP_ROOT"
	hostSysFSCgroupRoot = "/host/sys/fs/cgroup"
	sysFSCgroupRoot     = "/sys/fs/cgroup"
)

func parseProcPID(pid string) (uint32, bool) {
	pid64, err := strconv.ParseUint(pid, 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(pid64), true
}

func readProcComm(pid string) string {
	data, err := os.ReadFile("/proc/" + pid + "/comm")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// ProcessInfoForPID returns executable path and comm for a host PID.
func ProcessInfoForPID(pid uint32) (exePath, comm string, ok bool) {
	pidStr := strconv.FormatUint(uint64(pid), 10)
	exePath, err := os.Readlink("/proc/" + pidStr + "/exe")
	if err != nil {
		return "", "", false
	}
	return exePath, readProcComm(pidStr), true
}

// CgroupIDForPID returns the current cgroup id used by bpf_get_current_cgroup_id.
func CgroupIDForPID(pid uint32) (uint64, bool) {
	pidStr := strconv.FormatUint(uint64(pid), 10)
	f, err := os.Open("/proc/" + pidStr + "/cgroup")
	if err != nil {
		return 0, false
	}
	defer f.Close()
	return cgroupIDFromProcCgroup(f, cgroupRoot())
}

type procCgroupEntry struct {
	controllers string
	path        string
}

func cgroupIDFromProcCgroup(r io.Reader, root string) (uint64, bool) {
	scanner := bufio.NewScanner(r)
	fallbacks := make([]procCgroupEntry, 0, 1)
	for scanner.Scan() {
		parts := strings.SplitN(scanner.Text(), ":", 3)
		if len(parts) != 3 || parts[2] == "" {
			continue
		}
		entry := procCgroupEntry{controllers: parts[1], path: parts[2]}
		if entry.controllers == "" {
			if id, ok := statCgroupID(root, entry); ok {
				return id, true
			}
			continue
		}
		fallbacks = append(fallbacks, entry)
	}
	for _, entry := range fallbacks {
		if id, ok := statCgroupID(root, entry); ok {
			return id, true
		}
	}
	return 0, false
}

func statCgroupID(root string, entry procCgroupEntry) (uint64, bool) {
	for _, candidate := range cgroupPathCandidates(root, entry) {
		info, err := os.Stat(candidate)
		if err != nil {
			continue
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			continue
		}
		return stat.Ino, true
	}
	return 0, false
}

func cgroupPathCandidates(root string, entry procCgroupEntry) []string {
	cleanPath := strings.TrimPrefix(filepath.Clean("/"+entry.path), "/")
	if cleanPath == "." {
		cleanPath = ""
	}
	candidates := []string{filepath.Join(root, cleanPath)}
	if entry.controllers != "" {
		for _, controller := range strings.Split(entry.controllers, ",") {
			controller = strings.TrimSpace(controller)
			if controller == "" {
				continue
			}
			candidates = append(candidates, filepath.Join(root, controller, cleanPath))
		}
	}
	return dedupeStrings(candidates)
}

func dedupeStrings(values []string) []string {
	out := values[:0]
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

func cgroupRoot() string {
	if root := strings.TrimSpace(os.Getenv(hostCgroupRootEnv)); root != "" {
		return root
	}
	if info, err := os.Stat(hostSysFSCgroupRoot); err == nil && info.IsDir() {
		return hostSysFSCgroupRoot
	}
	return sysFSCgroupRoot
}
