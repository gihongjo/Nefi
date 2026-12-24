package main

import (
	"fmt"
	"log"
	"time"

	agentebpf "github.com/gihongjo/nefi/internal/agent/ebpf"
)

type targetBinding struct {
	name    string
	pids    allowedPIDReplacer
	cgroups allowedCgroupReplacer // nil for PID-only gRPC uprobes
	filter  agentebpf.PIDFilter
}

type targetSnapshot struct {
	pids    []uint32
	cgroups []uint64
	seen    map[uint64]struct{}
}

func (b targetBinding) initialize(self uint32) {
	snapshots, err := syncTargets([]targetBinding{b}, self)
	if err != nil {
		log.Fatalf("initial allowed target sync failed: %v", err)
	}
	fmt.Printf("[+] %s allowed targets initialised: %d process(es), %d cgroup(s)\n",
		b.name, len(snapshots[0].pids), len(snapshots[0].cgroups))
}

func runAllowedTargetRefresh(main targetBinding, add <-chan targetBinding, self uint32, interval time.Duration) {
	targets := []targetBinding{main}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case target := <-add:
			targets = append(targets, target)
		case <-ticker.C:
			if _, err := syncTargets(targets, self); err != nil {
				log.Fatalf("allowed target sync failed: %v", err)
			}
		}
	}
}

func syncTargets(targets []targetBinding, self uint32) ([]targetSnapshot, error) {
	snapshots := scanTargets(targets, self, agentebpf.HostPIDs(), agentebpf.ProcessInfoForPID, agentebpf.CgroupIDForPID)
	for i, target := range targets {
		if err := target.pids.ReplaceAllowedPIDs(snapshots[i].pids); err != nil {
			return nil, fmt.Errorf("%s PIDs: %w", target.name, err)
		}
		if target.cgroups != nil {
			if err := target.cgroups.ReplaceAllowedCgroups(snapshots[i].cgroups); err != nil {
				return nil, fmt.Errorf("%s cgroups: %w", target.name, err)
			}
		}
	}
	return snapshots, nil
}

// Share only the current process's /proc reads. Each loader makes its own
// policy decision and has a separate deduplication set and allowlists.
func scanTargets(targets []targetBinding, self uint32, pids []uint32,
	info func(uint32) (string, string, bool), cgroup func(uint32) (uint64, bool)) []targetSnapshot {
	out := make([]targetSnapshot, len(targets))
	for _, pid := range pids {
		if pid == self {
			continue
		}
		exe, comm, ok := info(pid)
		if !ok {
			continue
		}
		var id uint64
		var checked, found bool
		for i, target := range targets {
			if !target.filter(pid, exe, comm) {
				continue
			}
			s := &out[i]
			s.pids = append(s.pids, pid)
			if target.cgroups == nil {
				continue
			}
			if !checked {
				id, found = cgroup(pid)
				checked = true
			}
			if !found {
				continue
			}
			if s.seen == nil {
				s.seen = make(map[uint64]struct{})
			}
			if _, exists := s.seen[id]; !exists {
				s.seen[id] = struct{}{}
				s.cgroups = append(s.cgroups, id)
			}
		}
	}
	return out
}
