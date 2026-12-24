package main

import (
	"slices"
	"testing"

	agentebpf "github.com/gihongjo/nefi/internal/agent/ebpf"
)

type testCgroupMap struct{}

func (testCgroupMap) ReplaceAllowedCgroups([]uint64) error { return nil }

func TestSharedProcessScanKeepsAllowListsSeparate(t *testing.T) {
	allow := func(pids ...uint32) agentebpf.PIDFilter {
		return func(pid uint32, exe, comm string) bool {
			return exe == "/app" && comm == "app" && slices.Contains(pids, pid)
		}
	}
	targets := []targetBinding{
		{name: "main", filter: allow(1, 2, 3, 4, 5, 7), cgroups: testCgroupMap{}},
		{name: "TLS", filter: allow(1, 3, 5, 7), cgroups: testCgroupMap{}},
		{name: "gRPC", filter: allow(1, 4, 5, 6)},
	}
	var reads, groups []uint32
	info := func(pid uint32) (string, string, bool) {
		reads = append(reads, pid)
		return "/app", "app", pid != 5 // exited during scan
	}
	cgroup := func(pid uint32) (uint64, bool) {
		groups = append(groups, pid)
		return uint64(pid / 2), pid != 7
	}
	out := scanTargets(targets, 1, []uint32{1, 2, 3, 4, 5, 6, 7, 8}, info, cgroup)
	if !slices.Equal(reads, []uint32{2, 3, 4, 5, 6, 7, 8}) || !slices.Equal(groups, []uint32{2, 3, 4, 7}) {
		t.Fatalf("unexpected /proc reads: metadata=%v cgroup=%v", reads, groups)
	}
	for i, want := range []targetSnapshot{
		{pids: []uint32{2, 3, 4, 7}, cgroups: []uint64{1, 2}},
		{pids: []uint32{3, 7}, cgroups: []uint64{1}},
		{pids: []uint32{4, 6}},
	} {
		if !slices.Equal(out[i].pids, want.pids) || !slices.Equal(out[i].cgroups, want.cgroups) {
			t.Fatalf("%s: got %+v, want %+v", targets[i].name, out[i], want)
		}
	}
}
