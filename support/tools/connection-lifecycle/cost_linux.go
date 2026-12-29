package main

import (
	"errors"
	"fmt"
	"runtime"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

const sampleIO = 40000

type costResult struct {
	IO       int               `json:"io_per_window"`
	CPU      map[string]int64  `json:"process_cpu_ns"`
	MapBytes map[uint32]uint64 `json:"map_memlock_bytes"`
}

// One disposable map at a time. Compare the current args_t, adding only
// a cookie, and adding a cookie + 32-bit generation rounded to 8 bytes.
func mapCost(valueSize uint32) (uint64, error) {
	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 8, ValueSize: valueSize, MaxEntries: 65536})
	if err != nil {
		return 0, err
	}
	defer m.Close()
	info, err := m.Info()
	if err != nil {
		return 0, err
	}
	size, ok := info.Memlock()
	if !ok {
		return 0, errors.New("kernel did not provide map memlock")
	}
	return size, nil
}

// The same thread, socket pair and userspace loop run before, during, and
// after attach. This measures the generator plus hooks, not the agent.
func measureCost(m *ebpf.Map, programs []*ebpf.Program, r *result) error {
	c := &costResult{IO: sampleIO, CPU: make(map[string]int64), MapBytes: make(map[uint32]uint64)}
	for _, size := range []uint32{24, 32, 40} {
		mem, err := mapCost(size)
		if err != nil {
			return err
		}
		c.MapBytes[size] = mem
	}
	p, err := newPair()
	if err != nil {
		return err
	}
	defer p.close()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	key := uint32(unix.Gettid())
	if err := m.Put(key, evidence{}); err != nil {
		return err
	}
	for _, phase := range []string{"before", "attached", "after"} {
		if err := costWindow(m, key, p, programs, phase, c, r); err != nil {
			return fmt.Errorf("%s: %w", phase, err)
		}
	}
	r.Cost = c
	r.Checks = append(r.Checks, "paired hook CPU: no completions before/after; exact attached count")
	return nil
}

func costWindow(m *ebpf.Map, key uint32, p pair, programs []*ebpf.Program, phase string, c *costResult, r *result) error {
	want := uint32(0)
	if phase == "attached" {
		for i, prog := range programs {
			l, err := link.AttachTracing(link.TracingOptions{Program: prog})
			if err != nil {
				return err
			}
			defer l.Close()
			r.Attached = append(r.Attached, r.Loaded[i])
		}
		want = sampleIO
	}
	for i := 0; i < 500; i++ {
		if err := exchange(p.client, p.server); err != nil {
			return err
		}
	}
	if err := m.Put(key, evidence{}); err != nil {
		return err
	}
	var start, end unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_PROCESS_CPUTIME_ID, &start); err != nil {
		return err
	}
	for i := 0; i < sampleIO/2; i++ {
		if err := exchange(p.client, p.server); err != nil {
			return err
		}
	}
	if err := unix.ClockGettime(unix.CLOCK_PROCESS_CPUTIME_ID, &end); err != nil {
		return err
	}
	c.CPU[phase] = end.Nano() - start.Nano()
	var ev evidence
	if err := m.Lookup(key, &ev); err != nil {
		return err
	}
	if ev.Completed != want || ev.Stage != 0 || c.CPU[phase] <= 0 {
		return fmt.Errorf("invalid window: completed=%d want=%d stage=%d", ev.Completed, want, ev.Stage)
	}
	return nil
}
