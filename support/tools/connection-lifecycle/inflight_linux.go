package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

const slots = 65536

type mapTrial struct {
	Variant                      string `json:"variant"`
	Idle, Half, Full             uint64
	Blocked, Rejected, Recovered int
	IO, Bytes                    uint64
	CPU                          int64
	BareCPU                      int64 `json:",omitempty"`
	Faults                       int   `json:",omitempty"`
}

type report struct {
	Completed, Bytes, Rejected, Full, Nonpositive, Cookie uint64
	Ret                                                   int64
	Generation, Op                                        uint32
}

type flight struct {
	active, receiving, reports *ebpf.Map
	identify                   bool
}

func threadID() uint64 {
	return uint64(os.Getpid())<<32 | uint64(unix.Gettid())
}

func runMapTrial(s scope, r *result) error {
	trial := &mapTrial{Variant: os.Getenv("NEFI_MAP")}
	r.MapTrial = trial
	var split, lazy, bind bool
	switch trial.Variant {
	case "meter", "split":
		split = true
	case "dynamic":
		split, lazy = true, true
	case "shared":
	case "lazy":
		lazy = true
	case "bound":
		bind = true
	case "lazy-bound":
		lazy, bind = true, true
	default:
		return errors.New("unknown NEFI_MAP variant")
	}
	object := "/work/single.o"
	if split {
		object = "/work/split.o"
	}
	if trial.Variant == "meter" {
		if os.Getenv("NEFI_MAP_COST") != "1" {
			return errors.New("meter control requires cost mode")
		}
		object = "/work/meter.o"
	}
	spec, err := ebpf.LoadCollectionSpec(object)
	if err != nil {
		return err
	}
	if lazy {
		spec.Maps["active"].Flags = unix.BPF_F_NO_PREALLOC
		if split {
			spec.Maps["receiving"].Flags = unix.BPF_F_NO_PREALLOC
		} else {
			spec.Maps["active"].MaxEntries = 2 * slots
		}
	}
	var enabled uint32
	if bind {
		enabled = 1
	} else {
		for name, p := range spec.Programs {
			if p.Type == ebpf.Tracing {
				delete(spec.Programs, name)
			}
		}
	}
	calls := [8]uint32{unix.SYS_WRITE, unix.SYS_READ, unix.SYS_WRITEV, unix.SYS_READV,
		unix.SYS_SENDTO, unix.SYS_RECVFROM, unix.SYS_SENDMSG, unix.SYS_RECVMSG}
	if err := spec.RewriteConstants(map[string]interface{}{
		"calls": calls, "ns_dev": s.Device, "ns_ino": s.Inode, "target": s.TGID, "identify": enabled,
	}); err != nil {
		return err
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return err
	}
	defer coll.Close()
	f := flight{coll.Maps["active"], coll.Maps["receiving"], coll.Maps["reports"], bind}
	if (split && (f.receiving == nil || f.active.ValueSize() != 24)) ||
		(!split && (f.receiving != nil || f.active.ValueSize() != 40)) {
		return errors.New("unexpected pending map layout")
	}
	p, err := newPair()
	if err != nil {
		return err
	}
	defer p.close()
	if trial.Variant == "meter" {
		if trial.BareCPU, err = cpuWindow(p, nil); err != nil {
			return err
		}
	}
	for name, p := range coll.Programs {
		section := spec.Programs[name].SectionName
		r.Loaded = append(r.Loaded, section)
		var l link.Link
		if tp, ok := strings.CutPrefix(section, "raw_tp/"); ok {
			l, err = link.AttachRawTracepoint(link.RawTracepointOptions{Name: tp, Program: p})
		} else {
			l, err = link.AttachTracing(link.TracingOptions{Program: p})
		}
		if err != nil {
			return fmt.Errorf("attach %s: %w", section, err)
		}
		defer l.Close()
		r.Attached = append(r.Attached, section)
	}
	if trial.Idle, err = f.memory(); err != nil {
		return err
	}
	// Map.Info reads /proc/self/fdinfo. Arm only after those file reads.
	if err := f.reports.Put(threadID(), report{}); err != nil {
		return err
	}
	if os.Getenv("NEFI_MAP_COST") == "1" {
		if err := f.measure(p, trial); err != nil {
			return err
		}
		r.Checks = append(r.Checks, "exact paired syscall count and signed return bytes")
		return nil
	}
	if err := f.matrix(p, trial); err != nil {
		return fmt.Errorf("syscall matrix: %w", err)
	}
	r.Checks = append(r.Checks, "eight syscall kinds, exact returns and no residual state")
	if err := f.interrupt(p); err != nil {
		return fmt.Errorf("interrupted read: %w", err)
	}
	r.Checks = append(r.Checks, "concurrent duplex, EINTR, retry and thread exit cleanup")
	if f.receiving == nil {
		if err := f.faults(p, trial); err != nil {
			return fmt.Errorf("damaged in-flight state: %w", err)
		}
		r.Checks = append(r.Checks, "injected missing and mismatched state cannot complete a read")
	}
	if err := f.pressure(p, trial); err != nil {
		return fmt.Errorf("pressure: %w", err)
	}
	r.Checks = append(r.Checks, "admission at directional and aggregate capacity; recovery after delete")
	return nil
}

func (f flight) memory() (uint64, error) {
	var total uint64
	for _, m := range []*ebpf.Map{f.active, f.receiving} {
		if m == nil {
			continue
		}
		info, err := m.Info()
		if err != nil {
			return 0, err
		}
		n, ok := info.Memlock()
		if !ok {
			return 0, errors.New("memlock unavailable")
		}
		total += n
	}
	return total, nil
}

func cpuWindow(p pair, reports *ebpf.Map) (int64, error) {
	for i := 0; i < 500; i++ {
		if err := exchange(p.client, p.server); err != nil {
			return 0, err
		}
	}
	if reports != nil {
		if err := reports.Put(threadID(), report{}); err != nil {
			return 0, err
		}
	}
	var start, end unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_PROCESS_CPUTIME_ID, &start); err != nil {
		return 0, err
	}
	for i := 0; i < sampleIO/2; i++ {
		if err := exchange(p.client, p.server); err != nil {
			return 0, err
		}
	}
	if err := unix.ClockGettime(unix.CLOCK_PROCESS_CPUTIME_ID, &end); err != nil {
		return 0, err
	}
	return end.Nano() - start.Nano(), nil
}

func (f flight) measure(p pair, t *mapTrial) error {
	ns, err := cpuWindow(p, f.reports)
	if err != nil {
		return err
	}
	var v report
	if err := f.reports.Lookup(threadID(), &v); err != nil {
		return err
	}
	t.CPU, t.IO, t.Bytes = ns, v.Completed, v.Bytes
	if t.CPU <= 0 || t.IO != sampleIO || t.Bytes != sampleIO || v.Full+v.Nonpositive+v.Rejected != 0 {
		return fmt.Errorf("invalid cost window: %+v", t)
	}
	return f.empty(threadID())
}

func (f flight) empty(key uint64) error {
	for _, m := range []*ebpf.Map{f.active, f.receiving} {
		if m != nil {
			if val, err := m.LookupBytes(key); err != nil || val != nil {
				return errors.New("pending entry survived exit")
			}
		}
	}
	return nil
}

func (f flight) matrix(p pair, t *mapTrial) error {
	key := threadID()
	client, err := socketCookie(p.client)
	if err != nil {
		return err
	}
	server, err := socketCookie(p.server)
	if err != nil {
		return err
	}
	var data [64]byte
	for op := uint32(1); op <= 8; op++ {
		// A lost completion or recycled TID must be overwritten by the next
		// entry. Poison all fields including the operation and cookie.
		m := f.active
		if op%2 == 0 && f.receiving != nil {
			m = f.receiving
		}
		if err := m.Put(key, []byte(strings.Repeat("\xff", int(m.ValueSize())))); err != nil {
			return err
		}
		size := int((op+1)/2) * 7
		buf := data[:size]
		var n int
		switch op {
		case 1:
			n, err = unix.Write(p.client, buf)
		case 2:
			n, err = unix.Read(p.server, data[:])
		case 3:
			n, err = unix.Writev(p.client, [][]byte{buf[:3], buf[3:]})
		case 4:
			n, err = unix.Readv(p.server, [][]byte{buf[:3], buf[3:]})
		case 5:
			err = unix.Sendto(p.client, buf, 0, nil)
			n = size
		case 6:
			n, _, err = unix.Recvfrom(p.server, data[:], 0)
		case 7:
			n, err = unix.SendmsgN(p.client, buf, nil, nil, 0)
		case 8:
			n, _, _, _, err = unix.Recvmsg(p.server, data[:], nil, 0)
		}
		if err != nil || n != size {
			return fmt.Errorf("op %d, userspace length %d: %v", op, n, err)
		}
		t.IO++
		t.Bytes += uint64(n)
		var v report
		if err := f.reports.Lookup(key, &v); err != nil {
			return err
		}
		cookie := client
		if op%2 == 0 {
			cookie = server
		}
		if v.Op != op || v.Ret != int64(n) || v.Bytes != t.Bytes || v.Completed != t.IO ||
			v.Full+v.Rejected+v.Nonpositive != 0 || (f.identify && v.Cookie != cookie) {
			return fmt.Errorf("op %d: got op=%d ret=%d bytes=%d rejected=%d full=%d",
				op, v.Op, v.Ret, v.Bytes, v.Rejected, v.Full)
		}
		if err := f.empty(key); err != nil {
			return err
		}
	}
	return nil
}

func waitKey(m *ebpf.Map, key uint64, present bool) error {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		val, err := m.LookupBytes(key)
		if err != nil {
			return err
		}
		if (val != nil) == present {
			return nil
		}
		time.Sleep(time.Millisecond)
	}
	return fmt.Errorf("expected pending presence=%t", present)
}

func (f flight) interrupt(p pair) error {
	m := f.receiving
	if m == nil {
		m = f.active
	}
	ready := make(chan uint64, 1)
	done := make(chan error, 1)
	defer func() { <-done }()
	go func() {
		defer close(done)
		// Exit locked: Go terminates this thread. Leave a synthetic orphan
		// after retry so sched_process_exit must remove it before TID reuse.
		runtime.LockOSThread()
		key := threadID()
		err := f.reports.Put(key, report{})
		ready <- key
		if err == nil {
			var b [1]byte
			_, err = unix.Read(p.client, b[:])
			if !errors.Is(err, unix.EINTR) {
				done <- fmt.Errorf("expected EINTR, got %v", err)
				return
			}
			err = f.empty(key)
			if err == nil {
				var n int
				n, err = unix.Read(p.client, b[:])
				if err == nil && (n != 1 || b[0] != 42) {
					err = errors.New("unexpected retry result")
				}
			}
		}
		if err == nil {
			err = f.empty(key)
		}
		if err == nil {
			err = m.Put(key, make([]byte, m.ValueSize()))
		}
		done <- err
	}()
	key := <-ready
	if uint32(key) == uint32(os.Getpid()) {
		return errors.New("thread-exit fixture got the non-exiting initial thread")
	}
	if err := waitKey(m, key, true); err != nil {
		return err
	}
	if err := exchange(p.client, p.server); err != nil {
		return err
	}
	var other report
	if err := f.reports.Lookup(threadID(), &other); err != nil {
		return err
	}
	if other.Completed != 10 || other.Bytes != 142 || other.Full+other.Rejected != 0 {
		return errors.New("duplex traffic lost while another thread was blocked")
	}
	if err := unix.Tgkill(os.Getpid(), int(uint32(key)), unix.SIGURG); err != nil {
		return err
	}
	deadline := time.Now().Add(2 * time.Second)
	var v report
	for {
		if err := f.reports.Lookup(key, &v); err != nil {
			return err
		}
		if v.Nonpositive == 1 && v.Ret == -int64(unix.EINTR) {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("missing EINTR return: ret=%d", v.Ret)
		}
		time.Sleep(time.Millisecond)
	}
	if n, err := unix.Write(p.server, []byte{42}); err != nil || n != 1 {
		return fmt.Errorf("retry release n=%d: %v", n, err)
	}
	if err := <-done; err != nil {
		return err
	}
	if err := waitKey(m, key, false); err != nil {
		_, stat := os.Stat(fmt.Sprintf("/proc/self/task/%d", uint32(key)))
		return fmt.Errorf("thread-exit cleanup (thread still live=%v): %w", stat == nil, err)
	}
	if err := f.reports.Lookup(key, &v); err != nil {
		return err
	}
	if v.Completed != 1 || v.Bytes != 1 || v.Op != 2 || v.Nonpositive != 1 || v.Rejected+v.Full != 0 {
		return errors.New("interrupted call leaked into retry")
	}
	return nil
}

// Corrupt an actual outstanding read after TCP entry and before its peer
// writes. The application still receives one byte; the observer must abstain.
func (f flight) faults(p pair, t *mapTrial) error {
	type pending struct {
		Reserved   [3]uint64
		Cookie     uint64
		Generation uint32
		Op, Stage  uint16
	}
	cases := []string{"missing", "direction", "kind"}
	if f.identify {
		cases = append(cases, "generation", "cookie")
	}
	for _, fault := range cases {
		ready, done := make(chan uint64, 1), make(chan error, 1)
		go func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			key := threadID()
			err := f.reports.Put(key, report{})
			ready <- key
			if err == nil {
				var b [1]byte
				var n int
				n, err = unix.Read(p.client, b[:])
				if err == nil && (n != 1 || b[0] != 42) {
					err = errors.New("fault fixture short read")
				}
			}
			done <- err
		}()
		key := <-ready
		change := func() error {
			if err := waitKey(f.active, key, true); err != nil {
				return err
			}
			var v pending
			deadline := time.Now().Add(2 * time.Second)
			for {
				if err := f.active.Lookup(key, &v); err != nil {
					return err
				}
				if v.Op == 2 && (!f.identify || v.Stage == 1 && v.Cookie != 0) {
					break
				}
				if time.Now().After(deadline) {
					return errors.New("no live read evidence")
				}
				time.Sleep(time.Millisecond)
			}
			switch fault {
			case "missing":
				return f.active.Delete(key)
			case "direction":
				v.Op = 1
			case "kind":
				v.Op = 4 // readv instead of read, same direction
			case "generation":
				v.Generation++
			case "cookie":
				v.Cookie++
			}
			return f.active.Update(key, v, ebpf.UpdateExist)
		}()
		n, writeErr := unix.Write(p.server, []byte{42})
		readErr := <-done
		if change != nil || n != 1 || writeErr != nil || readErr != nil {
			return fmt.Errorf("%s: change=%v write=%v read=%v", fault, change, writeErr, readErr)
		}
		var v report
		if err := f.reports.Lookup(key, &v); err != nil {
			return err
		}
		want := uint64(1)
		if fault == "missing" {
			want = 0
		}
		if v.Completed+v.Bytes+v.Full+v.Nonpositive != 0 || v.Rejected != want {
			return fmt.Errorf("invalid handling of %s", fault)
		}
		if err := f.empty(key); err != nil {
			return err
		}
		t.Faults++
	}
	return nil
}

// Fill exact production-sized maps with inert, impossible namespace keys.
// The actual writer and reader then probe admission without spawning 131k tasks.
func fill(m *ebpf.Map, start int) error {
	keys := make([]uint64, 1024)
	var values interface{} = make([][40]byte, len(keys))
	if m.ValueSize() == 24 {
		values = make([][24]byte, len(keys))
	}
	for base := start; base < start+slots; base += len(keys) {
		for i := range keys {
			keys[i] = uint64(base + i + 1)
		}
		n, err := m.BatchUpdate(keys, values, nil)
		if err != nil || n != len(keys) {
			return fmt.Errorf("fill at %d inserted %d: %v", base, n, err)
		}
	}
	return nil
}

func (f flight) pressure(p pair, t *mapTrial) error {
	check := func(accepted uint64) error {
		if err := f.reports.Put(threadID(), report{}); err != nil {
			return err
		}
		if err := exchange(p.client, p.server); err != nil {
			return err
		}
		var v report
		if err := f.reports.Lookup(threadID(), &v); err != nil {
			return err
		}
		if v.Completed != accepted || v.Bytes != accepted || v.Full != 2-accepted || v.Rejected+v.Nonpositive != 0 ||
			(accepted == 1 && v.Op != 2) {
			return fmt.Errorf("expected %d, completed=%d full=%d rejected=%d", accepted, v.Completed, v.Full, v.Rejected)
		}
		return f.empty(threadID())
	}
	if err := fill(f.active, 0); err != nil {
		return err
	}
	var err error
	t.Half, err = f.memory()
	if err != nil {
		return err
	}
	second := f.receiving
	switch {
	case second != nil:
		t.Blocked = 1
	case f.active.MaxEntries() == slots:
		t.Blocked = 2
	default:
		second = f.active
	}
	if err := check(uint64(2 - t.Blocked)); err != nil {
		return err
	}
	if second != nil {
		if err := fill(second, slots); err != nil {
			return err
		}
	}
	t.Full, err = f.memory()
	if err != nil {
		return err
	}
	if err := check(0); err != nil {
		return err
	}
	t.Rejected = 2
	if err := f.active.Delete(uint64(1)); err != nil {
		return err
	}
	if f.receiving != nil {
		if err := f.receiving.Delete(uint64(slots + 1)); err != nil {
			return err
		}
	}
	if err := check(2); err != nil {
		return err
	}
	t.Recovered = 2
	return nil
}
