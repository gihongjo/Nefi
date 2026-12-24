//go:build linux

// Package ebpf는 BPF 프로그램의 로드, tracepoint attach, 이벤트 읽기를 담당한다.
//
// 역할 (loader.go):
//
//	nefi_trace.c를 컴파일한 BPF 오브젝트를 커널에 로드하고,
//	syscall tracepoint에 attach한 뒤 ringbuf에서 이벤트를 읽어 반환한다.
//
// 흐름:
//
//  1. New() 호출
//     → loadNefiTraceObjects(): BPF .o 파일을 커널에 로드
//     → attach(): 각 syscall tracepoint에 BPF 프로그램 연결
//     - connect/accept4  : 소켓 FD를 socket_fds 맵에 등록
//     - write/read       : socket_fds에 있는 FD만 페이로드 캡처
//     - sendto/recvfrom  : 자동 FD 등록 + 페이로드 캡처
//     - close            : socket_fds 및 conn_state 정리
//     → ringbuf.NewReader(): 커널 ringbuf 구독 시작
//
//  2. Read() 반복 호출 (main.go의 루프에서)
//     → 커널이 이벤트를 ringbuf에 쓸 때까지 블로킹
//     → 바이너리 데이터를 model.DataEvent 구조체로 역직렬화해서 반환
//
//  3. EventsMap()/ConnInfoMap()
//     → ssl_loader.go(SSLLoader)가 같은 ringbuf와 remote endpoint map을 공유
//     (uprobe 이벤트와 tracepoint 이벤트가 같은 루프에서 처리됨)
//
// 생성 파일 (go generate로 자동 생성, 커밋됨):
//
//	nefitrace_arm64_bpfel.go  — arm64용 BPF 오브젝트 Go 래퍼
package ebpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log"
	"os"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/gihongjo/nefi/internal/model"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target arm64 -cc clang -cflags "-O2 -g -Wall" nefiTrace ../../../bpf/nefi_trace.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64 -cc clang -cflags "-O2 -g -Wall" nefiTrace ../../../bpf/nefi_trace.c

// Loader manages the BPF program lifecycle: load, attach, read events.
type Loader struct {
	objs   nefiTraceObjects
	links  []link.Link
	reader *ringbuf.Reader
}

// New loads the BPF objects, attaches tracepoints, and opens the ring buffer.
func New() (*Loader, error) {
	logKernelCapabilities()
	kernelTypes, err := forkKernelTypes()
	if err != nil {
		return nil, err
	}
	opts := &ciliumebpf.CollectionOptions{
		Programs: ciliumebpf.ProgramOptions{KernelTypes: kernelTypes},
	}
	var objs nefiTraceObjects
	if err := loadNefiTraceObjects(&objs, opts); err != nil {
		logTracepointHelpers()
		return nil, loadError("main", err)
	}

	l := &Loader{objs: objs}

	if err := l.attach(); err != nil {
		objs.Close()
		return nil, fmt.Errorf("BPF probe=main stage=attach: %w", err)
	}

	reader, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		l.Close()
		return nil, fmt.Errorf("opening ring buffer: %w", err)
	}
	l.reader = reader

	return l, nil
}

func tracepointFormat(event string) ([]byte, error) {
	path := "/events/" + event + "/format"
	format, err := os.ReadFile("/sys/kernel/tracing" + path)
	if err != nil {
		return os.ReadFile("/sys/kernel/debug/tracing" + path)
	}
	return format, nil
}

// attach hooks all BPF programs to their respective tracepoints.
func (l *Loader) attach() error {
	type entry struct {
		group string
		name  string
		prog  *ciliumebpf.Program
	}

	// Dynamic user-buffer capture can suppress sys_enter_write callbacks
	// even after a successful attach. Use exactly one entry hook and retain
	// the same exit handler, socket filter and protocol inference.
	write := entry{"syscalls", "sys_enter_write", l.objs.TpSysEnterWrite}
	format, err := tracepointFormat("syscalls/sys_enter_write")
	if err != nil {
		return fmt.Errorf("reading sys_enter_write format: %w", err)
	}
	if bytes.Contains(format, []byte("field:__data_loc")) {
		write = entry{"raw_syscalls", "sys_enter", l.objs.TpRawEnterWrite}
	}

	// bpf2go generates program fields named in PascalCase from C function names.
	// e.g. tp_sys_enter_connect -> TpSysEnterConnect
	entries := []entry{
		{"sched", "sched_process_fork", l.objs.TpSchedProcessFork},
		{"sched", "sched_process_exit", l.objs.TpSchedProcessExit},
		{"syscalls", "sys_enter_connect", l.objs.TpSysEnterConnect},
		{"syscalls", "sys_enter_accept4", l.objs.TpSysEnterAccept4},
		{"syscalls", "sys_exit_accept4", l.objs.TpSysExitAccept4},
		{"syscalls", "sys_enter_accept", l.objs.TpSysEnterAccept},
		{"syscalls", "sys_exit_accept", l.objs.TpSysExitAccept},
		write,
		{"syscalls", "sys_exit_write", l.objs.TpSysExitWrite},
		{"syscalls", "sys_enter_read", l.objs.TpSysEnterRead},
		{"syscalls", "sys_exit_read", l.objs.TpSysExitRead},
		{"syscalls", "sys_enter_sendto", l.objs.TpSysEnterSendto},
		{"syscalls", "sys_exit_sendto", l.objs.TpSysExitSendto},
		{"syscalls", "sys_enter_sendmsg", l.objs.TpSysEnterSendmsg},
		{"syscalls", "sys_exit_sendmsg", l.objs.TpSysExitSendmsg},
		{"syscalls", "sys_enter_recvfrom", l.objs.TpSysEnterRecvfrom},
		{"syscalls", "sys_exit_recvfrom", l.objs.TpSysExitRecvfrom},
		// recvmsg: Java NIO (Tomcat/Spring Boot) may use this instead of read()
		{"syscalls", "sys_enter_recvmsg", l.objs.TpSysEnterRecvmsg},
		{"syscalls", "sys_exit_recvmsg", l.objs.TpSysExitRecvmsg},
		// writev: scatter-gather write used by libcurl and some runtimes
		{"syscalls", "sys_enter_writev", l.objs.TpSysEnterWritev},
		{"syscalls", "sys_exit_writev", l.objs.TpSysExitWritev},
		// readv: scatter-gather read used by some Java NIO implementations
		{"syscalls", "sys_enter_readv", l.objs.TpSysEnterReadv},
		{"syscalls", "sys_exit_readv", l.objs.TpSysExitReadv},
		{"syscalls", "sys_enter_close", l.objs.TpSysEnterClose},
	}

	for _, e := range entries {
		lnk, err := link.Tracepoint(e.group, e.name, e.prog, nil)
		if err != nil {
			for _, prev := range l.links {
				prev.Close()
			}
			return fmt.Errorf("tracepoint %s/%s: %w", e.group, e.name, err)
		}
		l.links = append(l.links, lnk)
	}
	log.Printf("[BPF] attached=%d write=%s/%s", len(l.links), write.group, write.name)

	return nil
}

// EventRecord is owned by one consumer. Reuse it after processing Event;
// neither Event nor its payload may be retained across ReadInto calls.
type EventRecord struct {
	raw   ringbuf.Record
	Event model.DataEvent
}

func (l *Loader) ReadInto(rec *EventRecord) error {
	if err := l.reader.ReadInto(&rec.raw); err != nil {
		return fmt.Errorf("reading ring buffer: %w", err)
	}
	return decodeEvent(&rec.Event, rec.raw.RawSample)
}

// Read returns an independently owned event.
func (l *Loader) Read() (*model.DataEvent, error) {
	var rec EventRecord
	if err := l.ReadInto(&rec); err != nil {
		return nil, err
	}
	return &rec.Event, nil
}

// data_event_t is packed (remote_ip starts at byte 39). Go's native
// alignment differs. Decode scalars explicitly and bulk-copy the arrays.
func decodeEvent(e *model.DataEvent, b []byte) error {
	const header = 64
	if len(b) != header+model.MaxMsgSize {
		return fmt.Errorf("unexpected data_event_t size: %d", len(b))
	}
	e.TimestampNs = binary.LittleEndian.Uint64(b)
	e.PID = binary.LittleEndian.Uint32(b[8:])
	e.FD = binary.LittleEndian.Uint32(b[12:])
	e.MsgSize = binary.LittleEndian.Uint32(b[16:])
	e.Direction = b[20]
	e.Protocol = model.Protocol(b[21])
	e.MsgType = model.MsgType(b[22])
	copy(e.Comm[:], b[23:39])
	e.RemoteIP = binary.LittleEndian.Uint32(b[39:])
	e.RemotePort = binary.LittleEndian.Uint16(b[43:])
	copy(e.Pad_[:], b[45:47])
	e.RemoteFamily = b[47]
	copy(e.RemoteAddr[:], b[48:header])
	copy(e.Msg[:], b[header:])
	return nil
}

// EventsMap returns the shared ring buffer map so that SSLLoader can route
// uprobe events into the same reader loop as the tracepoint events.
func (l *Loader) EventsMap() *ciliumebpf.Map {
	return l.objs.Events
}

// EventStatsMap returns the shared per-CPU stats map.
func (l *Loader) EventStatsMap() *ciliumebpf.Map {
	return l.objs.EventStats
}

// ConnInfoMap returns the main tracepoint connection endpoint map. SSL uprobes
// reuse it so short-lived processes do not depend on a racy /proc fd lookup.
func (l *Loader) ConnInfoMap() *ciliumebpf.Map {
	return l.objs.ConnInfo
}

// AllowedCgroupsMap returns the main tracepoint cgroup allowlist map.
func (l *Loader) AllowedCgroupsMap() *ciliumebpf.Map {
	return l.objs.AllowedCgroups
}

// BPFStats returns aggregated counters from the shared BPF stats map.
func (l *Loader) BPFStats() (BPFStatsSnapshot, error) {
	if l == nil {
		return BPFStatsSnapshot{}, nil
	}
	return readBPFStats(l.objs.EventStats)
}

func replaceAllowedPIDs(m *ciliumebpf.Map, pids []uint32) error {
	allowed := make(map[uint32]struct{}, len(pids))
	for _, pid := range pids {
		allowed[pid] = struct{}{}
	}

	iter := m.Iterate()
	var key uint32
	var value uint8
	for iter.Next(&key, &value) {
		if _, ok := allowed[key]; ok {
			continue
		}
		if err := m.Delete(key); err != nil {
			return fmt.Errorf("deleting stale allowed pid %d: %w", key, err)
		}
	}
	if err := iter.Err(); err != nil {
		return fmt.Errorf("iterating allowed pids: %w", err)
	}

	value = 1
	for pid := range allowed {
		if err := m.Put(pid, value); err != nil {
			return fmt.Errorf("allowing pid %d: %w", pid, err)
		}
	}
	return nil
}

func replaceAllowedCgroups(m *ciliumebpf.Map, cgroups []uint64) error {
	allowed := make(map[uint64]struct{}, len(cgroups))
	for _, cgroup := range cgroups {
		allowed[cgroup] = struct{}{}
	}

	iter := m.Iterate()
	var key uint64
	var value uint8
	for iter.Next(&key, &value) {
		if _, ok := allowed[key]; ok {
			continue
		}
		if err := m.Delete(key); err != nil {
			return fmt.Errorf("deleting stale allowed cgroup %d: %w", key, err)
		}
	}
	if err := iter.Err(); err != nil {
		return fmt.Errorf("iterating allowed cgroups: %w", err)
	}

	value = 1
	for cgroup := range allowed {
		if err := m.Put(cgroup, value); err != nil {
			return fmt.Errorf("allowing cgroup %d: %w", cgroup, err)
		}
	}
	return nil
}

func replaceEnabledProtocols(m *ciliumebpf.Map, protocols []model.Protocol) error {
	mask, err := model.ProtocolEnableMask(protocols)
	if err != nil {
		return err
	}
	key := uint32(0)
	if err := m.Put(key, mask); err != nil {
		return fmt.Errorf("setting BPF protocol enable mask: %w", err)
	}
	return nil
}

// ReplaceAllowedPIDs atomically reconciles the BPF PID allowlist with pids.
func (l *Loader) ReplaceAllowedPIDs(pids []uint32) error {
	return replaceAllowedPIDs(l.objs.AllowedPids, pids)
}

// ReplaceAllowedCgroups atomically reconciles the BPF cgroup allowlist.
func (l *Loader) ReplaceAllowedCgroups(cgroups []uint64) error {
	return replaceAllowedCgroups(l.objs.AllowedCgroups, cgroups)
}

// ReplaceEnabledProtocols reconciles the main tracepoint BPF protocol allowlist.
func (l *Loader) ReplaceEnabledProtocols(protocols []model.Protocol) error {
	return replaceEnabledProtocols(l.objs.ProtocolEnableMask, protocols)
}

// StopReading unblocks the consumer without closing maps in use by probes.
func (l *Loader) StopReading() {
	if l.reader != nil {
		l.reader.Close()
	}
}

// Close releases all BPF resources.
func (l *Loader) Close() {
	l.StopReading()
	for _, lnk := range l.links {
		lnk.Close()
	}
	l.objs.Close()
}
