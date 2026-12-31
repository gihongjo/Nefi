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
//     → loadNefiTrace(): BPF .o 파일의 프로그램·맵 정의 읽기
//     → loadGroups(): 필수 및 선택 그룹별로 로드하고 tracepoint 연결
//     - connect/accept4  : 소켓 FD를 socket_fds 맵에 등록
//     - write/read       : socket_fds에 있는 FD만 페이로드 캡처
//     - sendto/recvfrom  : 자동 FD 등록 + 페이로드 캡처
//     - close            : socket_fds 및 conn_state 정리
//     → ringbuf.NewReader(): 커널 ringbuf 구독 시작
//
//  2. ReadInto() 반복 호출 (main.go의 루프에서)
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
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync/atomic"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/gihongjo/nefi/internal/model"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target arm64 -cc clang -cflags "-O2 -g -Wall" nefiTrace ../../../bpf/nefi_trace.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64 -cc clang -cflags "-O2 -g -Wall" nefiTrace ../../../bpf/nefi_trace.c

// Loader manages the BPF program lifecycle: load, attach, read events.
type Loader struct {
	objs        nefiTraceMaps
	links       []io.Closer
	reader      *ringbuf.Reader
	unavailable []string
	peak        atomic.Uint64
	pressureAt  uint32
	pressure    atomic.Uint64
	forceInline bool
	trackTCP    bool
	body        *bodyReader
}

// UnavailableGroups is fixed before capture starts.
func (l *Loader) UnavailableGroups() []string {
	return append([]string(nil), l.unavailable...)
}

// New loads the BPF objects, attaches tracepoints, and opens the ring buffer.
func New() (*Loader, error) {
	return NewWithCapture(CaptureOptions{})
}

func NewWithCapture(opts CaptureOptions) (*Loader, error) {
	spec, err := loadNefiTrace()
	if err != nil {
		return nil, err
	}
	return loadWithCapture(spec, opts)
}

func loadWithCapture(spec *ciliumebpf.CollectionSpec, opts CaptureOptions) (*Loader, error) {
	if err := opts.Validate(); err != nil {
		return nil, err
	}
	if opts.TrackTCP && opts.TrackTCPRingMiB != 0 {
		spec.Maps["events"].MaxEntries = uint32(opts.TrackTCPRingMiB) << 20
	}
	logKernelCapabilities()
	kernelTypes, err := forkKernelTypes()
	if err != nil {
		return nil, err
	}
	format, err := tracepointFormat("syscalls/sys_enter_write")
	if err != nil {
		return nil, fmt.Errorf("reading sys_enter_write format: %w", err)
	}
	l := &Loader{forceInline: opts.ForceInline, trackTCP: opts.TrackTCP}
	if err := l.loadGroups(spec, writeHook(format), ciliumebpf.ProgramOptions{KernelTypes: kernelTypes}); err != nil {
		l.Close()
		return nil, err
	}

	reader, err := ringbuf.NewReader(l.objs.Events)
	if err != nil {
		l.Close()
		return nil, fmt.Errorf("opening ring buffer: %w", err)
	}
	l.reader = reader
	l.pressureAt = uint32(reader.BufferSize() / 4 * 3)
	if opts.BodyRingMiB != 0 {
		if err := l.startBodyReader(opts.BodyRingMiB); err != nil {
			l.disableGroup("http-body", err)
		}
	}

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

// EventRecord is owned by one consumer. Reuse it after processing Event;
// neither Event nor its payload may be retained across ReadInto calls.
type EventRecord struct {
	raw       ringbuf.Record
	Event     model.DataEvent
	TCP       model.TCPProof
	TLS       model.TLSProof
	UDPCookie uint64
}

func (rec *EventRecord) decode(b []byte) error {
	rec.TCP = model.TCPProof{}
	rec.TLS = model.TLSProof{}
	rec.UDPCookie = 0
	if len(b) >= 8 && binary.LittleEndian.Uint64(b) == 0xff4e454649000003 {
		if len(b) < 40+64 || b[40+20] > 1 || b[40+21] != byte(model.ProtoDNS) || binary.LittleEndian.Uint64(b[8:]) == 0 {
			return errors.New("invalid UDP envelope")
		}
		rec.UDPCookie = binary.LittleEndian.Uint64(b[8:])
		return decodeEvent(&rec.Event, b[40:])
	}
	if len(b) >= 8 && binary.LittleEndian.Uint64(b) == 0xff4e454649000002 {
		if len(b) < 24+64 || b[24+20] > 1 || b[24+21] != byte(model.ProtoTLS) {
			return errors.New("invalid TLS envelope")
		}
		rec.TLS = model.TLSProof{Binding: binary.LittleEndian.Uint64(b[8:]), Ordinal: binary.LittleEndian.Uint64(b[16:])}
		return decodeEvent(&rec.Event, b[24:])
	}
	if len(b) >= 8 && binary.LittleEndian.Uint64(b) == 0xff4e454649000001 {
		if len(b) < 40+64 || b[40+20] > 1 {
			return errors.New("invalid TCP envelope")
		}
		u64 := binary.LittleEndian.Uint64
		n := binary.LittleEndian.Uint32(b[36:])
		rec.TCP = model.TCPProof{
			Cookie: u64(b[8:]), Position: [2]uint64{u64(b[16:]), u64(b[24:])},
			Generation: binary.LittleEndian.Uint32(b[32:]), Bytes: n & 0x7fffffff,
			Ambiguous: n>>31 != 0, Present: true,
		}
		b = b[40:]
	}
	return decodeEvent(&rec.Event, b)
}

func (l *Loader) ReadInto(rec *EventRecord) error {
	if err := l.reader.ReadInto(&rec.raw); err != nil {
		return fmt.Errorf("reading ring buffer: %w", err)
	}
	if err := rec.decode(rec.raw.RawSample); err != nil {
		return err
	}
	l.observeBacklog(&rec.raw, &rec.Event)
	return nil
}

// Remaining is already sampled by ReadInto, before advancing the consumer.
// Include the current record, the 8-byte kernel header and alignment. Only
// the single reader increases this value; telemetry can only reset it.
func (l *Loader) observeBacklog(rec *ringbuf.Record, event *model.DataEvent) {
	used := uint32(rec.Remaining + ringRecordBytes(len(rec.RawSample)))
	if used >= l.pressureAt {
		// Count only records read at >=75% occupancy. Publish both counts
		// together so a telemetry reset cannot split a record across windows.
		delta := uint64(1)
		if event.Protocol == model.ProtoHTTP && len(event.Payload()) == model.MaxMsgSize {
			delta += 1 << 32
		}
		l.pressure.Add(delta)
	}
	if used > uint32(l.peak.Load()>>32) {
		// Publish one consistent sample, not a pointer to the reused event.
		l.peak.Store(uint64(used)<<32 | uint64(event.Protocol)<<24 | uint64(len(event.Payload())))
	}
}

func ringRecordBytes(sample int) int { return 8 + (sample+7)&^7 }

// RingPeak describes the head record when the reader saw its largest backlog,
// not the event that failed reservation (which never reached the reader).
type RingPeak struct {
	Bytes            uint32
	HeadProtocol     model.Protocol
	HeadCaptureBytes uint32
	PressureReads    uint32
	PressureHTTPMax  uint32
}

func (l *Loader) TakeRingPeak() RingPeak {
	v := l.peak.Swap(0)
	counts := l.pressure.Swap(0)
	return RingPeak{
		Bytes: uint32(v >> 32), HeadProtocol: model.Protocol(v >> 24), HeadCaptureBytes: uint32(v & 0xffffff),
		PressureReads: uint32(counts), PressureHTTPMax: uint32(counts >> 32),
	}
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
	if len(b) < header {
		return fmt.Errorf("unexpected data_event_t size: %d", len(b))
	}
	size := binary.LittleEndian.Uint32(b[16:])
	capture := binary.LittleEndian.Uint16(b[45:])
	n := model.RecordBytes(size, capture)
	if len(b) != header+int(n) {
		return fmt.Errorf("event size %d inconsistent with msg_size %d", len(b), size)
	}
	if capture != model.CaptureInline {
		if size < model.MaxMsgSize || model.Protocol(b[21]) != model.ProtoHTTP {
			return fmt.Errorf("invalid HTTP capture: protocol=%d msg_size=%d", b[21], size)
		}
		switch capture {
		case model.CaptureBodyID, model.CaptureOmitted:
			if model.MsgType(b[22]) != model.MsgUnknown {
				return fmt.Errorf("invalid HTTP continuation type %d", b[22])
			}
		default:
			if n < 4 || string(b[len(b)-4:]) != "\r\n\r\n" {
				return fmt.Errorf("invalid HTTP header capture %d", capture)
			}
		}
	}
	// Erase only the previously populated tail on a long-to-short transition.
	if prev := model.RecordBytes(e.MsgSize, e.Capture); prev > n {
		clear(e.Msg[n:prev])
	}
	e.TimestampNs = binary.LittleEndian.Uint64(b)
	e.PID = binary.LittleEndian.Uint32(b[8:])
	e.FD = binary.LittleEndian.Uint32(b[12:])
	e.MsgSize = size
	e.Direction = b[20]
	e.Protocol = model.Protocol(b[21])
	e.MsgType = model.MsgType(b[22])
	copy(e.Comm[:], b[23:39])
	e.RemoteIP = binary.LittleEndian.Uint32(b[39:])
	e.RemotePort = binary.LittleEndian.Uint16(b[43:])
	e.Capture = capture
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
	s, err := readBPFStats(l.objs.EventStats)
	if err == nil {
		err = l.readBodyStats(&s)
	}
	return s, err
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
		// sched_process_exit may have already removed this PID.
		if err := m.Delete(key); err != nil && !errors.Is(err, ciliumebpf.ErrKeyNotExist) {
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

// ReplaceEnabledProtocols reconciles the main tracepoint BPF protocol allowlist.
func (l *Loader) ReplaceEnabledProtocols(protocols []model.Protocol) error {
	mask, err := model.ProtocolEnableMask(protocols)
	if err != nil {
		return err
	}
	key := uint32(0)
	if l.forceInline && mask != 0 {
		mask |= 1 // HTTP_FORCE_INLINE: bit zero is reserved by ProtocolEnableMask.
	}
	if l.trackTCP && mask != 0 {
		mask |= 1 << 63
	}
	if err := l.objs.ProtocolEnableMask.Put(key, mask); err != nil {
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
	if l.body != nil {
		l.body.Close()
		<-l.body.done
		l.body.ring.Close()
	}
	l.objs.Close()
}
