//go:build nefi_diagnostic

package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/ringbuf"
	agentebpf "github.com/gihongjo/nefi/internal/agent/ebpf"
	agentgrpc "github.com/gihongjo/nefi/internal/agent/grpc"
	agentk8s "github.com/gihongjo/nefi/internal/agent/k8s"
	agentmetrics "github.com/gihongjo/nefi/internal/agent/metrics"
	agentpolicy "github.com/gihongjo/nefi/internal/agent/policy"
	"github.com/gihongjo/nefi/internal/model"
	"golang.org/x/sys/unix"
)

type latency struct {
	Count, TotalNS, MaxNS   uint64
	buckets                 [65]uint64
	P99UpperNS, P999UpperNS uint64
}

func (l *latency) observe(ns uint64) {
	l.Count++
	l.TotalNS += ns
	l.MaxNS = max(l.MaxNS, ns)
	l.buckets[bits.Len64(ns)]++
}

func (l *latency) finish() {
	if l.Count == 0 {
		return
	}
	var count uint64
	for i, n := range l.buckets {
		before := count
		count += n
		if before*100 < 99*l.Count && count*100 >= 99*l.Count {
			l.P99UpperNS = (1 << i) - 1
		}
		if count*1000 >= 999*l.Count {
			l.P999UpperNS = (1 << i) - 1
			return
		}
	}
}

// Scheduler histograms sample runnable goroutines across the entire process,
// not just the reader. Use fresh sample storage for each snapshot.
func schedulerSample() *metrics.Float64Histogram {
	s := []metrics.Sample{{Name: "/sched/latencies:seconds"}}
	metrics.Read(s)
	return s[0].Value.Float64Histogram()
}

type lossReport struct {
	lossCase
	InvalidSequence                                                        uint64
	BodyMode                                                               string
	BodyOmitted, BodySubmitted, BodyDropped, BodyRead, MainBytes           uint64
	PausedUS                                                               int64
	GenerationUS, SourceCPUUS, CaptureUS                                   int64
	CPUUS, ThrottledUS, Throttles, GCPauseNS, GCs                          uint64
	ReceiptCPUUS, ReceiptUS                                                uint64
	Submitted, Failed, Read, Filtered, Sent, Dropped, Received, MaxPending uint64
	PeakBytes                                                              int
	RingBytes                                                              int
	ReaderBufferBytes                                                      int
	AllocatedBytes                                                         uint64
	HeapAllocBytes, PeakRSSKiB, MemoryCurrentBytes                         uint64
	Procs                                                                  int
	DNSRead, DNSFailed                                                     uint64
	SetupFiltered                                                          uint64
	Completed, Suppressed, Mismatched                                      uint64
	SchedSamples, SchedOver1MS, PressureReads, GapPeakBytes                uint64
	BackloggedGap, Decode                                                  latency
	Wait, Policy, Proc, Semantic, Enqueue                                  latency
}

func fixtureDial(t *testing.T, address string) net.Conn {
	deadline := time.Now().Add(10 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp4", address, time.Second)
		if err == nil {
			return conn
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestLossDiagnostic(t *testing.T) {
	if os.Getenv("NEFI_LOSS_ROLE") != "agent" {
		t.Skip()
	}
	var cases []lossCase
	requireOK(t, json.Unmarshal([]byte(os.Getenv("NEFI_LOSS_CASES")), &cases))
	if len(cases) == 0 {
		t.Fatal("empty profile")
	}
	debug.SetMemoryLimit(256 << 20 * 70 / 100)
	control := fixtureDial(t, controlAddress)
	defer control.Close()
	var pid uint32
	requireOK(t, json.NewDecoder(control).Decode(&pid))
	var ringMiB int
	if value := os.Getenv("NEFI_LOSS_RING_MIB"); value != "" {
		var err error
		ringMiB, err = strconv.Atoi(value)
		requireOK(t, err)
	}
	opts := agentebpf.CaptureOptions{TrackTCP: os.Getenv("NEFI_LOSS_TCP") == "1"}
	switch os.Getenv("NEFI_LOSS_BODY_MODE") {
	case "inline":
		opts.ForceInline = true
	case "on":
		opts.BodyRingMiB = 8
	case "", "off":
	default:
		t.Fatal("invalid HTTP body mode")
	}
	configureCaptureProcs(opts.BodyRingMiB != 0)
	loader, err := agentebpf.NewDiagnosticLoader(ringMiB, opts)
	requireOK(t, err)
	defer loader.Close()
	btf.FlushKernelSpec()
	protocols := []model.Protocol{model.ProtoHTTP}
	if mask := os.Getenv("NEFI_LOSS_STREAM_MASK"); mask == "1" || mask == "all" {
		protocols = []model.Protocol{model.ProtoHTTP, model.ProtoHTTP2, model.ProtoRedis, model.ProtoDNS,
			model.ProtoPgSQL, model.ProtoMySQL, model.ProtoKafka, model.ProtoAMQP}
		if mask == "all" {
			protocols = append(protocols, model.ProtoNATS, model.ProtoMongo, model.ProtoCQL)
		}
	} else if cases[0].DNS {
		protocols = append(protocols, model.ProtoDNS)
	}
	requireOK(t, loader.ReplaceEnabledProtocols(protocols))
	for _, c := range cases {
		// Keep trials away from quota debt of the preceding trial.
		time.Sleep(150 * time.Millisecond)
		runLossCase(t, c, control, loader, pid)
	}
}

func allowFixture(t *testing.T, loader *agentebpf.Loader, pids []uint32) {
	// Never accept a host process merely because the generator supplied its PID.
	for _, file := range []string{"exe", "ns/net"} {
		self, err := os.Stat("/proc/self/" + file)
		requireOK(t, err)
		for _, pid := range pids {
			other, err := os.Stat(fmt.Sprintf("/proc/%d/%s", pid, file))
			requireOK(t, err)
			if pid <= 1 || pid == uint32(os.Getpid()) || !os.SameFile(self, other) {
				t.Fatal("unexpected source process")
			}
		}
	}
	requireOK(t, loader.ReplaceAllowedPIDs(pids))
}

// A/B only: one reader, one ordered analyzer. A full queue blocks the reader,
// so the only possible source of loss remains the instrumented kernel ring.
func splitReader(reader *ringbuf.Reader, report *lossReport, stop <-chan struct{}) func(*ringbuf.Record) error {
	const slots = 256
	free := make(chan *ringbuf.Record, slots)
	ready := make(chan *ringbuf.Record, slots)
	pool := make([]ringbuf.Record, slots)
	for i := range pool {
		free <- &pool[i]
	}
	var terminal error
	go func() {
		defer close(ready)
		for {
			select {
			case <-stop:
				return
			case rec := <-free:
				if err := reader.ReadInto(rec); err != nil {
					terminal = err
					return
				}
				ready <- rec
			}
		}
	}()
	var prev *ringbuf.Record
	return func(raw *ringbuf.Record) error {
		if prev != nil {
			free <- prev
		}
		prev = <-ready
		if prev == nil {
			for i := range pool {
				report.ReaderBufferBytes += cap(pool[i].RawSample)
			}
			return terminal
		}
		*raw = *prev
		return nil
	}
}

func runLossCase(t *testing.T, c lossCase, control net.Conn, loader *agentebpf.Loader, pid uint32) {
	r := lossReport{lossCase: c, BodyMode: os.Getenv("NEFI_LOSS_BODY_MODE")}
	r.Procs = runtime.GOMAXPROCS(0)
	reader := loader.DiagnosticReader()
	r.RingBytes = reader.BufferSize()
	pids := []uint32{pid}
	if c.Children > 0 {
		requireOK(t, loader.ReplaceAllowedPIDs(nil))
		requireOK(t, control.SetDeadline(time.Now().Add(15*time.Second)))
		requireOK(t, json.NewEncoder(control).Encode(c))
		requireOK(t, json.NewDecoder(control).Decode(&pids))
		if len(pids) != c.Children {
			t.Fatal("missing fixture process")
		}
	}
	allowFixture(t, loader, pids)
	resolver := agentk8s.DiagnosticResolver(pids...)
	policy := agentpolicy.New(agentpolicy.Config{})
	parser := newSemanticEnricher()
	var mix *protocolMix
	if c.Protocols {
		mix = newProtocolMix()
	}
	counters := new(agentmetrics.Counters)
	var sender *agentgrpc.Sender
	var expected receipt
	var sink net.Conn
	startSink := func() {
		sink = fixtureDial(t, receiptAddress)
		requireOK(t, sink.SetDeadline(time.Now().Add(100*time.Second)))
		var ready bool
		requireOK(t, json.NewDecoder(sink).Decode(&ready))
	}
	if c.Stage == "full" {
		if !c.Offline {
			startSink()
		}
		sender = agentgrpc.New(sinkAddress, "fixture", agentgrpc.Options{Metrics: counters})
	}
	before, err := loader.BPFStats()
	requireOK(t, err)
	var mem0, mem1 runtime.MemStats
	sched0 := schedulerSample().Counts
	runtime.ReadMemStats(&mem0)
	path := cpuStatPath()
	cpu0 := readCPUStat(path)
	deadline := time.Now().Add(time.Duration(c.Millis)*time.Millisecond + 20*time.Second)
	requireOK(t, control.SetDeadline(deadline))
	reader.SetDeadline(deadline)
	start := time.Now()
	read := reader.ReadInto
	if c.Split {
		stop := make(chan struct{})
		defer close(stop)
		read = splitReader(reader, &r, stop)
	}
	if c.Children > 0 {
		requireOK(t, json.NewEncoder(control).Encode(true))
	} else {
		requireOK(t, json.NewEncoder(control).Encode(c))
	}
	done := make(chan error, 1)
	go func() {
		var timing trafficTiming
		err := json.NewDecoder(control).Decode(&timing)
		r.GenerationUS, r.SourceCPUUS = timing.ElapsedUS, timing.SourceCPUUS
		flushErr := reader.Flush()
		done <- errors.Join(err, flushErr)
	}()
	var raw ringbuf.Record
	var record agentebpf.EventRecord
	last := make([]uint64, len(pids))
	var previousNS uint64
	var lastRead time.Time
	var backlog int
	var continuations uint64
readLoop:
	for {
		if c.PauseMS > 0 && r.Read == 2000 {
			// Controlled stall after a known number of reads.
			pause := time.Now()
			time.Sleep(time.Duration(c.PauseMS) * time.Millisecond)
			r.PausedUS = time.Since(pause).Microseconds()
		}
		err := read(&raw)
		if errors.Is(err, ringbuf.ErrFlushed) {
			break
		}
		requireOK(t, err)
		r.Read++
		stride := 8 + (len(raw.RawSample)+7)&^7
		r.MainBytes += uint64(stride)
		used := raw.Remaining + stride
		r.PeakBytes = max(r.PeakBytes, used)
		var tick time.Time
		if !c.Light {
			tick = time.Now()
			if used >= r.RingBytes*3/4 {
				r.PressureReads++
			}
			// Ignore idle waits for the producer when the previous read
			// drained the ring. Include scheduling stalls and work in between.
			if backlog > 0 {
				gap := uint64(tick.Sub(lastRead))
				if gap > r.BackloggedGap.MaxNS {
					r.GapPeakBytes = uint64(used)
				}
				r.BackloggedGap.observe(gap)
			}
			lastRead, backlog = tick, raw.Remaining
		}
		if c.Stage == "raw" {
			continue
		}
		requireOK(t, agentebpf.DecodeDiagnosticRecord(&record, raw.RawSample))
		if !c.Light {
			r.Decode.observe(uint64(time.Since(tick)))
		}
		e := &record.Event
		dns := c.DNS && e.Protocol == model.ProtoDNS
		if !c.Protocols && (e.Direction > 1 || (dns && e.MsgSize != uint32(len(dnsQuery))) ||
			(!dns && (e.Protocol != model.ProtoHTTP || int(e.MsgSize) != c.Size))) {
			t.Fatal("unexpected captured event")
		}
		if c.Body && e.TimestampNs <= previousNS {
			t.Fatal("body fixture reordered")
		}
		previousNS = e.TimestampNs
		response := c.Transactions && e.Msg[0] == 'H'
		if c.Protocols {
			mix.checkEvent(t, r.Read-1, e, pid)
		} else if c.Body && e.Capture != model.CaptureInline {
			continuations++
			if e.PID != pid || len(e.Payload()) != 0 ||
				(r.BodyMode == "on") != (e.Capture == model.CaptureBodyID) {
				t.Fatal("invalid continuation")
			}
		} else {
			var id uint64
			if dns {
				r.DNSRead++
				id = 10000000 + uint64(binary.BigEndian.Uint16(e.Payload()))
			} else {
				off := 5
				if response {
					off = 13
				}
				for _, digit := range e.Msg[off : off+8] {
					if digit < '0' || digit > '9' {
						if c.Boundary && c.Stage == "decode" {
							r.InvalidSequence++
							continue readLoop
						}
						t.Fatal("invalid sequence")
					}
					id = id*10 + uint64(digit-'0')
				}
			}
			if c.DNS && ((id-10000000+1)%dnsStride == 0) != dns {
				t.Fatal("incorrect protocol at sequence position")
			}
			seq := (id-10000000)*2 + uint64(e.Direction) + 1
			if c.Transactions && response != (id%2 == 1) {
				t.Fatal("transaction direction mismatch")
			}
			if seq == 0 || seq > uint64(c.Events) {
				t.Fatal("sequence outside test range")
			}
			source := (seq - 1) / (uint64(c.Events) / uint64(len(pids)))
			if e.PID != pids[source] || seq <= last[source] {
				t.Fatal("duplicate or out-of-order event")
			}
			last[source] = seq
		}
		if !c.Light {
			var ts unix.Timespec
			if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
				t.Fatal(err)
			}
			r.Wait.observe(uint64(ts.Nano()) - e.TimestampNs)
			tick = time.Now()
		}
		if c.Stage == "decode" {
			continue
		}
		pod := resolver.Resolve(e.PID)
		if pod == nil || !policy.Allow(&agentpolicy.PodInfo{Namespace: pod.Namespace, PodName: pod.PodName}, agentpolicy.ProcessInfo{Comm: e.CommString()}) {
			r.Filtered++
			continue
		}
		if !c.Light {
			r.Policy.observe(uint64(time.Since(tick)))
		}
		if c.Stage == "policy" {
			continue
		}
		addr := e.RemoteAddressString()
		if record.UDPCookie == 0 && (c.Missing || addr == "") {
			if !c.Light {
				tick = time.Now()
			}
			if endpoint, ok := agentebpf.FDRemoteEndpoint(e.PID, e.FD); ok {
				e.RemoteFamily, e.RemoteIP, e.RemoteAddr, e.RemotePort = endpoint.RemoteFamily, endpoint.RemoteIP, endpoint.RemoteAddr, endpoint.RemotePort
				addr = e.RemoteAddressString()
			}
			if !c.Light {
				r.Proc.observe(uint64(time.Since(tick)))
			}
		}
		ns, name, kind := resolver.ResolvePeer(addr)
		if c.Stage == "proc" {
			continue
		}
		if !c.Light {
			tick = time.Now()
		}
		md := parser.enrichRecord(&record, pod.PodName)
		if c.Protocols {
			mix.checkResult(t, &r, md)
		} else if c.Transactions {
			if response && md.HTTPStatus == 204 && md.HTTPMethod == "GET" && md.LatencyNs > 0 {
				want := strconv.Itoa(int((last[0]-1)/4)*2 + 10000000)
				if md.HTTPPath != "/"+want {
					r.Mismatched++
				} else {
					r.Completed++
				}
			} else if response {
				r.Suppressed++
			}
		} else if dns {
			if md.SemanticOperation != "A" || md.SemanticResource != "fixture.test" {
				t.Fatal("DNS metadata mismatch")
			}
		} else if c.Mixed {
			want := c.Size
			if r.BodyMode == "off" {
				want = 128
			}
			if len(e.Payload()) != want || md.HTTPMethod != "PUT" || md.HTTPContentType != "text/plain" {
				t.Fatal("mixed header or body mode mismatch")
			}
		} else if !c.Body && md.HTTPMethod != "GET" {
			t.Fatal("missing GET metadata")
		}
		if !c.Light {
			r.Semantic.observe(uint64(time.Since(tick)))
		}
		if !shouldSendTraceEvent(e.Protocol, md) {
			// AMQP preface + Confirm.Select changes state but has no
			// application metadata. Both endpoints still count as real I/O.
			if c.Protocols && (r.Read == 3 || r.Read == 4) && e.Protocol == model.ProtoAMQP {
				r.SetupFiltered++
				continue
			}
			r.Filtered++
			continue
		}
		if c.Stage == "semantic" {
			continue
		}
		if sender == nil {
			t.Fatal("invalid stage")
		}
		if !c.Light {
			tick = time.Now()
		}
		sender.SendWithMetadata(e, pod.Namespace, pod.PodName, ns, name, kind, md)
		expected.add(e.TimestampNs, uint32(e.Direction), e.MsgSize, md.HTTPMethod, uint32(e.Protocol), md.LatencyNs)
		if !c.Light {
			r.Enqueue.observe(uint64(time.Since(tick)))
			s := counters.Snapshot()
			if s.EventsEnqueued > s.EventsSent {
				r.MaxPending = max(r.MaxPending, s.EventsEnqueued-s.EventsSent)
			}
		}
	}
	requireOK(t, <-done)
	if !c.Split {
		r.ReaderBufferBytes = cap(raw.RawSample)
	}
	r.CaptureUS = time.Since(start).Microseconds()
	cpu1 := readCPUStat(path)
	runtime.ReadMemStats(&mem1)
	if !cpu0.valid || !cpu1.valid {
		t.Fatal("missing cgroup v2 CPU statistics")
	}
	r.CPUUS = cpu1.usage - cpu0.usage
	r.ThrottledUS = cpu1.throttled - cpu0.throttled
	r.Throttles = cpu1.periods - cpu0.periods
	r.GCs = uint64(mem1.NumGC - mem0.NumGC)
	r.AllocatedBytes = mem1.TotalAlloc - mem0.TotalAlloc
	r.GCPauseNS = mem1.PauseTotalNs - mem0.PauseTotalNs
	sched1 := schedulerSample()
	for i, n := range sched1.Counts {
		delta := n - sched0[i]
		r.SchedSamples += delta
		if sched1.Buckets[i] >= 0.001 {
			r.SchedOver1MS += delta
		}
	}
	after, err := loader.BPFStats()
	requireOK(t, err)
	if after.ArgsFailures != before.ArgsFailures {
		t.Fatalf("I/O argument registration failed: before=%+v after=%+v", before.ArgsFailures, after.ArgsFailures)
	}
	r.Submitted = after.MainEventsSubmitted - before.MainEventsSubmitted
	r.Failed = after.MainRingbufReserveFailed - before.MainRingbufReserveFailed
	if c.Protocols {
		mix.checkTotals(t, before, after, &r)
	} else {
		for dir, v := range after.IO[model.ProtoHTTP] {
			prev := before.IO[model.ProtoHTTP][dir]
			attempts := uint64(c.Events / 2)
			if c.DNS {
				n := attempts / dnsStride
				attempts -= n
				a, b := after.IO[model.ProtoDNS][dir], before.IO[model.ProtoDNS][dir]
				lost := a.Failed - b.Failed
				r.DNSFailed += lost
				if a.Submitted-b.Submitted+lost != n || a.Bytes-b.Bytes != n*uint64(len(dnsQuery)) ||
					a.FailedBytes-b.FailedBytes != lost*uint64(len(dnsQuery)) {
					t.Fatalf("unaccounted DNS I/O in direction %d", dir)
				}
			}
			failed := v.Failed - prev.Failed
			if v.Submitted-prev.Submitted+failed != attempts || v.Bytes-prev.Bytes != attempts*uint64(c.Size) ||
				v.FailedBytes-prev.FailedBytes != failed*uint64(c.Size) {
				t.Fatalf("unaccounted HTTP I/O in direction %d", dir)
			}
		}
	}
	if c.DNS && r.DNSRead+r.DNSFailed != uint64(c.Events/dnsStride) {
		t.Fatal("incorrect DNS event count")
	}
	if c.Body {
		r.BodyOmitted = after.BodyOmitted - before.BodyOmitted
		r.BodySubmitted = after.BodySubmitted - before.BodySubmitted
		r.BodyDropped = after.BodyDropped - before.BodyDropped
		until := time.Now().Add(time.Second)
		for after.BodyRead < after.BodySubmitted && time.Now().Before(until) {
			time.Sleep(time.Millisecond)
			after, err = loader.BPFStats()
			requireOK(t, err)
		}
		r.BodyRead = after.BodyRead - before.BodyRead
		if r.BodyRead != r.BodySubmitted || r.BodySubmitted+r.BodyDropped+r.BodyOmitted != continuations {
			t.Fatal("unaccounted body records")
		}
		if r.Failed == 0 && (expected.Headers != r.Read/50 || expected.Bytes != r.Read*4096 ||
			(r.BodyMode != "inline" && continuations != r.Read-expected.Headers)) {
			t.Fatal("unexpected HTTP metadata or byte count")
		}
	}
	for _, l := range []*latency{&r.BackloggedGap, &r.Decode, &r.Wait, &r.Policy, &r.Proc, &r.Semantic, &r.Enqueue} {
		l.finish()
	}
	if sender != nil {
		if c.Offline {
			startSink()
		}
		defer sink.Close()
		until := time.Now().Add(15 * time.Second)
		for {
			s := counters.Snapshot()
			r.Sent, r.Dropped = s.EventsSent, s.EventsDropped
			if r.Sent+r.Dropped == expected.Count {
				break
			}
			if time.Now().After(until) {
				t.Fatal("sender drain timeout")
			}
			time.Sleep(time.Millisecond)
		}
		sender.Close()
		var got receipt
		requireOK(t, sink.SetReadDeadline(time.Now().Add(5*time.Second)))
		requireOK(t, json.NewDecoder(sink).Decode(&got))
		r.Received = got.Count
		if r.Dropped == 0 && got != expected {
			t.Error("collector sequence mismatch")
		}
		// Include sender backlog: a faster reader can otherwise appear
		// cheaper simply by leaving more work for another goroutine.
		r.ReceiptUS = uint64(time.Since(start).Microseconds())
		cpu := readCPUStat(path)
		if !cpu.valid || cpu.usage < cpu1.usage {
			t.Fatal("invalid CPU sample after sender drain")
		}
		r.ReceiptCPUUS = cpu.usage - cpu0.usage
	}
	// Sample outside the timed region. Maxrss is the process high-water mark
	// since launch, not a per-trial delta. The container also owns file cache.
	var usage unix.Rusage
	requireOK(t, unix.Getrusage(unix.RUSAGE_SELF, &usage))
	r.PeakRSSKiB = uint64(usage.Maxrss)
	r.HeapAllocBytes = mem1.HeapAlloc
	current, err := os.ReadFile(filepath.Join(filepath.Dir(path), "memory.current"))
	requireOK(t, err)
	r.MemoryCurrentBytes, err = strconv.ParseUint(strings.TrimSpace(string(current)), 10, 64)
	requireOK(t, err)
	data, err := json.Marshal(r)
	requireOK(t, err)
	fmt.Printf("LOSS %s\n", data)
	if c.Transactions {
		if r.Failed == 0 && r.Completed != uint64(c.Events/2) {
			t.Fatal("incomplete transaction accounting without ring loss")
		}
		// Legacy correlation can shift after a drop. Preserve that outcome
		// in the control data, but fail any such match on the tracked path.
		if os.Getenv("NEFI_LOSS_TCP") == "1" && r.Mismatched != 0 {
			t.Fatal("tracked response paired with wrong request")
		}
	}
	if r.Read != r.Submitted || r.Submitted+r.Failed != uint64(c.Events) || r.Filtered != 0 || r.Received != r.Sent || r.Dropped != 0 || r.InvalidSequence != 0 {
		t.Fatal("unaccounted or downstream losses")
	}
}
