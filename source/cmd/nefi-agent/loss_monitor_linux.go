package main

import (
	"log"
	"os"
	"path/filepath"
	"runtime/metrics"
	"strconv"
	"strings"
	"time"

	nefiv1 "github.com/gihongjo/nefi/gen/go/nefi/v1"
	agentebpf "github.com/gihongjo/nefi/internal/agent/ebpf"
	"github.com/gihongjo/nefi/internal/model"
)

// Correlate a loss with a telemetry window, without timing each event,
// retaining the full telemetry message, or starting a separate sampler.
type lossMonitor struct {
	previous lossSample
	args     agentebpf.IOArgsFailures
	cpuPath  string
	io       [model.ProtoTLS + 1][2]struct{ failed, bytes uint64 }
}

func (m *lossMonitor) sampleArgs(now agentebpf.IOArgsFailures) {
	if now == m.args {
		return
	}
	m.args = now
	log.Printf("[capture-args-loss] full_total=%d no_memory_total=%d other_total=%d",
		now.Full, now.NoMemory, now.Other)
}

type lossSample struct {
	at                                            time.Time
	main, grpc, ssl, submitted, read, dropped, gc uint64
	cpu                                           cpuSample
}

type cpuSample struct {
	usage, throttled, periods uint64
	valid                     bool
}

func cpuStatPath() string {
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return ""
	}
	for line := range strings.Lines(string(data)) {
		if path, ok := strings.CutPrefix(strings.TrimSpace(line), "0::/"); ok {
			return filepath.Join("/sys/fs/cgroup", filepath.Clean("/"+path), "cpu.stat")
		}
	}
	return ""
}

func readCPUStat(path string) cpuSample {
	var s cpuSample
	if path == "" {
		return s
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return s
	}
	var fields int
	for line := range strings.Lines(string(b)) {
		key, value, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			continue
		}
		n, err := strconv.ParseUint(value, 10, 64)
		if err != nil {
			continue
		}
		switch key {
		case "usage_usec":
			s.usage = n
		case "throttled_usec":
			s.throttled = n
		case "nr_throttled":
			s.periods = n
		default:
			continue
		}
		fields++
	}
	s.valid = fields == 3
	return s
}

func (m *lossMonitor) sample(t *nefiv1.AgentTelemetry, peak agentebpf.RingPeak) {
	if m.previous.at.IsZero() {
		m.cpuPath = cpuStatPath()
	}
	gc := []metrics.Sample{{Name: "/gc/cycles/total:gc-cycles"}}
	metrics.Read(gc)
	now := lossSample{
		at: time.Now(), main: t.BpfMainRingbufReserveFailed, grpc: t.BpfGrpcRingbufReserveFailed,
		ssl: t.BpfSslRingbufReserveFailed, read: t.EventsRead, dropped: t.EventsDropped,
		submitted: t.BpfMainEventsSubmitted + t.BpfGrpcEventsSubmitted + t.BpfSslEventsSubmitted,
		cpu:       readCPUStat(m.cpuPath), gc: gc[0].Value.Uint64(),
	}
	prev := m.previous
	m.previous = now
	// Attribute failed submissions directly, not from the surviving head
	// record. Only emit rows that changed during this telemetry window.
	for _, row := range t.SocketIo {
		if row == nil || row.Protocol >= uint32(len(m.io)) || row.Direction > 1 {
			continue
		}
		v := &m.io[row.Protocol][row.Direction]
		if row.Failed > v.failed && row.FailedBytes >= v.bytes {
			log.Printf("[capture-io-loss] protocol=%s direction=%s failed=%d failed_bytes=%d",
				model.Protocol(row.Protocol), [2]string{"send", "recv"}[row.Direction],
				row.Failed-v.failed, row.FailedBytes-v.bytes)
		}
		v.failed, v.bytes = row.Failed, row.FailedBytes
	}
	if now.main == prev.main && now.grpc == prev.grpc && now.ssl == prev.ssl {
		return
	}
	// First report includes startup. CPU deltas have no baseline yet.
	var windowMS int64
	if !prev.at.IsZero() {
		windowMS = now.at.Sub(prev.at).Milliseconds()
	}
	var cpu cpuSample
	if now.cpu.valid && prev.cpu.valid {
		cpu = cpuSample{usage: now.cpu.usage - prev.cpu.usage, throttled: now.cpu.throttled - prev.cpu.throttled, periods: now.cpu.periods - prev.cpu.periods, valid: true}
	}
	log.Printf("[capture-loss] startup=%t window_ms=%d main=%d grpc=%d ssl=%d submitted=%d read=%d dropped=%d ring_peak_bytes=%d peak_head_proto=%s peak_head_bytes=%d pressure_reads=%d pressure_http_4k=%d gc_cycles=%d cpu_valid=%t cpu_us=%d throttled_us=%d nr_throttled=%d",
		prev.at.IsZero(), windowMS, now.main-prev.main, now.grpc-prev.grpc, now.ssl-prev.ssl, now.submitted-prev.submitted,
		now.read-prev.read, now.dropped-prev.dropped, peak.Bytes, peak.HeadProtocol, peak.HeadCaptureBytes,
		peak.PressureReads, peak.PressureHTTPMax, now.gc-prev.gc, cpu.valid, cpu.usage, cpu.throttled, cpu.periods)
}
