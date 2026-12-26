package main

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	nefiv1 "github.com/gihongjo/nefi/gen/go/nefi/v1"
	agentebpf "github.com/gihongjo/nefi/internal/agent/ebpf"
	"github.com/gihongjo/nefi/internal/model"
	"google.golang.org/protobuf/proto"
)

func TestSocketIOTelemetryRoundTrip(t *testing.T) {
	var s agentebpf.BPFStatsSnapshot
	s.IO[model.ProtoHTTP][0] = agentebpf.SocketIO{Submitted: 2, Bytes: 1 << 34}
	s.IO[model.ProtoDNS][1] = agentebpf.SocketIO{Failed: 1, Bytes: 68, FailedBytes: 68}
	data, err := proto.Marshal(&nefiv1.AgentTelemetry{SocketIo: socketIOTelemetry(&s)})
	if err != nil {
		t.Fatal(err)
	}
	var got nefiv1.AgentTelemetry
	if err := proto.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	rows := got.SocketIo
	if len(rows) != 2 || rows[0].Bytes != 1<<34 || rows[1].Direction != 1 || rows[1].FailedBytes != 68 || rows[1].Protocol != uint32(model.ProtoDNS) {
		t.Fatalf("invalid diagnostic rows: %v", rows)
	}
}

func BenchmarkSocketIOTelemetry(b *testing.B) {
	var s agentebpf.BPFStatsSnapshot
	for p := 1; p < len(s.IO); p++ {
		for dir := range s.IO[p] {
			s.IO[p][dir] = agentebpf.SocketIO{Submitted: 1000000, Bytes: 1 << 34, Failed: 1, FailedBytes: 1024}
		}
	}
	b.ReportAllocs()
	var size int
	for b.Loop() {
		wire, err := proto.Marshal(&nefiv1.AgentTelemetry{SocketIo: socketIOTelemetry(&s)})
		if err != nil {
			b.Fatal(err)
		}
		size = len(wire)
	}
	b.ReportMetric(float64(size), "wire-B/report")
}

func TestLossMonitorReportsOnlyNewFailures(t *testing.T) {
	var out bytes.Buffer
	old := log.Writer()
	log.SetOutput(&out)
	defer log.SetOutput(old)
	var m lossMonitor
	report := &nefiv1.AgentTelemetry{BpfMainRingbufReserveFailed: 2, EventsRead: 100}
	report.SocketIo = []*nefiv1.SocketIOStats{{Protocol: uint32(model.ProtoDNS), Direction: 1, Failed: 2, FailedBytes: 256}}
	m.sample(report, agentebpf.RingPeak{Bytes: 4168})
	if !strings.Contains(out.String(), "startup=true window_ms=0 main=2") ||
		!strings.Contains(out.String(), "protocol=DNS direction=recv failed=2 failed_bytes=256") {
		t.Fatal(out.String())
	}
	out.Reset()
	report.EventsRead += 200
	m.sample(report, agentebpf.RingPeak{Bytes: 50016})
	if out.Len() != 0 {
		t.Fatal("repeated old failures")
	}
	report.BpfGrpcRingbufReserveFailed = 3
	report.BpfSslRingbufReserveFailed = 1
	report.EventsRead += 15
	report.BpfMainEventsSubmitted = 15
	m.sample(report, agentebpf.RingPeak{Bytes: 4193008})
	if !strings.Contains(out.String(), "main=0 grpc=3 ssl=1 submitted=15 read=15 dropped=0 ring_peak_bytes=4193008") {
		t.Fatal(out.String())
	}
}

func TestLossCPUStatUnavailableIsNotZero(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cpu.stat")
	if readCPUStat(path).valid {
		t.Fatal("absent cgroup")
	}
	if err := os.WriteFile(path, []byte("usage_usec 12\nnr_throttled 0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if readCPUStat(path).valid {
		t.Fatal("incomplete statistics")
	}
	if err := os.WriteFile(path, []byte("user_usec 4\nnr_throttled 0\nusage_usec 12\nthrottled_usec 0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := readCPUStat(path); !got.valid || got.usage != 12 || got.throttled != 0 {
		t.Fatalf("%+v", got)
	}
}
