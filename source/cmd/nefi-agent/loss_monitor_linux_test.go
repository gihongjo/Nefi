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
)

func TestLossMonitorReportsOnlyNewFailures(t *testing.T) {
	var out bytes.Buffer
	old := log.Writer()
	log.SetOutput(&out)
	defer log.SetOutput(old)
	var m lossMonitor
	report := &nefiv1.AgentTelemetry{BpfMainRingbufReserveFailed: 2, EventsRead: 100}
	m.sample(report, agentebpf.RingPeak{Bytes: 4168})
	if !strings.Contains(out.String(), "startup=true window_ms=0 main=2") {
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
