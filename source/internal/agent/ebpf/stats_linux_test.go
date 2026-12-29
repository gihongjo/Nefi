package ebpf

import (
	"testing"

	"github.com/gihongjo/nefi/internal/model"
)

func TestSocketStatsSumAcrossCPUs(t *testing.T) {
	var a, b nefiTraceEventStatsT
	a.Io[model.ProtoDNS][1].Events.Submitted = 3
	a.Io[model.ProtoDNS][1].Bytes = 1 << 33
	b.Io[model.ProtoDNS][1].Events.Failed = 1
	b.Io[model.ProtoDNS][1].Bytes = 123
	b.Io[model.ProtoDNS][1].FailedBytes = 123
	b.Io[model.ProtoRedis][0].Events.Submitted = 9
	b.Ssl.Failed, a.Grpc.Submitted = 4, 5
	a.ArgsFull, b.ArgsFull, b.ArgsNomem, a.ArgsOther = 2, 1, 5, 7
	var s BPFStatsSnapshot
	s.addCPU(&a)
	s.addCPU(&b)
	want := SocketIO{Submitted: 3, Failed: 1, Bytes: 1<<33 + 123, FailedBytes: 123}
	if s.ArgsFailures != (IOArgsFailures{Full: 3, NoMemory: 5, Other: 7}) ||
		s.IO[model.ProtoDNS][1] != want || s.IO[model.ProtoDNS][0] != (SocketIO{}) ||
		s.IO[model.ProtoRedis][0].Submitted != 9 || s.MainEventsSubmitted != 12 ||
		s.MainRingbufReserveFailed != 1 || s.SSLRingbufReserveFailed != 4 || s.GRPCEventsSubmitted != 5 {
		t.Fatalf("unexpected per-CPU rollup: %+v", s)
	}
}
