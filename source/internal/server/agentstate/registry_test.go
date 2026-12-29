package agentstate

import (
	"testing"

	nefiv1 "github.com/gihongjo/nefi/gen/go/nefi/v1"
)

func TestRegistryTracksConnectedAgentStream(t *testing.T) {
	r := New()

	id := r.Connect("10.0.0.1:12345")
	r.RecordEvent(id, &nefiv1.TraceEvent{NodeName: "node-a"})
	r.RecordEvent(id, &nefiv1.TraceEvent{NodeName: "node-a"})

	agents := r.Snapshot()
	if len(agents) != 1 {
		t.Fatalf("agents: got %d, want 1", len(agents))
	}
	if !agents[0].Connected {
		t.Fatal("agent should be connected")
	}
	if agents[0].NodeName != "node-a" {
		t.Fatalf("node_name: got %q, want node-a", agents[0].NodeName)
	}
	if agents[0].Received != 2 {
		t.Fatalf("received: got %d, want 2", agents[0].Received)
	}
}

func TestRegistryMarksDisconnectedStream(t *testing.T) {
	r := New()

	id := r.Connect("10.0.0.1:12345")
	r.RecordEvent(id, &nefiv1.TraceEvent{NodeName: "node-a"})
	r.Disconnect(id)

	agents := r.Snapshot()
	if len(agents) != 1 {
		t.Fatalf("agents: got %d, want 1", len(agents))
	}
	if agents[0].Connected {
		t.Fatal("agent should be disconnected")
	}
	if agents[0].DisconnectedAt.IsZero() {
		t.Fatal("disconnected_at should be set")
	}
}

func TestRegistryReplacesPreviousStreamForSameNode(t *testing.T) {
	r := New()

	oldID := r.Connect("10.0.0.1:12345")
	r.RecordEvent(oldID, &nefiv1.TraceEvent{NodeName: "node-a"})
	newID := r.Connect("10.0.0.1:23456")
	r.RecordEvent(newID, &nefiv1.TraceEvent{NodeName: "node-a"})

	agents := r.Snapshot()
	if len(agents) != 1 {
		t.Fatalf("agents: got %d, want 1", len(agents))
	}
	if agents[0].ID != newID {
		t.Fatalf("kept stream: got %s, want %s", agents[0].ID, newID)
	}
	if agents[0].PeerAddr != "10.0.0.1:23456" {
		t.Fatalf("peer_addr: got %q", agents[0].PeerAddr)
	}
}

func TestSocketIOSnapshot(t *testing.T) {
	r := New()
	id := r.Connect("fixture")
	row := &nefiv1.SocketIOStats{Protocol: 1, Direction: 1, Submitted: 8, Failed: 2, Bytes: 1 << 34, FailedBytes: 100}
	r.RecordTelemetry(id, "node", &nefiv1.AgentTelemetry{SocketIo: []*nefiv1.SocketIOStats{row}})
	row.Submitted = 0
	s := r.Snapshot()[0].Telemetry.SocketIO
	if len(s) != 1 || s[0].Protocol != "HTTP" || s[0].Direction != "recv" || s[0].Submitted != 8 || s[0].Bytes != 1<<34 {
		t.Fatalf("invalid snapshot: %+v", s)
	}
	s[0].Failed = 42
	if r.Snapshot()[0].Telemetry.SocketIO[0].Failed != 2 {
		t.Fatal("aliased snapshot")
	}
	for _, rows := range [][]*nefiv1.SocketIOStats{nil, {nil}, {row, row}, {{Protocol: 257}}, {{Protocol: 1, Direction: 2}}} {
		r.RecordTelemetry(id, "node", &nefiv1.AgentTelemetry{SocketIo: rows})
		if len(r.Snapshot()[0].Telemetry.SocketIO) != 0 {
			t.Fatal("retained or published invalid measurements")
		}
	}
}

func TestRegistryRecordsTelemetry(t *testing.T) {
	r := New()

	id := r.Connect("10.0.0.1:12345")
	r.RecordTelemetry(id, "node-a", &nefiv1.AgentTelemetry{
		EventsRead:                  10,
		EventsFiltered:              2,
		EventsEnqueued:              7,
		EventsDropped:               1,
		EventsSent:                  6,
		ConnHintsSent:               3,
		ConnHintsDropped:            1,
		TelemetrySent:               4,
		ResolverLastSuccessUnix:     123,
		ResolverLastError:           "temporary error",
		CreatedAtUnix:               456,
		BpfMainEventsSubmitted:      11,
		SocketSendCalls:             30,
		SocketSendBytes:             1<<35 + 123,
		SocketRecvCalls:             20,
		SocketRecvBytes:             456,
		BpfMainRingbufReserveFailed: 1,
		HttpBodyRingMib:             8,
		HttpBodySubmitted:           10,
		HttpBodyDropped:             2,
		HttpBodyRead:                9,
		BpfGrpcEventsSubmitted:      5,
		BpfGrpcRingbufReserveFailed: 2,
		BpfStatsLastError:           "stats read failed",
		GrpcUprobeAttached:          3,
		GrpcUprobeFailed:            1,
		GrpcUprobeRetryPending:      1,
		GrpcUprobeFailureReasons: map[string]uint64{
			"stripped_binary": 1,
		},
		GrpcUprobeTargets: []*nefiv1.GRPCUprobeTargetStatus{
			{
				Target:        "nefi-demo/grpcbin",
				Status:        "retry_pending",
				Reason:        "stripped_binary",
				Attempts:      2,
				NextRetryUnix: 999,
			},
		},
		GrpcUprobeTargetsTruncated: true,
		UnavailableCaptureGroups:   []string{"sendto/recvfrom"},
	})

	agents := r.Snapshot()
	if len(agents) != 1 {
		t.Fatalf("agents: got %d, want 1", len(agents))
	}
	if agents[0].NodeName != "node-a" {
		t.Fatalf("node_name: got %q, want node-a", agents[0].NodeName)
	}
	if agents[0].TelemetryCount != 1 {
		t.Fatalf("telemetry_count: got %d, want 1", agents[0].TelemetryCount)
	}
	if agents[0].Telemetry.EventsRead != 10 || agents[0].Telemetry.EventsDropped != 1 {
		t.Fatalf("telemetry counters: %#v", agents[0].Telemetry)
	}
	if v := agents[0].Telemetry; v.SocketSendCalls != 30 || v.SocketSendBytes != 1<<35+123 || v.SocketRecvCalls != 20 || v.SocketRecvBytes != 456 {
		t.Fatal("pre-inference traffic was conflated with ring submissions")
	}
	if agents[0].Telemetry.ResolverLastError != "temporary error" {
		t.Fatalf("resolver error: got %q", agents[0].Telemetry.ResolverLastError)
	}
	if v := agents[0].Telemetry; v.HTTPBodyRingMiB != 8 || v.HTTPBodySubmitted != 10 || v.HTTPBodyDropped != 2 || v.HTTPBodyRead != 9 || v.BPFMainRingbufReserveFailed != 1 {
		t.Fatal("lost or conflated HTTP body telemetry")
	}
	if agents[0].Telemetry.BPFMainEventsSubmitted != 11 || agents[0].Telemetry.BPFGRPCRingbufReserveFailed != 2 {
		t.Fatalf("bpf stats: %#v", agents[0].Telemetry)
	}
	if agents[0].Telemetry.BPFStatsLastError != "stats read failed" {
		t.Fatalf("bpf stats error: got %q", agents[0].Telemetry.BPFStatsLastError)
	}
	if agents[0].Telemetry.GRPCUprobeAttached != 3 || agents[0].Telemetry.GRPCUprobeFailed != 1 || agents[0].Telemetry.GRPCUprobeRetryPending != 1 {
		t.Fatalf("grpc attach telemetry: %#v", agents[0].Telemetry)
	}
	if agents[0].Telemetry.GRPCUprobeFailureReasons["stripped_binary"] != 1 {
		t.Fatalf("grpc failure reasons: %#v", agents[0].Telemetry.GRPCUprobeFailureReasons)
	}
	if len(agents[0].Telemetry.GRPCUprobeTargets) != 1 {
		t.Fatalf("grpc target status count = %d, want 1", len(agents[0].Telemetry.GRPCUprobeTargets))
	}
	target := agents[0].Telemetry.GRPCUprobeTargets[0]
	if target.Target != "nefi-demo/grpcbin" || target.Status != "retry_pending" || target.Reason != "stripped_binary" || target.Attempts != 2 || target.NextRetryUnix != 999 {
		t.Fatalf("grpc target status: %#v", target)
	}
	if got := agents[0].Telemetry.UnavailableCaptureGroups; len(got) != 1 || got[0] != "sendto/recvfrom" {
		t.Fatalf("missing partial capture status: %v", got)
	}
	if !agents[0].Telemetry.GRPCUprobeTargetsTruncated {
		t.Fatalf("grpc target status should preserve truncated flag")
	}
}

func TestRegistryPrunesDisconnectedHistory(t *testing.T) {
	r := NewWithMaxEntries(2)

	id1 := r.Connect("10.0.0.1:1")
	r.Disconnect(id1)
	id2 := r.Connect("10.0.0.1:2")
	r.Disconnect(id2)
	id3 := r.Connect("10.0.0.1:3")

	agents := r.Snapshot()
	if len(agents) != 2 {
		t.Fatalf("agents: got %d, want 2", len(agents))
	}
	if agents[0].ID != id3 || !agents[0].Connected {
		t.Fatalf("newest connected stream should be kept first: %#v", agents[0])
	}
	if agents[1].ID != id2 {
		t.Fatalf("newest disconnected stream should be kept, got %s want %s", agents[1].ID, id2)
	}
}
