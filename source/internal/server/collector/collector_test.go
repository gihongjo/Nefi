package collector

import (
	"strings"
	"testing"
	"time"

	nefiv1 "github.com/gihongjo/nefi/gen/go/nefi/v1"
	"github.com/gihongjo/nefi/internal/model"
	"github.com/gihongjo/nefi/internal/server/aggregator"
	"github.com/gihongjo/nefi/internal/server/store"
	"google.golang.org/protobuf/proto"
)

func newService() *Service {
	return &Service{peers: newGRPCPeerTracker()}
}

func TestObservationWireAndStore(t *testing.T) {
	st := store.New(10)
	defer st.Close()
	svc := New(st, nil)
	wire, err := proto.Marshal(&nefiv1.TraceEvent{Protocol: uint32(model.ProtoNATS), MsgSize: 33, SemanticProtocol: "nats", SemanticOperation: "PUBLISH",
		SemanticResult: uint32(model.SemanticResultObserved), SemanticResource: "subject:first",
		AdditionalObservations: []*nefiv1.Observation{{Operation: "PUBLISH", Resource: "subject:second"}}})
	if err != nil {
		t.Fatal(err)
	}
	ev := new(nefiv1.TraceEvent)
	if err := proto.Unmarshal(wire, ev); err != nil {
		t.Fatal(err)
	}
	svc.processTraceEvent(ev)
	rows := st.Recent(10)
	if len(rows) != 1 || rows[0].MsgSize != 33 || len(rows[0].AdditionalObservations) != 1 || len(rows[0].AdditionalResults) != 0 {
		t.Fatal("wrong stored event or observation count")
	}
	bad := proto.Clone(ev).(*nefiv1.TraceEvent)
	bad.SemanticProtocol = "kafka"
	if validObservations(bad) {
		t.Fatal("cross protocol observation accepted")
	}
	bad.SemanticProtocol = "nats"
	bad.AdditionalResults = make([]*nefiv1.AdditionalResult, 63)
	if validObservations(bad) {
		t.Fatal("shared result limit exceeded")
	}
}

func TestNATSObservationsAreNotExtraSuccesses(t *testing.T) {
	ev := &nefiv1.TraceEvent{Protocol: uint32(model.ProtoNATS), SemanticProtocol: model.SemanticProtocolNATS,
		SemanticResult: uint32(model.SemanticResultError), SemanticOperation: "REQUEST",
		AdditionalResults: []*nefiv1.AdditionalResult{{Operation: "REQUEST", Status: "OK", LatencyNs: 4}}}
	if len(cleanResults(ev)) != 1 {
		t.Fatal("lost NATS reply")
	}
	ev.AdditionalResults[0].Status = "OBSERVED"
	if cleanResults(ev) != nil {
		t.Fatal("promoted NATS observation")
	}
}

func TestCoalescedCQLServerError(t *testing.T) {
	ev := &nefiv1.TraceEvent{Protocol: uint32(model.ProtoCQL), SemanticProtocol: model.SemanticProtocolCassandra,
		SemanticResult: uint32(model.SemanticResultSuccess), SemanticOperation: "SELECT",
		AdditionalResults: []*nefiv1.AdditionalResult{{Operation: "INSERT", Status: "ERROR_0", LatencyNs: 11}}}
	ev.AdditionalResults = cleanResults(ev)
	var success, failed int
	aggregator.EachResult(ev, func(result *nefiv1.TraceEvent) {
		switch model.SemanticResult(result.SemanticResult) {
		case model.SemanticResultSuccess:
			success++
		case model.SemanticResultError:
			failed++
		}
	})
	if success != 1 || failed != 1 {
		t.Fatal("zero-valued CQL error lost")
	}
	ev.AdditionalResults[0].StatusCode = 1
	if cleanResults(ev) != nil {
		t.Fatal("accepted inconsistent CQL error")
	}
}

func TestCombinedSQLResultsRequireMatchingProtocol(t *testing.T) {
	ev := &nefiv1.TraceEvent{Protocol: uint32(model.ProtoPgSQL), SemanticProtocol: model.SemanticProtocolPostgreSQL,
		SemanticResult: uint32(model.SemanticResultSuccess), SemanticOperation: "SELECT",
		AdditionalResults: []*nefiv1.AdditionalResult{{Operation: "INSERT", StatusCode: 1, Status: "23505"}}}
	if len(cleanResults(ev)) != 1 {
		t.Fatal("lost combined response")
	}
	ev.SemanticProtocol = model.SemanticProtocolMySQL
	if cleanResults(ev) != nil {
		t.Fatal("accepted cross-protocol results")
	}
}

func TestOneIOWithMultipleReplies(t *testing.T) {
	st := store.New(10)
	defer st.Close()
	svc := New(st, nil)
	svc.processTraceEvent(&nefiv1.TraceEvent{
		Protocol: 1, MsgSize: 108, HttpMethod: "GET", HttpPath: "/one", HttpStatus: 204,
		AdditionalResults: []*nefiv1.AdditionalResult{{Operation: "GET", Resource: "/two?private=1", StatusCode: 404}},
	})
	rows := st.Recent(10)
	if len(rows) != 1 || rows[0].MsgSize != 108 || len(rows[0].AdditionalResults) != 1 || rows[0].AdditionalResults[0].Resource != "/two" {
		t.Fatal("result metadata or I/O accounting changed")
	}
}

func TestProcessTraceEventIgnoresLegacyPayload(t *testing.T) {
	st := store.New(10)
	defer st.Close()
	svc := New(st, nil)

	svc.processTraceEvent(&nefiv1.TraceEvent{
		Protocol: 1,
		Payload:  []byte("GET /secret?token=value HTTP/1.1\r\nAuthorization: bearer-token\r\n\r\n"),
	})

	recent := st.Recent(1)
	if len(recent) != 1 {
		t.Fatalf("stored events = %d, want 1", len(recent))
	}
	got := recent[0]
	if len(got.Payload) != 0 {
		t.Fatalf("stored payload length = %d, want 0", len(got.Payload))
	}
	if got.HttpMethod != "" || got.HttpPath != "" || got.HttpStatus != 0 || got.HttpContentType != "" {
		t.Fatalf("legacy payload unexpectedly produced HTTP metadata: %+v", got)
	}
}

func TestProcessTraceEventStoresOnlySanitizedMetadata(t *testing.T) {
	st := store.New(10)
	defer st.Close()
	svc := New(st, nil)

	svc.processTraceEvent(&nefiv1.TraceEvent{
		Protocol:           1,
		Namespace:          "default",
		PodName:            "client-abc12-def34",
		HttpMethod:         "GET",
		HttpPath:           "/api?token=secret",
		HttpStatus:         200,
		GrpcPath:           "/pkg.Service/Call?token=secret",
		GrpcStatus:         0,
		GrpcStreamId:       7,
		SemanticProtocol:   model.SemanticProtocolDNS,
		SemanticOperation:  " A ",
		SemanticResource:   strings.Repeat("api.", 100),
		SemanticStatus:     " NOERROR ",
		SemanticAttributes: map[string]string{"qtype": "A", "payload": "secret-payload"},
		Payload:            []byte("POST /wrong HTTP/1.1\r\n\r\n"),
	})

	recent := st.Recent(1)
	if len(recent) != 1 {
		t.Fatalf("stored events = %d, want 1", len(recent))
	}
	got := recent[0]
	if len(got.Payload) != 0 {
		t.Fatalf("stored payload length = %d, want 0", len(got.Payload))
	}
	if got.HttpMethod != "GET" || got.HttpPath != "/api" || got.HttpStatus != 200 ||
		got.GrpcPath != "/pkg.Service/Call" || got.GrpcStatus != 0 || got.GrpcStreamId != 7 {
		t.Fatalf("structured metadata not preserved: %+v", got)
	}
	if got.SemanticAttributes["qtype"] != "A" || got.SemanticAttributes["payload"] != "" {
		t.Fatalf("semantic attributes were not filtered: %+v", got.SemanticAttributes)
	}
	if got.SemanticOperation != "A" || got.SemanticStatus != "NOERROR" {
		t.Fatalf("semantic fields were not trimmed: operation=%q status=%q", got.SemanticOperation, got.SemanticStatus)
	}
	if len(got.SemanticResource) <= model.SemanticFieldValueLimit || !strings.HasSuffix(got.SemanticResource, "...") {
		t.Fatalf("semantic resource was not capped: len=%d value=%q", len(got.SemanticResource), got.SemanticResource)
	}
}

func TestEnrichGRPCPeerUsesStructuredClientMetadata(t *testing.T) {
	svc := newService()
	svc.enrichGRPCPeer(&nefiv1.TraceEvent{
		Namespace:    "nefi-demo",
		PodName:      "grpc-trafficgen-abc123def-uvw12",
		RemoteNs:     "nefi-demo",
		RemotePod:    "grpcbin",
		Direction:    0,
		GrpcPath:     "/grpcbin.GRPCBin/Empty",
		GrpcStatus:   -1,
		GrpcStreamId: 7,
	})

	response := &nefiv1.TraceEvent{
		Namespace:    "nefi-demo",
		PodName:      "grpcbin-fb6747c95-lzwmd",
		Direction:    0,
		GrpcPath:     "/grpcbin.GRPCBin/Empty",
		GrpcStatus:   0,
		GrpcStreamId: 7,
	}
	svc.enrichGRPCPeer(response)

	if response.RemoteNs != "nefi-demo" || response.RemotePod != "grpc-trafficgen" {
		t.Fatalf("remote peer = %s/%s, want nefi-demo/grpc-trafficgen", response.RemoteNs, response.RemotePod)
	}
}

func TestEnrichGRPCPeerRejectsInvalidStatus(t *testing.T) {
	svc := newService()
	svc.enrichGRPCPeer(&nefiv1.TraceEvent{
		Namespace: "nefi-demo", PodName: "client-abc123def-uvw12",
		RemoteNs: "nefi-demo", RemotePod: "grpcbin", Direction: 0,
		GrpcPath: "/grpcbin.GRPCBin/Empty", GrpcStatus: -1, GrpcStreamId: 7,
	})

	response := &nefiv1.TraceEvent{
		Namespace: "nefi-demo", PodName: "grpcbin-fb6747c95-lzwmd", Direction: 0,
		GrpcPath: "/grpcbin.GRPCBin/Empty", GrpcStatus: 17, GrpcStreamId: 7,
	}
	svc.enrichGRPCPeer(response)
	if response.RemoteNs != "" || response.RemotePod != "" {
		t.Fatalf("invalid status used peer cache: %+v", response)
	}
}

func TestEnrichGRPCPeerSkipsAmbiguousClients(t *testing.T) {
	svc := newService()
	for _, podName := range []string{"client-one-abc123def-uvw12", "client-two-abc123def-uvw12"} {
		svc.enrichGRPCPeer(&nefiv1.TraceEvent{
			Namespace: "nefi-demo", PodName: podName,
			RemoteNs: "nefi-demo", RemotePod: "grpcbin", Direction: 0,
			GrpcPath: "/grpcbin.GRPCBin/Empty", GrpcStatus: -1, GrpcStreamId: 11,
		})
	}

	response := &nefiv1.TraceEvent{
		Namespace: "nefi-demo", PodName: "grpcbin-fb6747c95-lzwmd", Direction: 0,
		GrpcPath: "/grpcbin.GRPCBin/Empty", GrpcStatus: 0, GrpcStreamId: 11,
	}
	svc.enrichGRPCPeer(response)
	if response.RemoteNs != "" || response.RemotePod != "" {
		t.Fatalf("ambiguous peer was filled: %+v", response)
	}
}

func TestGRPCPeerTrackerCleansExpiredEntriesOnWrite(t *testing.T) {
	tracker := newGRPCPeerTracker()
	expiredKey := grpcPeerKey{ServerNs: "old", ServerWorkload: "server", StreamID: 1}
	tracker.entries[expiredKey] = grpcPeerEntry{
		clientNs: "old", clientWorkload: "client", expiresAt: time.Now().Add(-time.Second),
	}
	tracker.lastCleanup = time.Now().Add(-grpcPeerCleanupInterval)

	tracker.set(grpcPeerKey{ServerNs: "new", ServerWorkload: "server", StreamID: 2}, "new", "client")
	if _, ok := tracker.entries[expiredKey]; ok {
		t.Fatal("expired peer entry was not removed")
	}
}
