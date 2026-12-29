package aggregator

import (
	"fmt"
	"strings"
	"testing"
	"time"

	nefiv1 "github.com/gihongjo/nefi/gen/go/nefi/v1"
	"github.com/gihongjo/nefi/internal/model"
	"github.com/gihongjo/nefi/internal/workload"
)

// fakeStore는 테스트용 Store 스텁이다.
type fakeStore struct {
	ch chan *nefiv1.TraceEvent
}

type fakeWorkloadResolver map[string]workload.Identity

func (f fakeWorkloadResolver) ResolveWorkload(namespace, podName string) (workload.Identity, bool) {
	identity, ok := f[namespace+"/"+podName]
	return identity, ok
}

func newFakeStore() *fakeStore {
	return &fakeStore{ch: make(chan *nefiv1.TraceEvent, 64)}
}

func (f *fakeStore) Add(ev *nefiv1.TraceEvent) { f.ch <- ev }
func (f *fakeStore) Subscribe() <-chan *nefiv1.TraceEvent {
	return f.ch
}
func (f *fakeStore) Unsubscribe(_ <-chan *nefiv1.TraceEvent)             {}
func (f *fakeStore) Recent(_ int) []*nefiv1.TraceEvent                   { return nil }
func (f *fakeStore) RecentFiltered(_ int, _ string) []*nefiv1.TraceEvent { return nil }
func (f *fakeStore) Close()                                              {}

// feedAndWait는 이벤트를 store에 넣고 aggregator가 소비할 때까지 잠깐 기다린다.
func feedAndWait(s *fakeStore, events []*nefiv1.TraceEvent) {
	for _, ev := range events {
		s.ch <- ev
	}
	// consume 고루틴이 ch를 소비할 시간 확보
	for i := 0; i < 50; i++ {
		if len(s.ch) == 0 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(5 * time.Millisecond)
}

func TestMultipleRepliesAndMissingRequest(t *testing.T) {
	a := new(Aggregator)
	ev := &nefiv1.TraceEvent{Protocol: 1, HttpMethod: "GET", HttpPath: "/one", HttpStatus: 204, LatencyNs: 11,
		AdditionalResults: []*nefiv1.AdditionalResult{{Operation: "GET", Resource: "/two", StatusCode: 404, LatencyNs: 27}}}
	a.record(ev)
	a.record(&nefiv1.TraceEvent{Protocol: 1, HttpStatus: 204, UnmatchedHttp: true})
	a.record(&nefiv1.TraceEvent{Protocol: 1, HttpStatus: 103})
	var total, latency int64
	for _, bucket := range a.buckets {
		for _, count := range bucket.stats {
			total += int64(count.Total)
			latency += int64(count.LatencySum)
		}
	}
	if total != 2 || latency != 38 || ev.HttpStatus != 204 {
		t.Fatalf("results=%d latency=%d", total, latency)
	}
}

func TestMergedRedisSuccessAndError(t *testing.T) {
	a := new(Aggregator)
	a.record(&nefiv1.TraceEvent{
		Protocol: uint32(model.ProtoRedis), SemanticProtocol: model.SemanticProtocolRedis,
		SemanticOperation: "GET", SemanticResource: "key:len<=8", SemanticResult: uint32(model.SemanticResultSuccess),
		AdditionalResults: []*nefiv1.AdditionalResult{{Operation: "PING", Resource: "(no-key)", StatusCode: 1, Status: "ERR", LatencyNs: 37}},
	})
	var got Counts
	for _, b := range a.buckets {
		for key, c := range b.stats {
			if key.Protocol != "redis" || c.Total != 1 {
				t.Fatal("incorrect RESP2 aggregation")
			}
			got.Success += c.Success
			got.Error += c.Error
			got.LatencySum += c.LatencySum
		}
	}
	if got.Success != 1 || got.Error != 1 || got.LatencySum != 37 {
		t.Fatal("lost a coalesced Redis reply")
	}
}

func TestSemanticRecordFieldsTreatsTLSHTTPMetadataAsHTTP(t *testing.T) {
	ev := &nefiv1.TraceEvent{
		Protocol:   uint32(model.ProtoTLS),
		HttpMethod: "GET",
		HttpPath:   "/secure/orders",
		HttpStatus: 200,
		LatencyNs:  5_000_000,
	}

	protocol, method, path, success, failed, ok := semanticRecordFields(ev)
	if !ok || protocol != model.SemanticProtocolHTTP || method != "GET" || path != "/secure/orders" {
		t.Fatalf("TLS HTTP semantic fields = %q/%q/%q ok=%v", protocol, method, path, ok)
	}
	if !success || failed {
		t.Fatalf("TLS HTTP result = success=%v failed=%v", success, failed)
	}
}

func TestSemanticRecordFieldsTreatsTLSRedisMetadataAsRedis(t *testing.T) {
	ev := &nefiv1.TraceEvent{
		Protocol:          uint32(model.ProtoTLS),
		SemanticProtocol:  model.SemanticProtocolRedis,
		SemanticOperation: "SET",
		SemanticResource:  "key:len<=32",
		SemanticStatus:    "OK",
		SemanticResult:    uint32(model.SemanticResultSuccess),
		LatencyNs:         7500,
	}

	protocol, method, path, success, failed, ok := semanticRecordFields(ev)
	if !ok || protocol != model.SemanticProtocolRedis || method != "SET" || path != "key:len<=32" {
		t.Fatalf("TLS Redis semantic fields = %q/%q/%q ok=%v", protocol, method, path, ok)
	}
	if !success || failed {
		t.Fatalf("TLS Redis result = success=%v failed=%v", success, failed)
	}
}

func TestMultiplexedGRPCResults(t *testing.T) {
	ev := &nefiv1.TraceEvent{Protocol: uint32(model.ProtoHTTP2), GrpcStreamId: 3, GrpcPath: "/svc/B", GrpcStatus: 13, MsgSize: 80,
		AdditionalResults: []*nefiv1.AdditionalResult{{GrpcStreamId: 1, Resource: "/svc/A", LatencyNs: 27}}}
	var seen int
	EachResult(ev, func(v *nefiv1.TraceEvent) {
		seen++
		if seen == 2 && (v.GrpcStreamId != 1 || v.GrpcPath != "/svc/A" || v.GrpcStatus != 0 || v.LatencyNs != 27 || v.MsgSize != 0) {
			t.Fatal("additional stream lost or I/O duplicated")
		}
	})
	if seen != 2 {
		t.Fatal(seen)
	}
}

func TestAggregator_GRPCSuccess(t *testing.T) {
	s := newFakeStore()
	a := New(s)
	defer a.Close()

	feedAndWait(s, []*nefiv1.TraceEvent{
		{
			Protocol:   2,
			Namespace:  "default",
			PodName:    "greeter-abc12-xyz01",
			GrpcPath:   "/helloworld.Greeter/SayHello",
			GrpcStatus: 0, // OK
		},
		{
			Protocol:   2,
			Namespace:  "default",
			PodName:    "greeter-abc12-xyz01",
			GrpcPath:   "/helloworld.Greeter/SayHello",
			GrpcStatus: 0,
		},
	})

	stats := a.Snapshot(DefaultWindowSec)
	if len(stats) != 1 {
		t.Fatalf("expected 1 endpoint stat, got %d", len(stats))
	}
	st := stats[0]
	if st.Total != 2 {
		t.Errorf("Total: got %d, want 2", st.Total)
	}
	if st.Success != 2 {
		t.Errorf("Success: got %d, want 2", st.Success)
	}
	if st.Error != 0 {
		t.Errorf("Error: got %d, want 0", st.Error)
	}
	if st.SuccessRate != 100.0 {
		t.Errorf("SuccessRate: got %.1f, want 100.0", st.SuccessRate)
	}
	if st.Method != "gRPC" {
		t.Errorf("Method: got %q, want gRPC", st.Method)
	}
	if st.Protocol != model.SemanticProtocolGRPC {
		t.Errorf("Protocol: got %q, want grpc", st.Protocol)
	}
	if st.Path != "/helloworld.Greeter/SayHello" {
		t.Errorf("Path: got %q", st.Path)
	}
}

func TestAggregator_InvalidGRPCStatusSkipped(t *testing.T) {
	s := newFakeStore()
	a := New(s)
	defer a.Close()

	feedAndWait(s, []*nefiv1.TraceEvent{
		{
			Protocol:   2,
			Namespace:  "default",
			PodName:    "greeter-abc12-xyz01",
			GrpcPath:   "/helloworld.Greeter/SayHello",
			GrpcStatus: 17,
		},
	})

	if stats := a.Snapshot(DefaultWindowSec); len(stats) != 0 {
		t.Fatalf("invalid grpc status should not produce stats: %+v", stats)
	}
	if edges := a.SnapshotEdges(DefaultWindowSec); len(edges) != 0 {
		t.Fatalf("invalid grpc status should not produce edges: %+v", edges)
	}
}

func TestAggregator_SnapshotUsesWorkloadResolver(t *testing.T) {
	s := newFakeStore()
	a := NewWithResolver(s, fakeWorkloadResolver{
		"batch/report-28793654-abcde": {
			Namespace: "batch",
			Name:      "report-28793654",
			Kind:      "Job",
		},
	})
	defer a.Close()

	feedAndWait(s, []*nefiv1.TraceEvent{
		{
			Protocol:   1,
			Namespace:  "batch",
			PodName:    "report-28793654-abcde",
			HttpMethod: "GET",
			HttpPath:   "/run",
			HttpStatus: 200,
		},
	})

	stats := a.Snapshot(DefaultWindowSec)
	if len(stats) != 1 {
		t.Fatalf("stats = %d, want 1", len(stats))
	}
	if stats[0].WorkloadName != "report-28793654" {
		t.Fatalf("workload_name = %q, want report-28793654", stats[0].WorkloadName)
	}
}

func TestAggregator_GRPCError(t *testing.T) {
	s := newFakeStore()
	a := New(s)
	defer a.Close()

	feedAndWait(s, []*nefiv1.TraceEvent{
		{Protocol: 2, Namespace: "ns", PodName: "svc-aaa11-bbb22", GrpcPath: "/pkg.Svc/Method", GrpcStatus: 0},
		{Protocol: 2, Namespace: "ns", PodName: "svc-aaa11-bbb22", GrpcPath: "/pkg.Svc/Method", GrpcStatus: 14}, // UNAVAILABLE
		{Protocol: 2, Namespace: "ns", PodName: "svc-aaa11-bbb22", GrpcPath: "/pkg.Svc/Method", GrpcStatus: 2},  // UNKNOWN
	})

	stats := a.Snapshot(DefaultWindowSec)
	if len(stats) != 1 {
		t.Fatalf("expected 1 stat, got %d", len(stats))
	}
	st := stats[0]
	if st.Total != 3 {
		t.Errorf("Total: got %d, want 3", st.Total)
	}
	if st.Success != 1 {
		t.Errorf("Success: got %d, want 1", st.Success)
	}
	if st.Error != 2 {
		t.Errorf("Error: got %d, want 2", st.Error)
	}
}

func TestAggregator_GRPCLatency(t *testing.T) {
	s := newFakeStore()
	a := New(s)
	defer a.Close()

	// 10ms + 20ms = 평균 15ms
	feedAndWait(s, []*nefiv1.TraceEvent{
		{Protocol: 2, Namespace: "ns", PodName: "pod-aaa11-bbb22", GrpcPath: "/svc/M", GrpcStatus: 0, LatencyNs: 10_000_000},
		{Protocol: 2, Namespace: "ns", PodName: "pod-aaa11-bbb22", GrpcPath: "/svc/M", GrpcStatus: 0, LatencyNs: 20_000_000},
	})

	stats := a.Snapshot(DefaultWindowSec)
	if len(stats) != 1 {
		t.Fatalf("expected 1 stat, got %d", len(stats))
	}
	got := stats[0].AvgLatencyMs
	if got < 14.9 || got > 15.1 {
		t.Errorf("AvgLatencyMs: got %.2f, want ~15.0", got)
	}
}

func TestAggregator_GRPCSkipsUnknownStatus(t *testing.T) {
	// GrpcStatus == -1 (sentinel: 응답 미수신)은 집계하지 않아야 함
	s := newFakeStore()
	a := New(s)
	defer a.Close()

	feedAndWait(s, []*nefiv1.TraceEvent{
		{Protocol: 2, Namespace: "ns", PodName: "pod-aaa11-bbb22", GrpcPath: "/svc/M", GrpcStatus: -1},
	})

	stats := a.Snapshot(DefaultWindowSec)
	if len(stats) != 0 {
		t.Errorf("expected 0 stats for pending gRPC request, got %d", len(stats))
	}
}

func TestAggregator_GenericDNSSemanticResponse(t *testing.T) {
	s := newFakeStore()
	a := New(s)
	defer a.Close()

	feedAndWait(s, []*nefiv1.TraceEvent{
		{
			Protocol:          uint32(model.ProtoDNS),
			Namespace:         "default",
			PodName:           "client-abcdef123-abcde",
			RemoteNs:          "kube-system",
			RemotePod:         "coredns-abcdef123-abcde",
			RemoteKind:        model.EndpointKindWorkload,
			Direction:         1,
			SemanticProtocol:  model.SemanticProtocolDNS,
			SemanticOperation: "A",
			SemanticResource:  "api.default.svc.cluster.local",
			SemanticResult:    uint32(model.SemanticResultUnknown),
		},
		{
			Protocol:           uint32(model.ProtoDNS),
			Namespace:          "default",
			PodName:            "client-abcdef123-abcde",
			RemoteNs:           "kube-system",
			RemotePod:          "coredns-abcdef123-abcde",
			RemoteKind:         model.EndpointKindWorkload,
			Direction:          1,
			SemanticProtocol:   model.SemanticProtocolDNS,
			SemanticOperation:  "A",
			SemanticResource:   "api.default.svc.cluster.local",
			SemanticStatusCode: 0,
			SemanticStatus:     "NOERROR",
			SemanticResult:     uint32(model.SemanticResultSuccess),
			LatencyNs:          1_000_000,
		},
	})

	stats := a.Snapshot(DefaultWindowSec)
	if len(stats) != 1 {
		t.Fatalf("expected 1 DNS stat, got %d", len(stats))
	}
	if stats[0].Protocol != model.SemanticProtocolDNS || stats[0].Method != "A" || stats[0].Path != "api.default.svc.cluster.local" {
		t.Fatalf("DNS stat protocol/method/path = %q/%q/%q", stats[0].Protocol, stats[0].Method, stats[0].Path)
	}
	if stats[0].Total != 1 || stats[0].Success != 1 || stats[0].Error != 0 {
		t.Fatalf("DNS stat counts = total:%d success:%d error:%d", stats[0].Total, stats[0].Success, stats[0].Error)
	}

	edges := a.SnapshotEdges(DefaultWindowSec)
	edge := edges[EdgeKey{Src: "default/client", Dst: "kube-system/coredns"}]
	if edge.Total != 1 || edge.ProtocolCounts[model.SemanticProtocolDNS] != 1 {
		t.Fatalf("DNS edge = %+v", edge)
	}
	if edge.HTTPCount != 0 || edge.GRPCCount != 0 {
		t.Fatalf("legacy protocol counts = http:%d grpc:%d, want 0/0", edge.HTTPCount, edge.GRPCCount)
	}
}

func TestAggregatorCapsGenericSemanticFields(t *testing.T) {
	s := newFakeStore()
	a := New(s)
	defer a.Close()

	longResource := strings.Repeat("topic-", 80)
	feedAndWait(s, []*nefiv1.TraceEvent{
		{
			Protocol:          uint32(model.ProtoKafka),
			Namespace:         "default",
			PodName:           "client-abcdef123-abcde",
			RemoteNs:          "default",
			RemotePod:         "kafka-abcdef123-abcde",
			RemoteKind:        model.EndpointKindWorkload,
			Direction:         1,
			SemanticProtocol:  model.SemanticProtocolKafka,
			SemanticOperation: " PRODUCE ",
			SemanticResource:  longResource,
			SemanticStatus:    " OK ",
			SemanticResult:    uint32(model.SemanticResultSuccess),
			LatencyNs:         1_000_000,
		},
	})

	stats := a.Snapshot(DefaultWindowSec)
	if len(stats) != 1 {
		t.Fatalf("stats = %+v, want 1", stats)
	}
	if stats[0].Method != "PRODUCE" {
		t.Fatalf("stat method = %q, want PRODUCE", stats[0].Method)
	}
	if len(stats[0].Path) <= model.SemanticFieldValueLimit || !strings.HasSuffix(stats[0].Path, "...") {
		t.Fatalf("stat path was not capped: len=%d value=%q", len(stats[0].Path), stats[0].Path)
	}

	edges := a.SnapshotEdges(DefaultWindowSec)
	edge := edges[EdgeKey{Src: "default/client", Dst: "default/kafka"}]
	cappedKey := model.SemanticProtocolKafka + "\x00" + "PRODUCE" + "\x00" + stats[0].Path
	if _, ok := edge.MethodKeys[cappedKey]; !ok {
		t.Fatalf("edge method keys missing capped key %q in %+v", cappedKey, edge.MethodKeys)
	}
}

func TestAggregator_ExpandedGenericSemanticProtocols(t *testing.T) {
	cases := []struct {
		bpfProtocol uint32
		protocol    string
		operation   string
		resource    string
		result      model.SemanticResult
	}{
		{uint32(model.ProtoRedis), model.SemanticProtocolRedis, "GET", "key:*", model.SemanticResultSuccess},
		{uint32(model.ProtoPgSQL), model.SemanticProtocolPostgreSQL, "SELECT", "query:pg-fingerprint", model.SemanticResultSuccess},
		{uint32(model.ProtoMySQL), model.SemanticProtocolMySQL, "SELECT", "query:mysql-fingerprint", model.SemanticResultError},
		{uint32(model.ProtoKafka), model.SemanticProtocolKafka, "PRODUCE", "topic:orders", model.SemanticResultSuccess},
		{uint32(model.ProtoAMQP), model.SemanticProtocolAMQP, "PUBLISH", "routing:orders.created", model.SemanticResultSuccess},
		{uint32(model.ProtoNATS), model.SemanticProtocolNATS, "REQUEST", "subject:svc.lookup", model.SemanticResultSuccess},
		{uint32(model.ProtoMongo), model.SemanticProtocolMongoDB, "FIND", "collection:orders", model.SemanticResultSuccess},
		{uint32(model.ProtoCQL), model.SemanticProtocolCassandra, "SELECT", "query:cql-fingerprint", model.SemanticResultSuccess},
	}

	s := newFakeStore()
	a := New(s)
	defer a.Close()

	events := make([]*nefiv1.TraceEvent, 0, len(cases))
	for i, tc := range cases {
		statusCode := int32(0)
		status := "OK"
		if tc.result == model.SemanticResultError {
			statusCode = 1
			status = "ERROR"
		}
		events = append(events, &nefiv1.TraceEvent{
			Protocol:           tc.bpfProtocol,
			Namespace:          "default",
			PodName:            "client-abcdef123-abcde",
			RemoteNs:           "default",
			RemotePod:          "server-abcdef123-abcde",
			RemoteKind:         model.EndpointKindWorkload,
			Direction:          1,
			SemanticProtocol:   tc.protocol,
			SemanticOperation:  tc.operation,
			SemanticResource:   tc.resource,
			SemanticStatusCode: statusCode,
			SemanticStatus:     status,
			SemanticResult:     uint32(tc.result),
			LatencyNs:          uint64(i+1) * 1_000_000,
		})
	}
	feedAndWait(s, events)

	stats := a.Snapshot(DefaultWindowSec)
	if len(stats) != len(cases) {
		t.Fatalf("stats = %+v, want %d protocol/resource entries", stats, len(cases))
	}

	statsByKey := make(map[string]EndpointStat, len(stats))
	for _, stat := range stats {
		statsByKey[stat.Protocol+"\x00"+stat.Method+"\x00"+stat.Path] = stat
	}
	for _, tc := range cases {
		stat, ok := statsByKey[tc.protocol+"\x00"+tc.operation+"\x00"+tc.resource]
		if !ok {
			t.Fatalf("missing stat for %s %s in %+v", tc.operation, tc.resource, stats)
		}
		if stat.Total != 1 {
			t.Fatalf("%s stat total = %d, want 1", tc.protocol, stat.Total)
		}
		if tc.result == model.SemanticResultError {
			if stat.Success != 0 || stat.Error != 1 {
				t.Fatalf("%s error stat = %+v, want success:0 error:1", tc.protocol, stat)
			}
		} else if stat.Success != 1 || stat.Error != 0 {
			t.Fatalf("%s success stat = %+v, want success:1 error:0", tc.protocol, stat)
		}
		if stat.AvgLatencyMs <= 0 {
			t.Fatalf("%s avg latency = %.3f, want positive", tc.protocol, stat.AvgLatencyMs)
		}
	}

	edges := a.SnapshotEdges(DefaultWindowSec)
	edge := edges[EdgeKey{Src: "default/client", Dst: "default/server"}]
	if edge.Total != int64(len(cases)) {
		t.Fatalf("edge total = %d, want %d; edges=%v", edge.Total, len(cases), edges)
	}
	if edge.Success != int64(len(cases)-1) || edge.Error != 1 {
		t.Fatalf("edge success/error = %d/%d, want %d/1", edge.Success, edge.Error, len(cases)-1)
	}
	if edge.HTTPCount != 0 || edge.GRPCCount != 0 {
		t.Fatalf("legacy counts = http:%d grpc:%d, want 0/0", edge.HTTPCount, edge.GRPCCount)
	}
	if len(edge.MethodKeys) != len(cases) {
		t.Fatalf("edge method keys = %d, want %d", len(edge.MethodKeys), len(cases))
	}
	for _, tc := range cases {
		if edge.ProtocolCounts[tc.protocol] != 1 {
			t.Fatalf("edge protocol counts[%s] = %d, want 1 in %+v", tc.protocol, edge.ProtocolCounts[tc.protocol], edge.ProtocolCounts)
		}
		if _, ok := edge.MethodKeys[tc.protocol+"\x00"+tc.operation+"\x00"+tc.resource]; !ok {
			t.Fatalf("missing edge method key %s/%s in %+v", tc.operation, tc.resource, edge.MethodKeys)
		}
	}
}

func TestAggregatorRejectsInvalidSemanticResult(t *testing.T) {
	s := newFakeStore()
	a := New(s)
	defer a.Close()

	feedAndWait(s, []*nefiv1.TraceEvent{
		{
			Protocol:          uint32(model.ProtoKafka),
			Namespace:         "default",
			PodName:           "producer-abcdef123-abcde",
			RemoteNs:          "default",
			RemotePod:         "broker-abcdef123-abcde",
			RemoteKind:        model.EndpointKindWorkload,
			Direction:         1,
			SemanticProtocol:  model.SemanticProtocolKafka,
			SemanticOperation: "PRODUCE",
			SemanticResource:  "topic:orders",
			SemanticResult:    99,
			LatencyNs:         1_000_000,
		},
	})

	if got := a.Snapshot(DefaultWindowSec); len(got) != 0 {
		t.Fatalf("Snapshot() accepted invalid semantic result: %+v", got)
	}
	if got := a.SnapshotEdges(DefaultWindowSec); len(got) != 0 {
		t.Fatalf("SnapshotEdges() accepted invalid semantic result: %+v", got)
	}
}

func TestAggregator_EndpointStatsIncludeProtocolInKey(t *testing.T) {
	s := newFakeStore()
	a := New(s)
	defer a.Close()

	feedAndWait(s, []*nefiv1.TraceEvent{
		{
			Protocol:   uint32(model.ProtoHTTP),
			Namespace:  "ns",
			PodName:    "api-abcdef123-abcde",
			HttpMethod: "GET",
			HttpPath:   "/shared",
			HttpStatus: 200,
			LatencyNs:  10_000_000,
		},
		{
			Protocol:          uint32(model.ProtoRedis),
			Namespace:         "ns",
			PodName:           "api-abcdef123-abcde",
			SemanticProtocol:  model.SemanticProtocolRedis,
			SemanticOperation: "GET",
			SemanticResource:  "/shared",
			SemanticStatus:    "OK",
			SemanticResult:    uint32(model.SemanticResultSuccess),
			LatencyNs:         20_000_000,
		},
	})

	stats := a.Snapshot(DefaultWindowSec)
	if len(stats) != 2 {
		t.Fatalf("stats = %+v, want separate HTTP and Redis endpoint stats", stats)
	}

	byProtocol := map[string]EndpointStat{}
	for _, stat := range stats {
		byProtocol[stat.Protocol] = stat
	}
	httpStat, ok := byProtocol[model.SemanticProtocolHTTP]
	if !ok {
		t.Fatalf("missing HTTP stat in %+v", stats)
	}
	redisStat, ok := byProtocol[model.SemanticProtocolRedis]
	if !ok {
		t.Fatalf("missing Redis stat in %+v", stats)
	}
	if httpStat.Method != "GET" || httpStat.Path != "/shared" || httpStat.AvgLatencyMs != 10 {
		t.Fatalf("HTTP stat = %+v, want GET /shared avg 10ms", httpStat)
	}
	if redisStat.Method != "GET" || redisStat.Path != "/shared" || redisStat.AvgLatencyMs != 20 {
		t.Fatalf("Redis stat = %+v, want GET /shared avg 20ms", redisStat)
	}
}

func TestAggregator_EdgeMethodKeysIncludeProtocol(t *testing.T) {
	s := newFakeStore()
	a := New(s)
	defer a.Close()

	feedAndWait(s, []*nefiv1.TraceEvent{
		{
			Protocol:   uint32(model.ProtoHTTP),
			Namespace:  "ns",
			PodName:    "client-abcdef123-abcde",
			RemoteNs:   "ns",
			RemotePod:  "server-abcdef123-abcde",
			RemoteKind: model.EndpointKindWorkload,
			Direction:  1,
			HttpMethod: "GET",
			HttpPath:   "/shared",
			HttpStatus: 200,
		},
		{
			Protocol:          uint32(model.ProtoRedis),
			Namespace:         "ns",
			PodName:           "client-abcdef123-abcde",
			RemoteNs:          "ns",
			RemotePod:         "server-abcdef123-abcde",
			RemoteKind:        model.EndpointKindWorkload,
			Direction:         1,
			SemanticProtocol:  model.SemanticProtocolRedis,
			SemanticOperation: "GET",
			SemanticResource:  "/shared",
			SemanticStatus:    "OK",
			SemanticResult:    uint32(model.SemanticResultSuccess),
		},
	})

	edges := a.SnapshotEdges(DefaultWindowSec)
	edge := edges[EdgeKey{Src: "ns/client", Dst: "ns/server"}]
	if edge.Total != 2 {
		t.Fatalf("edge total = %d, want 2; edges=%+v", edge.Total, edges)
	}
	if len(edge.MethodKeys) != 2 {
		t.Fatalf("edge method keys = %+v, want separate HTTP and Redis keys", edge.MethodKeys)
	}
	for _, key := range []string{
		model.SemanticProtocolHTTP + "\x00GET\x00/shared",
		model.SemanticProtocolRedis + "\x00GET\x00/shared",
	} {
		if _, ok := edge.MethodKeys[key]; !ok {
			t.Fatalf("missing edge method key %q in %+v", key, edge.MethodKeys)
		}
	}
}

func TestAggregator_EdgeTimeseriesForProtocols(t *testing.T) {
	s := newFakeStore()
	a := New(s)
	defer a.Close()

	feedAndWait(s, []*nefiv1.TraceEvent{
		{
			Protocol:   uint32(model.ProtoHTTP),
			Namespace:  "ns",
			PodName:    "client-abcdef123-abcde",
			RemoteNs:   "ns",
			RemotePod:  "server-abcdef123-abcde",
			RemoteKind: model.EndpointKindWorkload,
			Direction:  1,
			HttpMethod: "GET",
			HttpPath:   "/ready",
			HttpStatus: 200,
			LatencyNs:  10_000_000,
		},
		{
			Protocol:           uint32(model.ProtoKafka),
			Namespace:          "ns",
			PodName:            "client-abcdef123-abcde",
			RemoteNs:           "ns",
			RemotePod:          "server-abcdef123-abcde",
			RemoteKind:         model.EndpointKindWorkload,
			Direction:          1,
			SemanticProtocol:   model.SemanticProtocolKafka,
			SemanticOperation:  "PRODUCE",
			SemanticResource:   "topic:orders",
			SemanticStatusCode: 0,
			SemanticStatus:     "OK",
			SemanticResult:     uint32(model.SemanticResultSuccess),
			LatencyNs:          30_000_000,
		},
	})

	assertTimeseriesSummary(t, "all", a.SnapshotEdgeTimeseries("ns/client", "ns/server", DefaultWindowSec), 2, 2, 20)

	httpOnly := a.SnapshotEdgeTimeseriesForProtocols("ns/client", "ns/server", DefaultWindowSec, map[string]struct{}{
		model.SemanticProtocolHTTP: {},
	})
	assertTimeseriesSummary(t, "http", httpOnly, 1, 1, 10)

	kafkaOnly := a.SnapshotEdgeTimeseriesForProtocols("ns/client", "ns/server", DefaultWindowSec, map[string]struct{}{
		model.SemanticProtocolKafka: {},
	})
	assertTimeseriesSummary(t, "kafka", kafkaOnly, 1, 1, 30)

	multi := a.SnapshotEdgeTimeseriesForProtocols("ns/client", "ns/server", DefaultWindowSec, map[string]struct{}{
		model.SemanticProtocolHTTP:  {},
		model.SemanticProtocolKafka: {},
	})
	assertTimeseriesSummary(t, "multi", multi, 2, 2, 20)

	tcpOnly := a.SnapshotEdgeTimeseriesForProtocols("ns/client", "ns/server", DefaultWindowSec, nil)
	if len(tcpOnly) != 0 {
		t.Fatalf("tcp/empty protocol timeseries = %+v, want empty", tcpOnly)
	}
}

func assertTimeseriesSummary(t *testing.T, name string, points []TimeseriesPoint, wantTotal, wantSuccess int64, wantAvg float64) {
	t.Helper()
	var total, success int64
	latencySum := 0.0
	for _, point := range points {
		total += point.Total
		success += point.Success
		latencySum += point.AvgLatencyMs * float64(point.Total)
	}
	avg := 0.0
	if total > 0 {
		avg = latencySum / float64(total)
	}
	if total != wantTotal || success != wantSuccess || avg != wantAvg {
		t.Fatalf("%s timeseries = %+v, summary total:%d success:%d avg:%.1f, want %d/%d/%.1f", name, points, total, success, avg, wantTotal, wantSuccess, wantAvg)
	}
}

func TestAggregator_GRPCAndHTTPIsolated(t *testing.T) {
	// gRPC 이벤트와 HTTP 이벤트가 별도 엔드포인트로 집계되어야 함
	s := newFakeStore()
	a := New(s)
	defer a.Close()

	feedAndWait(s, []*nefiv1.TraceEvent{
		{Protocol: 1, Namespace: "ns", PodName: "pod-aaa11-bbb22", HttpMethod: "GET", HttpPath: "/api", HttpStatus: 200},
		{Protocol: 2, Namespace: "ns", PodName: "pod-aaa11-bbb22", GrpcPath: "/svc/M", GrpcStatus: 0},
	})

	stats := a.Snapshot(DefaultWindowSec)
	if len(stats) != 2 {
		t.Fatalf("expected 2 stats (HTTP + gRPC), got %d", len(stats))
	}
	methods := map[string]bool{}
	for _, st := range stats {
		methods[st.Method] = true
	}
	if !methods["GET"] {
		t.Error("missing HTTP GET stat")
	}
	if !methods["gRPC"] {
		t.Error("missing gRPC stat")
	}
}

func TestAggregator_FiltersHTTPAndGRPCPathQueries(t *testing.T) {
	s := newFakeStore()
	a := New(s)
	defer a.Close()

	feedAndWait(s, []*nefiv1.TraceEvent{
		{
			Protocol:   1,
			Namespace:  "ns",
			PodName:    "client-aaa11-bbb22",
			RemoteNs:   "ns",
			RemotePod:  "server-aaa11-bbb22",
			Direction:  1,
			HttpMethod: "GET",
			HttpPath:   "/api?token=secret",
			HttpStatus: 200,
		},
		{
			Protocol:   2,
			Namespace:  "ns",
			PodName:    "client-aaa11-bbb22",
			RemoteNs:   "ns",
			RemotePod:  "server-aaa11-bbb22",
			Direction:  1,
			GrpcPath:   "/pkg.Service/Call?token=secret",
			GrpcStatus: 0,
		},
	})

	stats := a.Snapshot(DefaultWindowSec)
	paths := map[string]bool{}
	for _, stat := range stats {
		paths[stat.Path] = true
		if strings.Contains(stat.Path, "secret") {
			t.Fatalf("stat path leaked query string: %+v", stat)
		}
	}
	if !paths["/api"] || !paths["/pkg.Service/Call"] {
		t.Fatalf("filtered stats paths = %+v, want /api and /pkg.Service/Call", paths)
	}

	edges := a.SnapshotEdges(DefaultWindowSec)
	foundHTTP := false
	foundGRPC := false
	for _, edge := range edges {
		for key := range edge.MethodKeys {
			if strings.Contains(key, "secret") {
				t.Fatalf("edge method key leaked query string: %q", key)
			}
			if key == model.SemanticProtocolHTTP+"\x00GET\x00/api" {
				foundHTTP = true
			}
			if key == model.SemanticProtocolGRPC+"\x00gRPC\x00/pkg.Service/Call" {
				foundGRPC = true
			}
		}
	}
	if !foundHTTP {
		t.Fatalf("edge missing filtered HTTP method key in edges: %+v", edges)
	}
	if !foundGRPC {
		t.Fatalf("edge missing filtered gRPC method key in edges: %+v", edges)
	}
}

func TestWorkloadName(t *testing.T) {
	cases := []struct {
		pod  string
		want string
	}{
		{"greeter-abc123def-xyz01", "greeter"},
		{"external-trafficgen-6cf8df99-s5mxt", "external-trafficgen"},
		{"nginx-7d9c4b8f6-xk9pq", "nginx"},
		{"mysql-0", "mysql"},
		{"external-trafficgen-probe", "external-trafficgen-probe"},
		{"standalone", "standalone"},
	}
	for _, tc := range cases {
		got := WorkloadName(tc.pod)
		if got != tc.want {
			t.Errorf("WorkloadName(%q) = %q, want %q", tc.pod, got, tc.want)
		}
	}
}

func TestEndpointIDKeepsNodeName(t *testing.T) {
	got := EndpointID(model.NodeEndpointNamespace, "main-cluster01-default-worker-node-1")
	want := "node/main-cluster01-default-worker-node-1"
	if got != want {
		t.Fatalf("EndpointID = %q, want %q", got, want)
	}
}

func TestEndpointIDForKindSeparatesService(t *testing.T) {
	got := EndpointIDForKind(model.EndpointKindService, "default", "kubernetes")
	want := "service/default/kubernetes"
	if got != want {
		t.Fatalf("EndpointIDForKind(service) = %q, want %q", got, want)
	}

	ns, name, kind := SplitEndpointID(got)
	if ns != "default" || name != "kubernetes" || kind != model.EndpointKindService {
		t.Fatalf("SplitEndpointID(%q) = ns:%q name:%q kind:%q", got, ns, name, kind)
	}
}

func TestRemoteEndpointIDPrefersCanonicalIPv6Address(t *testing.T) {
	ev := &nefiv1.TraceEvent{
		RemoteAddr: "2001:0db8:0:0::17",
		RemoteIp:   0x0a64c111,
	}
	id, kind := RemoteEndpointID(ev)
	if id != "2001:db8::17" || kind != model.EndpointKindExternalIP {
		t.Fatalf("RemoteEndpointID = %q/%q, want canonical IPv6/external_ip", id, kind)
	}

	ev.RemoteAddr = "invalid"
	id, kind = RemoteEndpointID(ev)
	if id != "10.100.193.17" || kind != model.EndpointKindExternalIP {
		t.Fatalf("legacy RemoteEndpointID = %q/%q, want IPv4 fallback", id, kind)
	}
}

func TestAggregator_ServiceRemoteEdge(t *testing.T) {
	s := newFakeStore()
	a := New(s)
	defer a.Close()

	feedAndWait(s, []*nefiv1.TraceEvent{
		{
			Protocol:   1,
			Namespace:  "default",
			PodName:    "frontend-abcdef123-bbb22",
			RemoteNs:   "default",
			RemotePod:  "kubernetes",
			RemoteKind: model.EndpointKindService,
			Direction:  1,
			HttpMethod: "GET",
			HttpPath:   "/api",
			HttpStatus: 200,
		},
	})

	edges := a.SnapshotEdges(DefaultWindowSec)
	key := EdgeKey{
		Src: "default/frontend",
		Dst: "service/default/kubernetes",
	}
	edge := edges[key]
	if edge.Total != 1 {
		t.Fatalf("service edge total = %d, want 1; edges=%v", edge.Total, edges)
	}
	if edge.HTTPCount != 1 || edge.GRPCCount != 0 {
		t.Fatalf("service edge protocols = http:%d grpc:%d, want http:1 grpc:0", edge.HTTPCount, edge.GRPCCount)
	}
	if edge.ProtocolCounts[model.SemanticProtocolHTTP] != 1 {
		t.Fatalf("service edge protocol counts = %+v, want http:1", edge.ProtocolCounts)
	}
	if len(edge.MethodKeys) != 1 {
		t.Fatalf("service edge method keys = %d, want 1", len(edge.MethodKeys))
	}
	if edge.SrcType != model.EndpointKindWorkload || edge.DstType != model.EndpointKindService {
		t.Fatalf("service edge types = %s -> %s", edge.SrcType, edge.DstType)
	}
}

func TestAggregator_EdgeMethodKeysCapped(t *testing.T) {
	s := newFakeStore()
	a := New(s)
	defer a.Close()

	events := make([]*nefiv1.TraceEvent, 0, maxEdgeMethodKeys+16)
	for i := 0; i < maxEdgeMethodKeys+16; i++ {
		events = append(events, &nefiv1.TraceEvent{
			Protocol:   1,
			Namespace:  "default",
			PodName:    "api-abcdef123-abcde",
			RemoteNs:   "default",
			RemotePod:  "client-abcdef123-abcde",
			Direction:  0,
			HttpMethod: "GET",
			HttpPath:   fmt.Sprintf("/item/%d", i),
			HttpStatus: 200,
		})
	}
	feedAndWait(s, events)

	edges := a.SnapshotEdges(DefaultWindowSec)
	edge := edges[EdgeKey{Src: "default/client", Dst: "default/api"}]
	if edge.Total != int64(maxEdgeMethodKeys+16) {
		t.Fatalf("edge total = %d, want %d", edge.Total, maxEdgeMethodKeys+16)
	}
	if len(edge.MethodKeys) != maxEdgeMethodKeys {
		t.Fatalf("edge method keys = %d, want cap %d", len(edge.MethodKeys), maxEdgeMethodKeys)
	}
	if !edge.MethodKeysTruncated {
		t.Fatalf("edge method keys should be marked truncated")
	}
}

func TestAggregator_EdgeUsesWorkloadResolver(t *testing.T) {
	s := newFakeStore()
	a := NewWithResolver(s, fakeWorkloadResolver{
		"batch/report-28793654-abcde": {
			Namespace: "batch",
			Name:      "report-28793654",
			Kind:      "Job",
		},
		"batch/caller-28793654-f00ba": {
			Namespace: "batch",
			Name:      "caller-28793654",
			Kind:      "Job",
		},
	})
	defer a.Close()

	feedAndWait(s, []*nefiv1.TraceEvent{
		{
			Protocol:   1,
			Namespace:  "batch",
			PodName:    "report-28793654-abcde",
			RemoteNs:   "batch",
			RemotePod:  "caller-28793654-f00ba",
			Direction:  0,
			HttpMethod: "GET",
			HttpPath:   "/run",
			HttpStatus: 200,
		},
	})

	edges := a.SnapshotEdges(DefaultWindowSec)
	key := EdgeKey{Src: "batch/caller-28793654", Dst: "batch/report-28793654"}
	if got := edges[key].Total; got != 1 {
		t.Fatalf("owner-resolved edge total = %d, want 1; edges=%v", got, edges)
	}
	wrong := EdgeKey{Src: "batch/caller", Dst: "batch/report"}
	if got := edges[wrong].Total; got != 0 {
		t.Fatalf("heuristic edge total = %d, want 0; edges=%v", got, edges)
	}
}

func TestAggregator_NodeRemoteEdge(t *testing.T) {
	s := newFakeStore()
	a := New(s)
	defer a.Close()

	feedAndWait(s, []*nefiv1.TraceEvent{
		{
			Protocol:   1,
			Namespace:  "cloudflare",
			PodName:    "cloudflare-tunnel-cloudflare-tunnel-remote-6d5d6b9df8-fm76v",
			RemoteNs:   model.NodeEndpointNamespace,
			RemotePod:  "main-cluster01-default-worker-node-1",
			Direction:  0,
			HttpMethod: "GET",
			HttpPath:   "/ready",
			HttpStatus: 200,
		},
	})

	edges := a.SnapshotEdges(DefaultWindowSec)
	key := EdgeKey{
		Src: "node/main-cluster01-default-worker-node-1",
		Dst: "cloudflare/cloudflare-tunnel-cloudflare-tunnel-remote",
	}
	if got := edges[key].Total; got != 1 {
		t.Fatalf("node edge total = %d, want 1; edges=%v", got, edges)
	}
}
