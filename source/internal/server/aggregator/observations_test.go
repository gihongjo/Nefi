package aggregator

import (
	"fmt"
	"testing"
	"time"

	nefiv1 "github.com/gihongjo/nefi/gen/go/nefi/v1"
	"github.com/gihongjo/nefi/internal/model"
	"google.golang.org/protobuf/proto"
)

func observationEvent() *nefiv1.TraceEvent {
	return &nefiv1.TraceEvent{
		Namespace: "demo", PodName: "client", RemoteNs: "demo", RemotePod: "broker",
		RemoteKind: model.EndpointKindWorkload, Direction: 0,
		SemanticProtocol: model.SemanticProtocolNATS, SemanticOperation: "PUBLISH",
		SemanticResource: "subject:orders", SemanticResult: uint32(model.SemanticResultObserved),
		// Contradictory completion fields must not turn observations into metrics.
		LatencyNs: 99_000_000, SemanticStatusCode: 200, SemanticStatus: "OK",
	}
}

func TestMergedObservationsStayOutOfLatency(t *testing.T) {
	a := New(newFakeStore())
	defer a.Close()
	ev := observationEvent()
	ev.AdditionalObservations = []*nefiv1.Observation{{Operation: "PUBLISH", Resource: "subject:second"}}
	a.record(ev)
	key := EdgeKey{"demo/client", "demo/broker"}
	counts := a.SnapshotEdges(60)[key]
	if counts.ObservedCount != 2 || len(counts.ObservationKeys) != 2 || counts.Total != 0 || counts.LatencyCount != 0 {
		t.Fatal("coalesced observations miscounted")
	}
	ev.Direction, ev.SemanticOperation, ev.SemanticResult = 1, "REQUEST", uint32(model.SemanticResultSuccess)
	ev.AdditionalObservations[0].Operation = "MESSAGE"
	a.record(ev)
	counts = a.SnapshotEdges(60)[key]
	if counts.ObservedCount != 3 || counts.Success != 1 || counts.Total != 1 || counts.LatencyCount != 1 || counts.LatencySum != int64(ev.LatencyNs) {
		t.Fatal("observation changed completion metrics")
	}
}

func TestObservationCountersRemainSeparateAndBounded(t *testing.T) {
	a := New(newFakeStore())
	defer a.Close()
	for i := 0; i < ObservationSummaryLimit()+8; i++ {
		ev := observationEvent()
		ev.SemanticResource = fmt.Sprintf("subject:orders.%d", i)
		a.record(ev)
	}
	stats := a.Snapshot(60)
	if len(stats) != 1 || stats[0].ObservedCount != int32(ObservationSummaryLimit()+8) ||
		stats[0].Total != 0 || stats[0].Success != 0 || stats[0].Error != 0 || stats[0].AvgLatencyMs != 0 {
		t.Fatalf("observation endpoint counters: %+v", stats)
	}
	key := EdgeKey{"demo/client", "demo/broker"}
	edges := a.SnapshotEdges(60)
	ec := edges[key]
	if len(edges) != 1 || ec.ObservedCount != int64(ObservationSummaryLimit()+8) || ec.Total != 0 ||
		ec.Success != 0 || ec.Error != 0 || ec.LatencyCount != 0 || ec.LatencySum != 0 ||
		len(ec.MethodKeys) != 0 || len(ec.ObservationSummaries()) != ObservationSummaryLimit() || !ec.ObservationsTruncated {
		t.Fatalf("observation edge counters: %+v", ec)
	}
	if len(a.SnapshotEdgeTimeseries(key.Src, key.Dst, 60)) != 0 ||
		len(a.SnapshotEdgeTimeseriesForProtocols(key.Src, key.Dst, 60, map[string]struct{}{"nats": {}})) != 0 {
		t.Fatal("observations must not produce latency timeseries")
	}
	// A snapshot must not alias the live summary map.
	for k := range ec.ObservationKeys {
		ec.ObservationKeys[k] = 999
	}
	for _, count := range a.SnapshotEdges(60)[key].ObservationKeys {
		if count != 1 {
			t.Fatal("snapshot mutated live observation summaries")
		}
	}
	confirmed := observationEvent()
	confirmed.Direction, confirmed.SemanticOperation = 1, "REQUEST"
	confirmed.SemanticResult, confirmed.LatencyNs = uint32(model.SemanticResultSuccess), 2_000_000
	a.record(confirmed)
	ec = a.SnapshotEdges(60)[key]
	if ec.Total != 1 || ec.Success != 1 || ec.LatencyCount != 1 || ec.LatencySum != 2_000_000 || ec.ObservedCount != int64(ObservationSummaryLimit()+8) {
		t.Fatalf("mixed result counters: %+v", ec)
	}
	points := a.SnapshotEdgeTimeseries(key.Src, key.Dst, 60)
	if len(points) != 1 || points[0].Total != 1 || points[0].AvgLatencyMs != 2 {
		t.Fatalf("mixed timeseries: %+v", points)
	}
}

func TestObservationDirections(t *testing.T) {
	for _, tc := range []struct {
		protocol, operation string
		clientCommand       bool
	}{
		{"nats", "PUBLISH", true}, {"nats", "SUBSCRIBE", true}, {"nats", "REQUEST", true},
		{"nats", "MESSAGE", false}, {"amqp", "PUBLISH", true}, {"amqp", "DELIVER", false},
		{"kafka", "PRODUCE", true},
	} {
		t.Run(tc.protocol+"/"+tc.operation, func(t *testing.T) {
			a := New(newFakeStore())
			defer a.Close()
			client := observationEvent()
			client.SemanticProtocol, client.SemanticOperation = tc.protocol, tc.operation
			if !tc.clientCommand {
				client.Direction = 1
			}
			a.record(client)
			broker := proto.Clone(client).(*nefiv1.TraceEvent)
			broker.PodName, broker.RemotePod, broker.Direction = "broker", "client", 1-client.Direction
			a.record(broker)
			edges := a.SnapshotEdges(60)
			if len(edges) != 1 || edges[EdgeKey{"demo/client", "demo/broker"}].ObservedCount != 2 {
				t.Fatalf("mirrored observation direction: %+v", edges)
			}
		})
	}
}

func TestObservationWithoutProtocolCannotFallBackToHTTPResult(t *testing.T) {
	a := New(newFakeStore())
	defer a.Close()
	ev := observationEvent()
	ev.SemanticProtocol = ""
	ev.HttpMethod, ev.HttpPath, ev.HttpStatus = "GET", "/", 200
	a.record(ev)
	if len(a.Snapshot(60)) != 0 || len(a.SnapshotEdges(60)) != 0 {
		t.Fatal("unidentified observation fell back to confirmed HTTP fields")
	}
	// A request awaiting a reply must not count as either an observation or a result.
	ev = observationEvent()
	ev.SemanticResult, ev.LatencyNs = uint32(model.SemanticResultUnknown), 0
	a.record(ev)
	if len(a.Snapshot(60)) != 0 || len(a.SnapshotEdges(60)) != 0 {
		t.Fatal("pending request counted as observation or result")
	}
}

func TestObservationSummaryMergeCapPreservesKnownCounters(t *testing.T) {
	ec := EdgeCounts{}
	for i := 0; i < ObservationSummaryLimit(); i++ {
		ec.addObservation("nats", "PUBLISH", fmt.Sprint(i))
	}
	ec.addObservation("nats", "PUBLISH", "overflow")
	ec.addObservation("nats", "PUBLISH", "0")
	if ec.ObservedCount != int64(ObservationSummaryLimit()+2) || ec.ObservationKeys[ObservationKey{"nats", "PUBLISH", "0"}] != 2 || !ec.ObservationsTruncated {
		t.Fatalf("full summary counters: %+v", ec)
	}
	dst, _ := mergeObservationKeys(nil, ec.ObservationKeys)
	dst, truncated := mergeObservationKeys(dst, map[ObservationKey]int64{
		{"nats", "PUBLISH", "0"}: 3, {"amqp", "DELIVER", "new"}: 4,
	})
	if !truncated || len(dst) != ObservationSummaryLimit() || dst[ObservationKey{"nats", "PUBLISH", "0"}] != 5 {
		t.Fatalf("merged capped summaries: %+v truncated=%v", dst, truncated)
	}
	if ec.ObservationKeys[ObservationKey{"nats", "PUBLISH", "0"}] != 2 {
		t.Fatal("merge mutated source summaries")
	}
}

func TestObservationWindowMergeRetainsTotalsAcrossSummaryCap(t *testing.T) {
	first, second := EdgeCounts{}, EdgeCounts{}
	for i := 0; i < ObservationSummaryLimit(); i++ {
		first.addObservation("nats", "PUBLISH", fmt.Sprint(i))
		second.addObservation("amqp", "DELIVER", fmt.Sprint(i))
	}
	key := EdgeKey{"demo/client", "demo/broker"}
	now := time.Now().Unix()
	a := &Aggregator{edgeBuckets: []edgeBucket{
		{sec: now - 1, edges: map[EdgeKey]EdgeCounts{key: first}},
		{sec: now, edges: map[EdgeKey]EdgeCounts{key: second}},
	}}
	merged := a.SnapshotEdges(60)[key]
	if merged.Total != 0 || merged.ObservedCount != int64(2*ObservationSummaryLimit()) ||
		len(merged.ObservationKeys) != ObservationSummaryLimit() || !merged.ObservationsTruncated ||
		merged.ObservedProtocolCounts()["nats"] != int64(ObservationSummaryLimit()) ||
		merged.ObservedProtocolCounts()["amqp"] != int64(ObservationSummaryLimit()) {
		t.Fatalf("window cap lost aggregate counts: %+v", merged)
	}
}

func BenchmarkRecordMessagingResult(b *testing.B) {
	for _, observed := range []bool{false, true} {
		name := "confirmed"
		if observed {
			name = "observed"
		}
		b.Run(name, func(b *testing.B) {
			a := &Aggregator{}
			ev := observationEvent()
			if !observed {
				ev.SemanticResult, ev.Direction = uint32(model.SemanticResultSuccess), 1
			}
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				a.record(ev)
			}
		})
	}
}
