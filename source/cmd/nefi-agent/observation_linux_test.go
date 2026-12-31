package main

import (
	"net"
	"testing"
	"time"

	nefiv1 "github.com/gihongjo/nefi/gen/go/nefi/v1"
	agentgrpc "github.com/gihongjo/nefi/internal/agent/grpc"
	"github.com/gihongjo/nefi/internal/agent/metrics"
	"github.com/gihongjo/nefi/internal/model"
	"github.com/gihongjo/nefi/internal/server/collector"
	"github.com/gihongjo/nefi/internal/server/store"
	"google.golang.org/grpc"
)

func TestMergedNATSPublishAccounting(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	st := store.New(8)
	defer st.Close()
	events := st.Subscribe()
	defer st.Unsubscribe(events)
	server := grpc.NewServer()
	defer server.Stop()
	nefiv1.RegisterNefiCollectorServer(server, collector.New(st, nil))
	go server.Serve(ln)
	counters := &metrics.Counters{}
	sender := agentgrpc.New(ln.Addr().String(), "node", agentgrpc.Options{Metrics: counters})
	defer sender.Close()
	w := wireReplay{proto: model.ProtoNATS}
	w.send(1, []byte("INFO {}\r\n"))
	wire := []byte("PUB first 1\r\na\r\nPUB second 1\r\nb\r\n")
	md := w.send(0, wire)
	ev := dataEventWithPayload(w.proto, 7, 9, w.ts, wire)
	sender.SendWithMetadata(ev, "demo", "client", "demo", "broker", model.EndpointKindWorkload, md)
	select {
	case got := <-events:
		if got.MsgSize != uint32(len(wire)) || counters.Snapshot().EventsEnqueued != 1 || len(st.Recent(8)) != 1 ||
			got.SemanticResult != uint32(model.SemanticResultObserved) || got.SemanticResource != "subject:first" ||
			len(got.AdditionalObservations) != 1 || got.AdditionalObservations[0].Resource != "subject:second" ||
			len(got.AdditionalResults) != 0 || got.LatencyNs != 0 || len(got.Payload) != 0 {
			t.Fatal("expected two observed subjects, one I/O and no confirmed results")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("missing merged I/O")
	}
}
