package grpc

import (
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	nefiv1 "github.com/gihongjo/nefi/gen/go/nefi/v1"
	agentmetrics "github.com/gihongjo/nefi/internal/agent/metrics"
	"github.com/gihongjo/nefi/internal/model"
	"google.golang.org/grpc"
)

func TestOverflowFIFOAndRelease(t *testing.T) {
	s := &Sender{ch: make(chan *nefiv1.TraceEvent, 1), metrics: &agentmetrics.Counters{},
		overflow: overflowQueue{limit: overflowLimit}}
	s.Send(&model.DataEvent{PID: 1}, "ns", "pod", "", "", "")
	if s.overflow.reserved != 0 {
		t.Fatal("allocated overflow on the normal path")
	}
	s.SendConnHint(2, 3, "ns", "pod", 0, "", 80, "", "", "", 1)
	if s.next().Pid != 1 {
		t.Fatal("overflow overtook channel")
	}
	// An open channel slot must not let new arrivals skip the backlog.
	s.SendTelemetry(&nefiv1.AgentTelemetry{EventsRead: 42})
	e := &model.DataEvent{PID: 3, MsgSize: 6}
	copy(e.Msg[:], "secret")
	s.Send(e, "ns", "pod", "", "", "")
	if !s.next().IsConnHint || s.next().GetAgentTelemetry().GetEventsRead() != 42 {
		t.Fatal("out-of-order hint or telemetry")
	}
	if got := s.next(); got.Pid != 3 || len(got.Payload) != 0 {
		t.Fatal("unexpected event or captured payload")
	}
	if q := &s.overflow; q.reserved != 0 || q.buffered != 0 || q.head != nil || q.tail != nil {
		t.Fatal("drained overflow retained blocks")
	}
}

func TestOverflowConcurrentDrain(t *testing.T) {
	s := &Sender{ch: make(chan *nefiv1.TraceEvent, 3), done: make(chan struct{}),
		overflow: overflowQueue{limit: overflowLimit}}
	const count = 20000
	defer s.Close()
	first := make(chan struct{})
	done := make(chan uint32, 1)
	go func() {
		<-first
		for id := uint32(1); id <= count; id++ {
			if ev := s.next(); ev == nil || ev.Pid != id {
				done <- id
				return
			}
		}
		done <- 0
	}()
	for id := uint32(1); id <= count; id++ {
		if !s.enqueue(&nefiv1.TraceEvent{Pid: id, PodName: "test"}) {
			t.Fatalf("unexpected drop at %d", id)
		}
		if id == 1024 {
			close(first)
		}
	}
	select {
	case id := <-done:
		if id != 0 {
			t.Fatalf("delivery out of order at %d", id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("consumer stalled")
	}
}

func TestOverflowBoundAndRefill(t *testing.T) {
	s := &Sender{ch: make(chan *nefiv1.TraceEvent, 1), metrics: &agentmetrics.Counters{},
		overflow: overflowQueue{limit: 2 * blockSize}}
	large := strings.Repeat("a", blockSize-32)
	for id := uint32(1); id <= 3; id++ {
		if !s.enqueue(&nefiv1.TraceEvent{Pid: id, PodName: large}) {
			t.Fatalf("failed enqueue %d", id)
		}
	}
	s.Send(&model.DataEvent{}, "", large, "", "", "")
	s.SendConnHint(0, 0, "", large, 0, "", 0, "", "", "", 0)
	s.SendTelemetry(&nefiv1.AgentTelemetry{ResolverLastError: large})
	stats := s.metrics.Snapshot()
	if s.overflow.reserved != 2*blockSize || stats.EventsDropped != 1 || stats.ConnHintsDropped != 1 || stats.TelemetryDropped != 1 {
		t.Fatalf("bad overflow accounting: %d %+v", s.overflow.reserved, stats)
	}
	if s.next().Pid != 1 || s.next().Pid != 2 || s.overflow.reserved != blockSize {
		t.Fatal("first block was not released")
	}
	if !s.enqueue(&nefiv1.TraceEvent{Pid: 4, PodName: large}) || s.next().Pid != 3 || s.next().Pid != 4 {
		t.Fatal("failed refill after partial drain")
	}
}

type burstCollector struct {
	nefiv1.UnimplementedNefiCollectorServer
	result chan error
}

func (c *burstCollector) SendEvents(stream nefiv1.NefiCollector_SendEventsServer) error {
	for id := uint32(1); ; id++ {
		event, err := stream.Recv()
		if err == io.EOF {
			return stream.SendAndClose(&nefiv1.CollectSummary{})
		}
		if err != nil {
			return err
		}
		if event.Pid != id {
			c.result <- fmt.Errorf("got PID %d, expected %d", event.Pid, id)
			return nil
		}
		if id == 15000 {
			c.result <- nil
		}
	}
}

func TestSenderBurstBeforeCollectorReady(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	server := grpc.NewServer()
	defer server.Stop()
	c := &burstCollector{result: make(chan error, 1)}
	nefiv1.RegisterNefiCollectorServer(server, c)
	metrics := &agentmetrics.Counters{}
	s := New(listener.Addr().String(), "worker", Options{Metrics: metrics})
	defer s.Close()
	// The collector doesn't accept a stream until the entire burst is queued.
	ev := &model.DataEvent{Protocol: model.ProtoHTTP, FD: 42}
	for ev.PID = 1; ev.PID <= 15000; ev.PID++ {
		s.SendWithMetadata(ev, "default", "client", "default", "server", "service",
			EventMetadata{HTTPMethod: "GET", HTTPPath: "/health", HTTPStatus: 200})
	}
	if snapshot := metrics.Snapshot(); snapshot.EventsDropped != 0 || snapshot.EventsEnqueued != 15000 {
		t.Fatalf("unexpected burst losses: %+v", snapshot)
	}
	go server.Serve(listener)
	select {
	case err := <-c.result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out draining queued events")
	}
}
