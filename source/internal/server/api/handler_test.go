package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	nefiv1 "github.com/gihongjo/nefi/gen/go/nefi/v1"
	"github.com/gihongjo/nefi/internal/model"
	"github.com/gihongjo/nefi/internal/server/agentstate"
	"github.com/gihongjo/nefi/internal/server/aggregator"
	"github.com/gihongjo/nefi/internal/server/connstore"
	serverk8s "github.com/gihongjo/nefi/internal/server/k8s"
	servermetrics "github.com/gihongjo/nefi/internal/server/metrics"
	"github.com/gihongjo/nefi/internal/server/store"
	"github.com/gin-gonic/gin"
)

func init() {
	gin.SetMode(gin.TestMode)
}

// fakeStore는 테스트용 Store 스텁이다.
type fakeStore struct {
	events []*nefiv1.TraceEvent
}

func (f *fakeStore) Add(ev *nefiv1.TraceEvent) { f.events = append(f.events, ev) }
func (f *fakeStore) Subscribe() <-chan *nefiv1.TraceEvent {
	ch := make(chan *nefiv1.TraceEvent, len(f.events)+1)
	for _, ev := range f.events {
		ch <- ev
	}
	return ch
}
func (f *fakeStore) Unsubscribe(_ <-chan *nefiv1.TraceEvent) {}
func (f *fakeStore) Recent(n int) []*nefiv1.TraceEvent {
	if n >= len(f.events) {
		return f.events
	}
	return f.events[len(f.events)-n:]
}
func (f *fakeStore) RecentFiltered(n int, namespace string) []*nefiv1.TraceEvent {
	if namespace == "" {
		return f.Recent(n)
	}
	var filtered []*nefiv1.TraceEvent
	for _, ev := range f.events {
		if ev.Namespace == namespace {
			filtered = append(filtered, ev)
		}
	}
	if n >= len(filtered) {
		return filtered
	}
	return filtered[len(filtered)-n:]
}
func (f *fakeStore) Close() {}

var _ store.Store = (*fakeStore)(nil)

type fakePodLister struct {
	namespaces []string
	backends   []serverk8s.ServiceBackend
	workloads  map[string]serverk8s.WorkloadIdentity
}

func (f *fakePodLister) ListNamespaces() []string {
	return f.namespaces
}

func (f *fakePodLister) ListServiceBackends(namespace string) []serverk8s.ServiceBackend {
	if namespace == "" {
		return f.backends
	}
	out := make([]serverk8s.ServiceBackend, 0, len(f.backends))
	for _, backend := range f.backends {
		if backend.ServiceNamespace == namespace || backend.BackendNamespace == namespace {
			out = append(out, backend)
		}
	}
	return out
}

func (f *fakePodLister) ResolveWorkload(namespace, podName string) (serverk8s.WorkloadIdentity, bool) {
	identity, ok := f.workloads[namespace+"/"+podName]
	return identity, ok
}

type fakeAgentLister struct {
	agents []agentstate.Status
}

func (f fakeAgentLister) Snapshot() []agentstate.Status {
	return f.agents
}

func newRouter(s store.Store) *gin.Engine {
	agg := aggregator.New(s)
	h := New(s, agg, nil, nil) // pods=nil: K8s 없는 테스트 환경
	r := gin.New()
	h.Register(r)
	return r
}

func newRouterWithMetadata(s store.Store, pods PodLister) *gin.Engine {
	agg := aggregator.New(s)
	h := New(s, agg, nil, pods)
	r := gin.New()
	h.Register(r)
	return r
}

func newRouterWithResolvedMetadata(s store.Store, pods *fakePodLister) *gin.Engine {
	agg := aggregator.NewWithResolver(s, pods)
	h := New(s, agg, nil, pods)
	r := gin.New()
	h.Register(r)
	return r
}

func newRouterWithConns(s store.Store, conns *connstore.Store) *gin.Engine {
	agg := aggregator.New(s)
	h := New(s, agg, conns, nil)
	r := gin.New()
	h.Register(r)
	return r
}

func newRouterWithConnsAndMetadata(s store.Store, conns *connstore.Store, pods PodLister) *gin.Engine {
	agg := aggregator.New(s)
	h := New(s, agg, conns, pods)
	r := gin.New()
	h.Register(r)
	return r
}

func newRouterWithAgents(s store.Store, agents AgentLister) *gin.Engine {
	agg := aggregator.New(s)
	h := New(s, agg, nil, nil, agents)
	r := gin.New()
	h.Register(r)
	return r
}

func newRouterWithAgentsAndMetrics(s store.Store, agents AgentLister, metrics *servermetrics.Counters) *gin.Engine {
	agg := aggregator.New(s)
	h := NewWithMetrics(s, agg, nil, nil, metrics, agents)
	r := gin.New()
	h.Register(r)
	return r
}

func TestGetAgents(t *testing.T) {
	now := time.Unix(1234, 0)
	r := newRouterWithAgents(&fakeStore{}, fakeAgentLister{agents: []agentstate.Status{
		{
			ID:          "stream-1",
			NodeName:    "node-a",
			PeerAddr:    "10.0.0.1:12345",
			Connected:   true,
			ConnectedAt: now,
			LastSeen:    now.Add(2 * time.Second),
			Received:    42,
		},
		{
			ID:             "stream-2",
			NodeName:       "node-b",
			PeerAddr:       "10.0.0.2:12345",
			Connected:      false,
			ConnectedAt:    now,
			LastSeen:       now.Add(1 * time.Second),
			DisconnectedAt: now.Add(3 * time.Second),
			Received:       7,
		},
	}})

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/agents", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", w.Code)
	}

	var resp agentsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Connected != 1 || resp.Total != 2 {
		t.Fatalf("summary: got connected=%d total=%d, want 1/2", resp.Connected, resp.Total)
	}
	if resp.Agents[0].NodeName != "node-a" || !resp.Agents[0].Connected || resp.Agents[0].Received != 42 {
		t.Fatalf("first agent mismatch: %#v", resp.Agents[0])
	}
	if resp.Agents[1].DisconnectedAt != now.Add(3*time.Second).Unix() {
		t.Fatalf("disconnected_at: got %d", resp.Agents[1].DisconnectedAt)
	}
}

func TestGetAgentsIncludesTelemetryAndServerMetrics(t *testing.T) {
	metrics := servermetrics.New()
	metrics.IncStoreSubscriberDrops()
	metrics.IncHubClientDrops()

	r := newRouterWithAgentsAndMetrics(&fakeStore{}, fakeAgentLister{agents: []agentstate.Status{
		{
			ID:             "stream-1",
			NodeName:       "node-a",
			Connected:      true,
			Received:       10,
			ConnHints:      3,
			TelemetryCount: 1,
			Telemetry: agentstate.Telemetry{
				EventsRead:                  20,
				EventsFiltered:              2,
				EventsEnqueued:              9,
				EventsDropped:               1,
				EventsSent:                  8,
				ConnHintsSent:               3,
				ConnHintsDropped:            1,
				TelemetrySent:               4,
				ResolverLastSuccessUnix:     123,
				ResolverLastError:           "temporary error",
				CreatedAtUnix:               456,
				BPFMainEventsSubmitted:      11,
				BPFMainRingbufReserveFailed: 1,
				SocketIO:                    []agentstate.SocketIO{{Protocol: "HTTP", Direction: "send", Submitted: 11, Failed: 1, Bytes: 8192, FailedBytes: 4096}},
				HTTPBodyOmitted:             345,
				BPFGRPCEventsSubmitted:      5,
				BPFGRPCRingbufReserveFailed: 2,
				BPFStatsLastError:           "stats read failed",
				GRPCUprobeAttached:          3,
				GRPCUprobeFailed:            1,
				GRPCUprobeRetryPending:      1,
				GRPCUprobeFailureReasons: map[string]uint64{
					"stripped_binary": 1,
				},
				GRPCUprobeTargets: []agentstate.GRPCUprobeTargetStatus{
					{
						Target:        "nefi-demo/grpcbin",
						Status:        "retry_pending",
						Reason:        "stripped_binary",
						Attempts:      2,
						NextRetryUnix: 999,
					},
				},
				GRPCUprobeTargetsTruncated: true,
				UnavailableCaptureGroups:   []string{"readv/writev"},
			},
		},
	}}, metrics)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/agents", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", w.Code)
	}

	var resp agentsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Server == nil || resp.Server.StoreSubscriberDrops != 1 || resp.Server.HubClientDrops != 1 {
		t.Fatalf("server metrics: %#v", resp.Server)
	}
	if len(resp.Agents) != 1 {
		t.Fatalf("agents: got %d, want 1", len(resp.Agents))
	}
	agent := resp.Agents[0]
	if agent.ConnHints != 3 || agent.TelemetryCount != 1 {
		t.Fatalf("agent counters: %#v", agent)
	}
	if agent.Telemetry == nil {
		t.Fatalf("telemetry should be present")
	}
	if agent.Telemetry.EventsRead != 20 || agent.Telemetry.EventsDropped != 1 {
		t.Fatalf("telemetry counters: %#v", agent.Telemetry)
	}
	if agent.Telemetry.ResolverLastError != "temporary error" {
		t.Fatalf("resolver error: got %q", agent.Telemetry.ResolverLastError)
	}
	if agent.Telemetry.HTTPBodyOmitted != 345 || agent.Telemetry.HTTPBodyDropped != 0 || agent.Telemetry.BPFMainRingbufReserveFailed != 1 {
		t.Fatal("intentional omission is not a ring loss")
	}
	if io := agent.Telemetry.SocketIO; len(io) != 1 || io[0].Bytes != 8192 || io[0].FailedBytes != 4096 || io[0].Failed != 1 {
		t.Fatalf("missing socket diagnostics: %+v", io)
	}
	if agent.Telemetry.BPFMainEventsSubmitted != 11 || agent.Telemetry.BPFGRPCRingbufReserveFailed != 2 {
		t.Fatalf("bpf telemetry counters: %#v", agent.Telemetry)
	}
	if agent.Telemetry.BPFStatsLastError != "stats read failed" {
		t.Fatalf("bpf stats error: got %q", agent.Telemetry.BPFStatsLastError)
	}
	if agent.Telemetry.GRPCUprobeAttached != 3 || agent.Telemetry.GRPCUprobeFailed != 1 || agent.Telemetry.GRPCUprobeRetryPending != 1 {
		t.Fatalf("grpc attach telemetry: %#v", agent.Telemetry)
	}
	if agent.Telemetry.GRPCUprobeFailureReasons["stripped_binary"] != 1 {
		t.Fatalf("grpc failure reasons: %#v", agent.Telemetry.GRPCUprobeFailureReasons)
	}
	if len(agent.Telemetry.GRPCUprobeTargets) != 1 {
		t.Fatalf("grpc targets = %#v", agent.Telemetry.GRPCUprobeTargets)
	}
	if got := agent.Telemetry.GRPCUprobeTargets[0]; got.Target != "nefi-demo/grpcbin" || got.Status != "retry_pending" || got.Reason != "stripped_binary" || got.Attempts != 2 || got.NextRetryUnix != 999 {
		t.Fatalf("grpc target status: %#v", got)
	}
	if got := agent.Telemetry.UnavailableCaptureGroups; len(got) != 1 || got[0] != "readv/writev" {
		t.Fatalf("unexpected unavailable groups: %v", got)
	}
	if !agent.Telemetry.GRPCUprobeTargetsTruncated {
		t.Fatalf("grpc target truncated flag should be true")
	}
}

func TestGetAgentsRedactsProcPathsFromTelemetryDiagnostics(t *testing.T) {
	r := newRouterWithAgents(&fakeStore{}, fakeAgentLister{agents: []agentstate.Status{
		{
			ID:             "stream-1",
			NodeName:       "node-a",
			Connected:      true,
			TelemetryCount: 1,
			Telemetry: agentstate.Telemetry{
				ResolverLastError: "stat /proc/123/root/bin/grpcbin: permission denied",
				BPFStatsLastError: "open /proc/456/maps: no such file",
				GRPCUprobeTargets: []agentstate.GRPCUprobeTargetStatus{
					{
						Target: "/proc/789/root/usr/bin/grpcbin",
						Status: "failed",
						Reason: "symbol lookup failed for /proc/789/root/usr/bin/grpcbin",
					},
				},
			},
		},
	}})

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/agents", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", w.Code)
	}
	body := w.Body.String()
	for _, forbidden := range []string{"/proc/123", "/proc/456", "/proc/789", "root/bin/grpcbin", "root/usr/bin/grpcbin"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("response leaked proc path fragment %q: %s", forbidden, body)
		}
	}
	if got := strings.Count(body, "[redacted-proc-path]"); got < 3 {
		t.Fatalf("redacted proc path count = %d, want at least 3 in %s", got, body)
	}
}

// TestGetEvents_GRPCFields는 /api/v1/events 응답에 gRPC 필드가 포함되는지 검증한다.
func TestGetEvents_GRPCFields(t *testing.T) {
	s := &fakeStore{events: []*nefiv1.TraceEvent{
		{
			Protocol:     2,
			Namespace:    "default",
			PodName:      "greeter-abc12-xyz01",
			GrpcStreamId: 1,
			GrpcPath:     "/helloworld.Greeter/SayHello?token=secret",
			GrpcStatus:   0,
			LatencyNs:    5_000_000,
			RemoteIp:     0x0a000001,
			RemoteAddr:   "2001:0db8::17",
			RemotePort:   8443,
		},
	}}

	r := newRouter(s)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/events?limit=10", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", w.Code)
	}

	var resp eventsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Count != 1 {
		t.Fatalf("count: got %d, want 1", resp.Count)
	}
	ev := resp.Events[0]
	if ev.GrpcPath != "/helloworld.Greeter/SayHello" {
		t.Errorf("grpc_path: got %q", ev.GrpcPath)
	}
	if strings.Contains(ev.GrpcPath, "secret") {
		t.Fatalf("grpc_path leaked query string: %q", ev.GrpcPath)
	}
	if ev.GrpcStreamId != 1 {
		t.Errorf("grpc_stream_id: got %d, want 1", ev.GrpcStreamId)
	}
	if ev.GrpcStatus == nil || *ev.GrpcStatus != 0 {
		t.Errorf("grpc_status: got %v, want 0", ev.GrpcStatus)
	}
	if ev.LatencyMs < 4.9 || ev.LatencyMs > 5.1 {
		t.Errorf("latency_ms: got %.2f, want ~5.0", ev.LatencyMs)
	}
	if ev.RemoteIp != 0x0a000001 || ev.RemotePort != 8443 {
		t.Errorf("remote endpoint: got %08x:%d, want 0a000001:8443", ev.RemoteIp, ev.RemotePort)
	}
	if ev.RemoteAddr != "2001:db8::17" {
		t.Errorf("remote_addr: got %q, want canonical IPv6", ev.RemoteAddr)
	}
}

func TestGetEventsMergedObservations(t *testing.T) {
	s := &fakeStore{events: []*nefiv1.TraceEvent{{
		Protocol: uint32(model.ProtoNATS), MsgSize: 33, SemanticProtocol: "nats", SemanticOperation: "PUBLISH", SemanticResource: "subject:first",
		SemanticResult: uint32(model.SemanticResultObserved), AdditionalObservations: []*nefiv1.Observation{{Operation: "PUBLISH", Resource: "subject:second"}},
	}}}
	w := httptest.NewRecorder()
	newRouter(s).ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/events?limit=10", nil))
	var resp eventsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || len(resp.Events) != 1 {
		t.Fatal("expected one I/O", err)
	}
	ev := resp.Events[0]
	if ev.MsgSize != 33 || len(ev.AdditionalObservations) != 1 || ev.AdditionalObservations[0].Resource != "subject:second" || len(ev.AdditionalResults) != 0 {
		t.Fatal("lost observation or duplicated bytes")
	}
}

func TestGetEvents_GenericSemanticFields(t *testing.T) {
	s := &fakeStore{events: []*nefiv1.TraceEvent{
		{
			Protocol:           uint32(model.ProtoDNS),
			Namespace:          "default",
			PodName:            "client-abc12-def34",
			SemanticProtocol:   model.SemanticProtocolDNS,
			SemanticOperation:  " A ",
			SemanticResource:   strings.Repeat("api.", 100),
			SemanticStatusCode: 3,
			SemanticStatus:     " NXDOMAIN ",
			SemanticResult:     uint32(model.SemanticResultError),
			SemanticAttributes: map[string]string{"qtype": "A", "rcode": "NXDOMAIN", "payload": "secret-payload"},
			SemanticTruncated:  true,
			LatencyNs:          1_000_000,
		},
	}}

	r := newRouter(s)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/events?limit=10", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", w.Code)
	}

	var resp eventsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	ev := resp.Events[0]
	if ev.SemanticProtocol != model.SemanticProtocolDNS ||
		ev.SemanticOperation != "A" ||
		ev.SemanticStatusCode != 3 ||
		ev.SemanticStatus != "NXDOMAIN" ||
		ev.SemanticResult != uint32(model.SemanticResultError) ||
		!ev.SemanticTruncated {
		t.Fatalf("semantic event response = %+v", ev)
	}
	if len(ev.SemanticResource) <= model.SemanticFieldValueLimit || !strings.HasSuffix(ev.SemanticResource, "...") {
		t.Fatalf("semantic resource was not capped in event response: len=%d value=%q", len(ev.SemanticResource), ev.SemanticResource)
	}
	if ev.SemanticAttributes["qtype"] != "A" || ev.SemanticAttributes["rcode"] != "NXDOMAIN" {
		t.Fatalf("semantic attributes = %+v", ev.SemanticAttributes)
	}
	if ev.SemanticAttributes["payload"] != "" {
		t.Fatalf("unsafe semantic attribute should be filtered: %+v", ev.SemanticAttributes)
	}
}

func TestGetEventsFiltersExpandedSemanticAttributes(t *testing.T) {
	cases := []struct {
		name     string
		proto    model.Protocol
		semantic string
		op       string
		resource string
		status   string
		attrs    map[string]string
		want     map[string]string
	}{
		{
			name:     "redis",
			proto:    model.ProtoRedis,
			semantic: model.SemanticProtocolRedis,
			op:       "GET",
			resource: "key:*",
			status:   "OK",
			attrs:    map[string]string{"command": "GET", "key_shape": "key:*", "key_count": "1", "status": "OK", "key": "raw-key", "value": "secret-value"},
			want:     map[string]string{"command": "GET", "key_shape": "key:*", "key_count": "1", "status": "OK"},
		},
		{
			name:     "postgresql",
			proto:    model.ProtoPgSQL,
			semantic: model.SemanticProtocolPostgreSQL,
			op:       "SELECT",
			resource: "query:pg-fingerprint",
			status:   "OK",
			attrs:    map[string]string{"operation": "SELECT", "table": "orders", "status": "OK", "query": "SELECT secret FROM orders"},
			want:     map[string]string{"operation": "SELECT", "table": "orders", "status": "OK"},
		},
		{
			name:     "mysql",
			proto:    model.ProtoMySQL,
			semantic: model.SemanticProtocolMySQL,
			op:       "SELECT",
			resource: "query:mysql-fingerprint",
			status:   "OK",
			attrs:    map[string]string{"command": "COM_QUERY", "table": "orders", "status": "OK", "query": "SELECT secret FROM orders"},
			want:     map[string]string{"command": "COM_QUERY", "table": "orders", "status": "OK"},
		},
		{
			name:     "kafka",
			proto:    model.ProtoKafka,
			semantic: model.SemanticProtocolKafka,
			op:       "PRODUCE",
			resource: "topic:orders",
			status:   "OK",
			attrs:    map[string]string{"api": "PRODUCE", "direction": "producer", "topic": "orders", "status": "OK", "payload": "secret-payload", "key": "raw-key"},
			want:     map[string]string{"api": "PRODUCE", "direction": "producer", "topic": "orders", "status": "OK"},
		},
		{
			name:     "amqp",
			proto:    model.ProtoAMQP,
			semantic: model.SemanticProtocolAMQP,
			op:       "PUBLISH",
			resource: "routing:orders.created",
			status:   "ACK",
			attrs:    map[string]string{"method": "PUBLISH", "direction": "producer", "exchange": "events", "routing_key": "orders.created", "status": "ACK", "status_code": "0", "body": "secret-body", "headers": "token", "channel": "1"},
			want:     map[string]string{"method": "PUBLISH", "direction": "producer", "exchange": "events", "routing_key": "orders.created", "status": "ACK", "status_code": "0"},
		},
		{
			name:     "nats",
			proto:    model.ProtoNATS,
			semantic: model.SemanticProtocolNATS,
			op:       "REQUEST",
			resource: "subject:svc.lookup",
			status:   "OK",
			attrs:    map[string]string{"command": "REQUEST", "direction": "producer", "subject": "svc.lookup", "reply_to": "_INBOX.reply.1", "status": "OK", "body": "secret-body"},
			want:     map[string]string{"command": "REQUEST", "direction": "producer", "subject": "svc.lookup", "reply_to": "_INBOX.reply.1", "status": "OK"},
		},
		{
			name:     "mongodb",
			proto:    model.ProtoMongo,
			semantic: model.SemanticProtocolMongoDB,
			op:       "FIND",
			resource: "collection:orders",
			status:   "OK",
			attrs:    map[string]string{"command": "FIND", "database": "shop", "collection": "orders", "status": "OK", "document": "secret-document", "filter": "token"},
			want:     map[string]string{"command": "FIND", "database": "shop", "collection": "orders", "status": "OK"},
		},
		{
			name:     "cassandra",
			proto:    model.ProtoCQL,
			semantic: model.SemanticProtocolCassandra,
			op:       "SELECT",
			resource: "query:cql-fingerprint",
			status:   "OK",
			attrs:    map[string]string{"operation": "SELECT", "keyspace": "shop", "table": "orders", "status": "OK", "query": "SELECT secret FROM orders"},
			want:     map[string]string{"operation": "SELECT", "keyspace": "shop", "table": "orders", "status": "OK"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &fakeStore{events: []*nefiv1.TraceEvent{
				{
					Protocol:           uint32(tc.proto),
					Namespace:          "default",
					PodName:            "client-abc12-def34",
					SemanticProtocol:   tc.semantic,
					SemanticOperation:  tc.op,
					SemanticResource:   tc.resource,
					SemanticStatus:     tc.status,
					SemanticResult:     uint32(model.SemanticResultSuccess),
					SemanticAttributes: tc.attrs,
					Payload:            []byte("secret raw payload"),
				},
			}}
			r := newRouter(s)
			w := httptest.NewRecorder()
			req, _ := http.NewRequest("GET", "/api/v1/events?limit=10", nil)
			r.ServeHTTP(w, req)

			if w.Code != http.StatusOK {
				t.Fatalf("status: got %d, want 200", w.Code)
			}

			var resp eventsResponse
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if len(resp.Events) != 1 {
				t.Fatalf("events = %+v, want 1", resp.Events)
			}
			ev := resp.Events[0]
			if ev.SemanticProtocol != tc.semantic || ev.SemanticOperation != tc.op || ev.SemanticResource != tc.resource {
				t.Fatalf("semantic metadata = %+v, want %s/%s/%s", ev, tc.semantic, tc.op, tc.resource)
			}
			if len(ev.SemanticAttributes) != len(tc.want) {
				t.Fatalf("semantic attributes = %+v, want %+v", ev.SemanticAttributes, tc.want)
			}
			for key, want := range tc.want {
				if ev.SemanticAttributes[key] != want {
					t.Fatalf("semantic attributes[%s] = %q, want %q in %+v", key, ev.SemanticAttributes[key], want, ev.SemanticAttributes)
				}
			}
			for _, forbidden := range []string{"payload", "body", "document", "filter", "headers", "channel", "key", "value", "query"} {
				if ev.SemanticAttributes[forbidden] != "" {
					t.Fatalf("unsafe semantic attribute %s leaked in %+v", forbidden, ev.SemanticAttributes)
				}
			}
			body := w.Body.String()
			if strings.Contains(body, "secret") || strings.Contains(body, "raw-key") || strings.Contains(body, "token") {
				t.Fatalf("unsafe semantic content leaked in event response: %s", body)
			}
		})
	}
}

func TestGetEventsDoesNotExposePayload(t *testing.T) {
	s := &fakeStore{events: []*nefiv1.TraceEvent{
		{
			Protocol:   1,
			Namespace:  "default",
			PodName:    "client-abc12-def34",
			HttpMethod: "GET",
			HttpPath:   "/api?token=secret",
			HttpStatus: 200,
			Payload:    []byte("GET /secret HTTP/1.1\r\nAuthorization: bearer-token\r\n\r\n"),
		},
	}}

	r := newRouter(s)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/events?limit=10", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", w.Code)
	}

	var raw map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil {
		t.Fatalf("unmarshal raw response: %v", err)
	}
	events, ok := raw["events"].([]any)
	if !ok || len(events) != 1 {
		t.Fatalf("events: got %#v", raw["events"])
	}
	event, ok := events[0].(map[string]any)
	if !ok {
		t.Fatalf("event: got %#v", events[0])
	}
	if _, ok := event["payload"]; ok {
		t.Fatalf("payload field should not be exposed: %#v", event)
	}
	if strings.Contains(w.Body.String(), "bearer-token") {
		t.Fatalf("payload bytes leaked in response body: %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), "token=secret") {
		t.Fatalf("http query string leaked in response body: %s", w.Body.String())
	}
}

func TestGetEvents_PendingGRPCStatusOmitted(t *testing.T) {
	s := &fakeStore{events: []*nefiv1.TraceEvent{
		{
			Protocol:     2,
			Namespace:    "default",
			PodName:      "greeter-abc12-xyz01",
			GrpcStreamId: 1,
			GrpcPath:     "/helloworld.Greeter/SayHello",
			GrpcStatus:   -1,
		},
	}}

	r := newRouter(s)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/events?limit=10", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", w.Code)
	}

	var resp eventsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Events) != 1 {
		t.Fatalf("events: got %d, want 1", len(resp.Events))
	}
	if resp.Events[0].GrpcStatus != nil {
		t.Fatalf("pending grpc_status should be omitted, got %v", *resp.Events[0].GrpcStatus)
	}
}

func TestGetEvents_InvalidGRPCStatusOmitted(t *testing.T) {
	s := &fakeStore{events: []*nefiv1.TraceEvent{
		{
			Protocol:     2,
			Namespace:    "default",
			PodName:      "greeter-abc12-xyz01",
			GrpcStreamId: 1,
			GrpcPath:     "/helloworld.Greeter/SayHello",
			GrpcStatus:   17,
		},
	}}

	r := newRouter(s)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/events?limit=10", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", w.Code)
	}

	var resp eventsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Events) != 1 {
		t.Fatalf("events: got %d, want 1", len(resp.Events))
	}
	if resp.Events[0].GrpcStatus != nil {
		t.Fatalf("invalid grpc_status should be omitted, got %v", *resp.Events[0].GrpcStatus)
	}
}

func TestGetStats_EndpointStatsIncludeProtocol(t *testing.T) {
	s := &fakeStore{events: []*nefiv1.TraceEvent{
		{
			Protocol:   uint32(model.ProtoHTTP),
			Namespace:  "ns",
			PodName:    "client-abcdef123-abcde",
			HttpMethod: "GET",
			HttpPath:   "/shared",
			HttpStatus: 200,
			LatencyNs:  10_000_000,
		},
		{
			Protocol:          uint32(model.ProtoRedis),
			Namespace:         "ns",
			PodName:           "client-abcdef123-abcde",
			SemanticProtocol:  model.SemanticProtocolRedis,
			SemanticOperation: "GET",
			SemanticResource:  "/shared",
			SemanticStatus:    "OK",
			SemanticResult:    uint32(model.SemanticResultSuccess),
			LatencyNs:         20_000_000,
		},
	}}

	r := newRouter(s)
	time.Sleep(50 * time.Millisecond)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/stats?window=60", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", w.Code)
	}
	var resp statsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Endpoints) != 2 {
		t.Fatalf("endpoints = %+v, want separate HTTP and Redis endpoint stats", resp.Endpoints)
	}
	byProtocol := map[string]aggregator.EndpointStat{}
	for _, endpoint := range resp.Endpoints {
		byProtocol[endpoint.Protocol] = endpoint
	}
	httpStat, ok := byProtocol[model.SemanticProtocolHTTP]
	if !ok {
		t.Fatalf("missing HTTP endpoint stat in %+v", resp.Endpoints)
	}
	redisStat, ok := byProtocol[model.SemanticProtocolRedis]
	if !ok {
		t.Fatalf("missing Redis endpoint stat in %+v", resp.Endpoints)
	}
	if httpStat.Method != "GET" || httpStat.Path != "/shared" || httpStat.AvgLatencyMs != 10 {
		t.Fatalf("HTTP endpoint stat = %+v, want GET /shared avg 10ms", httpStat)
	}
	if redisStat.Method != "GET" || redisStat.Path != "/shared" || redisStat.AvgLatencyMs != 20 {
		t.Fatalf("Redis endpoint stat = %+v, want GET /shared avg 20ms", redisStat)
	}
}

// TestGetTopology_GRPCEdge는 gRPC 이벤트가 topology 엣지에 포함되는지 검증한다.
func TestGetTopology_GRPCEdge(t *testing.T) {
	s := &fakeStore{events: []*nefiv1.TraceEvent{
		{
			Protocol:   2,
			Namespace:  "default",
			PodName:    "greeter-abc12-xyz01",
			RemotePod:  "client-def34-uvw56",
			RemoteNs:   "default",
			Direction:  0, // SEND (server-side response)
			GrpcPath:   "/helloworld.Greeter/SayHello",
			GrpcStatus: 0, // OK
		},
	}}

	r := newRouter(s)
	time.Sleep(50 * time.Millisecond) // aggregator goroutine이 이벤트를 처리할 시간
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/topology", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", w.Code)
	}

	var resp topoResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Nodes) < 2 {
		t.Errorf("nodes: got %d, want at least 2", len(resp.Nodes))
	}
	if len(resp.Edges) != 1 {
		t.Fatalf("edges: got %d, want 1", len(resp.Edges))
	}
	edge := resp.Edges[0]
	if edge.Total != 1 {
		t.Errorf("edge.total: got %d, want 1", edge.Total)
	}
	if edge.Success != 1 {
		t.Errorf("edge.success: got %d, want 1", edge.Success)
	}
	if edge.SuccessRate != 100.0 {
		t.Errorf("edge.success_rate: got %.1f, want 100.0", edge.SuccessRate)
	}
	if edge.ObservedBy != edgeObservedByMetrics || edge.ObservedOnly {
		t.Errorf("edge observation metadata: got observed_by=%q observed_only=%v", edge.ObservedBy, edge.ObservedOnly)
	}
	if !edge.HasSemanticMetrics || edge.SemanticCount != 1 || edge.TCPHintCount != 0 {
		t.Errorf("edge semantic summary: semantic=%v semantic_count=%d tcp_hint_count=%d", edge.HasSemanticMetrics, edge.SemanticCount, edge.TCPHintCount)
	}
	if edge.MethodCount != 1 {
		t.Errorf("edge method_count: got %d, want 1", edge.MethodCount)
	}
	if !reflect.DeepEqual(edge.Protocols, []string{edgeProtocolGRPC}) {
		t.Errorf("edge protocols: got %+v, want [grpc]", edge.Protocols)
	}
	if !reflect.DeepEqual(edge.ObservationSources, []string{edgeObservedByMetrics}) {
		t.Errorf("edge observation_sources: got %+v, want [metrics]", edge.ObservationSources)
	}
	if edge.SourceType != "workload" || edge.TargetType != "workload" {
		t.Errorf("edge endpoint types: got %s -> %s", edge.SourceType, edge.TargetType)
	}
}

func TestGetTopology_EdgeJSONIncludesObservationSummary(t *testing.T) {
	s := &fakeStore{events: []*nefiv1.TraceEvent{
		{
			Protocol:   2,
			Namespace:  "default",
			PodName:    "greeter-abc12-xyz01",
			RemotePod:  "client-def34-uvw56",
			RemoteNs:   "default",
			Direction:  0,
			GrpcPath:   "/helloworld.Greeter/SayHello",
			GrpcStatus: 0,
		},
	}}

	r := newRouter(s)
	time.Sleep(50 * time.Millisecond)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/topology", nil)
	r.ServeHTTP(w, req)

	var raw struct {
		Edges []map[string]any `json:"edges"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(raw.Edges) != 1 {
		t.Fatalf("edges: got %d, want 1", len(raw.Edges))
	}
	edge := raw.Edges[0]
	for _, field := range []string{
		"observation_sources",
		"protocols",
		"has_semantic_metrics",
		"semantic_count",
		"tcp_hint_count",
		"method_count",
	} {
		if _, ok := edge[field]; !ok {
			t.Fatalf("edge JSON missing %q: %+v", field, edge)
		}
	}
	if protocols, ok := edge["protocols"].([]any); !ok || len(protocols) != 1 || protocols[0] != edgeProtocolGRPC {
		t.Fatalf("edge protocols JSON = %#v", edge["protocols"])
	}
}

func TestGetTopology_EdgeMethodKeyCapMetadata(t *testing.T) {
	events := make([]*nefiv1.TraceEvent, 0, aggregator.EdgeMethodKeyLimit()+16)
	for i := 0; i < aggregator.EdgeMethodKeyLimit()+16; i++ {
		events = append(events, &nefiv1.TraceEvent{
			Protocol:   1,
			Namespace:  "default",
			PodName:    "api-abcdef123-abcde",
			RemoteNs:   "default",
			RemotePod:  "client-abcdef123-abcde",
			Direction:  0,
			HttpMethod: "GET",
			HttpPath:   "/item/" + strconv.Itoa(i),
			HttpStatus: 200,
		})
	}
	s := &fakeStore{events: events}

	agg := aggregator.New(s)
	defer agg.Close()
	deadline := time.Now().Add(3 * time.Second)
	for agg.SnapshotEdges(60)[aggregator.EdgeKey{Src: "default/client", Dst: "default/api"}].Total != int64(len(events)) {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for the method-cap input events to be aggregated")
		}
		time.Sleep(time.Millisecond)
	}
	r := gin.New()
	New(s, agg, nil, nil).Register(r)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/topology", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", w.Code)
	}
	var resp topoResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Edges) != 1 {
		t.Fatalf("edges = %d, want 1: %+v", len(resp.Edges), resp.Edges)
	}
	edge := resp.Edges[0]
	if edge.Total != int64(aggregator.EdgeMethodKeyLimit()+16) {
		t.Fatalf("edge total = %d, want %d", edge.Total, aggregator.EdgeMethodKeyLimit()+16)
	}
	if edge.MethodCount != aggregator.EdgeMethodKeyLimit() {
		t.Fatalf("method_count = %d, want limit %d", edge.MethodCount, aggregator.EdgeMethodKeyLimit())
	}
	if edge.MethodKeyLimit != aggregator.EdgeMethodKeyLimit() {
		t.Fatalf("method_key_limit = %d, want %d", edge.MethodKeyLimit, aggregator.EdgeMethodKeyLimit())
	}
	if !edge.MethodKeysTruncated {
		t.Fatalf("method_keys_truncated should be true")
	}
}

func TestGetTopology_MethodCountIncludesProtocol(t *testing.T) {
	s := &fakeStore{events: []*nefiv1.TraceEvent{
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
			LatencyNs:  10_000_000,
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
			LatencyNs:         20_000_000,
		},
	}}

	r := newRouter(s)
	time.Sleep(50 * time.Millisecond)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/topology", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", w.Code)
	}
	var resp topoResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Edges) != 1 {
		t.Fatalf("edges = %+v, want one merged semantic edge", resp.Edges)
	}
	edge := resp.Edges[0]
	if edge.Source != "ns/client" || edge.Target != "ns/server" {
		t.Fatalf("edge = %s -> %s, want ns/client -> ns/server", edge.Source, edge.Target)
	}
	if edge.Total != 2 || edge.SemanticCount != 2 || edge.MethodCount != 2 {
		t.Fatalf("edge summary = total:%d semantic_count:%d method_count:%d, want 2/2/2", edge.Total, edge.SemanticCount, edge.MethodCount)
	}
	if !reflect.DeepEqual(edge.Protocols, []string{model.SemanticProtocolHTTP, model.SemanticProtocolRedis}) {
		t.Fatalf("protocols = %+v, want [http redis]", edge.Protocols)
	}
}

// TestGetTopology_GRPCErrorEdge는 gRPC 에러가 topology 엣지의 error count에 반영되는지 검증한다.
func TestGetTopology_GRPCErrorEdge(t *testing.T) {
	s := &fakeStore{events: []*nefiv1.TraceEvent{
		{
			Protocol: 2, Namespace: "ns", PodName: "svc-aaa11-bbb22",
			RemotePod: "caller-ccc33-ddd44", RemoteNs: "ns",
			Direction: 0, GrpcPath: "/svc/M", GrpcStatus: 14, // error
		},
		{
			Protocol: 2, Namespace: "ns", PodName: "svc-aaa11-bbb22",
			RemotePod: "caller-ccc33-ddd44", RemoteNs: "ns",
			Direction: 0, GrpcPath: "/svc/M", GrpcStatus: 0, // ok
		},
	}}

	r := newRouter(s)
	time.Sleep(50 * time.Millisecond) // aggregator goroutine이 이벤트를 처리할 시간
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/topology", nil)
	r.ServeHTTP(w, req)

	var resp topoResponse
	json.Unmarshal(w.Body.Bytes(), &resp)

	if len(resp.Edges) != 1 {
		t.Fatalf("edges: got %d, want 1", len(resp.Edges))
	}
	edge := resp.Edges[0]
	if edge.Total != 2 {
		t.Errorf("total: got %d, want 2", edge.Total)
	}
	if edge.Success != 1 {
		t.Errorf("success: got %d, want 1", edge.Success)
	}
	if edge.Error != 1 {
		t.Errorf("error: got %d, want 1", edge.Error)
	}
}

// TestGetTopology_PendingGRPCSkipped는 GrpcStatus == -1(응답 대기 중)인
// 이벤트가 topology에 포함되지 않는지 검증한다.
func TestGetTopology_PendingGRPCSkipped(t *testing.T) {
	s := &fakeStore{events: []*nefiv1.TraceEvent{
		{
			Protocol: 2, Namespace: "ns", PodName: "svc-aaa11-bbb22",
			RemotePod: "caller-ccc33-ddd44", RemoteNs: "ns",
			Direction: 0, GrpcPath: "/svc/M", GrpcStatus: -1, // 미수신 sentinel
		},
	}}

	r := newRouter(s)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/topology", nil)
	r.ServeHTTP(w, req)

	var resp topoResponse
	json.Unmarshal(w.Body.Bytes(), &resp)

	if len(resp.Edges) != 0 {
		t.Errorf("pending gRPC should not appear in topology, got %d edges", len(resp.Edges))
	}
}

func TestGetTopology_ConnectionHintEdge(t *testing.T) {
	s := &fakeStore{}
	conns := connstore.New(time.Minute)
	conns.AddHint(&nefiv1.TraceEvent{
		IsConnHint:    true,
		Namespace:     "default",
		PodName:       "frontend-abcdef123-bbb22",
		RemoteNs:      "default",
		RemotePod:     "productcatalogservice-abcdef123-ddd44",
		ConnDirection: connstore.DirectionLocalToRemote,
	})

	r := newRouterWithConns(s, conns)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/topology", nil)
	r.ServeHTTP(w, req)

	var resp topoResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Edges) != 1 {
		t.Fatalf("edges: got %d, want 1", len(resp.Edges))
	}
	edge := resp.Edges[0]
	if edge.Source != "default/frontend" || edge.Target != "default/productcatalogservice" {
		t.Fatalf("edge = %s -> %s", edge.Source, edge.Target)
	}
	if edge.Total != 0 || edge.Success != 0 || edge.Error != 0 {
		t.Fatalf("connection hint edge should not have metrics: %+v", edge)
	}
	if edge.ObservedBy != edgeObservedByConnHint || !edge.ObservedOnly {
		t.Fatalf("connection hint metadata = observed_by:%q observed_only:%v", edge.ObservedBy, edge.ObservedOnly)
	}
	if edge.HasSemanticMetrics || edge.SemanticCount != 0 || edge.TCPHintCount != 1 {
		t.Fatalf("connection hint summary = semantic:%v semantic_count:%d tcp_hint_count:%d", edge.HasSemanticMetrics, edge.SemanticCount, edge.TCPHintCount)
	}
	if edge.MethodCount != 0 {
		t.Fatalf("connection hint method_count = %d, want 0", edge.MethodCount)
	}
	if !reflect.DeepEqual(edge.Protocols, []string{edgeProtocolTCP}) {
		t.Fatalf("connection hint protocols = %+v, want [tcp]", edge.Protocols)
	}
	if !reflect.DeepEqual(edge.ObservationSources, []string{edgeObservedByConnHint}) {
		t.Fatalf("connection hint observation_sources = %+v, want [conn_hint]", edge.ObservationSources)
	}
	if edge.LastSeen == 0 {
		t.Fatalf("connection hint edge should expose last_seen")
	}
	if edge.SourceType != "workload" || edge.TargetType != "workload" {
		t.Fatalf("connection hint endpoint types = %s -> %s", edge.SourceType, edge.TargetType)
	}
}

func TestGetTopology_MetricAndConnectionHintEdge(t *testing.T) {
	server := "productcatalogservice-abcdef123-ddd44"
	client := "frontend-abcdef123-bbb22"
	s := &fakeStore{events: []*nefiv1.TraceEvent{
		{
			Protocol:   1,
			Namespace:  "default",
			PodName:    server,
			RemoteNs:   "default",
			RemotePod:  client,
			Direction:  0,
			HttpMethod: "GET",
			HttpPath:   "/products",
			HttpStatus: 200,
		},
	}}
	conns := connstore.New(time.Minute)
	conns.AddHint(&nefiv1.TraceEvent{
		IsConnHint:    true,
		Namespace:     "default",
		PodName:       client,
		RemoteNs:      "default",
		RemotePod:     server,
		ConnDirection: connstore.DirectionLocalToRemote,
	})

	r := newRouterWithConns(s, conns)
	time.Sleep(50 * time.Millisecond)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/topology", nil)
	r.ServeHTTP(w, req)

	var resp topoResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Edges) != 1 {
		t.Fatalf("edges: got %d, want 1: %+v", len(resp.Edges), resp.Edges)
	}
	edge := resp.Edges[0]
	if edge.Source != "default/frontend" || edge.Target != "default/productcatalogservice" {
		t.Fatalf("edge = %s -> %s", edge.Source, edge.Target)
	}
	if edge.Total != 1 || edge.Success != 1 {
		t.Fatalf("metric counts not preserved on merged edge: %+v", edge)
	}
	if edge.ObservedBy != edgeObservedByBoth || edge.ObservedOnly {
		t.Fatalf("merged edge metadata = observed_by:%q observed_only:%v", edge.ObservedBy, edge.ObservedOnly)
	}
	if !edge.HasSemanticMetrics || edge.SemanticCount != 1 || edge.TCPHintCount != 1 {
		t.Fatalf("merged edge summary = semantic:%v semantic_count:%d tcp_hint_count:%d", edge.HasSemanticMetrics, edge.SemanticCount, edge.TCPHintCount)
	}
	if edge.MethodCount != 1 {
		t.Fatalf("merged edge method_count = %d, want 1", edge.MethodCount)
	}
	if !reflect.DeepEqual(edge.Protocols, []string{edgeProtocolHTTP, edgeProtocolTCP}) {
		t.Fatalf("merged edge protocols = %+v, want [http tcp]", edge.Protocols)
	}
	if !reflect.DeepEqual(edge.ObservationSources, []string{edgeObservedByMetrics, edgeObservedByConnHint}) {
		t.Fatalf("merged edge observation_sources = %+v, want [metrics conn_hint]", edge.ObservationSources)
	}
	if edge.LastSeen == 0 {
		t.Fatalf("merged edge should carry connection hint last_seen")
	}
}

func TestGetTopology_NodeEndpointType(t *testing.T) {
	s := &fakeStore{events: []*nefiv1.TraceEvent{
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
	}}

	r := newRouter(s)
	time.Sleep(50 * time.Millisecond)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/topology", nil)
	r.ServeHTTP(w, req)

	var resp topoResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	for _, n := range resp.Nodes {
		if n.ID == "node/main-cluster01-default-worker-node-1" {
			if n.Type != "node" || n.Namespace != "node" || n.Workload != "main-cluster01-default-worker-node-1" {
				t.Fatalf("node endpoint = %+v", n)
			}
			if n.Name != "main-cluster01-default-worker-node-1" || n.DisplayName != "main-cluster01-default-worker-node-1" {
				t.Fatalf("node endpoint display fields = %+v", n)
			}
			return
		}
	}
	t.Fatalf("node endpoint not found in %+v", resp.Nodes)
}

func TestGetTopology_NodeEndpointEdgeType(t *testing.T) {
	s := &fakeStore{events: []*nefiv1.TraceEvent{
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
	}}

	r := newRouter(s)
	time.Sleep(50 * time.Millisecond)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/topology", nil)
	r.ServeHTTP(w, req)

	var resp topoResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Edges) != 1 {
		t.Fatalf("edges: got %d, want 1", len(resp.Edges))
	}
	edge := resp.Edges[0]
	if edge.Source != "node/main-cluster01-default-worker-node-1" {
		t.Fatalf("source = %q, want node endpoint", edge.Source)
	}
	if edge.SourceType != "node" || edge.TargetType != "workload" {
		t.Fatalf("edge endpoint types = %s -> %s", edge.SourceType, edge.TargetType)
	}
}

func TestGetTopology_ServiceEndpointEdgeType(t *testing.T) {
	s := &fakeStore{events: []*nefiv1.TraceEvent{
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
	}}

	r := newRouter(s)
	time.Sleep(50 * time.Millisecond)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/topology", nil)
	r.ServeHTTP(w, req)

	var resp topoResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Edges) != 1 {
		t.Fatalf("edges: got %d, want 1", len(resp.Edges))
	}
	edge := resp.Edges[0]
	if edge.Source != "default/frontend" || edge.Target != "service/default/kubernetes" {
		t.Fatalf("edge = %s -> %s", edge.Source, edge.Target)
	}
	if edge.SourceType != "workload" || edge.TargetType != "service" {
		t.Fatalf("edge endpoint types = %s -> %s", edge.SourceType, edge.TargetType)
	}

	for _, n := range resp.Nodes {
		if n.ID == "service/default/kubernetes" {
			if n.Type != "service" || n.Namespace != "default" || n.Workload != "kubernetes" {
				t.Fatalf("service endpoint = %+v", n)
			}
			return
		}
	}
	t.Fatalf("service endpoint not found in %+v", resp.Nodes)
}

func TestGetTopology_ServiceBackendEdge(t *testing.T) {
	s := &fakeStore{events: []*nefiv1.TraceEvent{
		{
			Protocol:   1,
			Namespace:  "nefi-demo",
			PodName:    "grpc-trafficgen-75d74bccd4-fq85g",
			RemoteNs:   "nefi-demo",
			RemotePod:  "grpcbin",
			RemoteKind: model.EndpointKindService,
			Direction:  1,
			HttpMethod: "GET",
			HttpPath:   "/api",
			HttpStatus: 200,
		},
	}}
	pods := &fakePodLister{backends: []serverk8s.ServiceBackend{
		{
			ServiceNamespace: "nefi-demo",
			ServiceName:      "grpcbin",
			BackendNamespace: "nefi-demo",
			BackendPod:       "grpcbin-66ddd45bbd-sz2bm",
		},
		{
			ServiceNamespace: "nefi-demo",
			ServiceName:      "grpcbin",
			BackendNamespace: "nefi-demo",
			BackendPod:       "grpcbin-66ddd45bbd-abcd1",
		},
	}}

	r := newRouterWithMetadata(s, pods)
	time.Sleep(50 * time.Millisecond)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/topology", nil)
	r.ServeHTTP(w, req)

	var resp topoResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Edges) != 2 {
		t.Fatalf("edges: got %d, want 2: %+v", len(resp.Edges), resp.Edges)
	}
	var edge *topoEdge
	for i := range resp.Edges {
		if resp.Edges[i].Kind == edgeKindServiceBackend {
			edge = &resp.Edges[i]
			break
		}
	}
	if edge == nil {
		t.Fatalf("service backend edge not found: %+v", resp.Edges)
	}
	if edge.Source != "service/nefi-demo/grpcbin" || edge.Target != "nefi-demo/grpcbin" {
		t.Fatalf("backend edge = %s -> %s", edge.Source, edge.Target)
	}
	if edge.Kind != edgeKindServiceBackend || edge.ObservedBy != edgeObservedByBackend || !edge.ObservedOnly {
		t.Fatalf("backend edge metadata = kind:%q observed_by:%q observed_only:%v", edge.Kind, edge.ObservedBy, edge.ObservedOnly)
	}
	if edge.HasSemanticMetrics || edge.SemanticCount != 0 || edge.TCPHintCount != 0 {
		t.Fatalf("backend edge summary = semantic:%v semantic_count:%d tcp_hint_count:%d", edge.HasSemanticMetrics, edge.SemanticCount, edge.TCPHintCount)
	}
	if edge.MethodCount != 0 {
		t.Fatalf("backend edge method_count = %d, want 0", edge.MethodCount)
	}
	if !reflect.DeepEqual(edge.ObservationSources, []string{edgeObservedByBackend}) {
		t.Fatalf("backend edge observation_sources = %+v, want [service_backend]", edge.ObservationSources)
	}
	if edge.SourceType != "service" || edge.TargetType != "workload" {
		t.Fatalf("backend edge types = %s -> %s", edge.SourceType, edge.TargetType)
	}
}

func TestGetTopology_ServiceBackendUsesOwnerWorkloadIdentity(t *testing.T) {
	s := &fakeStore{events: []*nefiv1.TraceEvent{
		{
			Protocol:   1,
			Namespace:  "batch",
			PodName:    "trafficgen-75d74bccd4-fq85g",
			RemoteNs:   "batch",
			RemotePod:  "report",
			RemoteKind: model.EndpointKindService,
			Direction:  1,
			HttpMethod: "GET",
			HttpPath:   "/run",
			HttpStatus: 200,
		},
	}}
	pods := &fakePodLister{backends: []serverk8s.ServiceBackend{
		{
			ServiceNamespace: "batch",
			ServiceName:      "report",
			BackendNamespace: "batch",
			BackendPod:       "report-28793654-abcde",
			BackendWorkload:  "report-28793654",
			BackendKind:      "Job",
		},
	}}

	r := newRouterWithMetadata(s, pods)
	time.Sleep(50 * time.Millisecond)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/topology", nil)
	r.ServeHTTP(w, req)

	var resp topoResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	edge := findTopoEdge(resp.Edges, "service/batch/report", "batch/report-28793654", edgeKindServiceBackend)
	if edge == nil {
		t.Fatalf("owner-based service backend edge not found: %+v", resp.Edges)
	}
	if wrong := findTopoEdge(resp.Edges, "service/batch/report", "batch/report", edgeKindServiceBackend); wrong != nil {
		t.Fatalf("backend edge used heuristic workload target: %+v", *wrong)
	}
}

func TestGetTopology_TrafficMetricUsesOwnerWorkloadResolver(t *testing.T) {
	s := &fakeStore{events: []*nefiv1.TraceEvent{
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
	}}
	pods := &fakePodLister{workloads: map[string]serverk8s.WorkloadIdentity{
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
	}}

	r := newRouterWithResolvedMetadata(s, pods)
	time.Sleep(50 * time.Millisecond)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/topology", nil)
	r.ServeHTTP(w, req)

	var resp topoResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	edge := findTopoEdge(resp.Edges, "batch/caller-28793654", "batch/report-28793654", edgeKindTrafficMetric)
	if edge == nil {
		t.Fatalf("owner-based traffic edge not found: %+v", resp.Edges)
	}
	if wrong := findTopoEdge(resp.Edges, "batch/caller", "batch/report", edgeKindTrafficMetric); wrong != nil {
		t.Fatalf("traffic edge used heuristic workload endpoints: %+v", *wrong)
	}
}

func TestGetTopology_OwnerWorkloadIdentityGoldenMatrix(t *testing.T) {
	const ns = "owners"
	pods := &fakePodLister{
		workloads: map[string]serverk8s.WorkloadIdentity{
			ns + "/api-66ddd45bbd-sz2bm": {
				Namespace: ns,
				Name:      "api",
				Kind:      "Deployment",
			},
			ns + "/web-66ddd45bbd-l9zzq": {
				Namespace: ns,
				Name:      "web",
				Kind:      "Deployment",
			},
			ns + "/db-0": {
				Namespace: ns,
				Name:      "db",
				Kind:      "StatefulSet",
			},
			ns + "/report-28793654-abcde": {
				Namespace: ns,
				Name:      "report-28793654",
				Kind:      "Job",
			},
			ns + "/node-agent-b72qm": {
				Namespace: ns,
				Name:      "node-agent",
				Kind:      "DaemonSet",
			},
			ns + "/worker-1": {
				Namespace: ns,
				Name:      "worker-1",
				Kind:      "Pod",
			},
		},
		backends: []serverk8s.ServiceBackend{
			{
				ServiceNamespace: ns,
				ServiceName:      "api",
				BackendNamespace: ns,
				BackendPod:       "api-66ddd45bbd-sz2bm",
				BackendWorkload:  "api",
				BackendKind:      "Deployment",
			},
		},
	}
	s := &fakeStore{events: []*nefiv1.TraceEvent{
		{
			Protocol:   1,
			Namespace:  ns,
			PodName:    "api-66ddd45bbd-sz2bm",
			RemoteNs:   ns,
			RemotePod:  "web-66ddd45bbd-l9zzq",
			Direction:  0,
			HttpMethod: "GET",
			HttpPath:   "/api",
			HttpStatus: 200,
		},
		{
			Protocol:   1,
			Namespace:  ns,
			PodName:    "db-0",
			RemoteNs:   ns,
			RemotePod:  "report-28793654-abcde",
			Direction:  0,
			HttpMethod: "GET",
			HttpPath:   "/query",
			HttpStatus: 200,
		},
		{
			Protocol:   1,
			Namespace:  ns,
			PodName:    "web-66ddd45bbd-l9zzq",
			RemoteNs:   ns,
			RemotePod:  "api",
			RemoteKind: model.EndpointKindService,
			Direction:  1,
			HttpMethod: "GET",
			HttpPath:   "/api",
			HttpStatus: 200,
		},
		{
			Namespace: ns,
			PodName:   "worker-1",
		},
	}}
	conns := connstore.NewWithResolver(time.Minute, pods)
	conns.AddHint(&nefiv1.TraceEvent{
		IsConnHint:    true,
		Namespace:     ns,
		PodName:       "node-agent-b72qm",
		RemoteNs:      ns,
		RemotePod:     "worker-1",
		ConnDirection: connstore.DirectionLocalToRemote,
	})
	agg := aggregator.NewWithResolver(s, pods)
	h := New(s, agg, conns, pods)
	r := gin.New()
	h.Register(r)
	time.Sleep(50 * time.Millisecond)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/topology?namespace="+ns, nil)
	r.ServeHTTP(w, req)

	var resp topoResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	requiredEdges := []struct {
		source string
		target string
		kind   string
	}{
		{source: ns + "/web", target: ns + "/api", kind: edgeKindTrafficMetric},
		{source: ns + "/report-28793654", target: ns + "/db", kind: edgeKindTrafficMetric},
		{source: ns + "/node-agent", target: ns + "/worker-1", kind: edgeKindTCPHint},
		{source: "service/" + ns + "/api", target: ns + "/api", kind: edgeKindServiceBackend},
	}
	for _, want := range requiredEdges {
		if edge := findTopoEdge(resp.Edges, want.source, want.target, want.kind); edge == nil {
			t.Fatalf("edge %s -> %s kind %s not found: %+v", want.source, want.target, want.kind, resp.Edges)
		}
	}

	requiredNodes := []struct {
		id   string
		kind string
	}{
		{id: ns + "/api", kind: "Deployment"},
		{id: ns + "/web", kind: "Deployment"},
		{id: ns + "/db", kind: "StatefulSet"},
		{id: ns + "/report-28793654", kind: "Job"},
		{id: ns + "/node-agent", kind: "DaemonSet"},
		{id: ns + "/worker-1", kind: "Pod"},
	}
	for _, want := range requiredNodes {
		node := findTopoNode(resp.Nodes, want.id)
		if node == nil {
			t.Fatalf("node %s not found: %+v", want.id, resp.Nodes)
		}
		if node.WorkloadKind != want.kind {
			t.Fatalf("node %s workload_kind = %q, want %q; node=%+v", want.id, node.WorkloadKind, want.kind, *node)
		}
	}
	for _, id := range []string{ns + "/report", ns + "/node-agent-b72qm", ns + "/worker"} {
		if node := findTopoNode(resp.Nodes, id); node != nil {
			t.Fatalf("heuristic fallback node leaked into owner-resolved topology: %+v", *node)
		}
	}
	if wrong := findTopoEdge(resp.Edges, ns+"/report", ns+"/db", edgeKindTrafficMetric); wrong != nil {
		t.Fatalf("job edge used heuristic workload source: %+v", *wrong)
	}
	if wrong := findTopoEdge(resp.Edges, ns+"/node-agent-b72qm", ns+"/worker", edgeKindTCPHint); wrong != nil {
		t.Fatalf("tcp hint edge used heuristic workload endpoints: %+v", *wrong)
	}
}

func TestGetTopology_RecentPodNodeUsesOwnerResolver(t *testing.T) {
	s := &fakeStore{events: []*nefiv1.TraceEvent{
		{
			Namespace: "jobs",
			PodName:   "worker-1",
		},
	}}
	pods := &fakePodLister{workloads: map[string]serverk8s.WorkloadIdentity{
		"jobs/worker-1": {
			Namespace: "jobs",
			Name:      "worker-1",
			Kind:      "Pod",
		},
	}}

	r := newRouterWithMetadata(s, pods)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/topology", nil)
	r.ServeHTTP(w, req)

	var resp topoResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if node := findTopoNode(resp.Nodes, "jobs/worker-1"); node == nil {
		t.Fatalf("owner-resolved standalone pod node not found: %+v", resp.Nodes)
	} else if node.WorkloadKind != "Pod" {
		t.Fatalf("standalone pod workload_kind = %q, want Pod", node.WorkloadKind)
	}
	if node := findTopoNode(resp.Nodes, "jobs/worker"); node != nil {
		t.Fatalf("standalone pod was folded by heuristic: %+v", *node)
	}
}

func findTopoEdge(edges []topoEdge, source, target, kind string) *topoEdge {
	for i := range edges {
		if edges[i].Source == source && edges[i].Target == target && edges[i].Kind == kind {
			return &edges[i]
		}
	}
	return nil
}

func findTopoNode(nodes []topoNode, id string) *topoNode {
	for i := range nodes {
		if nodes[i].ID == id {
			return &nodes[i]
		}
	}
	return nil
}

func TestGetTopology_ServiceBackendEdgeRequiresObservedService(t *testing.T) {
	s := &fakeStore{}
	pods := &fakePodLister{backends: []serverk8s.ServiceBackend{
		{
			ServiceNamespace: "nefi-demo",
			ServiceName:      "grpcbin",
			BackendNamespace: "nefi-demo",
			BackendPod:       "grpcbin-66ddd45bbd-sz2bm",
		},
	}}

	r := newRouterWithMetadata(s, pods)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/topology", nil)
	r.ServeHTTP(w, req)

	var resp topoResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Edges) != 0 || len(resp.Nodes) != 0 {
		t.Fatalf("metadata-only service should not appear: nodes=%+v edges=%+v", resp.Nodes, resp.Edges)
	}
}

func TestGetTopology_EdgeMatrix(t *testing.T) {
	const ns = "matrix"
	externalIP := uint32(8<<24 | 8<<16 | 8<<8 | 8)
	loopbackIP := uint32(127<<24 | 1)

	s := &fakeStore{events: []*nefiv1.TraceEvent{
		{
			Protocol:   1,
			Namespace:  ns,
			PodName:    "api-12345678a-a1b2c",
			RemoteNs:   ns,
			RemotePod:  "web-12345678a-a1b2c",
			Direction:  0,
			HttpMethod: "GET",
			HttpPath:   "/ready",
			HttpStatus: 200,
			LatencyNs:  10_000_000,
		},
		{
			Protocol:     2,
			Namespace:    ns,
			PodName:      "grpcbin-12345678a-a1b2c",
			RemoteNs:     ns,
			RemotePod:    "grpc-client-12345678a-a1b2c",
			Direction:    0,
			GrpcPath:     "/pkg.Service/Call",
			GrpcStatus:   0,
			GrpcStreamId: 1,
			LatencyNs:    5_000_000,
		},
		{
			Protocol:   1,
			Namespace:  ns,
			PodName:    "web-12345678a-a1b2c",
			RemoteNs:   ns,
			RemotePod:  "checkout",
			RemoteKind: model.EndpointKindService,
			Direction:  1,
			HttpMethod: "POST",
			HttpPath:   "/checkout",
			HttpStatus: 201,
			LatencyNs:  20_000_000,
		},
	}}
	conns := connstore.New(time.Minute)
	for _, hint := range []*nefiv1.TraceEvent{
		{
			IsConnHint:    true,
			Namespace:     ns,
			PodName:       "web-12345678a-a1b2c",
			RemoteNs:      ns,
			RemotePod:     "api-12345678a-a1b2c",
			ConnDirection: connstore.DirectionLocalToRemote,
		},
		{
			IsConnHint:    true,
			Namespace:     ns,
			PodName:       "redis-monitor-12345678a-a1b2c",
			RemoteNs:      ns,
			RemotePod:     "redis-12345678a-a1b2c",
			ConnDirection: connstore.DirectionLocalToRemote,
		},
		{
			IsConnHint:    true,
			Namespace:     ns,
			PodName:       "external-client-12345678a-a1b2c",
			RemoteIp:      externalIP,
			ConnDirection: connstore.DirectionLocalToRemote,
		},
		{
			IsConnHint:    true,
			Namespace:     ns,
			PodName:       "loopback-client-12345678a-a1b2c",
			RemoteIp:      loopbackIP,
			ConnDirection: connstore.DirectionLocalToRemote,
		},
	} {
		conns.AddHint(hint)
	}
	pods := &fakePodLister{backends: []serverk8s.ServiceBackend{
		{
			ServiceNamespace: ns,
			ServiceName:      "checkout",
			BackendNamespace: ns,
			BackendPod:       "checkout-12345678a-a1b2c",
		},
	}}

	r := newRouterWithConnsAndMetadata(s, conns, pods)
	time.Sleep(50 * time.Millisecond)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/topology?namespace="+ns, nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", w.Code)
	}
	var resp topoResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	edges := make(map[string]topoEdge, len(resp.Edges))
	for _, edge := range resp.Edges {
		edges[edge.ID+"|"+edge.Kind] = edge
	}

	tests := []struct {
		name               string
		id                 string
		kind               string
		sourceType         string
		targetType         string
		observedBy         string
		protocols          []string
		observationSources []string
		hasSemantic        bool
		semanticCount      int64
		tcpHintCount       int64
		methodCount        int
		observedOnly       bool
		total              int64
	}{
		{
			name:               "merged HTTP semantic and TCP hint workload edge",
			id:                 ns + "/web->" + ns + "/api",
			kind:               edgeKindTrafficMetric,
			sourceType:         model.EndpointKindWorkload,
			targetType:         model.EndpointKindWorkload,
			observedBy:         edgeObservedByBoth,
			protocols:          []string{edgeProtocolHTTP, edgeProtocolTCP},
			observationSources: []string{edgeObservedByMetrics, edgeObservedByConnHint},
			hasSemantic:        true,
			semanticCount:      1,
			tcpHintCount:       1,
			methodCount:        1,
			total:              1,
		},
		{
			name:               "gRPC semantic workload edge",
			id:                 ns + "/grpc-client->" + ns + "/grpcbin",
			kind:               edgeKindTrafficMetric,
			sourceType:         model.EndpointKindWorkload,
			targetType:         model.EndpointKindWorkload,
			observedBy:         edgeObservedByMetrics,
			protocols:          []string{edgeProtocolGRPC},
			observationSources: []string{edgeObservedByMetrics},
			hasSemantic:        true,
			semanticCount:      1,
			methodCount:        1,
			total:              1,
		},
		{
			name:               "service semantic edge",
			id:                 ns + "/web->service/" + ns + "/checkout",
			kind:               edgeKindTrafficMetric,
			sourceType:         model.EndpointKindWorkload,
			targetType:         model.EndpointKindService,
			observedBy:         edgeObservedByMetrics,
			protocols:          []string{edgeProtocolHTTP},
			observationSources: []string{edgeObservedByMetrics},
			hasSemantic:        true,
			semanticCount:      1,
			methodCount:        1,
			total:              1,
		},
		{
			name:               "TCP-only workload edge",
			id:                 ns + "/redis-monitor->" + ns + "/redis",
			kind:               edgeKindTCPHint,
			sourceType:         model.EndpointKindWorkload,
			targetType:         model.EndpointKindWorkload,
			observedBy:         edgeObservedByConnHint,
			protocols:          []string{edgeProtocolTCP},
			observationSources: []string{edgeObservedByConnHint},
			tcpHintCount:       1,
			observedOnly:       true,
		},
		{
			name:               "external IP TCP hint edge",
			id:                 ns + "/external-client->8.8.8.8",
			kind:               edgeKindTCPHint,
			sourceType:         model.EndpointKindWorkload,
			targetType:         model.EndpointKindExternalIP,
			observedBy:         edgeObservedByConnHint,
			protocols:          []string{edgeProtocolTCP},
			observationSources: []string{edgeObservedByConnHint},
			tcpHintCount:       1,
			observedOnly:       true,
		},
		{
			name:               "loopback TCP hint edge",
			id:                 ns + "/loopback-client->127.0.0.1",
			kind:               edgeKindTCPHint,
			sourceType:         model.EndpointKindWorkload,
			targetType:         model.EndpointKindLoopback,
			observedBy:         edgeObservedByConnHint,
			protocols:          []string{edgeProtocolTCP},
			observationSources: []string{edgeObservedByConnHint},
			tcpHintCount:       1,
			observedOnly:       true,
		},
		{
			name:               "service backend metadata edge",
			id:                 "service/" + ns + "/checkout->" + ns + "/checkout",
			kind:               edgeKindServiceBackend,
			sourceType:         model.EndpointKindService,
			targetType:         model.EndpointKindWorkload,
			observedBy:         edgeObservedByBackend,
			observationSources: []string{edgeObservedByBackend},
			observedOnly:       true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			edge, ok := edges[tc.id+"|"+tc.kind]
			if !ok {
				t.Fatalf("edge %s kind %s not found in %+v", tc.id, tc.kind, resp.Edges)
			}
			if edge.SourceType != tc.sourceType || edge.TargetType != tc.targetType {
				t.Fatalf("endpoint types = %s -> %s, want %s -> %s",
					edge.SourceType, edge.TargetType, tc.sourceType, tc.targetType)
			}
			if edge.ObservedBy != tc.observedBy || edge.ObservedOnly != tc.observedOnly {
				t.Fatalf("observation = %s/%v, want %s/%v",
					edge.ObservedBy, edge.ObservedOnly, tc.observedBy, tc.observedOnly)
			}
			if !reflect.DeepEqual(edge.Protocols, tc.protocols) {
				t.Fatalf("protocols = %+v, want %+v", edge.Protocols, tc.protocols)
			}
			if !reflect.DeepEqual(edge.ObservationSources, tc.observationSources) {
				t.Fatalf("observation_sources = %+v, want %+v", edge.ObservationSources, tc.observationSources)
			}
			if edge.HasSemanticMetrics != tc.hasSemantic ||
				edge.SemanticCount != tc.semanticCount ||
				edge.TCPHintCount != tc.tcpHintCount ||
				edge.MethodCount != tc.methodCount ||
				edge.Total != tc.total {
				t.Fatalf("summary = semantic:%v semantic_count:%d tcp_hint_count:%d method_count:%d total:%d, want semantic:%v semantic_count:%d tcp_hint_count:%d method_count:%d total:%d",
					edge.HasSemanticMetrics, edge.SemanticCount, edge.TCPHintCount, edge.MethodCount, edge.Total,
					tc.hasSemantic, tc.semanticCount, tc.tcpHintCount, tc.methodCount, tc.total)
			}
		})
	}
}

func TestSortTopologyResponse(t *testing.T) {
	nodes := []topoNode{
		{ID: "z/ns", Type: "workload"},
		{ID: "a/ns", Type: "service"},
		{ID: "a/ns", Type: "node"},
	}
	sortTopoNodes(nodes)
	gotNodes := []string{
		nodes[0].ID + "/" + nodes[0].Type,
		nodes[1].ID + "/" + nodes[1].Type,
		nodes[2].ID + "/" + nodes[2].Type,
	}
	wantNodes := []string{"a/ns/node", "a/ns/service", "z/ns/workload"}
	if !reflect.DeepEqual(gotNodes, wantNodes) {
		t.Fatalf("sorted nodes = %+v, want %+v", gotNodes, wantNodes)
	}

	edges := []topoEdge{
		{ID: "z->b", Source: "z", Target: "b", Kind: edgeKindTrafficMetric},
		{ID: "a->c", Source: "a", Target: "c", Kind: edgeKindTrafficMetric},
		{ID: "a->b/backend", Source: "a", Target: "b", Kind: edgeKindServiceBackend},
		{ID: "a->b/metric", Source: "a", Target: "b", Kind: edgeKindTrafficMetric},
	}
	sortTopoEdges(edges)
	gotEdges := []string{edges[0].ID, edges[1].ID, edges[2].ID, edges[3].ID}
	wantEdges := []string{"a->b/backend", "a->b/metric", "a->c", "z->b"}
	if !reflect.DeepEqual(gotEdges, wantEdges) {
		t.Fatalf("sorted edges = %+v, want %+v", gotEdges, wantEdges)
	}
}

func TestEdgeProtocolsFromCountsUsesRegistryOrder(t *testing.T) {
	got := edgeProtocolsFromCounts(aggregator.EdgeCounts{
		ProtocolCounts: map[string]int64{
			model.SemanticProtocolCassandra:  1,
			model.SemanticProtocolMongoDB:    1,
			model.SemanticProtocolNATS:       1,
			model.SemanticProtocolAMQP:       1,
			model.SemanticProtocolKafka:      1,
			model.SemanticProtocolMySQL:      1,
			model.SemanticProtocolPostgreSQL: 1,
			model.SemanticProtocolRedis:      1,
			model.SemanticProtocolDNS:        1,
			model.SemanticProtocolGRPC:       1,
			model.SemanticProtocolHTTP:       1,
			"unknown":                        99,
		},
	})
	want := model.SemanticProtocolLabels()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("edgeProtocolsFromCounts = %+v, want %+v", got, want)
	}

	got = edgeProtocolsFromCounts(aggregator.EdgeCounts{
		HTTPCount: 1,
		GRPCCount: 1,
	})
	want = []string{edgeProtocolHTTP, edgeProtocolGRPC}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("edgeProtocolsFromCounts fallback = %+v, want %+v", got, want)
	}
}

func TestGetEdgeLatencyCoalescedReplies(t *testing.T) {
	s := &fakeStore{events: []*nefiv1.TraceEvent{{
		Protocol: 1, Namespace: "ns", PodName: "server-abcdef123-abcde", RemoteNs: "ns", RemotePod: "client-abcdef123-abcde",
		HttpMethod: "GET", HttpPath: "/one", HttpStatus: 204, LatencyNs: 10_000_000,
		AdditionalResults: []*nefiv1.AdditionalResult{{Operation: "GET", Resource: "/two", StatusCode: 404, LatencyNs: 30_000_000}},
	}}}
	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/v1/topology/edge/latency?src=ns/client&dst=ns/server&protocol=http", nil)
	newRouter(s).ServeHTTP(w, req)
	var resp edgeLatencyResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	assertEdgeLatencyResponseInvariants(t, resp)
	if resp.MatchedEvents != 1 || resp.ScannedEvents != 1 || resp.AdditionalResultCount != 1 ||
		resp.TotalLatencySamples != 2 || resp.AvgLatencyMs != 20 || len(resp.Methods) != 2 {
		t.Fatal("coalesced replies must share a single matched I/O")
	}
}

func TestGetEdgeLatencyIncludesMethodSummaries(t *testing.T) {
	s := &fakeStore{events: []*nefiv1.TraceEvent{
		{
			Protocol:   1,
			Namespace:  "ns",
			PodName:    "server-abcdef123-abcde",
			RemoteNs:   "ns",
			RemotePod:  "client-abcdef123-abcde",
			Direction:  0,
			HttpMethod: "GET",
			HttpPath:   "/ready",
			HttpStatus: 200,
			LatencyNs:  10_000_000,
		},
		{
			Protocol:   1,
			Namespace:  "ns",
			PodName:    "server-abcdef123-abcde",
			RemoteNs:   "ns",
			RemotePod:  "client-abcdef123-abcde",
			Direction:  0,
			HttpMethod: "GET",
			HttpPath:   "/ready",
			HttpStatus: 500,
			LatencyNs:  30_000_000,
		},
		{
			Protocol:   2,
			Namespace:  "ns",
			PodName:    "server-abcdef123-abcde",
			RemoteNs:   "ns",
			RemotePod:  "client-abcdef123-abcde",
			Direction:  0,
			GrpcPath:   "/pkg.Service/Call",
			GrpcStatus: 0,
			LatencyNs:  5_000_000,
		},
		{
			Protocol:   2,
			Namespace:  "ns",
			PodName:    "server-abcdef123-abcde",
			RemoteNs:   "ns",
			RemotePod:  "client-abcdef123-abcde",
			Direction:  0,
			GrpcPath:   "/pkg.Service/Pending",
			GrpcStatus: -1,
		},
	}}

	r := newRouter(s)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/topology/edge/latency?src=ns/client&dst=ns/server", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", w.Code)
	}

	var resp edgeLatencyResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	assertEdgeLatencyResponseInvariants(t, resp)
	if resp.MatchedEvents != 4 {
		t.Fatalf("matched_events = %d, want 4", resp.MatchedEvents)
	}
	if resp.TotalLatencySamples != 3 {
		t.Fatalf("total_latency_samples = %d, want 3", resp.TotalLatencySamples)
	}
	if resp.SampleCount != 3 {
		t.Fatalf("sample_count = %d, want 3", resp.SampleCount)
	}
	if resp.P50Ms != 10 {
		t.Fatalf("p50_ms = %.1f, want 10", resp.P50Ms)
	}
	if len(resp.Methods) != 2 {
		t.Fatalf("methods = %+v, want 2 completed semantic summaries", resp.Methods)
	}

	httpSummary := resp.Methods[0]
	if httpSummary.Protocol != "http" || httpSummary.Method != "GET" || httpSummary.Path != "/ready" {
		t.Fatalf("http summary identity = %+v", httpSummary)
	}
	if httpSummary.Total != 2 || httpSummary.Success != 1 || httpSummary.Error != 1 {
		t.Fatalf("http counts = %+v", httpSummary)
	}
	if httpSummary.AvgLatencyMs != 20 {
		t.Fatalf("http avg latency = %.1f, want 20", httpSummary.AvgLatencyMs)
	}
	if len(httpSummary.StatusCounts) != 2 || httpSummary.StatusCounts[0].Status != 200 || httpSummary.StatusCounts[1].Status != 500 {
		t.Fatalf("http status counts = %+v", httpSummary.StatusCounts)
	}

	grpcSummary := resp.Methods[1]
	if grpcSummary.Protocol != "grpc" || grpcSummary.Method != "gRPC" || grpcSummary.Path != "/pkg.Service/Call" {
		t.Fatalf("grpc summary identity = %+v", grpcSummary)
	}
	if grpcSummary.Total != 1 || grpcSummary.Success != 1 || grpcSummary.Error != 0 {
		t.Fatalf("grpc counts = %+v", grpcSummary)
	}
	if len(grpcSummary.StatusCounts) != 1 || grpcSummary.StatusCounts[0].Status != 0 {
		t.Fatalf("grpc status counts = %+v", grpcSummary.StatusCounts)
	}
}

func TestGetEdgeLatencyIncludesGenericSemanticSummary(t *testing.T) {
	s := &fakeStore{events: []*nefiv1.TraceEvent{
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
			LatencyNs:          2_000_000,
		},
	}}

	r := newRouter(s)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/topology/edge/latency?src=default/client&dst=kube-system/coredns", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", w.Code)
	}

	var resp edgeLatencyResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.MatchedEvents != 2 {
		t.Fatalf("matched_events = %d, want 2", resp.MatchedEvents)
	}
	if resp.SampleCount != 1 || resp.AvgLatencyMs != 2 {
		t.Fatalf("latency summary = samples:%d avg:%.1f", resp.SampleCount, resp.AvgLatencyMs)
	}
	if len(resp.Methods) != 1 {
		t.Fatalf("methods = %+v, want 1", resp.Methods)
	}
	dnsSummary := resp.Methods[0]
	if dnsSummary.Protocol != model.SemanticProtocolDNS ||
		dnsSummary.Method != "A" ||
		dnsSummary.Path != "api.default.svc.cluster.local" {
		t.Fatalf("dns summary identity = %+v", dnsSummary)
	}
	if dnsSummary.Total != 1 || dnsSummary.Success != 1 || dnsSummary.Error != 0 {
		t.Fatalf("dns summary counts = %+v", dnsSummary)
	}
	if len(dnsSummary.StatusCounts) != 1 || dnsSummary.StatusCounts[0].Status != 0 {
		t.Fatalf("dns status counts = %+v", dnsSummary.StatusCounts)
	}
}

func TestGetEdgeLatencyIncludesExpandedGenericProtocols(t *testing.T) {
	cases := []struct {
		bpfProtocol uint32
		protocol    string
		operation   string
		resource    string
		status      int32
		statusLabel string
		result      model.SemanticResult
		attrs       map[string]string
		wantAttrs   map[string]string
	}{
		{uint32(model.ProtoPgSQL), model.SemanticProtocolPostgreSQL, "SELECT", "query:pg-fingerprint", 0, "OK", model.SemanticResultSuccess, map[string]string{"operation": "SELECT", "table": "orders"}, map[string]string{"operation": "SELECT", "table": "orders"}},
		{uint32(model.ProtoMySQL), model.SemanticProtocolMySQL, "SELECT", "query:mysql-fingerprint", 0, "OK", model.SemanticResultSuccess, map[string]string{"command": "COM_QUERY", "table": "orders"}, map[string]string{"command": "COM_QUERY", "table": "orders"}},
		{uint32(model.ProtoKafka), model.SemanticProtocolKafka, "PRODUCE", "topic:orders", 3, "ERROR_3", model.SemanticResultError, map[string]string{"api": "PRODUCE", "direction": "producer", "topic": "orders"}, map[string]string{"api": "PRODUCE", "direction": "producer", "topic": "orders"}},
		{uint32(model.ProtoAMQP), model.SemanticProtocolAMQP, "PUBLISH", "routing:orders.created", 0, "OK", model.SemanticResultSuccess, map[string]string{"method": "PUBLISH", "direction": "producer", "exchange": "events", "routing_key": "orders.created"}, map[string]string{"method": "PUBLISH", "direction": "producer", "exchange": "events", "routing_key": "orders.created"}},
		{uint32(model.ProtoNATS), model.SemanticProtocolNATS, "PUBLISH", "subject:orders.created", 0, "OK", model.SemanticResultSuccess, map[string]string{"command": "PUBLISH", "direction": "producer", "subject": "orders.created"}, map[string]string{"command": "PUBLISH", "direction": "producer", "subject": "orders.created"}},
		{uint32(model.ProtoMongo), model.SemanticProtocolMongoDB, "FIND", "collection:orders", 0, "OK", model.SemanticResultSuccess, map[string]string{"command": "FIND", "database": "shop", "collection": "orders", "document": "secret"}, map[string]string{"command": "FIND", "database": "shop", "collection": "orders"}},
		{uint32(model.ProtoCQL), model.SemanticProtocolCassandra, "SELECT", "query:cql-fingerprint", 0, "OK", model.SemanticResultSuccess, map[string]string{"operation": "SELECT", "keyspace": "shop", "table": "orders", "query": "SELECT secret"}, map[string]string{"operation": "SELECT", "keyspace": "shop", "table": "orders"}},
	}
	events := make([]*nefiv1.TraceEvent, 0, len(cases))
	for i, tc := range cases {
		events = append(events, &nefiv1.TraceEvent{
			Protocol:           tc.bpfProtocol,
			Namespace:          "ns",
			PodName:            "client-abcdef123-abcde",
			RemoteNs:           "ns",
			RemotePod:          "server-abcdef123-abcde",
			RemoteKind:         model.EndpointKindWorkload,
			Direction:          1,
			SemanticProtocol:   tc.protocol,
			SemanticOperation:  tc.operation,
			SemanticResource:   tc.resource,
			SemanticStatusCode: tc.status,
			SemanticStatus:     tc.statusLabel,
			SemanticAttributes: tc.attrs,
			SemanticResult:     uint32(tc.result),
			LatencyNs:          uint64(i+1) * 1_000_000,
		})
	}
	s := &fakeStore{events: events}

	r := newRouter(s)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/topology/edge/latency?src=ns/client&dst=ns/server", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", w.Code)
	}

	var resp edgeLatencyResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.MatchedEvents != len(cases) || resp.SampleCount != len(cases) {
		t.Fatalf("summary counts = matched:%d samples:%d, want %d/%d", resp.MatchedEvents, resp.SampleCount, len(cases), len(cases))
	}
	if len(resp.Methods) != len(cases) {
		t.Fatalf("methods = %+v, want %d expanded protocol summaries", resp.Methods, len(cases))
	}

	byProtocol := make(map[string]edgeMethodResponse, len(resp.Methods))
	for _, method := range resp.Methods {
		byProtocol[method.Protocol] = method
	}
	for _, tc := range cases {
		got, ok := byProtocol[tc.protocol]
		if !ok {
			t.Fatalf("missing protocol summary %q in %+v", tc.protocol, resp.Methods)
		}
		if got.Method != tc.operation || got.Path != tc.resource {
			t.Fatalf("%s identity = %+v, want %s/%s", tc.protocol, got, tc.operation, tc.resource)
		}
		wantSuccess, wantError, wantSuccessRate := 1, 0, 100.0
		if tc.result == model.SemanticResultError {
			wantSuccess, wantError, wantSuccessRate = 0, 1, 0
		}
		if got.Total != 1 || got.Success != wantSuccess || got.Error != wantError || got.SuccessRate != wantSuccessRate {
			t.Fatalf("%s counts = %+v", tc.protocol, got)
		}
		if len(got.StatusCounts) != 1 || got.StatusCounts[0].Status != tc.status || got.StatusCounts[0].Count != 1 {
			t.Fatalf("%s status counts = %+v", tc.protocol, got.StatusCounts)
		}
		for key, want := range tc.wantAttrs {
			if got.Attributes[key] != want {
				t.Fatalf("%s attributes[%s] = %q, want %q in %+v", tc.protocol, key, got.Attributes[key], want, got.Attributes)
			}
		}
		for _, forbidden := range []string{"document", "query"} {
			if got.Attributes[forbidden] != "" {
				t.Fatalf("%s leaked forbidden attribute %s in %+v", tc.protocol, forbidden, got.Attributes)
			}
		}
	}
}

func TestGetEdgeLatencyMergesSemanticAttributesSafely(t *testing.T) {
	s := &fakeStore{events: []*nefiv1.TraceEvent{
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
			SemanticAttributes: map[string]string{
				"api":       "PRODUCE",
				"direction": "producer",
				"topic":     "orders",
				"status":    "OK",
				"payload":   "secret-payload",
				"key":       "raw-key",
			},
			SemanticResult: uint32(model.SemanticResultSuccess),
			LatencyNs:      10_000_000,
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
			SemanticStatusCode: 3,
			SemanticStatus:     "ERROR_3",
			SemanticAttributes: map[string]string{
				"api":       "PRODUCE",
				"direction": "producer",
				"topic":     "orders",
				"status":    "ERROR_3",
				"headers":   "authorization=secret",
				"payload":   "secret-payload",
			},
			SemanticResult: uint32(model.SemanticResultError),
			LatencyNs:      20_000_000,
		},
	}}

	r := newRouter(s)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/topology/edge/latency?src=ns/client&dst=ns/server&protocol=kafka", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", w.Code)
	}
	var resp edgeLatencyResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.MatchedEvents != 2 || resp.SampleCount != 2 || resp.AvgLatencyMs != 15 {
		t.Fatalf("latency summary = matched:%d samples:%d avg:%.1f, want 2/2/15", resp.MatchedEvents, resp.SampleCount, resp.AvgLatencyMs)
	}
	if len(resp.Methods) != 1 {
		t.Fatalf("methods = %+v, want one merged kafka summary", resp.Methods)
	}
	got := resp.Methods[0]
	if got.Protocol != model.SemanticProtocolKafka || got.Method != "PRODUCE" || got.Path != "topic:orders" {
		t.Fatalf("method identity = %+v", got)
	}
	if got.Total != 2 || got.Success != 1 || got.Error != 1 {
		t.Fatalf("method counts = %+v, want total=2 success=1 error=1", got)
	}
	if len(got.StatusCounts) != 2 ||
		got.StatusCounts[0].Status != 0 || got.StatusCounts[0].Count != 1 ||
		got.StatusCounts[1].Status != 3 || got.StatusCounts[1].Count != 1 {
		t.Fatalf("status counts = %+v, want 0x1 and 3x1", got.StatusCounts)
	}
	wantAttrs := map[string]string{
		"api":       "PRODUCE",
		"direction": "producer",
		"topic":     "orders",
		"status":    "(multiple)",
	}
	if !reflect.DeepEqual(got.Attributes, wantAttrs) {
		t.Fatalf("attributes = %+v, want %+v", got.Attributes, wantAttrs)
	}
	for _, forbidden := range []string{"headers", "key", "payload"} {
		if got.Attributes[forbidden] != "" {
			t.Fatalf("forbidden attribute %s leaked in %+v", forbidden, got.Attributes)
		}
	}
	if strings.Contains(w.Body.String(), "secret") || strings.Contains(w.Body.String(), "raw-key") {
		t.Fatalf("latency detail leaked sensitive fragment: %s", w.Body.String())
	}
}

func TestGetEdgeLatencyFiltersByProtocol(t *testing.T) {
	s := &fakeStore{events: []*nefiv1.TraceEvent{
		{
			Protocol:   uint32(model.ProtoHTTP),
			Namespace:  "ns",
			PodName:    "server-abcdef123-abcde",
			RemoteNs:   "ns",
			RemotePod:  "client-abcdef123-abcde",
			Direction:  0,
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
			SemanticAttributes: map[string]string{
				"api":       "PRODUCE",
				"direction": "producer",
				"topic":     "orders",
			},
			SemanticResult: uint32(model.SemanticResultSuccess),
			LatencyNs:      20_000_000,
		},
	}}
	r := newRouter(s)
	time.Sleep(50 * time.Millisecond)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/topology/edge/latency?src=ns/client&dst=ns/server&protocol=kafka", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", w.Code)
	}
	var resp edgeLatencyResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.MatchedEvents != 1 || resp.SampleCount != 1 || resp.AvgLatencyMs != 20 {
		t.Fatalf("filtered summary = matched:%d samples:%d avg:%.1f, want 1/1/20", resp.MatchedEvents, resp.SampleCount, resp.AvgLatencyMs)
	}
	if resp.P50Ms != 20 {
		t.Fatalf("filtered p50_ms = %.1f, want 20", resp.P50Ms)
	}
	if len(resp.Methods) != 1 || resp.Methods[0].Protocol != model.SemanticProtocolKafka {
		t.Fatalf("filtered methods = %+v, want only kafka", resp.Methods)
	}
	assertEdgeLatencyTimeseries(t, "kafka", resp.Timeseries, 1, 1, 20)

	w = httptest.NewRecorder()
	req, _ = http.NewRequest("GET", "/api/v1/topology/edge/latency?src=ns/client&dst=ns/server&protocol=HTTP,kafka", nil)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("multi protocol filter status: got %d, want 200", w.Code)
	}
	resp = edgeLatencyResponse{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("multi protocol unmarshal: %v", err)
	}
	if resp.MatchedEvents != 2 || resp.SampleCount != 2 || resp.AvgLatencyMs != 15 {
		t.Fatalf("multi protocol summary = matched:%d samples:%d avg:%.1f, want 2/2/15", resp.MatchedEvents, resp.SampleCount, resp.AvgLatencyMs)
	}
	if resp.P50Ms != 10 {
		t.Fatalf("multi protocol p50_ms = %.1f, want 10", resp.P50Ms)
	}
	assertEdgeLatencyTimeseries(t, "multi protocol", resp.Timeseries, 2, 2, 15)
	gotProtocols := make(map[string]bool, len(resp.Methods))
	for _, method := range resp.Methods {
		gotProtocols[method.Protocol] = true
	}
	if !gotProtocols[model.SemanticProtocolHTTP] || !gotProtocols[model.SemanticProtocolKafka] {
		t.Fatalf("multi protocol methods = %+v, want http and kafka", resp.Methods)
	}

	w = httptest.NewRecorder()
	req, _ = http.NewRequest("GET", "/api/v1/topology/edge/latency?src=ns/client&dst=ns/server&protocol=tcp", nil)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("tcp filter status: got %d, want 200", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"timeseries":[]`) {
		t.Fatalf("tcp filtered response should keep timeseries as empty array: %s", w.Body.String())
	}
	resp = edgeLatencyResponse{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("tcp unmarshal: %v", err)
	}
	if resp.MatchedEvents != 0 || resp.SampleCount != 0 || len(resp.Methods) != 0 {
		t.Fatalf("tcp filtered summary = matched:%d samples:%d methods:%+v, want empty semantic latency", resp.MatchedEvents, resp.SampleCount, resp.Methods)
	}
	if resp.P50Ms != 0 {
		t.Fatalf("tcp filtered p50_ms = %.1f, want 0", resp.P50Ms)
	}
}

func assertEdgeLatencyTimeseries(t *testing.T, name string, points []aggregator.TimeseriesPoint, wantTotal, wantSuccess int64, wantAvg float64) {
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

func TestGetEdgeLatencyRejectsUnknownProtocolFilter(t *testing.T) {
	r := newRouter(&fakeStore{})
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/topology/edge/latency?src=ns/client&dst=ns/server&protocol=unknown", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status: got %d, want 400", w.Code)
	}
}

func TestEdgeSemanticFieldsCapsGenericSemanticFields(t *testing.T) {
	longResource := strings.Repeat("topic-", 80)
	protocol, method, path, _, success, failed, ok := edgeSemanticFields(&nefiv1.TraceEvent{
		SemanticProtocol:  model.SemanticProtocolKafka,
		SemanticOperation: " PRODUCE ",
		SemanticResource:  longResource,
		SemanticResult:    uint32(model.SemanticResultSuccess),
	})

	if !ok || protocol != model.SemanticProtocolKafka || !success || failed {
		t.Fatalf("edgeSemanticFields protocol/result = protocol:%q ok:%v success:%v failed:%v", protocol, ok, success, failed)
	}
	if method != "PRODUCE" {
		t.Fatalf("method = %q, want PRODUCE", method)
	}
	if len(path) <= model.SemanticFieldValueLimit || !strings.HasSuffix(path, "...") {
		t.Fatalf("path was not capped: len=%d value=%q", len(path), path)
	}
}

func TestEdgeSemanticFieldsRejectsInvalidSemanticResult(t *testing.T) {
	_, _, _, _, _, _, ok := edgeSemanticFields(&nefiv1.TraceEvent{
		SemanticProtocol:  model.SemanticProtocolKafka,
		SemanticOperation: "PRODUCE",
		SemanticResource:  "topic:orders",
		SemanticResult:    99,
	})

	if ok {
		t.Fatal("edgeSemanticFields accepted invalid semantic result")
	}
}

func TestGetEdgeLatencyUsesOwnerWorkloadResolver(t *testing.T) {
	s := &fakeStore{events: []*nefiv1.TraceEvent{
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
			LatencyNs:  12_000_000,
		},
	}}
	pods := &fakePodLister{workloads: map[string]serverk8s.WorkloadIdentity{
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
	}}

	r := newRouterWithResolvedMetadata(s, pods)
	time.Sleep(50 * time.Millisecond)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/topology/edge/latency?src=batch/caller-28793654&dst=batch/report-28793654", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", w.Code)
	}

	var resp edgeLatencyResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.MatchedEvents != 1 || resp.SampleCount != 1 {
		t.Fatalf("latency match = matched:%d samples:%d, want 1/1", resp.MatchedEvents, resp.SampleCount)
	}
	if resp.AvgLatencyMs != 12 {
		t.Fatalf("avg_latency_ms = %.1f, want 12", resp.AvgLatencyMs)
	}
	if len(resp.Timeseries) == 0 || resp.Timeseries[0].Total != 1 {
		t.Fatalf("timeseries = %+v, want one owner-resolved point", resp.Timeseries)
	}
}

func TestGetEdgeLatencyHighCardinalityCapsDetailButKeepsCounts(t *testing.T) {
	totalEvents := edgeLatencySampleLimit + 16
	events := make([]*nefiv1.TraceEvent, 0, totalEvents)
	for i := 0; i < totalEvents; i++ {
		events = append(events, &nefiv1.TraceEvent{
			Protocol:   1,
			Namespace:  "ns",
			PodName:    "server-abcdef123-abcde",
			RemoteNs:   "ns",
			RemotePod:  "client-abcdef123-abcde",
			Direction:  0,
			HttpMethod: "GET",
			HttpPath:   "/item/" + strconv.Itoa(i),
			HttpStatus: 200,
			LatencyNs:  uint64(1_000_000 + i),
		})
	}
	s := &fakeStore{events: events}

	r := newRouter(s)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/topology/edge/latency?src=ns/client&dst=ns/server", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", w.Code)
	}
	var resp edgeLatencyResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	assertEdgeLatencyResponseInvariants(t, resp)
	if resp.MatchedEvents != totalEvents {
		t.Fatalf("matched_events = %d, want %d", resp.MatchedEvents, totalEvents)
	}
	if resp.TotalLatencySamples != totalEvents {
		t.Fatalf("total_latency_samples = %d, want %d", resp.TotalLatencySamples, totalEvents)
	}
	if resp.SampleCount != edgeLatencySampleLimit || resp.SampleLimit != edgeLatencySampleLimit {
		t.Fatalf("sample cap = count:%d limit:%d, want %d", resp.SampleCount, resp.SampleLimit, edgeLatencySampleLimit)
	}
	if !resp.SamplesTruncated {
		t.Fatalf("samples_truncated should be true")
	}
	if resp.MethodSummaryCount != totalEvents {
		t.Fatalf("method_summary_count = %d, want %d", resp.MethodSummaryCount, totalEvents)
	}
	if resp.MethodSummaryLimit != edgeLatencyMethodSummaryLimit {
		t.Fatalf("method_summary_limit = %d, want %d", resp.MethodSummaryLimit, edgeLatencyMethodSummaryLimit)
	}
	if !resp.MethodSummariesTruncated {
		t.Fatalf("method_summaries_truncated should be true")
	}
	if len(resp.Methods) != edgeLatencyMethodSummaryLimit {
		t.Fatalf("methods returned = %d, want %d", len(resp.Methods), edgeLatencyMethodSummaryLimit)
	}
}

func assertEdgeLatencyResponseInvariants(t *testing.T, resp edgeLatencyResponse) {
	t.Helper()
	if resp.SampleCount > resp.SampleLimit {
		t.Fatalf("sample_count %d exceeds sample_limit %d", resp.SampleCount, resp.SampleLimit)
	}
	if resp.SampleCount > resp.TotalLatencySamples {
		t.Fatalf("sample_count %d exceeds total_latency_samples %d", resp.SampleCount, resp.TotalLatencySamples)
	}
	if resp.AdditionalResultCount > resp.MatchedEvents*63 || resp.TotalLatencySamples > resp.MatchedEvents+resp.AdditionalResultCount {
		t.Fatalf("invalid sample count %d for %d events and %d extra results", resp.TotalLatencySamples, resp.MatchedEvents, resp.AdditionalResultCount)
	}
	if resp.MatchedEvents > resp.ScannedEvents {
		t.Fatalf("matched_events %d exceeds scanned_events %d", resp.MatchedEvents, resp.ScannedEvents)
	}
	if resp.ScannedEvents > resp.ScanLimit {
		t.Fatalf("scanned_events %d exceeds scan_limit %d", resp.ScannedEvents, resp.ScanLimit)
	}
	if resp.TotalLatencySamples > resp.SampleCount && !resp.SamplesTruncated {
		t.Fatalf("samples_truncated=false with total_latency_samples %d above sample_count %d", resp.TotalLatencySamples, resp.SampleCount)
	}
	if len(resp.Methods) > resp.MethodSummaryLimit {
		t.Fatalf("returned methods %d exceeds method_summary_limit %d", len(resp.Methods), resp.MethodSummaryLimit)
	}
	if len(resp.Methods) > resp.MethodSummaryCount {
		t.Fatalf("returned methods %d exceeds method_summary_count %d", len(resp.Methods), resp.MethodSummaryCount)
	}
	if resp.MethodSummaryCount > resp.MethodSummaryLimit && !resp.MethodSummariesTruncated {
		t.Fatalf("method_summaries_truncated=false with method_summary_count %d above limit %d", resp.MethodSummaryCount, resp.MethodSummaryLimit)
	}
	if resp.P50Ms > resp.P95Ms || resp.P95Ms > resp.P99Ms {
		t.Fatalf("latency percentiles are not monotonic: p50=%.3f p95=%.3f p99=%.3f", resp.P50Ms, resp.P95Ms, resp.P99Ms)
	}
}

func TestEndpointTypeFromID(t *testing.T) {
	tests := map[string]string{
		"default/frontend":                  "workload",
		"default/kubernetes":                "service",
		"service/default/kubernetes":        "service",
		"node/main-cluster01-worker-node-1": "node",
		"127.0.0.1":                         "loopback",
		"127.10.20.30":                      "loopback",
		"::1":                               "loopback",
		"10.0.0.15":                         "external_ip",
		"unknown-endpoint":                  "external",
	}

	for id, want := range tests {
		if got := endpointTypeFromID(id, ""); got != want {
			t.Fatalf("endpointTypeFromID(%q) = %q, want %q", id, got, want)
		}
	}
}

func TestGetNamespacesIncludesObservedAndMetadataSources(t *testing.T) {
	s := &fakeStore{events: []*nefiv1.TraceEvent{
		{
			Protocol:   1,
			Namespace:  "http-ns",
			PodName:    "api-abcdef123-abcde",
			HttpMethod: "GET",
			HttpPath:   "/ready",
			HttpStatus: 200,
		},
	}}
	conns := connstore.New(time.Minute)
	conns.AddHint(&nefiv1.TraceEvent{
		IsConnHint:    true,
		Namespace:     "tcp-ns",
		PodName:       "redis-monitor-abcdef123-abcde",
		RemoteNs:      "tcp-ns",
		RemotePod:     "redis-abcdef123-abcde",
		ConnDirection: connstore.DirectionLocalToRemote,
	})
	pods := &fakePodLister{
		namespaces: []string{"pod-ns", "kube-system"},
		backends: []serverk8s.ServiceBackend{
			{
				ServiceNamespace: "svc-ns",
				ServiceName:      "api",
				BackendNamespace: "svc-ns",
				BackendPod:       "api-abcdef123-abcde",
			},
			{
				ServiceNamespace: "kube-system",
				ServiceName:      "kube-dns",
				BackendNamespace: "kube-system",
				BackendPod:       "coredns-abcdef123-abcde",
			},
		},
	}

	r := newRouterWithConnsAndMetadata(s, conns, pods)
	time.Sleep(50 * time.Millisecond)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/api/v1/namespaces", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", w.Code)
	}

	var resp namespacesResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	wantNamespaces := []string{"http-ns", "pod-ns", "svc-ns", "tcp-ns"}
	if len(resp.Namespaces) != len(wantNamespaces) {
		t.Fatalf("namespaces = %v, want %v", resp.Namespaces, wantNamespaces)
	}
	for i, want := range wantNamespaces {
		if resp.Namespaces[i] != want {
			t.Fatalf("namespaces = %v, want %v", resp.Namespaces, wantNamespaces)
		}
	}

	sources := make(map[string][]string)
	for _, item := range resp.Items {
		sources[item.Namespace] = item.Sources
	}
	assertSources := func(namespace string, want []string) {
		t.Helper()
		got := sources[namespace]
		if len(got) != len(want) {
			t.Fatalf("%s sources = %v, want %v", namespace, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%s sources = %v, want %v", namespace, got, want)
			}
		}
	}
	assertSources("http-ns", []string{namespaceSourceMetrics})
	assertSources("tcp-ns", []string{namespaceSourceTCPHint})
	assertSources("pod-ns", []string{namespaceSourceK8s})
	assertSources("svc-ns", []string{namespaceSourceServiceBackend})
	if _, ok := sources["kube-system"]; ok {
		t.Fatalf("default excluded namespace should not be listed from metadata")
	}
}
