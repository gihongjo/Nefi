package hub

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	nefiv1 "github.com/gihongjo/nefi/gen/go/nefi/v1"
	"github.com/gihongjo/nefi/internal/model"
	"github.com/gihongjo/nefi/internal/server/aggregator"
	servermetrics "github.com/gihongjo/nefi/internal/server/metrics"
)

func TestMergedObservationWebsocket(t *testing.T) {
	b, err := marshalEvent(&nefiv1.TraceEvent{Protocol: uint32(model.ProtoNATS), SemanticProtocol: "nats", SemanticResult: uint32(model.SemanticResultObserved),
		AdditionalObservations: []*nefiv1.Observation{{Operation: "PUBLISH", Resource: "subject:second"}}})
	if err != nil || !strings.Contains(string(b), `"additional_observations":[{"operation":"PUBLISH","resource":"subject:second"}]`) || strings.Contains(string(b), `"additional_results"`) {
		t.Fatal("observation wire fields", err)
	}
}

func TestCheckOriginAllowsSameHost(t *testing.T) {
	h := &Hub{origins: map[string]struct{}{}}
	r := httptest.NewRequest("GET", "http://nefi.example/ws", nil)
	r.Header.Set("Origin", "http://nefi.example")

	if !h.checkOrigin(r) {
		t.Fatal("same-host origin was rejected")
	}
}

func TestCheckOriginRejectsUnknownCrossOrigin(t *testing.T) {
	h := &Hub{origins: map[string]struct{}{}}
	r := httptest.NewRequest("GET", "http://nefi.example/ws", nil)
	r.Header.Set("Origin", "http://evil.example")

	if h.checkOrigin(r) {
		t.Fatal("unknown cross-origin request was allowed")
	}
}

func TestCheckOriginAllowsConfiguredOrigin(t *testing.T) {
	h := &Hub{origins: map[string]struct{}{"http://ui.example": {}}}
	r := httptest.NewRequest("GET", "http://nefi.example/ws", nil)
	r.Header.Set("Origin", "http://ui.example")

	if !h.checkOrigin(r) {
		t.Fatal("configured cross-origin request was rejected")
	}
}

func TestServeHTTPRejectsWhenClientLimitReached(t *testing.T) {
	h := &Hub{
		clients:    map[*client]struct{}{&client{}: {}},
		origins:    map[string]struct{}{},
		maxClients: 1,
	}
	req := httptest.NewRequest("GET", "http://nefi.example/ws", nil)
	w := httptest.NewRecorder()

	h.ServeHTTP(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusServiceUnavailable)
	}
	if !strings.Contains(w.Body.String(), "websocket client limit reached") {
		t.Fatalf("body = %q, want client limit message", w.Body.String())
	}
}

func TestBroadcastCountsClientDrops(t *testing.T) {
	metrics := servermetrics.New()
	c := &client{send: make(chan []byte, 1)}
	c.send <- []byte("already full")
	h := &Hub{
		clients: map[*client]struct{}{c: {}},
		metrics: metrics,
	}

	h.broadcast([]byte("drop me"))

	if got := metrics.Snapshot().HubClientDrops; got != 1 {
		t.Fatalf("hub client drops = %d, want 1", got)
	}
}

func TestBroadcastDropWithoutMetricsDoesNotPanic(t *testing.T) {
	c := &client{send: make(chan []byte, 1)}
	c.send <- []byte("already full")
	h := &Hub{
		clients: map[*client]struct{}{c: {}},
	}

	h.broadcast([]byte("drop me"))
}

func TestMarshalStatsIncludesEndpointProtocol(t *testing.T) {
	data, err := marshalStats([]aggregator.EndpointStat{
		{
			Namespace:    "ns",
			WorkloadName: "client",
			PodName:      "client-abcdef123-abcde",
			Protocol:     model.SemanticProtocolRedis,
			Method:       "GET",
			Path:         "/shared",
			Total:        1,
			Success:      1,
			SuccessRate:  100,
			AvgLatencyMs: 20,
		},
	})
	if err != nil {
		t.Fatalf("marshal stats: %v", err)
	}

	var stats WsStats
	if err := json.Unmarshal(data, &stats); err != nil {
		t.Fatalf("unmarshal stats: %v", err)
	}
	if stats.Type != "stats" || stats.WindowSec != aggregator.DefaultWindowSec {
		t.Fatalf("stats envelope = %+v", stats)
	}
	if len(stats.Endpoints) != 1 {
		t.Fatalf("endpoints = %+v, want 1", stats.Endpoints)
	}
	endpoint := stats.Endpoints[0]
	if endpoint.Protocol != model.SemanticProtocolRedis ||
		endpoint.Method != "GET" ||
		endpoint.Path != "/shared" ||
		endpoint.AvgLatencyMs != 20 {
		t.Fatalf("endpoint stats = %+v", endpoint)
	}
	if !strings.Contains(string(data), `"protocol":"redis"`) {
		t.Fatalf("stats JSON did not include endpoint protocol: %s", string(data))
	}
}

func TestMarshalStatsPreservesProtocolSeparatedEndpointStats(t *testing.T) {
	data, err := marshalStats([]aggregator.EndpointStat{
		{
			Namespace:    "ns",
			WorkloadName: "client",
			PodName:      "client-abcdef123-abcde",
			Protocol:     model.SemanticProtocolHTTP,
			Method:       "GET",
			Path:         "/shared",
			Total:        1,
			Success:      1,
			SuccessRate:  100,
			AvgLatencyMs: 10,
		},
		{
			Namespace:    "ns",
			WorkloadName: "client",
			PodName:      "client-abcdef123-abcde",
			Protocol:     model.SemanticProtocolRedis,
			Method:       "GET",
			Path:         "/shared",
			Total:        1,
			Success:      1,
			SuccessRate:  100,
			AvgLatencyMs: 20,
		},
	})
	if err != nil {
		t.Fatalf("marshal stats: %v", err)
	}

	var stats WsStats
	if err := json.Unmarshal(data, &stats); err != nil {
		t.Fatalf("unmarshal stats: %v", err)
	}
	if len(stats.Endpoints) != 2 {
		t.Fatalf("endpoints = %+v, want separate HTTP and Redis endpoint stats", stats.Endpoints)
	}

	byProtocol := map[string]aggregator.EndpointStat{}
	for _, endpoint := range stats.Endpoints {
		byProtocol[endpoint.Protocol] = endpoint
	}
	httpStat, ok := byProtocol[model.SemanticProtocolHTTP]
	if !ok {
		t.Fatalf("missing HTTP stat in %+v", stats.Endpoints)
	}
	redisStat, ok := byProtocol[model.SemanticProtocolRedis]
	if !ok {
		t.Fatalf("missing Redis stat in %+v", stats.Endpoints)
	}
	if httpStat.Method != "GET" || httpStat.Path != "/shared" || httpStat.AvgLatencyMs != 10 {
		t.Fatalf("HTTP stat = %+v, want GET /shared avg 10ms", httpStat)
	}
	if redisStat.Method != "GET" || redisStat.Path != "/shared" || redisStat.AvgLatencyMs != 20 {
		t.Fatalf("Redis stat = %+v, want GET /shared avg 20ms", redisStat)
	}
}

func TestMarshalEventDoesNotExposePayload(t *testing.T) {
	data, err := marshalEvent(&nefiv1.TraceEvent{
		Protocol:   1,
		Namespace:  "default",
		PodName:    "client-abc12-def34",
		HttpMethod: "GET",
		HttpPath:   "/api?token=secret",
		HttpStatus: 200,
		GrpcPath:   "/pkg.Service/Call?token=secret",
		GrpcStatus: 0,
		RemoteAddr: "2001:0db8::17",
		Payload:    []byte("GET /secret HTTP/1.1\r\nAuthorization: bearer-token\r\n\r\n"),
	})
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}

	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("unmarshal event: %v", err)
	}
	if _, ok := raw["payload"]; ok {
		t.Fatalf("payload field should not be exposed: %#v", raw)
	}
	if strings.Contains(string(data), "bearer-token") {
		t.Fatalf("payload bytes leaked in websocket event: %s", string(data))
	}
	var ev WsEvent
	if err := json.Unmarshal(data, &ev); err != nil {
		t.Fatalf("unmarshal event: %v", err)
	}
	if ev.HttpPath != "/api" || ev.GrpcPath != "/pkg.Service/Call" {
		t.Fatalf("path metadata was not filtered: %+v", ev)
	}
	if strings.Contains(string(data), "token=secret") {
		t.Fatalf("path query leaked in websocket event: %s", string(data))
	}
	if ev.RemoteAddr != "2001:db8::17" {
		t.Fatalf("remote_addr = %q, want canonical IPv6", ev.RemoteAddr)
	}
}

func TestMarshalEventOmitsInvalidGRPCStatus(t *testing.T) {
	data, err := marshalEvent(&nefiv1.TraceEvent{
		Protocol:   2,
		Namespace:  "default",
		PodName:    "client-abc12-def34",
		GrpcPath:   "/pkg.Service/Call",
		GrpcStatus: 17,
	})
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}

	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("unmarshal event: %v", err)
	}
	if _, ok := raw["grpc_status"]; ok {
		t.Fatalf("invalid grpc_status should be omitted: %s", string(data))
	}
}

func TestMarshalEventIncludesGenericSemanticMetadata(t *testing.T) {
	data, err := marshalEvent(&nefiv1.TraceEvent{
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
	})
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}

	var ev WsEvent
	if err := json.Unmarshal(data, &ev); err != nil {
		t.Fatalf("unmarshal event: %v", err)
	}
	if ev.SemanticProtocol != model.SemanticProtocolDNS ||
		ev.SemanticOperation != "A" ||
		ev.SemanticStatusCode != 3 ||
		ev.SemanticStatus != "NXDOMAIN" ||
		ev.SemanticResult != uint32(model.SemanticResultError) ||
		!ev.SemanticTruncated {
		t.Fatalf("semantic websocket event = %+v", ev)
	}
	if len(ev.SemanticResource) <= model.SemanticFieldValueLimit || !strings.HasSuffix(ev.SemanticResource, "...") {
		t.Fatalf("semantic resource was not capped in websocket event: len=%d value=%q", len(ev.SemanticResource), ev.SemanticResource)
	}
	if ev.SemanticAttributes["qtype"] != "A" || ev.SemanticAttributes["rcode"] != "NXDOMAIN" {
		t.Fatalf("semantic attributes = %+v", ev.SemanticAttributes)
	}
	if ev.SemanticAttributes["payload"] != "" {
		t.Fatalf("unsafe semantic attribute should be filtered: %+v", ev.SemanticAttributes)
	}
}

func TestMarshalEventFiltersExpandedSemanticAttributes(t *testing.T) {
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
			data, err := marshalEvent(&nefiv1.TraceEvent{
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
			})
			if err != nil {
				t.Fatalf("marshal event: %v", err)
			}

			var ev WsEvent
			if err := json.Unmarshal(data, &ev); err != nil {
				t.Fatalf("unmarshal event: %v", err)
			}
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
			if strings.Contains(string(data), "secret") || strings.Contains(string(data), "raw-key") || strings.Contains(string(data), "token") {
				t.Fatalf("unsafe semantic content leaked in websocket event: %s", string(data))
			}
		})
	}
}
