package grpc

import (
	"net/netip"
	"strings"
	"testing"

	nefiv1 "github.com/gihongjo/nefi/gen/go/nefi/v1"
	agentmetrics "github.com/gihongjo/nefi/internal/agent/metrics"
	"github.com/gihongjo/nefi/internal/model"
)

func BenchmarkSendHTTP(b *testing.B) {
	for _, address := range []string{"10.20.30.40", "2001:db8::17"} {
		b.Run(address, func(b *testing.B) {
			s := &Sender{ch: make(chan *nefiv1.TraceEvent, 1), metrics: &agentmetrics.Counters{}}
			ev := &model.DataEvent{Protocol: model.ProtoHTTP, MsgSize: 4096, PID: 41, FD: 7, RemotePort: 80}
			ev.SetRemoteAddress(address)
			copy(ev.Comm[:], "fixture")
			md := EventMetadata{HTTPMethod: "GET", HTTPPath: "/api/users?q=private"}
			b.ReportAllocs()
			for b.Loop() {
				s.SendWithMetadata(ev, "app", "client", "app", "server", model.EndpointKindWorkload, md)
				if got := <-s.ch; got.RemoteAddr != address || got.HttpPath != "/api/users" {
					b.Fatal("wrong endpoint or path")
				}
			}
		})
	}
}

func TestSenderCountsQueueDropsByMessageType(t *testing.T) {
	counters := &agentmetrics.Counters{}
	s := &Sender{
		nodeName: "node-a",
		ch:       make(chan *nefiv1.TraceEvent, 1),
		metrics:  counters,
	}

	s.Send(&model.DataEvent{}, "default", "client", "", "", "")
	s.Send(&model.DataEvent{}, "default", "client", "", "", "")

	snapshot := counters.Snapshot()
	if snapshot.EventsEnqueued != 1 || snapshot.EventsDropped != 1 {
		t.Fatalf("event counters = enqueued=%d dropped=%d, want 1/1",
			snapshot.EventsEnqueued, snapshot.EventsDropped)
	}
}

func TestQueueSizeUsesConfiguredBound(t *testing.T) {
	if got := queueSize(Options{QueueSize: 3}); got != 3 {
		t.Fatalf("queueSize() = %d, want 3", got)
	}
	if got := queueSize(Options{}); got != DefaultQueueSize {
		t.Fatalf("queueSize() default = %d, want %d", got, DefaultQueueSize)
	}
	if got := queueSize(Options{QueueSize: -1}); got != DefaultQueueSize {
		t.Fatalf("queueSize() negative = %d, want %d", got, DefaultQueueSize)
	}
}

func TestSenderSendsMetadataWithoutPayloadByDefault(t *testing.T) {
	counters := &agentmetrics.Counters{}
	ev := &model.DataEvent{
		TimestampNs: 123,
		PID:         42,
		FD:          7,
		MsgSize:     4,
		Protocol:    model.ProtoHTTP,
		RemoteIP:    0x0a64c111,
	}
	copy(ev.Msg[:], []byte("body"))
	s := &Sender{
		nodeName: "node-a",
		ch:       make(chan *nefiv1.TraceEvent, 1),
		metrics:  counters,
	}

	s.SendWithMetadata(ev, "default", "client", "default", "server", model.EndpointKindWorkload, EventMetadata{
		HTTPMethod:      "GET",
		HTTPPath:        "/api?token=secret",
		HTTPStatus:      200,
		HTTPContentType: "application/json",
		GRPCPath:        "/pkg.Service/Call?token=secret",
		GRPCStatus:      0,
		GRPCStreamID:    9,
		LatencyNs:       10_000,
	})

	got := <-s.ch
	if len(got.Payload) != 0 {
		t.Fatalf("Payload length = %d, want 0", len(got.Payload))
	}
	if got.HttpMethod != "GET" || got.HttpPath != "/api" || got.HttpStatus != 200 ||
		got.HttpContentType != "application/json" || got.GrpcPath != "/pkg.Service/Call" ||
		got.GrpcStatus != 0 || got.GrpcStreamId != 9 || got.LatencyNs != 10_000 {
		t.Fatalf("metadata not propagated: %+v", got)
	}
	if strings.Contains(got.HttpPath, "secret") || strings.Contains(got.GrpcPath, "secret") {
		t.Fatalf("metadata leaked query string: %+v", got)
	}
	if got.RemoteIp != 0x0a64c111 || got.RemoteAddr != "10.100.193.17" {
		t.Fatalf("remote address compatibility fields = %#x/%q", got.RemoteIp, got.RemoteAddr)
	}
}

func TestSenderCarriesIPv6WithoutLegacyIPv4(t *testing.T) {
	ev := &model.DataEvent{Protocol: model.ProtoHTTP, RemotePort: 8443}
	if !ev.SetRemoteAddress("2001:0db8::17") {
		t.Fatalf("failed to set IPv6 address")
	}
	s := &Sender{ch: make(chan *nefiv1.TraceEvent, 1), metrics: &agentmetrics.Counters{}}
	s.Send(ev, "default", "client", "", "", model.EndpointKindExternalIP)
	got := <-s.ch
	if got.RemoteIp != 0 || got.RemoteAddr != "2001:db8::17" || got.RemotePort != 8443 {
		t.Fatalf("IPv6 proto endpoint = ip:%#x addr:%q port:%d", got.RemoteIp, got.RemoteAddr, got.RemotePort)
	}
}

func TestSenderNormalizesBPFRemoteAddressCompatibility(t *testing.T) {
	for _, tc := range []struct {
		name     string
		address  string
		legacy   uint32
		wantIP   uint32
		wantAddr string
	}{
		{name: "mapped IPv4", address: "::ffff:10.100.193.121", wantIP: 0x0a64c179, wantAddr: "10.100.193.121"},
		{name: "IPv4", address: "10.100.193.121", wantIP: 0x0a64c179, wantAddr: "10.100.193.121"},
		{name: "native IPv6 clears stale legacy", address: "2001:db8::17", legacy: 0x0a000001, wantAddr: "2001:db8::17"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := netip.MustParseAddr(tc.address)
			ev := &model.DataEvent{Protocol: model.ProtoTLS, RemoteIP: tc.legacy, RemotePort: 3306}
			if addr.Is4() {
				ev.RemoteFamily = model.AddressFamilyIPv4
				v4 := addr.As4()
				copy(ev.RemoteAddr[:], v4[:])
			} else {
				ev.RemoteFamily = model.AddressFamilyIPv6
				ev.RemoteAddr = addr.As16()
			}
			original := *ev
			s := &Sender{ch: make(chan *nefiv1.TraceEvent, 1), metrics: &agentmetrics.Counters{}}
			s.Send(ev, "default", "database", "default", "client", model.EndpointKindWorkload)
			got := <-s.ch
			if got.RemoteIp != tc.wantIP || got.RemoteAddr != tc.wantAddr || got.RemotePort != 3306 {
				t.Fatalf("endpoint = ip:%#x addr:%q port:%d, want %#x/%q/3306", got.RemoteIp, got.RemoteAddr, got.RemotePort, tc.wantIP, tc.wantAddr)
			}
			if *ev != original {
				t.Fatal("sender mutated the source BPF event")
			}
		})
	}
}

func TestSenderNeverForwardsCapturedPayload(t *testing.T) {
	protocols := []model.Protocol{model.ProtoHTTP, model.ProtoHTTP2, model.ProtoGRPCHeader, model.ProtoTLS, model.ProtoDNS, model.ProtoRedis}
	for _, protocol := range protocols {
		t.Run(protocol.String(), func(t *testing.T) {
			rawPayload := []byte("secret captured payload")
			ev := &model.DataEvent{MsgSize: uint32(len(rawPayload)), Protocol: protocol}
			copy(ev.Msg[:], rawPayload)
			s := &Sender{ch: make(chan *nefiv1.TraceEvent, 1), metrics: &agentmetrics.Counters{}}

			s.Send(ev, "default", "client", "default", "server", model.EndpointKindWorkload)
			if got := <-s.ch; len(got.Payload) != 0 {
				t.Fatalf("protocol %s payload length = %d, want 0", protocol, len(got.Payload))
			}
		})
	}
}

func TestSenderSendsGenericSemanticMetadata(t *testing.T) {
	counters := &agentmetrics.Counters{}
	ev := &model.DataEvent{
		TimestampNs: 123,
		PID:         42,
		FD:          7,
		MsgSize:     4,
		Protocol:    model.ProtoDNS,
	}
	copy(ev.Msg[:], []byte("body"))
	s := &Sender{
		nodeName: "node-a",
		ch:       make(chan *nefiv1.TraceEvent, 1),
		metrics:  counters,
	}

	s.SendWithMetadata(ev, "default", "client", "kube-system", "coredns", model.EndpointKindWorkload, EventMetadata{
		SemanticProtocol:   model.SemanticProtocolDNS,
		SemanticOperation:  "A",
		SemanticResource:   "api.default.svc.cluster.local",
		SemanticStatusCode: 0,
		SemanticStatus:     "NOERROR",
		SemanticResult:     model.SemanticResultSuccess,
		SemanticAttributes: map[string]string{"qtype": "A", "rcode": "NOERROR", "payload": "secret-payload"},
		SemanticTruncated:  true,
		LatencyNs:          1_000,
	})

	got := <-s.ch
	if len(got.Payload) != 0 {
		t.Fatalf("Payload length = %d, want 0", len(got.Payload))
	}
	if got.SemanticProtocol != model.SemanticProtocolDNS ||
		got.SemanticOperation != "A" ||
		got.SemanticResource != "api.default.svc.cluster.local" ||
		got.SemanticStatus != "NOERROR" ||
		got.SemanticResult != uint32(model.SemanticResultSuccess) ||
		!got.SemanticTruncated ||
		got.LatencyNs != 1_000 {
		t.Fatalf("generic semantic metadata not propagated: %+v", got)
	}
	if got.SemanticAttributes["qtype"] != "A" || got.SemanticAttributes["rcode"] != "NOERROR" {
		t.Fatalf("semantic attributes = %+v", got.SemanticAttributes)
	}
	if got.SemanticAttributes["payload"] != "" {
		t.Fatalf("unsafe semantic attribute should be filtered: %+v", got.SemanticAttributes)
	}
}

func TestSenderSendsExpandedSemanticMetadataWithoutPayload(t *testing.T) {
	cases := []struct {
		name       string
		protocol   model.Protocol
		semantic   EventMetadata
		wantAttrs  map[string]string
		wantResult model.SemanticResult
	}{
		{
			name:     "redis",
			protocol: model.ProtoRedis,
			semantic: EventMetadata{
				SemanticProtocol:  model.SemanticProtocolRedis,
				SemanticOperation: "GET",
				SemanticResource:  "key:len<=16",
				SemanticStatus:    "OK",
				SemanticResult:    model.SemanticResultSuccess,
				SemanticAttributes: map[string]string{
					"command":   "GET",
					"key_shape": "key:len<=16",
					"key_count": "1",
					"status":    "OK",
					"key":       "raw-key",
					"value":     "secret",
				},
			},
			wantAttrs:  map[string]string{"command": "GET", "key_shape": "key:len<=16", "key_count": "1", "status": "OK"},
			wantResult: model.SemanticResultSuccess,
		},
		{
			name:     "postgresql",
			protocol: model.ProtoPgSQL,
			semantic: EventMetadata{
				SemanticProtocol:   model.SemanticProtocolPostgreSQL,
				SemanticOperation:  "SELECT",
				SemanticResource:   "query:pg-fingerprint",
				SemanticStatus:     "OK",
				SemanticResult:     model.SemanticResultSuccess,
				SemanticAttributes: map[string]string{"operation": "SELECT", "table": "orders", "status": "OK"},
			},
			wantAttrs:  map[string]string{"operation": "SELECT", "table": "orders", "status": "OK"},
			wantResult: model.SemanticResultSuccess,
		},
		{
			name:     "mysql",
			protocol: model.ProtoMySQL,
			semantic: EventMetadata{
				SemanticProtocol:   model.SemanticProtocolMySQL,
				SemanticOperation:  "SELECT",
				SemanticResource:   "query:mysql-fingerprint",
				SemanticStatusCode: 1,
				SemanticStatus:     "ERROR",
				SemanticResult:     model.SemanticResultError,
				SemanticAttributes: map[string]string{"command": "COM_QUERY", "table": "orders", "status": "ERROR"},
			},
			wantAttrs:  map[string]string{"command": "COM_QUERY", "table": "orders", "status": "ERROR"},
			wantResult: model.SemanticResultError,
		},
		{
			name:     "kafka",
			protocol: model.ProtoKafka,
			semantic: EventMetadata{
				SemanticProtocol:   model.SemanticProtocolKafka,
				SemanticOperation:  "PRODUCE",
				SemanticResource:   "topic:orders",
				SemanticStatus:     "OK",
				SemanticResult:     model.SemanticResultSuccess,
				SemanticAttributes: map[string]string{"api": "PRODUCE", "direction": "producer", "topic": "orders", "status": "OK", "payload": "secret", "key": "raw-key"},
			},
			wantAttrs:  map[string]string{"api": "PRODUCE", "direction": "producer", "topic": "orders", "status": "OK"},
			wantResult: model.SemanticResultSuccess,
		},
		{
			name:     "amqp",
			protocol: model.ProtoAMQP,
			semantic: EventMetadata{
				SemanticProtocol:   model.SemanticProtocolAMQP,
				SemanticOperation:  "PUBLISH",
				SemanticResource:   "routing:orders.created",
				SemanticStatus:     "ACK",
				SemanticResult:     model.SemanticResultSuccess,
				SemanticAttributes: map[string]string{"method": "PUBLISH", "direction": "producer", "exchange": "events", "routing_key": "orders.created", "status": "ACK", "status_code": "0", "body": "secret", "headers": "token", "channel": "1"},
			},
			wantAttrs:  map[string]string{"method": "PUBLISH", "direction": "producer", "exchange": "events", "routing_key": "orders.created", "status": "ACK", "status_code": "0"},
			wantResult: model.SemanticResultSuccess,
		},
		{
			name:     "nats",
			protocol: model.ProtoNATS,
			semantic: EventMetadata{
				SemanticProtocol:   model.SemanticProtocolNATS,
				SemanticOperation:  "REQUEST",
				SemanticResource:   "subject:svc.lookup",
				SemanticStatus:     "OK",
				SemanticResult:     model.SemanticResultSuccess,
				SemanticAttributes: map[string]string{"command": "REQUEST", "direction": "producer", "subject": "svc.lookup", "reply_to": "_INBOX.reply.1", "status": "OK", "body": "secret"},
			},
			wantAttrs:  map[string]string{"command": "REQUEST", "direction": "producer", "subject": "svc.lookup", "reply_to": "_INBOX.reply.1", "status": "OK"},
			wantResult: model.SemanticResultSuccess,
		},
		{
			name:     "mongodb",
			protocol: model.ProtoMongo,
			semantic: EventMetadata{
				SemanticProtocol:   model.SemanticProtocolMongoDB,
				SemanticOperation:  "FIND",
				SemanticResource:   "collection:orders",
				SemanticStatus:     "OK",
				SemanticResult:     model.SemanticResultSuccess,
				SemanticAttributes: map[string]string{"command": "FIND", "database": "shop", "collection": "orders", "status": "OK", "document": "secret", "filter": "token"},
			},
			wantAttrs:  map[string]string{"command": "FIND", "database": "shop", "collection": "orders", "status": "OK"},
			wantResult: model.SemanticResultSuccess,
		},
		{
			name:     "cassandra",
			protocol: model.ProtoCQL,
			semantic: EventMetadata{
				SemanticProtocol:   model.SemanticProtocolCassandra,
				SemanticOperation:  "SELECT",
				SemanticResource:   "query:cql-fingerprint",
				SemanticStatus:     "OK",
				SemanticResult:     model.SemanticResultSuccess,
				SemanticAttributes: map[string]string{"operation": "SELECT", "keyspace": "shop", "table": "orders", "status": "OK", "query": "SELECT secret"},
			},
			wantAttrs:  map[string]string{"operation": "SELECT", "keyspace": "shop", "table": "orders", "status": "OK"},
			wantResult: model.SemanticResultSuccess,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			counters := &agentmetrics.Counters{}
			rawPayload := []byte("secret raw payload")
			ev := &model.DataEvent{
				TimestampNs: 123,
				PID:         42,
				FD:          7,
				MsgSize:     uint32(len(rawPayload)),
				Protocol:    tc.protocol,
			}
			copy(ev.Msg[:], rawPayload)
			s := &Sender{
				nodeName: "node-a",
				ch:       make(chan *nefiv1.TraceEvent, 1),
				metrics:  counters,
			}

			tc.semantic.LatencyNs = 1_000
			s.SendWithMetadata(ev, "default", "client", "default", "server", model.EndpointKindWorkload, tc.semantic)

			got := <-s.ch
			if len(got.Payload) != 0 {
				t.Fatalf("Payload length = %d, want 0", len(got.Payload))
			}
			if got.SemanticProtocol != tc.semantic.SemanticProtocol ||
				got.SemanticOperation != tc.semantic.SemanticOperation ||
				got.SemanticResource != tc.semantic.SemanticResource ||
				got.SemanticStatus != tc.semantic.SemanticStatus ||
				got.SemanticResult != uint32(tc.wantResult) ||
				got.LatencyNs != 1_000 {
				t.Fatalf("semantic metadata = %+v, want %+v", got, tc.semantic)
			}
			if got.SemanticStatusCode != tc.semantic.SemanticStatusCode {
				t.Fatalf("SemanticStatusCode = %d, want %d", got.SemanticStatusCode, tc.semantic.SemanticStatusCode)
			}
			if len(got.SemanticAttributes) != len(tc.wantAttrs) {
				t.Fatalf("SemanticAttributes = %+v, want %+v", got.SemanticAttributes, tc.wantAttrs)
			}
			for key, want := range tc.wantAttrs {
				if got.SemanticAttributes[key] != want {
					t.Fatalf("SemanticAttributes[%s] = %q, want %q in %+v", key, got.SemanticAttributes[key], want, got.SemanticAttributes)
				}
			}
		})
	}
}

func TestSenderCopiesSemanticAttributesBeforeQueue(t *testing.T) {
	counters := &agentmetrics.Counters{}
	ev := &model.DataEvent{
		TimestampNs: 123,
		PID:         42,
		FD:          7,
		MsgSize:     4,
		Protocol:    model.ProtoKafka,
	}
	copy(ev.Msg[:], []byte("body"))
	s := &Sender{
		nodeName: "node-a",
		ch:       make(chan *nefiv1.TraceEvent, 1),
		metrics:  counters,
	}
	attrs := map[string]string{
		"api":       "PRODUCE",
		"direction": "producer",
		"topic":     "orders",
		"payload":   "secret",
	}

	s.SendWithMetadata(ev, "default", "client", "default", "kafka", model.EndpointKindWorkload, EventMetadata{
		SemanticProtocol:   model.SemanticProtocolKafka,
		SemanticOperation:  "PRODUCE",
		SemanticResource:   "topic:orders",
		SemanticResult:     model.SemanticResultSuccess,
		SemanticAttributes: attrs,
	})
	attrs["topic"] = "mutated"
	attrs["payload"] = "secret"

	got := <-s.ch
	if got.SemanticAttributes["topic"] != "orders" {
		t.Fatalf("queued topic attribute = %q, want original value", got.SemanticAttributes["topic"])
	}
	if got.SemanticAttributes["payload"] != "" {
		t.Fatalf("queued attributes leaked unsafe payload key: %+v", got.SemanticAttributes)
	}
}

func TestSenderCapsSemanticFieldsBeforeQueue(t *testing.T) {
	counters := &agentmetrics.Counters{}
	ev := &model.DataEvent{
		TimestampNs: 123,
		PID:         42,
		FD:          7,
		Protocol:    model.ProtoKafka,
	}
	s := &Sender{
		nodeName: "node-a",
		ch:       make(chan *nefiv1.TraceEvent, 1),
		metrics:  counters,
	}

	longResource := strings.Repeat("topic-", 80)
	s.SendWithMetadata(ev, "default", "client", "default", "kafka", model.EndpointKindWorkload, EventMetadata{
		SemanticProtocol:  model.SemanticProtocolKafka,
		SemanticOperation: " PRODUCE ",
		SemanticResource:  longResource,
		SemanticStatus:    " OK ",
		SemanticResult:    model.SemanticResultSuccess,
	})

	got := <-s.ch
	if got.SemanticOperation != "PRODUCE" || got.SemanticStatus != "OK" {
		t.Fatalf("semantic fields were not trimmed: operation=%q status=%q", got.SemanticOperation, got.SemanticStatus)
	}
	if len(got.SemanticResource) <= model.SemanticFieldValueLimit || !strings.HasSuffix(got.SemanticResource, "...") {
		t.Fatalf("SemanticResource was not capped: len=%d value=%q", len(got.SemanticResource), got.SemanticResource)
	}
}

func TestSenderRejectsInvalidSemanticResultBeforeQueue(t *testing.T) {
	counters := &agentmetrics.Counters{}
	ev := &model.DataEvent{
		TimestampNs: 123,
		PID:         42,
		FD:          7,
		Protocol:    model.ProtoKafka,
	}
	s := &Sender{
		nodeName: "node-a",
		ch:       make(chan *nefiv1.TraceEvent, 1),
		metrics:  counters,
	}

	s.SendWithMetadata(ev, "default", "client", "default", "kafka", model.EndpointKindWorkload, EventMetadata{
		SemanticProtocol:  model.SemanticProtocolKafka,
		SemanticOperation: "PRODUCE",
		SemanticResource:  "topic:orders",
		SemanticStatus:    "OK",
		SemanticResult:    model.SemanticResult(99),
	})

	got := <-s.ch
	if got.SemanticResult != uint32(model.SemanticResultUnknown) {
		t.Fatalf("SemanticResult = %d, want unknown", got.SemanticResult)
	}
}

func TestSenderCountsSentByMessageType(t *testing.T) {
	counters := &agentmetrics.Counters{}
	s := &Sender{metrics: counters}

	s.recordSent(&nefiv1.TraceEvent{})
	s.recordSent(&nefiv1.TraceEvent{IsConnHint: true})
	s.recordSent(&nefiv1.TraceEvent{AgentTelemetry: &nefiv1.AgentTelemetry{EventsRead: 1}})

	snapshot := counters.Snapshot()
	if snapshot.EventsSent != 1 || snapshot.ConnHintsSent != 1 || snapshot.TelemetrySent != 1 {
		t.Fatalf("sent counters = events=%d hints=%d telemetry=%d, want 1/1/1",
			snapshot.EventsSent, snapshot.ConnHintsSent, snapshot.TelemetrySent)
	}
}

func TestSenderCountsStreamSendFailureAsDrop(t *testing.T) {
	counters := &agentmetrics.Counters{}
	s := &Sender{metrics: counters}

	s.recordDropped(&nefiv1.TraceEvent{})
	s.recordDropped(&nefiv1.TraceEvent{IsConnHint: true})
	s.recordDropped(&nefiv1.TraceEvent{AgentTelemetry: &nefiv1.AgentTelemetry{EventsRead: 1}})

	snapshot := counters.Snapshot()
	if snapshot.EventsDropped != 1 || snapshot.ConnHintsDropped != 1 || snapshot.TelemetryDropped != 1 {
		t.Fatalf("drop counters = events=%d hints=%d telemetry=%d, want 1/1/1",
			snapshot.EventsDropped, snapshot.ConnHintsDropped, snapshot.TelemetryDropped)
	}
}
