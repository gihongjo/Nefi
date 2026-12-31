package main

import (
	"testing"

	"github.com/gihongjo/nefi/internal/model"
	"golang.org/x/net/http2/hpack"
)

// Fixed metadata-only workload. All frames and expected order are constructed
// before timing. Kernel and sender costs are measured by diagnose-capture.
func BenchmarkStreamMix(b *testing.B) { benchmarkStreamMix(b, false) }

func BenchmarkStreamAll(b *testing.B) { benchmarkStreamMix(b, true) }

func benchmarkStreamMix(b *testing.B, all bool) {
	type pair struct {
		p         model.Protocol
		req, resp []byte
	}
	frames := []pair{
		{model.ProtoHTTP, []byte("GET /one HTTP/1.1\r\nHost: example.test\r\n\r\n"), []byte("HTTP/1.1 204 No Content\r\n\r\n")},
		{model.ProtoRedis, []byte("*1\r\n$4\r\nPING\r\n"), []byte("+PONG\r\n")},
		{model.ProtoPgSQL, pgSemanticMessage('Q', []byte("SELECT id FROM accounts\x00")), pgSemanticMessage('C', []byte("SELECT 1\x00"))},
		{model.ProtoMySQL, mysqlSemanticPacket([]byte("\x03UPDATE accounts SET id=1")), mysqlSemanticPacketWithSeq(1, []byte{0, 0, 0, 2, 0, 0, 0})},
		{model.ProtoKafka, kafkaSemanticProduceRequest(1, "orders"), kafkaSemanticProduceResponse(1, "orders", 0)},
		{model.ProtoAMQP, amqpSemanticPublishFrame("x", "a"), amqpSemanticAckFrame(1, 0, true)},
		{model.ProtoHTTP2, buildSemanticHeadersFrame(1, 5, []hpack.HeaderField{{Name: ":path", Value: "/svc/Call"}}), buildSemanticHeadersFrame(1, 5, []hpack.HeaderField{{Name: "grpc-status", Value: "0"}})},
		{model.ProtoDNS, dnsSemanticPayload(7, 0x0100, "example.test", 1), dnsSemanticPayload(7, 0x8180, "example.test", 1)},
	}
	if all {
		frames = append(frames,
			pair{model.ProtoNATS, []byte("PUB lookup inbox 0\r\n\r\n"), []byte("MSG inbox 1 0\r\n\r\n")},
			pair{model.ProtoMongo, mongoSemanticOPMsg("find", "items", ""), mongoSemanticOPMsgResponse(2, 1, 1, 0, "")},
			pair{model.ProtoCQL, cqlSemanticFrame(false, 1, 7, append(cqlSemanticLongString("UPDATE demo.items SET n=2 WHERE id=1"), 0, 1, 0)), cqlSemanticFrame(true, 1, 8, []byte{0, 0, 0, 1})},
		)
	}
	e := newSemanticEnricher()
	events := make([][2]*model.DataEvent, len(frames))
	proofs := make([]model.TCPProof, len(frames))
	for i, f := range frames {
		p := &proofs[i]
		p.Present, p.Cookie = true, uint64(i+1)
		var setup []byte
		switch f.p {
		case model.ProtoHTTP2:
			setup = http2Preface
		case model.ProtoAMQP:
			setup = amqpSemanticConfirmSelectFrame(1)
		}
		if setup != nil {
			p.Bytes = uint32(len(setup))
			e.enrichCapture(dataEventWithPayload(f.p, 1, uint32(i+10), 1, setup), "fixture", *p)
			p.Position[0] += uint64(len(setup))
		}
		for d, wire := range [][]byte{f.req, f.resp} {
			ev := dataEventWithPayload(f.p, 1, uint32(i+10), 2, wire)
			ev.Direction, ev.RemoteIP, ev.RemotePort = uint8(d), 0x7f000001, 53
			events[i][d] = ev
		}
	}
	var calls uint64
	b.ReportAllocs()
	for b.Loop() {
		i := int(calls % uint64(len(frames)))
		p := &proofs[i]
		for d, ev := range events[i] {
			if ev.Protocol == model.ProtoHTTP2 {
				id := uint32(1 + 2*(calls/uint64(len(frames))))
				ev.Msg[5], ev.Msg[6], ev.Msg[7], ev.Msg[8] = byte(id>>24), byte(id>>16), byte(id>>8), byte(id)
			}
			ev.TimestampNs = 2 + calls*2 + uint64(d)
			p.Bytes = ev.MsgSize
			md := e.enrichCapture(ev, "fixture", *p)
			p.Position[d] += uint64(p.Bytes)
			if d == 1 && md.LatencyNs != 1 {
				b.Fatalf("missing result for %v", ev.Protocol)
			}
		}
		calls++
	}
}
