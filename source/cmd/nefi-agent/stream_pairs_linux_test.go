package main

import (
	"github.com/gihongjo/nefi/internal/model"
	"golang.org/x/net/http2/hpack"
)

type streamPair struct {
	p         model.Protocol
	req, resp []byte
}

func streamPairs(all bool) []streamPair {
	frames := []streamPair{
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
			streamPair{model.ProtoNATS, []byte("PUB lookup inbox 0\r\n\r\n"), []byte("MSG inbox 1 0\r\n\r\n")},
			streamPair{model.ProtoMongo, mongoSemanticOPMsg("find", "items", ""), mongoSemanticOPMsgResponse(2, 1, 1, 0, "")},
			streamPair{model.ProtoCQL, cqlSemanticFrame(false, 1, 7, append(cqlSemanticLongString("UPDATE demo.items SET n=2 WHERE id=1"), 0, 1, 0)), cqlSemanticFrame(true, 1, 8, []byte{0, 0, 0, 1})},
		)
	}
	return frames
}
