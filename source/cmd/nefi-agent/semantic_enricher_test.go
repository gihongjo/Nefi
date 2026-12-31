//go:build linux

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	agentgrpc "github.com/gihongjo/nefi/internal/agent/grpc"
	"github.com/gihongjo/nefi/internal/model"
	"github.com/gihongjo/nefi/internal/semantic/kafkaparse"
	"github.com/gihongjo/nefi/internal/semantic/pgsqlparse"
	"golang.org/x/net/http2/hpack"
)

func dataEventWithPayload(protocol model.Protocol, pid, fd uint32, ts uint64, payload []byte) *model.DataEvent {
	ev := &model.DataEvent{
		TimestampNs: ts,
		PID:         pid,
		FD:          fd,
		Protocol:    protocol,
		MsgSize:     uint32(len(payload)),
	}
	copy(ev.Msg[:], payload)
	return ev
}

func buildSemanticHeadersFrame(streamID uint32, flags uint8, headers []hpack.HeaderField) []byte {
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	for _, hf := range headers {
		_ = enc.WriteField(hf)
	}
	return buildSemanticHeadersFrameFromBlock(streamID, flags, buf.Bytes())
}

func buildSemanticHeadersFrameFromBlock(streamID uint32, flags uint8, block []byte) []byte {
	const frameHeaderLen = 9
	frame := make([]byte, frameHeaderLen+len(block))
	frame[0] = byte(len(block) >> 16)
	frame[1] = byte(len(block) >> 8)
	frame[2] = byte(len(block))
	frame[3] = 0x01
	frame[4] = flags
	frame[5] = byte(streamID >> 24)
	frame[6] = byte(streamID >> 16)
	frame[7] = byte(streamID >> 8)
	frame[8] = byte(streamID)
	copy(frame[frameHeaderLen:], block)
	return frame
}

func dnsSemanticPayload(id uint16, flags uint16, name string, qtype uint16) []byte {
	payload := make([]byte, 12, 64)
	payload[0] = byte(id >> 8)
	payload[1] = byte(id)
	payload[2] = byte(flags >> 8)
	payload[3] = byte(flags)
	payload[5] = 1
	start := 0
	for i := 0; i <= len(name); i++ {
		if i != len(name) && name[i] != '.' {
			continue
		}
		label := name[start:i]
		payload = append(payload, byte(len(label)))
		payload = append(payload, []byte(label)...)
		start = i + 1
	}
	payload = append(payload, 0, byte(qtype>>8), byte(qtype), 0, 1)
	return payload
}

func pgSemanticMessage(typ byte, body []byte) []byte {
	payload := make([]byte, 5+len(body))
	payload[0] = typ
	binary.BigEndian.PutUint32(payload[1:5], uint32(4+len(body)))
	copy(payload[5:], body)
	return payload
}

func pgSemanticParseBody(statementName string, query string) []byte {
	body := make([]byte, 0, len(statementName)+len(query)+4)
	body = append(body, []byte(statementName)...)
	body = append(body, 0)
	body = append(body, []byte(query)...)
	body = append(body, 0)
	body = binary.BigEndian.AppendUint16(body, 0)
	return body
}

func pgSemanticBindBody(portalName string, statementName string) []byte {
	body := make([]byte, 0, len(portalName)+len(statementName)+4)
	body = append(body, []byte(portalName)...)
	body = append(body, 0)
	body = append(body, []byte(statementName)...)
	body = append(body, 0)
	body = binary.BigEndian.AppendUint16(body, 0)
	return body
}

func pgSemanticExecuteBody(portalName string) []byte {
	body := make([]byte, 0, len(portalName)+5)
	body = append(body, []byte(portalName)...)
	body = append(body, 0)
	body = binary.BigEndian.AppendUint32(body, 0)
	return body
}

func mysqlSemanticPacket(body []byte) []byte {
	return mysqlSemanticPacketWithSeq(0, body)
}

func mysqlSemanticPacketWithSeq(sequenceID byte, body []byte) []byte {
	payload := make([]byte, 4+len(body))
	payload[0] = byte(len(body))
	payload[1] = byte(len(body) >> 8)
	payload[2] = byte(len(body) >> 16)
	payload[3] = sequenceID
	copy(payload[4:], body)
	return payload
}

func mysqlSemanticStmtPrepareOK(statementID uint32) []byte {
	body := make([]byte, 12)
	body[0] = 0x00
	binary.LittleEndian.PutUint32(body[1:5], statementID)
	return body
}

func mysqlSemanticStmtExecuteBody(statementID uint32, bindValue string) []byte {
	body := []byte{
		0x17,
		0, 0, 0, 0,
		0x00,
		0x01, 0x00, 0x00, 0x00,
		0x00,
		0x01,
	}
	binary.LittleEndian.PutUint32(body[1:5], statementID)
	return append(body, []byte(bindValue)...)
}

func mysqlSemanticStmtCloseBody(statementID uint32) []byte {
	body := []byte{0x19, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(body[1:5], statementID)
	return body
}

func kafkaSemanticFrame(body []byte) []byte {
	payload := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(payload[:4], uint32(len(body)))
	copy(payload[4:], body)
	return payload
}

func kafkaSemanticString(s string) []byte {
	out := make([]byte, 2+len(s))
	binary.BigEndian.PutUint16(out[:2], uint16(len(s)))
	copy(out[2:], s)
	return out
}

func kafkaSemanticUnsignedVarint(n uint64) []byte {
	out := make([]byte, 0, 5)
	for {
		b := byte(n & 0x7f)
		n >>= 7
		if n == 0 {
			out = append(out, b)
			return out
		}
		out = append(out, b|0x80)
	}
}

func kafkaSemanticCompactString(s string) []byte {
	out := kafkaSemanticUnsignedVarint(uint64(len(s) + 1))
	out = append(out, []byte(s)...)
	return out
}

func kafkaSemanticCompactNullableString(s string) []byte {
	if s == "" {
		return []byte{0}
	}
	return kafkaSemanticCompactString(s)
}

func kafkaSemanticCompactArrayLen(count int) []byte {
	return kafkaSemanticUnsignedVarint(uint64(count + 1))
}

func kafkaSemanticProduceRequest(correlationID int32, topic string) []byte {
	body := make([]byte, 0, 64)
	body = binary.BigEndian.AppendUint16(body, 0) // Produce
	body = binary.BigEndian.AppendUint16(body, 2)
	body = binary.BigEndian.AppendUint32(body, uint32(correlationID))
	body = append(body, kafkaSemanticString("client-a")...)
	body = binary.BigEndian.AppendUint16(body, 1)
	body = binary.BigEndian.AppendUint32(body, 1000)
	body = binary.BigEndian.AppendUint32(body, 1)
	body = append(body, kafkaSemanticString(topic)...)
	body = binary.BigEndian.AppendUint32(body, 0)
	body = append(body, []byte("record-payload")...)
	return kafkaSemanticFrame(body)
}

func kafkaSemanticFlexibleProduceRequest(correlationID int32, topic string) []byte {
	body := make([]byte, 0, 64)
	body = binary.BigEndian.AppendUint16(body, 0) // Produce
	body = binary.BigEndian.AppendUint16(body, 9)
	body = binary.BigEndian.AppendUint32(body, uint32(correlationID))
	body = append(body, kafkaSemanticCompactNullableString("client-a")...)
	body = append(body, 0) // request header tagged fields
	body = append(body, kafkaSemanticCompactNullableString("")...)
	body = binary.BigEndian.AppendUint16(body, 1)
	body = binary.BigEndian.AppendUint32(body, 1000)
	body = append(body, kafkaSemanticCompactArrayLen(1)...)
	body = append(body, kafkaSemanticCompactString(topic)...)
	body = append(body, []byte("record-payload")...)
	return kafkaSemanticFrame(body)
}

func kafkaSemanticProduceResponse(correlationID int32, topic string, errorCode int16) []byte {
	body := make([]byte, 0, 64)
	body = binary.BigEndian.AppendUint32(body, uint32(correlationID))
	body = binary.BigEndian.AppendUint32(body, 1)
	body = append(body, kafkaSemanticString(topic)...)
	body = binary.BigEndian.AppendUint32(body, 1)
	body = binary.BigEndian.AppendUint32(body, 0)
	body = binary.BigEndian.AppendUint16(body, uint16(errorCode))
	body = binary.BigEndian.AppendUint64(body, 123)
	return kafkaSemanticFrame(body)
}

func kafkaSemanticFlexibleProduceResponse(correlationID int32, topic string, errorCode int16) []byte {
	body := make([]byte, 0, 64)
	body = binary.BigEndian.AppendUint32(body, uint32(correlationID))
	body = append(body, 0)                        // response header tagged fields
	body = binary.BigEndian.AppendUint32(body, 0) // throttle_time_ms
	body = append(body, kafkaSemanticCompactArrayLen(1)...)
	body = append(body, kafkaSemanticCompactString(topic)...)
	body = append(body, kafkaSemanticCompactArrayLen(1)...)
	body = binary.BigEndian.AppendUint32(body, 0)
	body = binary.BigEndian.AppendUint16(body, uint16(errorCode))
	body = append(body, []byte("record-payload")...)
	return kafkaSemanticFrame(body)
}

func kafkaSemanticFetchRequest(correlationID int32, topic string) []byte {
	body := make([]byte, 0, 64)
	body = binary.BigEndian.AppendUint16(body, 1) // Fetch
	body = binary.BigEndian.AppendUint16(body, 2)
	body = binary.BigEndian.AppendUint32(body, uint32(correlationID))
	body = append(body, kafkaSemanticString("client-a")...)
	body = binary.BigEndian.AppendUint32(body, 0xffffffff)
	body = binary.BigEndian.AppendUint32(body, 1000)
	body = binary.BigEndian.AppendUint32(body, 1)
	body = binary.BigEndian.AppendUint32(body, 1)
	body = append(body, kafkaSemanticString(topic)...)
	body = binary.BigEndian.AppendUint32(body, 0)
	return kafkaSemanticFrame(body)
}

func kafkaSemanticFetchResponse(correlationID int32, topic string, errorCode int16) []byte {
	body := make([]byte, 0, 64)
	body = binary.BigEndian.AppendUint32(body, uint32(correlationID))
	body = binary.BigEndian.AppendUint32(body, 0)
	body = binary.BigEndian.AppendUint32(body, 1)
	body = append(body, kafkaSemanticString(topic)...)
	body = binary.BigEndian.AppendUint32(body, 1)
	body = binary.BigEndian.AppendUint32(body, 0)
	body = binary.BigEndian.AppendUint16(body, uint16(errorCode))
	body = binary.BigEndian.AppendUint64(body, 123)
	body = append(body, []byte("record-payload")...)
	return kafkaSemanticFrame(body)
}

func kafkaSemanticMetadataRequest(correlationID int32, topic string) []byte {
	body := make([]byte, 0, 64)
	body = binary.BigEndian.AppendUint16(body, 3) // Metadata
	body = binary.BigEndian.AppendUint16(body, 2)
	body = binary.BigEndian.AppendUint32(body, uint32(correlationID))
	body = append(body, kafkaSemanticString("client-a")...)
	body = binary.BigEndian.AppendUint32(body, 1)
	body = append(body, kafkaSemanticString(topic)...)
	return kafkaSemanticFrame(body)
}

func amqpSemanticFrame(channel uint16, body []byte) []byte {
	payload := make([]byte, 7+len(body)+1)
	payload[0] = 1
	binary.BigEndian.PutUint16(payload[1:3], channel)
	binary.BigEndian.PutUint32(payload[3:7], uint32(len(body)))
	copy(payload[7:], body)
	payload[len(payload)-1] = 0xce
	return payload
}

func amqpSemanticShortString(s string) []byte {
	out := make([]byte, 1+len(s))
	out[0] = byte(len(s))
	copy(out[1:], s)
	return out
}

func amqpSemanticPublishFrame(exchange string, routingKey string) []byte {
	body := make([]byte, 4)
	binary.BigEndian.PutUint16(body[0:2], 60)
	binary.BigEndian.PutUint16(body[2:4], 40)
	body = append(body, 0, 0)
	body = append(body, amqpSemanticShortString(exchange)...)
	body = append(body, amqpSemanticShortString(routingKey)...)
	body = append(body, 0)
	return amqpSemanticFrame(1, body)
}

func amqpSemanticDeliverFrame(exchange string, routingKey string) []byte {
	body := make([]byte, 4)
	binary.BigEndian.PutUint16(body[0:2], 60)
	binary.BigEndian.PutUint16(body[2:4], 60)
	body = append(body, amqpSemanticShortString("consumer-a")...)
	body = binary.BigEndian.AppendUint64(body, 10)
	body = append(body, 0)
	body = append(body, amqpSemanticShortString(exchange)...)
	body = append(body, amqpSemanticShortString(routingKey)...)
	return amqpSemanticFrame(2, body)
}

func amqpSemanticReturnFrame(replyCode uint16, replyText string, exchange string, routingKey string) []byte {
	body := make([]byte, 4)
	binary.BigEndian.PutUint16(body[0:2], 60)
	binary.BigEndian.PutUint16(body[2:4], 50)
	body = binary.BigEndian.AppendUint16(body, replyCode)
	body = append(body, amqpSemanticShortString(replyText)...)
	body = append(body, amqpSemanticShortString(exchange)...)
	body = append(body, amqpSemanticShortString(routingKey)...)
	return amqpSemanticFrame(1, body)
}

func amqpSemanticConfirmSelectFrame(channel uint16) []byte {
	body := make([]byte, 4)
	binary.BigEndian.PutUint16(body[0:2], 85)
	binary.BigEndian.PutUint16(body[2:4], 10)
	body = append(body, 0)
	return amqpSemanticFrame(channel, body)
}

func amqpSemanticCloseFrame(channel uint16, connection bool, replyCode uint16) []byte {
	class, method := uint16(20), uint16(40)
	if connection {
		class, method = 10, 50
	}
	body := binary.BigEndian.AppendUint16(nil, class)
	body = binary.BigEndian.AppendUint16(body, method)
	body = binary.BigEndian.AppendUint16(body, replyCode)
	body = append(body, amqpSemanticShortString("private-close-text")...)
	body = append(body, 0, 0, 0, 0)
	return amqpSemanticFrame(channel, body)
}

func amqpSemanticAckFrame(channel uint16, deliveryTag uint64, multiple bool) []byte {
	body := make([]byte, 4)
	binary.BigEndian.PutUint16(body[0:2], 60)
	binary.BigEndian.PutUint16(body[2:4], 80)
	body = binary.BigEndian.AppendUint64(body, deliveryTag)
	if multiple {
		body = append(body, 1)
	} else {
		body = append(body, 0)
	}
	return amqpSemanticFrame(channel, body)
}

func amqpSemanticNackFrame(channel uint16, deliveryTag uint64, multiple bool) []byte {
	body := make([]byte, 4)
	binary.BigEndian.PutUint16(body[0:2], 60)
	binary.BigEndian.PutUint16(body[2:4], 120)
	body = binary.BigEndian.AppendUint64(body, deliveryTag)
	if multiple {
		body = append(body, 1)
	} else {
		body = append(body, 0)
	}
	return amqpSemanticFrame(channel, body)
}

func mongoSemanticHeader(opcode int32, requestID int32, responseTo int32, body []byte) []byte {
	payload := make([]byte, 16+len(body))
	binary.LittleEndian.PutUint32(payload[0:4], uint32(len(payload)))
	binary.LittleEndian.PutUint32(payload[4:8], uint32(requestID))
	binary.LittleEndian.PutUint32(payload[8:12], uint32(responseTo))
	binary.LittleEndian.PutUint32(payload[12:16], uint32(opcode))
	copy(payload[16:], body)
	return payload
}

func mongoSemanticBSONStringCommand(command string, collection string, database string, trailingSecret string) []byte {
	body := make([]byte, 4)
	body = append(body, 0x02)
	body = append(body, []byte(command)...)
	body = append(body, 0)
	body = binary.LittleEndian.AppendUint32(body, uint32(len(collection)+1))
	body = append(body, []byte(collection)...)
	body = append(body, 0)
	if database != "" {
		body = append(body, 0x02)
		body = append(body, []byte("$db")...)
		body = append(body, 0)
		body = binary.LittleEndian.AppendUint32(body, uint32(len(database)+1))
		body = append(body, []byte(database)...)
		body = append(body, 0)
	}
	if trailingSecret != "" {
		body = append(body, 0x02)
		body = append(body, []byte("filter")...)
		body = append(body, 0)
		body = binary.LittleEndian.AppendUint32(body, uint32(len(trailingSecret)+1))
		body = append(body, []byte(trailingSecret)...)
		body = append(body, 0)
	}
	body = append(body, 0)
	binary.LittleEndian.PutUint32(body[:4], uint32(len(body)))
	return body
}

func mongoSemanticOPMsg(command string, collection string, trailingSecret string) []byte {
	return mongoSemanticOPMsgWithIDs(1, 0, command, collection, trailingSecret)
}

func mongoSemanticOPMsgWithIDs(requestID int32, responseTo int32, command string, collection string, trailingSecret string) []byte {
	body := make([]byte, 4)
	body = append(body, 0)
	body = append(body, mongoSemanticBSONStringCommand(command, collection, "nefi", trailingSecret)...)
	return mongoSemanticHeader(2013, requestID, responseTo, body)
}

func mongoSemanticOPMsgDocumentSequence(identifier string, docs ...[]byte) []byte {
	section := make([]byte, 4)
	section = append(section, []byte(identifier)...)
	section = append(section, 0)
	for _, doc := range docs {
		section = append(section, doc...)
	}
	binary.LittleEndian.PutUint32(section[0:4], uint32(len(section)))
	return append([]byte{1}, section...)
}

func mongoSemanticOPMsgWithSequenceBeforeBody(requestID int32, responseTo int32, command string, collection string, trailingSecret string) []byte {
	body := make([]byte, 4)
	body = append(body, mongoSemanticOPMsgDocumentSequence("documents", mongoSemanticBSONStringCommand("ignored", "secret-doc", "", "secret-token"))...)
	body = append(body, 0)
	body = append(body, mongoSemanticBSONStringCommand(command, collection, "nefi", trailingSecret)...)
	return mongoSemanticHeader(2013, requestID, responseTo, body)
}

func mongoSemanticBSONStatus(okValue int32, code int32, trailingSecret string) []byte {
	body := make([]byte, 4)
	body = append(body, 0x10)
	body = append(body, []byte("ok")...)
	body = append(body, 0)
	body = binary.LittleEndian.AppendUint32(body, uint32(okValue))
	if code != 0 {
		body = append(body, 0x10)
		body = append(body, []byte("code")...)
		body = append(body, 0)
		body = binary.LittleEndian.AppendUint32(body, uint32(code))
	}
	if trailingSecret != "" {
		body = append(body, 0x02)
		body = append(body, []byte("errmsg")...)
		body = append(body, 0)
		body = binary.LittleEndian.AppendUint32(body, uint32(len(trailingSecret)+1))
		body = append(body, []byte(trailingSecret)...)
		body = append(body, 0)
	}
	body = append(body, 0)
	binary.LittleEndian.PutUint32(body[:4], uint32(len(body)))
	return body
}

func mongoSemanticOPMsgResponse(requestID int32, responseTo int32, okValue int32, code int32, trailingSecret string) []byte {
	body := make([]byte, 4)
	body = append(body, 0)
	body = append(body, mongoSemanticBSONStatus(okValue, code, trailingSecret)...)
	return mongoSemanticHeader(2013, requestID, responseTo, body)
}

func mongoSemanticOPMsgResponseWithSequenceBeforeBody(requestID int32, responseTo int32, okValue int32, code int32, trailingSecret string) []byte {
	body := make([]byte, 4)
	body = append(body, mongoSemanticOPMsgDocumentSequence("documents", mongoSemanticBSONStringCommand("ignored", "secret-response-doc", "", "secret-token"))...)
	body = append(body, 0)
	body = append(body, mongoSemanticBSONStatus(okValue, code, trailingSecret)...)
	return mongoSemanticHeader(2013, requestID, responseTo, body)
}

func cqlSemanticFrame(response bool, streamID int16, opcode byte, body []byte) []byte {
	payload := make([]byte, 9+len(body))
	version := byte(0x04)
	if response {
		version |= 0x80
	}
	payload[0] = version
	binary.BigEndian.PutUint16(payload[2:4], uint16(streamID))
	payload[4] = opcode
	binary.BigEndian.PutUint32(payload[5:9], uint32(len(body)))
	copy(payload[9:], body)
	return payload
}

func cqlSemanticLongString(s string) []byte {
	body := make([]byte, 4+len(s))
	binary.BigEndian.PutUint32(body[:4], uint32(len(s)))
	copy(body[4:], s)
	return body
}

func cqlSemanticExecuteBody(preparedID string, bindValue string) []byte {
	body := make([]byte, 0, 16+len(preparedID)+len(bindValue))
	body = binary.BigEndian.AppendUint16(body, uint16(len(preparedID)))
	body = append(body, []byte(preparedID)...)
	body = binary.BigEndian.AppendUint16(body, 1) // consistency ONE
	if bindValue == "" {
		body = append(body, 0)
		return body
	}
	body = append(body, 0x01) // values flag
	body = binary.BigEndian.AppendUint16(body, 1)
	body = binary.BigEndian.AppendUint32(body, uint32(len(bindValue)))
	body = append(body, []byte(bindValue)...)
	return body
}

func cqlSemanticPreparedResultBody(preparedID string) []byte {
	body := []byte{0, 0, 0, 4}
	body = binary.BigEndian.AppendUint16(body, uint16(len(preparedID)))
	body = append(body, []byte(preparedID)...)
	return body
}

func TestTraceProtocolAllowedOptInGates(t *testing.T) {
	disabled := agentConfig{}
	if !traceProtocolAllowed(model.ProtoHTTP, disabled) ||
		!traceProtocolAllowed(model.ProtoDNS, disabled) ||
		!traceProtocolAllowed(model.ProtoRedis, disabled) {
		t.Fatal("default semantic protocols should be allowed")
	}
	if traceProtocolAllowed(model.ProtoPgSQL, disabled) ||
		traceProtocolAllowed(model.ProtoMySQL, disabled) ||
		traceProtocolAllowed(model.ProtoKafka, disabled) ||
		traceProtocolAllowed(model.ProtoAMQP, disabled) ||
		traceProtocolAllowed(model.ProtoNATS, disabled) ||
		traceProtocolAllowed(model.ProtoMongo, disabled) ||
		traceProtocolAllowed(model.ProtoCQL, disabled) ||
		traceProtocolAllowed(model.ProtoTLS, disabled) ||
		traceProtocolAllowed(model.ProtoGRPCHeader, disabled) {
		t.Fatal("opt-in and uprobe-only protocols should be disabled by default")
	}
	sqlEnabled := agentConfig{enableSQLSemantic: true}
	if !traceProtocolAllowed(model.ProtoPgSQL, sqlEnabled) || !traceProtocolAllowed(model.ProtoMySQL, sqlEnabled) {
		t.Fatal("SQL protocols should be allowed when enableSQLSemantic is true")
	}
	if traceProtocolAllowed(model.ProtoKafka, sqlEnabled) {
		t.Fatal("Kafka should not be enabled by the SQL flag")
	}
	if !traceProtocolAllowed(model.ProtoKafka, agentConfig{enableKafkaSemantic: true}) {
		t.Fatal("Kafka should be allowed when enableKafkaSemantic is true")
	}
	if !traceProtocolAllowed(model.ProtoAMQP, agentConfig{enableAMQPSemantic: true}) {
		t.Fatal("AMQP should be allowed when enableAMQPSemantic is true")
	}
	if !traceProtocolAllowed(model.ProtoNATS, agentConfig{enableNATSSemantic: true}) {
		t.Fatal("NATS should be allowed when enableNATSSemantic is true")
	}
	if !traceProtocolAllowed(model.ProtoMongo, agentConfig{enableMongoSemantic: true}) {
		t.Fatal("Mongo should be allowed when enableMongoSemantic is true")
	}
	if !traceProtocolAllowed(model.ProtoCQL, agentConfig{enableCassandraSemantic: true}) {
		t.Fatal("Cassandra should be allowed when enableCassandraSemantic is true")
	}
	if !traceProtocolAllowed(model.ProtoTLS, agentConfig{enableOpenSSLUprobe: true}) {
		t.Fatal("TLS should be allowed when OpenSSL uprobes are enabled")
	}
	if traceProtocolAllowed(model.ProtoTLS, agentConfig{dangerouslyEnableGoTLSUprobe: true}) ||
		!traceProtocolAllowed(model.ProtoTLS, agentConfig{dangerouslyEnableGoTLSUprobe: true, trackTCP: true}) {
		t.Fatal("Go TLS requires both opt-in and connection tracking")
	}
	if !traceProtocolAllowed(model.ProtoGRPCHeader, agentConfig{enableGRPCUprobe: true}) {
		t.Fatal("gRPC header events should be allowed when gRPC uprobes are enabled")
	}
}

func TestShouldSendTraceEventDropsEmptyOptInProtocolMetadata(t *testing.T) {
	empty := agentgrpc.EventMetadata{}
	for _, protocol := range []model.Protocol{
		model.ProtoPgSQL,
		model.ProtoMySQL,
		model.ProtoKafka,
		model.ProtoAMQP,
		model.ProtoNATS,
		model.ProtoMongo,
		model.ProtoCQL,
	} {
		if shouldSendTraceEvent(protocol, empty) {
			t.Fatalf("shouldSendTraceEvent(%s, empty) = true, want false", protocol)
		}
	}
	for _, metadata := range []agentgrpc.EventMetadata{
		{SemanticProtocol: model.SemanticProtocolKafka},
		{SemanticProtocol: model.SemanticProtocolKafka, SemanticTruncated: true},
		{SemanticProtocol: model.SemanticProtocolKafka, SemanticOperation: "  ", SemanticResource: "  ", SemanticStatus: "  "},
		{SemanticProtocol: model.SemanticProtocolKafka, SemanticAttributes: map[string]string{"payload": "secret-record"}},
		{SemanticProtocol: model.SemanticProtocolKafka, SemanticAttributes: map[string]string{"truncated": "true"}},
		{SemanticProtocol: "unknown", SemanticOperation: "PRODUCE", SemanticResource: "topic:orders", SemanticStatus: "OK"},
	} {
		if shouldSendTraceEvent(model.ProtoKafka, metadata) {
			t.Fatalf("shouldSendTraceEvent(kafka, %+v) = true, want false", metadata)
		}
	}

	if !shouldSendTraceEvent(model.ProtoAMQP, agentgrpc.EventMetadata{
		SemanticProtocol:  model.SemanticProtocolAMQP,
		SemanticOperation: "PUBLISH",
		SemanticResource:  "routing:orders.created",
	}) {
		t.Fatal("semantic AMQP metadata should be sent")
	}
	if !shouldSendTraceEvent(model.ProtoKafka, agentgrpc.EventMetadata{
		SemanticProtocol:   model.SemanticProtocolKafka,
		SemanticAttributes: map[string]string{"api": "PRODUCE"},
	}) {
		t.Fatal("allowlisted semantic attributes should be sent")
	}
	if !shouldSendTraceEvent(model.ProtoHTTP, empty) {
		t.Fatal("default protocols without semantic metadata should keep existing send behavior")
	}
}

func TestEnabledMainBPFProtocolsMatchesOptInGates(t *testing.T) {
	defaults := enabledMainBPFProtocols(agentConfig{})
	for _, protocol := range []model.Protocol{
		model.ProtoHTTP,
		model.ProtoHTTP2,
		model.ProtoDNS,
		model.ProtoRedis,
	} {
		if !protocolSliceContains(defaults, protocol) {
			t.Fatalf("default BPF protocols missing %s: %v", protocol, defaults)
		}
	}
	for _, protocol := range []model.Protocol{
		model.ProtoPgSQL,
		model.ProtoMySQL,
		model.ProtoKafka,
		model.ProtoAMQP,
		model.ProtoNATS,
		model.ProtoMongo,
		model.ProtoCQL,
		model.ProtoTLS,
		model.ProtoGRPCHeader,
	} {
		if protocolSliceContains(defaults, protocol) {
			t.Fatalf("default BPF protocols should not include %s: %v", protocol, defaults)
		}
	}

	enabled := enabledMainBPFProtocols(agentConfig{
		enableSQLSemantic:       true,
		enableKafkaSemantic:     true,
		enableAMQPSemantic:      true,
		enableNATSSemantic:      true,
		enableMongoSemantic:     true,
		enableCassandraSemantic: true,
	})
	for _, protocol := range []model.Protocol{
		model.ProtoPgSQL,
		model.ProtoMySQL,
		model.ProtoKafka,
		model.ProtoAMQP,
		model.ProtoNATS,
		model.ProtoMongo,
		model.ProtoCQL,
	} {
		if !protocolSliceContains(enabled, protocol) {
			t.Fatalf("enabled BPF protocols missing %s: %v", protocol, enabled)
		}
	}
	for _, protocol := range []model.Protocol{model.ProtoTLS, model.ProtoGRPCHeader} {
		if protocolSliceContains(enabled, protocol) {
			t.Fatalf("uprobe-only protocol %s should not be part of main BPF tracepoint mask: %v", protocol, enabled)
		}
	}
}

func TestSemanticEnricherCorrelationCachesAreBounded(t *testing.T) {
	enricher := newSemanticEnricher()
	expiresAt := time.Now().Add(semanticCacheTTL)

	for i := 0; i < semanticHTTPMaxEntries+16; i++ {
		enricher.setHTTP(
			semanticConnKey{podName: "pod", pid: uint32(i + 1), fd: 1},
			semanticHTTPEntry{method: "GET", path: "/", expiresAt: expiresAt},
		)
	}
	if len(enricher.httpCache) > semanticHTTPMaxEntries {
		t.Fatalf("http cache len = %d, want <= %d", len(enricher.httpCache), semanticHTTPMaxEntries)
	}

	for i := 0; i < semanticGRPCMaxEntries+16; i++ {
		enricher.setGRPC(
			semanticGRPCKey{podName: "pod", pid: 1, streamID: uint32(i + 1)},
			"/svc.Method",
			uint64(i+1),
		)
	}
	if len(enricher.grpcCache) > semanticGRPCMaxEntries {
		t.Fatalf("grpc cache len = %d, want <= %d", len(enricher.grpcCache), semanticGRPCMaxEntries)
	}

	for i := 0; i < semanticDNSMaxEntries+16; i++ {
		enricher.setDNS(
			semanticDNSKey{podName: "pod", pid: uint32(i + 1), fd: 1, id: uint16(i), remoteIP: 1, remotePort: 53},
			semanticDNSEntry{expiresAt: expiresAt},
		)
	}
	if len(enricher.dnsCache) > semanticDNSMaxEntries {
		t.Fatalf("dns cache len = %d, want <= %d", len(enricher.dnsCache), semanticDNSMaxEntries)
	}

	for i := 0; i < semanticRedisMaxConns+16; i++ {
		enricher.pushRedis(
			semanticConnKey{podName: "pod", pid: uint32(i + 1), fd: 1},
			semanticRedisEntry{operation: "GET", resource: "key:*", expiresAt: expiresAt},
		)
	}
	if len(enricher.redisCache) > semanticRedisMaxConns {
		t.Fatalf("redis cache len = %d, want <= %d", len(enricher.redisCache), semanticRedisMaxConns)
	}

	for i := 0; i < semanticSQLMaxConns+16; i++ {
		enricher.pushSQL(
			semanticSQLKey{podName: "pod", pid: uint32(i + 1), fd: 1, protocol: model.ProtoPgSQL},
			semanticSQLEntry{protocol: model.SemanticProtocolPostgreSQL, operation: "SELECT", resource: "query:abc", expiresAt: expiresAt},
		)
	}
	if len(enricher.sqlCache) > semanticSQLMaxConns {
		t.Fatalf("sql cache len = %d, want <= %d", len(enricher.sqlCache), semanticSQLMaxConns)
	}

	for i := 0; i < semanticPostgreSQLPreparedMaxEntries+16; i++ {
		key := semanticSQLKey{podName: "pod", pid: uint32(i + 1), fd: 1, protocol: model.ProtoPgSQL}
		entry := semanticSQLEntry{protocol: model.SemanticProtocolPostgreSQL, operation: "SELECT", resource: "query:abc", expiresAt: expiresAt}
		enricher.rememberPostgreSQLStatement(key, uint64(i+1), entry)
		enricher.rememberPostgreSQLPortal(key, uint64(i+1), entry)
	}
	if len(enricher.pgStatements) > semanticPostgreSQLPreparedMaxEntries {
		t.Fatalf("postgres statement cache len = %d, want <= %d", len(enricher.pgStatements), semanticPostgreSQLPreparedMaxEntries)
	}
	if len(enricher.pgPortals) > semanticPostgreSQLPreparedMaxEntries {
		t.Fatalf("postgres portal cache len = %d, want <= %d", len(enricher.pgPortals), semanticPostgreSQLPreparedMaxEntries)
	}

	for i := 0; i < semanticMySQLPreparedMaxEntries+16; i++ {
		enricher.rememberMySQLPrepared(
			semanticSQLKey{podName: "pod", pid: uint32(i + 1), fd: 1, protocol: model.ProtoMySQL},
			uint32(i+1),
			semanticSQLEntry{protocol: model.SemanticProtocolMySQL, operation: "SELECT", resource: "query:abc", expiresAt: expiresAt},
		)
	}
	if len(enricher.mysqlPrepared) > semanticMySQLPreparedMaxEntries {
		t.Fatalf("mysql prepared cache len = %d, want <= %d", len(enricher.mysqlPrepared), semanticMySQLPreparedMaxEntries)
	}

	for i := 0; i < semanticKafkaMaxEntries+16; i++ {
		enricher.setKafka(
			semanticKafkaKey{podName: "pod", pid: 1, fd: 1, correlationID: int32(i + 1)},
			semanticKafkaEntry{operation: "PRODUCE", resource: "topic:orders", expiresAt: expiresAt},
		)
	}
	if len(enricher.kafkaCache) > semanticKafkaMaxEntries {
		t.Fatalf("kafka cache len = %d, want <= %d", len(enricher.kafkaCache), semanticKafkaMaxEntries)
	}

	for i := 0; i < semanticAMQPMaxEntries+16; i++ {
		enricher.setAMQPChannel(
			semanticAMQPChannelKey{podName: "pod", pid: 1, fd: 1, channel: uint16(i + 1)},
			semanticAMQPChannelState{nextSeq: 1, expiresAt: expiresAt},
		)
		enricher.setAMQPPublish(
			semanticAMQPPublishKey{podName: "pod", pid: 1, fd: 1, channel: 1, seq: uint64(i + 1)},
			semanticAMQPPublishEntry{operation: "PUBLISH", resource: "routing:orders", expiresAt: expiresAt},
		)
	}
	if len(enricher.amqpChannels) > semanticAMQPMaxEntries {
		t.Fatalf("amqp channel cache len = %d, want <= %d", len(enricher.amqpChannels), semanticAMQPMaxEntries)
	}
	if len(enricher.amqpCache) > semanticAMQPMaxEntries {
		t.Fatalf("amqp cache len = %d, want <= %d", len(enricher.amqpCache), semanticAMQPMaxEntries)
	}

	for i := 0; i < semanticNATSMaxEntries+16; i++ {
		enricher.setNATS(
			semanticNATSKey{podName: "pod", pid: 1, fd: 1, replyTo: "_INBOX." + strconv.Itoa(i+1)},
			semanticNATSEntry{operation: "REQUEST", resource: "subject:lookup", expiresAt: expiresAt},
		)
	}
	if len(enricher.natsCache) > semanticNATSMaxEntries {
		t.Fatalf("nats cache len = %d, want <= %d", len(enricher.natsCache), semanticNATSMaxEntries)
	}

	for i := 0; i < semanticMongoMaxEntries+16; i++ {
		enricher.setMongo(
			semanticMongoKey{podName: "pod", pid: 1, fd: 1, requestID: int32(i + 1)},
			semanticMongoEntry{operation: "FIND", resource: "collection:orders", expiresAt: expiresAt},
		)
	}
	if len(enricher.mongoCache) > semanticMongoMaxEntries {
		t.Fatalf("mongo cache len = %d, want <= %d", len(enricher.mongoCache), semanticMongoMaxEntries)
	}

	for i := 0; i < semanticCQLMaxEntries+16; i++ {
		enricher.setCQL(
			semanticCQLKey{podName: "pod", pid: 1, fd: 1, streamID: int16(i + 1)},
			semanticCQLEntry{operation: "SELECT", resource: "query:abc", expiresAt: expiresAt},
		)
	}
	if len(enricher.cqlCache) > semanticCQLMaxEntries {
		t.Fatalf("cql cache len = %d, want <= %d", len(enricher.cqlCache), semanticCQLMaxEntries)
	}
	for i := 0; i < semanticCQLPreparedMaxEntries+16; i++ {
		enricher.rememberCQLPrepared(
			semanticCQLKey{podName: "pod", pid: 1, fd: 1, streamID: int16(i + 1)},
			uint64(i+1),
			semanticCQLEntry{operation: "PREPARE", preparedOperation: "SELECT", resource: "query:abc", expiresAt: expiresAt},
		)
	}
	if len(enricher.cqlPrepared) > semanticCQLPreparedMaxEntries {
		t.Fatalf("cql prepared cache len = %d, want <= %d", len(enricher.cqlPrepared), semanticCQLPreparedMaxEntries)
	}

	for i := 0; i < semanticHPACKMaxEntries+16; i++ {
		_ = enricher.hpackParser(semanticHpackKey{podName: "pod", pid: uint32(i + 1), fd: 1})
	}
	if len(enricher.hpackDecoders) > semanticHPACKMaxEntries {
		t.Fatalf("hpack cache len = %d, want <= %d", len(enricher.hpackDecoders), semanticHPACKMaxEntries)
	}
}

func TestEvictOneIfFullKeepsExistingKey(t *testing.T) {
	cache := map[int]string{1: "one", 2: "two"}
	evictOneIfFull(cache, 2, 2)
	if len(cache) != 2 || cache[2] != "two" {
		t.Fatalf("existing key should not be evicted: %+v", cache)
	}

	evictOneIfFull(cache, 3, 2)
	if len(cache) != 1 {
		t.Fatalf("new key at cap should evict one entry before insert, got len=%d cache=%+v", len(cache), cache)
	}
}

func protocolSliceContains(protocols []model.Protocol, want model.Protocol) bool {
	for _, protocol := range protocols {
		if protocol == want {
			return true
		}
	}
	return false
}

func TestSemanticEnricherHTTPResponseLatency(t *testing.T) {
	enricher := newSemanticEnricher()

	req := dataEventWithPayload(
		model.ProtoHTTP,
		100,
		7,
		1_000_000,
		[]byte("GET /api/users?token=secret HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\n\r\n"),
	)
	reqMD := enricher.enrich(req, "client-abc12-def34")
	if reqMD.HTTPMethod != "GET" || reqMD.HTTPPath != "/api/users" {
		t.Fatalf("request metadata = method=%q path=%q", reqMD.HTTPMethod, reqMD.HTTPPath)
	}
	if strings.Contains(reqMD.HTTPPath, "secret") {
		t.Fatalf("request path leaked query string: %q", reqMD.HTTPPath)
	}
	for _, capture := range []uint16{model.CaptureOmitted, model.CaptureBodyID} {
		ev := &model.DataEvent{Protocol: model.ProtoHTTP, PID: 100, FD: 7, TimestampNs: 2_000_000, MsgSize: 8192, Capture: capture}
		// Even an ID resembling an HTTP request cannot replace the cache entry.
		copy(ev.Msg[:], "GET /x\r\n")
		md := enricher.enrich(ev, "client-abc12-def34")
		if md.HTTPMethod != "" || md.HTTPPath != "" || !shouldSendTraceEvent(ev.Protocol, md) {
			t.Fatal("continuation changed HTTP metadata or send policy")
		}
	}

	resp := dataEventWithPayload(
		model.ProtoHTTP,
		100,
		7,
		5_000_000,
		[]byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}"),
	)
	respMD := enricher.enrich(resp, "client-abc12-def34")
	if respMD.HTTPStatus != 200 {
		t.Fatalf("HTTPStatus = %d, want 200", respMD.HTTPStatus)
	}
	if respMD.HTTPMethod != "GET" || respMD.HTTPPath != "/api/users" {
		t.Fatalf("response metadata = method=%q path=%q", respMD.HTTPMethod, respMD.HTTPPath)
	}
	if respMD.LatencyNs != 4_000_000 {
		t.Fatalf("LatencyNs = %d, want 4000000", respMD.LatencyNs)
	}
}

func TestSemanticEnricherTLSHTTPResponseLatency(t *testing.T) {
	enricher := newSemanticEnricher()
	podName := "client-abc12-def34"

	req := dataEventWithPayload(
		model.ProtoTLS,
		101,
		8,
		1_000_000,
		[]byte("GET /secure/orders?token=secret HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer secret\r\n\r\n"),
	)
	reqMD := enricher.enrich(req, podName)
	if reqMD.HTTPMethod != "GET" || reqMD.HTTPPath != "/secure/orders" {
		t.Fatalf("TLS request metadata = method=%q path=%q", reqMD.HTTPMethod, reqMD.HTTPPath)
	}
	if shouldSendTraceEvent(model.ProtoTLS, reqMD) {
		t.Fatal("incomplete TLS request should stay agent-side for correlation")
	}

	resp := dataEventWithPayload(
		model.ProtoTLS,
		101,
		8,
		6_000_000,
		[]byte("HTTP/1.1 204 No Content\r\nContent-Type: application/json\r\n\r\n"),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, podName)
	if respMD.HTTPStatus != 204 || respMD.HTTPMethod != "GET" || respMD.HTTPPath != "/secure/orders" {
		t.Fatalf("TLS response metadata = %+v", respMD)
	}
	if respMD.LatencyNs != 5_000_000 {
		t.Fatalf("TLS response LatencyNs = %d, want 5000000", respMD.LatencyNs)
	}
	if !shouldSendTraceEvent(model.ProtoTLS, respMD) {
		t.Fatal("completed TLS HTTP response should be sent as metadata")
	}
}

func TestSemanticEnricherTLSRequiresConnectionFD(t *testing.T) {
	enricher := newSemanticEnricher()
	ev := dataEventWithPayload(
		model.ProtoTLS,
		102,
		0,
		1_000_000,
		[]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
	)

	md := enricher.enrich(ev, "server-abc12-def34")
	if !reflect.DeepEqual(md, agentgrpc.EventMetadata{}) {
		t.Fatalf("fd-less TLS metadata = %+v, want empty", md)
	}
	if shouldSendTraceEvent(model.ProtoTLS, md) {
		t.Fatal("fd-less TLS event should not be sent")
	}
}

func TestSemanticEnricherTLSFiltersUnsupportedPlaintext(t *testing.T) {
	enricher := newSemanticEnricher()
	ev := dataEventWithPayload(model.ProtoTLS, 103, 9, 1_000_000, []byte("not-an-http-frame"))

	md := enricher.enrich(ev, "client-abc12-def34")
	if !reflect.DeepEqual(md, agentgrpc.EventMetadata{}) {
		t.Fatalf("unsupported TLS metadata = %+v, want empty", md)
	}
	if shouldSendTraceEvent(model.ProtoTLS, md) {
		t.Fatal("unsupported TLS plaintext should not be sent")
	}
}

func TestSemanticEnricherTLSRedisResponseLatency(t *testing.T) {
	enricher := newSemanticEnricher()
	podName := "redis-tls-abc12-def34"

	req := dataEventWithPayload(
		model.ProtoTLS,
		104,
		10,
		2_000,
		[]byte("*3\r\n$3\r\nSET\r\n$21\r\ncustomer:tenant-12345\r\n$18\r\nsecret-token-value\r\n"),
	)
	req.Direction = 0
	reqMD := enricher.enrich(req, podName)
	if reqMD.SemanticProtocol != model.SemanticProtocolRedis ||
		reqMD.SemanticOperation != "SET" ||
		reqMD.SemanticResource != "key:len<=32" ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("TLS Redis request metadata = %+v", reqMD)
	}
	if shouldSendTraceEvent(model.ProtoTLS, reqMD) {
		t.Fatal("incomplete TLS Redis request should stay agent-side for correlation")
	}
	if len(enricher.hpackDecoders) != 0 {
		t.Fatalf("TLS Redis request created HTTP/2 parser state: %+v", enricher.hpackDecoders)
	}

	resp := dataEventWithPayload(model.ProtoTLS, 104, 10, 9_500, []byte("+OK\r\n"))
	resp.Direction = 1
	respMD := enricher.enrich(resp, podName)
	if respMD.SemanticProtocol != model.SemanticProtocolRedis ||
		respMD.SemanticOperation != "SET" ||
		respMD.SemanticResource != "key:len<=32" ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticResult != model.SemanticResultSuccess {
		t.Fatalf("TLS Redis response metadata = %+v", respMD)
	}
	if respMD.LatencyNs != 7_500 {
		t.Fatalf("TLS Redis response LatencyNs = %d, want 7500", respMD.LatencyNs)
	}
	if !shouldSendTraceEvent(model.ProtoTLS, respMD) {
		t.Fatal("completed TLS Redis response should be sent as metadata")
	}
	serialized := fmt.Sprintf("%+v", respMD)
	for _, forbidden := range []string{"customer", "tenant-12345", "secret-token-value"} {
		if strings.Contains(serialized, forbidden) {
			t.Fatalf("TLS Redis metadata leaked %q: %s", forbidden, serialized)
		}
	}
}

func TestSemanticEnricherTLSRedisResponseRequiresOppositeDirection(t *testing.T) {
	enricher := newSemanticEnricher()
	podName := "redis-tls-abc12-def34"

	req := dataEventWithPayload(
		model.ProtoTLS,
		105,
		11,
		1_000,
		[]byte("*2\r\n$3\r\nGET\r\n$9\r\nnefi-demo\r\n"),
	)
	req.Direction = 0
	_ = enricher.enrich(req, podName)

	sameDirectionResp := dataEventWithPayload(model.ProtoTLS, 105, 11, 2_000, []byte("+OK\r\n"))
	sameDirectionResp.Direction = 0
	md := enricher.enrich(sameDirectionResp, podName)
	if !reflect.DeepEqual(md, agentgrpc.EventMetadata{}) {
		t.Fatalf("same-direction TLS Redis response metadata = %+v, want empty", md)
	}
	if shouldSendTraceEvent(model.ProtoTLS, md) {
		t.Fatal("same-direction TLS Redis response should not be sent")
	}
	if len(enricher.hpackDecoders) != 0 {
		t.Fatalf("recognized TLS Redis response created HTTP/2 parser state: %+v", enricher.hpackDecoders)
	}
	key := semanticConnKey{podName: podName, pid: 105, fd: 11}
	if got := len(enricher.redisCache[key]); got != 1 {
		t.Fatalf("TLS Redis pending len = %d, want 1", got)
	}
}

func TestSemanticEnricherTLSPostgreSQLResponseLatency(t *testing.T) {
	enricher := newSemanticEnricher()
	podName := "postgres-tls-abc12-def34"

	startup := dataEventWithPayload(
		model.ProtoTLS,
		106,
		12,
		500,
		[]byte{0, 0, 0, 8, 0, 3, 0, 0},
	)
	startup.Direction = 1
	if md := enricher.enrich(startup, podName); !reflect.DeepEqual(md, agentgrpc.EventMetadata{}) {
		t.Fatalf("TLS PostgreSQL startup metadata = %+v, want empty", md)
	}
	if len(enricher.hpackDecoders) != 0 {
		t.Fatalf("TLS PostgreSQL startup created HTTP/2 parser state: %+v", enricher.hpackDecoders)
	}

	req := dataEventWithPayload(
		model.ProtoTLS,
		106,
		12,
		3_000,
		pgSemanticMessage('Q', []byte("SELECT * FROM accounts WHERE token = 'secret' AND id = 123\x00")),
	)
	req.Direction = 1
	req.MsgType = model.MsgResponse
	reqMD := enricher.enrich(req, podName)
	if reqMD.SemanticProtocol != model.SemanticProtocolPostgreSQL ||
		reqMD.SemanticOperation != "SELECT" ||
		!strings.HasPrefix(reqMD.SemanticResource, "query:") ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("TLS PostgreSQL request metadata = %+v", reqMD)
	}
	if shouldSendTraceEvent(model.ProtoTLS, reqMD) {
		t.Fatal("incomplete TLS PostgreSQL request should stay agent-side for correlation")
	}
	if len(enricher.hpackDecoders) != 0 {
		t.Fatalf("TLS PostgreSQL request created HTTP/2 parser state: %+v", enricher.hpackDecoders)
	}

	resp := dataEventWithPayload(
		model.ProtoTLS,
		106,
		12,
		11_500,
		pgSemanticMessage('C', []byte("SELECT 1\x00")),
	)
	resp.Direction = 0
	resp.MsgType = model.MsgRequest
	respMD := enricher.enrich(resp, podName)
	if respMD.SemanticProtocol != model.SemanticProtocolPostgreSQL ||
		respMD.SemanticOperation != "SELECT" ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticResult != model.SemanticResultSuccess {
		t.Fatalf("TLS PostgreSQL response metadata = %+v", respMD)
	}
	if respMD.LatencyNs != 8_500 {
		t.Fatalf("TLS PostgreSQL response LatencyNs = %d, want 8500", respMD.LatencyNs)
	}
	if !shouldSendTraceEvent(model.ProtoTLS, respMD) {
		t.Fatal("completed TLS PostgreSQL response should be sent as metadata")
	}
	serialized := fmt.Sprintf("%+v", respMD)
	for _, forbidden := range []string{"token", "secret", "123"} {
		if strings.Contains(serialized, forbidden) {
			t.Fatalf("TLS PostgreSQL metadata leaked %q: %s", forbidden, serialized)
		}
	}
}

func TestSemanticEnricherTLSPostgreSQLResponseRequiresOppositeDirection(t *testing.T) {
	enricher := newSemanticEnricher()
	podName := "postgres-tls-abc12-def34"

	req := dataEventWithPayload(
		model.ProtoTLS,
		107,
		13,
		1_000,
		pgSemanticMessage('Q', []byte("SELECT * FROM accounts\x00")),
	)
	req.Direction = 1
	_ = enricher.enrich(req, podName)

	sameDirectionResp := dataEventWithPayload(
		model.ProtoTLS,
		107,
		13,
		2_000,
		pgSemanticMessage('C', []byte("SELECT 1\x00")),
	)
	sameDirectionResp.Direction = 1
	md := enricher.enrich(sameDirectionResp, podName)
	if !reflect.DeepEqual(md, agentgrpc.EventMetadata{}) {
		t.Fatalf("same-direction TLS PostgreSQL response metadata = %+v, want empty", md)
	}
	if len(enricher.hpackDecoders) != 0 {
		t.Fatalf("recognized TLS PostgreSQL response created HTTP/2 parser state: %+v", enricher.hpackDecoders)
	}
	key := semanticSQLKeyForEvent(req, podName, model.SemanticProtocolPostgreSQL)
	if got := len(enricher.sqlCache[key]); got != 1 {
		t.Fatalf("TLS PostgreSQL pending len = %d, want 1", got)
	}
}

func TestSemanticEnricherTLSMySQLResponseLatency(t *testing.T) {
	enricher := newSemanticEnricher()
	podName := "mysql-tls-abc12-def34"

	// A post-TLS auth response is not a semantic query and must not classify
	// the connection as HTTP/2 before the first COM_QUERY packet arrives.
	auth := dataEventWithPayload(
		model.ProtoTLS,
		108,
		14,
		500,
		mysqlSemanticPacketWithSeq(2, []byte{0x00, 0x00, 0x00}),
	)
	if md := enricher.enrich(auth, podName); !reflect.DeepEqual(md, agentgrpc.EventMetadata{}) {
		t.Fatalf("TLS MySQL auth metadata = %+v, want empty", md)
	}
	if len(enricher.hpackDecoders) != 0 {
		t.Fatalf("TLS MySQL auth created HTTP/2 parser state: %+v", enricher.hpackDecoders)
	}

	req := dataEventWithPayload(
		model.ProtoTLS,
		108,
		14,
		3_000,
		mysqlSemanticPacket(append([]byte{0x03}, []byte("SELECT * FROM accounts WHERE token = 'secret' AND id = 123")...)),
	)
	req.Direction = 1
	req.MsgType = model.MsgResponse
	reqMD := enricher.enrich(req, podName)
	if reqMD.SemanticProtocol != model.SemanticProtocolMySQL ||
		reqMD.SemanticOperation != "SELECT" ||
		!strings.HasPrefix(reqMD.SemanticResource, "query:") ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("TLS MySQL request metadata = %+v", reqMD)
	}
	if shouldSendTraceEvent(model.ProtoTLS, reqMD) {
		t.Fatal("incomplete TLS MySQL request should stay agent-side for correlation")
	}

	resp := dataEventWithPayload(
		model.ProtoTLS,
		108,
		14,
		12_000,
		mysqlSemanticPacketWithSeq(1, []byte{0x00, 0x00, 0x00}),
	)
	resp.Direction = 0
	resp.MsgType = model.MsgRequest
	respMD := enricher.enrich(resp, podName)
	if respMD.SemanticProtocol != model.SemanticProtocolMySQL ||
		respMD.SemanticOperation != "SELECT" ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticResult != model.SemanticResultSuccess {
		t.Fatalf("TLS MySQL response metadata = %+v", respMD)
	}
	if respMD.LatencyNs != 9_000 {
		t.Fatalf("TLS MySQL response LatencyNs = %d, want 9000", respMD.LatencyNs)
	}
	if !shouldSendTraceEvent(model.ProtoTLS, respMD) {
		t.Fatal("completed TLS MySQL response should be sent as metadata")
	}
	serialized := fmt.Sprintf("%+v", respMD)
	for _, forbidden := range []string{"token", "secret", "123"} {
		if strings.Contains(serialized, forbidden) {
			t.Fatalf("TLS MySQL metadata leaked %q: %s", forbidden, serialized)
		}
	}
}

func TestSemanticEnricherTLSMySQLResponseRequiresOppositeDirection(t *testing.T) {
	enricher := newSemanticEnricher()
	podName := "mysql-tls-abc12-def34"

	req := dataEventWithPayload(
		model.ProtoTLS,
		109,
		15,
		1_000,
		mysqlSemanticPacket(append([]byte{0x03}, []byte("SELECT * FROM accounts")...)),
	)
	req.Direction = 1
	_ = enricher.enrich(req, podName)

	sameDirectionResp := dataEventWithPayload(
		model.ProtoTLS,
		109,
		15,
		2_000,
		mysqlSemanticPacketWithSeq(1, []byte{0x00, 0x00, 0x00}),
	)
	sameDirectionResp.Direction = 1
	md := enricher.enrich(sameDirectionResp, podName)
	if !reflect.DeepEqual(md, agentgrpc.EventMetadata{}) {
		t.Fatalf("same-direction TLS MySQL response metadata = %+v, want empty", md)
	}
	key := semanticSQLKeyForEvent(req, podName, model.SemanticProtocolMySQL)
	if got := len(enricher.sqlCache[key]); got != 1 {
		t.Fatalf("TLS MySQL pending len = %d, want 1", got)
	}
}

func TestSemanticEnricherTLSSQLPendingStateIsProtocolScoped(t *testing.T) {
	enricher := newSemanticEnricher()
	podName := "sql-tls-abc12-def34"

	postgresReq := dataEventWithPayload(
		model.ProtoTLS,
		110,
		16,
		1_000,
		pgSemanticMessage('Q', []byte("SELECT id FROM postgres_items\x00")),
	)
	postgresReq.Direction = 1
	if md := enricher.enrich(postgresReq, podName); md.SemanticProtocol != model.SemanticProtocolPostgreSQL {
		t.Fatalf("TLS PostgreSQL request metadata = %+v", md)
	}

	mysqlReq := dataEventWithPayload(
		model.ProtoTLS,
		110,
		16,
		2_000,
		mysqlSemanticPacket(append([]byte{0x03}, []byte("SELECT id FROM mysql_items")...)),
	)
	mysqlReq.Direction = 1
	if md := enricher.enrich(mysqlReq, podName); md.SemanticProtocol != model.SemanticProtocolMySQL {
		t.Fatalf("TLS MySQL request metadata = %+v", md)
	}

	mysqlResp := dataEventWithPayload(
		model.ProtoTLS,
		110,
		16,
		5_000,
		mysqlSemanticPacketWithSeq(1, []byte{0x00, 0x00, 0x00}),
	)
	mysqlResp.Direction = 0
	mysqlMD := enricher.enrich(mysqlResp, podName)
	if mysqlMD.SemanticProtocol != model.SemanticProtocolMySQL || mysqlMD.LatencyNs != 3_000 {
		t.Fatalf("TLS MySQL response metadata = %+v, want isolated 3000ns latency", mysqlMD)
	}

	postgresResp := dataEventWithPayload(
		model.ProtoTLS,
		110,
		16,
		7_000,
		pgSemanticMessage('C', []byte("SELECT 1\x00")),
	)
	postgresResp.Direction = 0
	postgresMD := enricher.enrich(postgresResp, podName)
	if postgresMD.SemanticProtocol != model.SemanticProtocolPostgreSQL || postgresMD.LatencyNs != 6_000 {
		t.Fatalf("TLS PostgreSQL response metadata = %+v, want isolated 6000ns latency", postgresMD)
	}

	if len(enricher.sqlCache) != 0 {
		t.Fatalf("TLS SQL pending state was not drained: %+v", enricher.sqlCache)
	}
}

func TestSemanticEnricherDNSResponseLatency(t *testing.T) {
	enricher := newSemanticEnricher()

	req := dataEventWithPayload(
		model.ProtoDNS,
		400,
		53,
		1_000,
		dnsSemanticPayload(0x22, 0, "API.Default.SVC.Cluster.Local", 1),
	)
	req.RemoteIP = 0x0a60000a
	req.RemotePort = 53
	reqMD := enricher.enrich(req, "client-abc12-def34")
	if reqMD.SemanticProtocol != model.SemanticProtocolDNS ||
		reqMD.SemanticOperation != "A" ||
		reqMD.SemanticResource != "api.default.svc.cluster.local" ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("request metadata = %+v", reqMD)
	}

	resp := dataEventWithPayload(
		model.ProtoDNS,
		400,
		53,
		6_500,
		dnsSemanticPayload(0x22, 0x8000, "API.Default.SVC.Cluster.Local", 1),
	)
	resp.RemoteIP = req.RemoteIP
	resp.RemotePort = req.RemotePort
	resp.Direction = 1
	respMD := enricher.enrich(resp, "client-abc12-def34")
	if respMD.SemanticProtocol != model.SemanticProtocolDNS ||
		respMD.SemanticOperation != "A" ||
		respMD.SemanticResource != "api.default.svc.cluster.local" ||
		respMD.SemanticStatus != "NOERROR" ||
		respMD.SemanticResult != model.SemanticResultSuccess {
		t.Fatalf("response metadata = %+v", respMD)
	}
	if respMD.LatencyNs != 5_500 {
		t.Fatalf("LatencyNs = %d, want 5500", respMD.LatencyNs)
	}
	if respMD.SemanticAttributes["qtype"] != "A" || respMD.SemanticAttributes["rcode"] != "NOERROR" {
		t.Fatalf("SemanticAttributes = %+v", respMD.SemanticAttributes)
	}
}

func TestSemanticEnricherDNSResponseRequiresOppositeDirection(t *testing.T) {
	enricher := newSemanticEnricher()

	req := dataEventWithPayload(
		model.ProtoDNS,
		405,
		53,
		1_000,
		dnsSemanticPayload(0x25, 0, "api.default.svc.cluster.local", 1),
	)
	req.RemoteIP = 0x0a60000a
	req.RemotePort = 53
	_ = enricher.enrich(req, "client-abc12-def34")

	resp := dataEventWithPayload(
		model.ProtoDNS,
		405,
		53,
		6_500,
		dnsSemanticPayload(0x25, 0x8000, "api.default.svc.cluster.local", 1),
	)
	resp.RemoteIP = req.RemoteIP
	resp.RemotePort = req.RemotePort
	respMD := enricher.enrich(resp, "client-abc12-def34")
	if respMD.SemanticProtocol != model.SemanticProtocolDNS ||
		respMD.SemanticStatus != "NOERROR" ||
		respMD.SemanticResult != model.SemanticResultSuccess {
		t.Fatalf("same-direction response metadata = %+v", respMD)
	}
	if respMD.LatencyNs != 0 {
		t.Fatalf("same-direction LatencyNs = %d, want 0", respMD.LatencyNs)
	}
	if len(enricher.dnsCache) != 1 {
		t.Fatalf("dns cache len after same-direction response = %d, want 1", len(enricher.dnsCache))
	}

	oppositeResp := dataEventWithPayload(
		model.ProtoDNS,
		405,
		53,
		7_500,
		dnsSemanticPayload(0x25, 0x8000, "api.default.svc.cluster.local", 1),
	)
	oppositeResp.RemoteIP = req.RemoteIP
	oppositeResp.RemotePort = req.RemotePort
	oppositeResp.Direction = 1
	oppositeMD := enricher.enrich(oppositeResp, "client-abc12-def34")
	if oppositeMD.LatencyNs != 6_500 {
		t.Fatalf("opposite-direction LatencyNs = %d, want 6500", oppositeMD.LatencyNs)
	}
	if len(enricher.dnsCache) != 0 {
		t.Fatalf("dns cache len after opposite-direction response = %d, want 0", len(enricher.dnsCache))
	}
}

func TestSemanticEnricherDNSRejectsUnsupportedQuestionShape(t *testing.T) {
	enricher := newSemanticEnricher()
	payload := dnsSemanticPayload(0x24, 0, "example.com", 1)
	payload[5] = 2

	req := dataEventWithPayload(
		model.ProtoDNS,
		402,
		53,
		1_000,
		payload,
	)
	req.RemoteIP = 0x0a60000a
	req.RemotePort = 53
	md := enricher.enrich(req, "client-abc12-def34")
	if md.SemanticProtocol != "" || md.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("multi-question dns metadata = %+v, want empty", md)
	}
	if len(enricher.dnsCache) != 0 {
		t.Fatalf("dns cache len = %d, want 0", len(enricher.dnsCache))
	}
}

func TestSemanticEnricherDNSResponseErrorWithoutCache(t *testing.T) {
	enricher := newSemanticEnricher()

	resp := dataEventWithPayload(
		model.ProtoDNS,
		401,
		53,
		6_500,
		dnsSemanticPayload(0x23, 0x8003, "missing.example.com", 28),
	)
	resp.RemoteIP = 0x0a60000a
	resp.RemotePort = 53
	respMD := enricher.enrich(resp, "client-abc12-def34")
	if respMD.SemanticProtocol != model.SemanticProtocolDNS ||
		respMD.SemanticOperation != "AAAA" ||
		respMD.SemanticResource != "missing.example.com" ||
		respMD.SemanticStatus != "NXDOMAIN" ||
		respMD.SemanticStatusCode != 3 ||
		respMD.SemanticResult != model.SemanticResultError {
		t.Fatalf("response metadata = %+v", respMD)
	}
	if respMD.LatencyNs != 0 {
		t.Fatalf("LatencyNs = %d, want 0", respMD.LatencyNs)
	}
}

func TestSemanticEnricherRedisResponseLatency(t *testing.T) {
	enricher := newSemanticEnricher()

	req := dataEventWithPayload(
		model.ProtoRedis,
		500,
		21,
		2_000,
		[]byte("*3\r\n$3\r\nSET\r\n$21\r\ncustomer:tenant-12345\r\n$18\r\nsecret-token-value\r\n"),
	)
	req.Direction = 0
	reqMD := enricher.enrich(req, "redis-client-abc12-def34")
	if reqMD.SemanticProtocol != model.SemanticProtocolRedis ||
		reqMD.SemanticOperation != "SET" ||
		reqMD.SemanticResource != "key:len<=32" ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("request metadata = %+v", reqMD)
	}
	if reqMD.SemanticAttributes["command"] != "SET" ||
		reqMD.SemanticAttributes["key_shape"] != "key:len<=32" ||
		reqMD.SemanticAttributes["key_count"] != "1" {
		t.Fatalf("request attributes = %+v", reqMD.SemanticAttributes)
	}

	resp := dataEventWithPayload(
		model.ProtoRedis,
		500,
		21,
		9_500,
		[]byte("+OK\r\n"),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, "redis-client-abc12-def34")
	if respMD.SemanticProtocol != model.SemanticProtocolRedis ||
		respMD.SemanticOperation != "SET" ||
		respMD.SemanticResource != "key:len<=32" ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticResult != model.SemanticResultSuccess {
		t.Fatalf("response metadata = %+v", respMD)
	}
	if respMD.LatencyNs != 7_500 {
		t.Fatalf("LatencyNs = %d, want 7500", respMD.LatencyNs)
	}
	if respMD.SemanticAttributes["command"] != "SET" ||
		respMD.SemanticAttributes["key_shape"] != "key:len<=32" ||
		respMD.SemanticAttributes["key_count"] != "1" ||
		respMD.SemanticAttributes["status"] != "OK" {
		t.Fatalf("response attributes = %+v", respMD.SemanticAttributes)
	}
}

func TestSemanticEnricherRedisErrorResponse(t *testing.T) {
	enricher := newSemanticEnricher()

	req := dataEventWithPayload(
		model.ProtoRedis,
		501,
		22,
		1_000,
		[]byte("*2\r\n$3\r\nGET\r\n$9\r\nnefi-demo\r\n"),
	)
	req.Direction = 0
	_ = enricher.enrich(req, "redis-client-abc12-def34")

	resp := dataEventWithPayload(
		model.ProtoRedis,
		501,
		22,
		2_000,
		[]byte("-WRONGTYPE operation against a key holding the wrong kind of value\r\n"),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, "redis-client-abc12-def34")
	if respMD.SemanticProtocol != model.SemanticProtocolRedis ||
		respMD.SemanticOperation != "GET" ||
		respMD.SemanticStatus != "WRONGTYPE" ||
		respMD.SemanticStatusCode != 1 ||
		respMD.SemanticResult != model.SemanticResultError {
		t.Fatalf("response metadata = %+v", respMD)
	}
}

func TestSemanticEnricherRedisSkipsUnmatchedResponse(t *testing.T) {
	enricher := newSemanticEnricher()

	resp := dataEventWithPayload(
		model.ProtoRedis,
		502,
		23,
		2_000,
		[]byte("+OK\r\n"),
	)
	respMD := enricher.enrich(resp, "redis-client-abc12-def34")
	if respMD.SemanticProtocol != "" || respMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("unmatched response metadata = %+v, want empty", respMD)
	}
}

func TestSemanticEnricherRedisRejectsKeyCommandWithoutKey(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "redis-client-abc12-def34"

	for name, payload := range map[string][]byte{
		"array":  []byte("*1\r\n$3\r\nGET\r\n"),
		"inline": []byte("GET\r\n"),
	} {
		t.Run(name, func(t *testing.T) {
			ev := dataEventWithPayload(model.ProtoRedis, 502, 23, 2_000, payload)
			md := enricher.enrich(ev, pod)
			if md.SemanticProtocol != "" || md.SemanticResult != model.SemanticResultUnknown {
				t.Fatalf("metadata = %+v, want empty", md)
			}
		})
	}
	if len(enricher.redisCache) != 0 {
		t.Fatalf("redis cache len = %d, want 0", len(enricher.redisCache))
	}
}

func TestSemanticEnricherRedisResponseRequiresOppositeDirection(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "redis-client-abc12-def34"

	req := dataEventWithPayload(
		model.ProtoRedis,
		506,
		27,
		1_000,
		[]byte("*2\r\n$3\r\nGET\r\n$9\r\nnefi-demo\r\n"),
	)
	req.Direction = 0
	reqMD := enricher.enrich(req, pod)
	if reqMD.SemanticProtocol != model.SemanticProtocolRedis ||
		reqMD.SemanticOperation != "GET" ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("request metadata = %+v", reqMD)
	}

	sameDirectionResp := dataEventWithPayload(
		model.ProtoRedis,
		506,
		27,
		2_000,
		[]byte("+OK\r\n"),
	)
	sameDirectionResp.Direction = 0
	sameDirectionMD := enricher.enrich(sameDirectionResp, pod)
	if sameDirectionMD.SemanticProtocol != "" || sameDirectionMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("same-direction response metadata = %+v, want empty", sameDirectionMD)
	}
	if got := len(enricher.redisCache[semanticConnKey{podName: pod, pid: 506, fd: 27}]); got != 1 {
		t.Fatalf("redis pending len after same-direction response = %d, want 1", got)
	}

	oppositeResp := dataEventWithPayload(
		model.ProtoRedis,
		506,
		27,
		3_000,
		[]byte("+OK\r\n"),
	)
	oppositeResp.Direction = 1
	oppositeMD := enricher.enrich(oppositeResp, pod)
	if oppositeMD.SemanticProtocol != model.SemanticProtocolRedis ||
		oppositeMD.SemanticOperation != "GET" ||
		oppositeMD.SemanticStatus != "OK" ||
		oppositeMD.SemanticResult != model.SemanticResultSuccess {
		t.Fatalf("opposite-direction response metadata = %+v", oppositeMD)
	}
	if oppositeMD.LatencyNs != 2_000 {
		t.Fatalf("LatencyNs = %d, want 2000", oppositeMD.LatencyNs)
	}
}

func TestSemanticEnricherRedisSkipsAmbiguousArrayWithoutPoppingPending(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "redis-client-abc12-def34"

	req := dataEventWithPayload(
		model.ProtoRedis,
		504,
		25,
		1_000,
		[]byte("*2\r\n$3\r\nGET\r\n$9\r\nnefi-demo\r\n"),
	)
	req.Direction = 0
	reqMD := enricher.enrich(req, pod)
	if reqMD.SemanticProtocol != model.SemanticProtocolRedis ||
		reqMD.SemanticOperation != "GET" ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("request metadata = %+v", reqMD)
	}

	ambiguous := dataEventWithPayload(
		model.ProtoRedis,
		504,
		25,
		2_000,
		[]byte("*2\r\n$3\r\nfoo\r\n$3\r\nbar\r\n"),
	)
	ambiguous.Direction = 0
	ambiguousMD := enricher.enrich(ambiguous, pod)
	if ambiguousMD.SemanticProtocol != "" || ambiguousMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("ambiguous array metadata = %+v, want empty", ambiguousMD)
	}

	resp := dataEventWithPayload(
		model.ProtoRedis,
		504,
		25,
		4_000,
		[]byte("+OK\r\n"),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, pod)
	if respMD.SemanticProtocol != model.SemanticProtocolRedis ||
		respMD.SemanticOperation != "GET" ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticResult != model.SemanticResultSuccess {
		t.Fatalf("response metadata = %+v", respMD)
	}
	if respMD.LatencyNs != 3_000 {
		t.Fatalf("LatencyNs = %d, want 3000", respMD.LatencyNs)
	}
}

func TestSemanticEnricherRedisArrayResponseThatLooksLikeCommand(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "redis-client-abc12-def34"

	req := dataEventWithPayload(
		model.ProtoRedis,
		505,
		26,
		1_000,
		[]byte("*2\r\n$4\r\nMGET\r\n$9\r\nnefi-demo\r\n"),
	)
	req.Direction = 0
	reqMD := enricher.enrich(req, pod)
	if reqMD.SemanticProtocol != model.SemanticProtocolRedis ||
		reqMD.SemanticOperation != "MGET" ||
		reqMD.SemanticResource != "keys:1" ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("request metadata = %+v", reqMD)
	}

	resp := dataEventWithPayload(
		model.ProtoRedis,
		505,
		26,
		4_000,
		[]byte("*2\r\n$3\r\nGET\r\n$18\r\nsecret-token-value\r\n"),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, pod)
	if respMD.SemanticProtocol != model.SemanticProtocolRedis ||
		respMD.SemanticOperation != "MGET" ||
		respMD.SemanticResource != "keys:1" ||
		respMD.SemanticStatus != "ARRAY" ||
		respMD.SemanticResult != model.SemanticResultSuccess ||
		!respMD.SemanticTruncated {
		t.Fatalf("array response metadata = %+v", respMD)
	}
	if respMD.LatencyNs != 3_000 {
		t.Fatalf("LatencyNs = %d, want 3000", respMD.LatencyNs)
	}
	for _, forbidden := range []string{"secret", "token", "value", "GET"} {
		if strings.Contains(respMD.SemanticResource, forbidden) {
			t.Fatalf("response resource leaked %q: %q", forbidden, respMD.SemanticResource)
		}
	}
	if respMD.SemanticAttributes["command"] != "MGET" ||
		respMD.SemanticAttributes["key_shape"] != "keys:1" ||
		respMD.SemanticAttributes["status"] != "ARRAY" ||
		respMD.SemanticAttributes["truncated"] != "true" {
		t.Fatalf("response attributes = %+v", respMD.SemanticAttributes)
	}

	final := dataEventWithPayload(
		model.ProtoRedis,
		505,
		26,
		5_000,
		[]byte("+OK\r\n"),
	)
	final.Direction = 1
	finalMD := enricher.enrich(final, pod)
	if finalMD.SemanticProtocol != "" || finalMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("final metadata = %+v, want empty after array response consumed pending request", finalMD)
	}
}

func TestSemanticEnricherRedisMonitorIsIgnored(t *testing.T) {
	enricher := newSemanticEnricher()

	req := dataEventWithPayload(
		model.ProtoRedis,
		503,
		24,
		1_000,
		[]byte("*1\r\n$7\r\nMONITOR\r\n"),
	)
	reqMD := enricher.enrich(req, "redis-monitor-abc12-def34")
	if reqMD.SemanticProtocol != "" || reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("monitor request metadata = %+v, want empty", reqMD)
	}

	resp := dataEventWithPayload(
		model.ProtoRedis,
		503,
		24,
		2_000,
		[]byte("+1700000000.000000 [0 10.0.0.1:12345] \"SET\" \"tenant:secret\" \"raw-value\"\r\n"),
	)
	respMD := enricher.enrich(resp, "redis-monitor-abc12-def34")
	if respMD.SemanticProtocol != "" || respMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("monitor output metadata = %+v, want empty", respMD)
	}
}

func TestSemanticEnricherPostgreSQLResponseLatency(t *testing.T) {
	enricher := newSemanticEnricher()

	req := dataEventWithPayload(
		model.ProtoPgSQL,
		600,
		31,
		3_000,
		pgSemanticMessage('Q', []byte("SELECT * FROM accounts WHERE token = 'secret' AND id = 123\x00")),
	)
	reqMD := enricher.enrich(req, "postgres-client-abc12-def34")
	if reqMD.SemanticProtocol != model.SemanticProtocolPostgreSQL ||
		reqMD.SemanticOperation != "SELECT" ||
		!strings.HasPrefix(reqMD.SemanticResource, "query:") ||
		reqMD.SemanticAttributes["command"] != "QUERY" ||
		reqMD.SemanticAttributes["table"] != "accounts" ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("request metadata = %+v", reqMD)
	}
	for _, forbidden := range []string{"accounts", "secret", "123"} {
		if strings.Contains(reqMD.SemanticResource, forbidden) {
			t.Fatalf("request resource leaked %q: %q", forbidden, reqMD.SemanticResource)
		}
	}

	resp := dataEventWithPayload(
		model.ProtoPgSQL,
		600,
		31,
		8_000,
		pgSemanticMessage('C', []byte("SELECT 1\x00")),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, "postgres-client-abc12-def34")
	if respMD.SemanticProtocol != model.SemanticProtocolPostgreSQL ||
		respMD.SemanticOperation != "SELECT" ||
		reqMD.SemanticResource != respMD.SemanticResource ||
		respMD.SemanticAttributes["operation"] != "SELECT" ||
		respMD.SemanticAttributes["command"] != "QUERY" ||
		respMD.SemanticAttributes["table"] != "accounts" ||
		respMD.SemanticAttributes["status"] != "OK" ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticResult != model.SemanticResultSuccess {
		t.Fatalf("response metadata = %+v", respMD)
	}
	if respMD.LatencyNs != 5_000 {
		t.Fatalf("LatencyNs = %d, want 5000", respMD.LatencyNs)
	}
}

func TestSemanticEnricherPostgreSQLParseResponseLatency(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "postgres-client-abc12-def34"

	req := dataEventWithPayload(
		model.ProtoPgSQL,
		602,
		33,
		4_000,
		pgSemanticMessage('P', pgSemanticParseBody("stmt-secret-name", "INSERT INTO accounts VALUES (1, 'secret-token')")),
	)
	reqMD := enricher.enrich(req, pod)
	if reqMD.SemanticProtocol != model.SemanticProtocolPostgreSQL ||
		reqMD.SemanticOperation != "INSERT" ||
		!strings.HasPrefix(reqMD.SemanticResource, "query:") ||
		reqMD.SemanticAttributes["command"] != "PARSE" ||
		reqMD.SemanticAttributes["table"] != "accounts" ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("request metadata = %+v", reqMD)
	}
	for _, forbidden := range []string{"stmt-secret-name", "secret-token", "secret", "1"} {
		if strings.Contains(reqMD.SemanticResource, forbidden) ||
			strings.Contains(reqMD.SemanticAttributes["command"], forbidden) ||
			strings.Contains(reqMD.SemanticAttributes["status"], forbidden) {
			t.Fatalf("request metadata leaked %q: %+v", forbidden, reqMD)
		}
	}

	resp := dataEventWithPayload(
		model.ProtoPgSQL,
		602,
		33,
		10_000,
		pgSemanticMessage('1', nil),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, pod)
	if respMD.SemanticProtocol != model.SemanticProtocolPostgreSQL ||
		respMD.SemanticOperation != "INSERT" ||
		respMD.SemanticResource != reqMD.SemanticResource ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticAttributes["command"] != "PARSE" ||
		respMD.SemanticAttributes["table"] != "accounts" ||
		respMD.SemanticResult != model.SemanticResultSuccess ||
		respMD.LatencyNs != 6_000 {
		t.Fatalf("response metadata = %+v", respMD)
	}
	for _, forbidden := range []string{"stmt-secret-name", "secret-token", "secret"} {
		if strings.Contains(respMD.SemanticResource, forbidden) ||
			strings.Contains(respMD.SemanticAttributes["command"], forbidden) ||
			strings.Contains(respMD.SemanticAttributes["status"], forbidden) {
			t.Fatalf("response metadata leaked %q: %+v", forbidden, respMD)
		}
	}
}

func TestSemanticEnricherPostgreSQLBindExecuteUsesParsedMetadata(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "postgres-client-abc12-def34"

	parseReq := dataEventWithPayload(
		model.ProtoPgSQL,
		604,
		35,
		20_000,
		pgSemanticMessage('P', pgSemanticParseBody("stmt-secret-name", "INSERT INTO accounts VALUES (1, 'secret-token')")),
	)
	parseReqMD := enricher.enrich(parseReq, pod)
	if parseReqMD.SemanticProtocol != model.SemanticProtocolPostgreSQL ||
		parseReqMD.SemanticOperation != "INSERT" ||
		!strings.HasPrefix(parseReqMD.SemanticResource, "query:") ||
		parseReqMD.SemanticAttributes["command"] != "PARSE" ||
		parseReqMD.SemanticAttributes["table"] != "accounts" {
		t.Fatalf("parse request metadata = %+v", parseReqMD)
	}

	parseResp := dataEventWithPayload(
		model.ProtoPgSQL,
		604,
		35,
		22_000,
		pgSemanticMessage('1', nil),
	)
	parseResp.Direction = 1
	parseRespMD := enricher.enrich(parseResp, pod)
	if parseRespMD.SemanticProtocol != model.SemanticProtocolPostgreSQL ||
		parseRespMD.SemanticOperation != "INSERT" ||
		parseRespMD.SemanticResource != parseReqMD.SemanticResource ||
		parseRespMD.SemanticAttributes["command"] != "PARSE" ||
		parseRespMD.LatencyNs != 2_000 {
		t.Fatalf("parse response metadata = %+v", parseRespMD)
	}
	if len(enricher.pgStatements) != 1 {
		t.Fatalf("postgres statement cache len = %d, want 1", len(enricher.pgStatements))
	}

	bindReq := dataEventWithPayload(
		model.ProtoPgSQL,
		604,
		35,
		23_000,
		pgSemanticMessage('B', pgSemanticBindBody("portal-secret-name", "stmt-secret-name")),
	)
	bindMD := enricher.enrich(bindReq, pod)
	if bindMD.SemanticProtocol != "" || bindMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("bind metadata = %+v, want empty", bindMD)
	}
	if len(enricher.pgPortals) != 0 {
		t.Fatalf("postgres portal cache len after bind request = %d, want 0", len(enricher.pgPortals))
	}

	bindResp := dataEventWithPayload(
		model.ProtoPgSQL,
		604,
		35,
		24_000,
		pgSemanticMessage('2', nil),
	)
	bindResp.Direction = 1
	bindRespMD := enricher.enrich(bindResp, pod)
	if bindRespMD.SemanticProtocol != "" || bindRespMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("bind response metadata = %+v, want empty", bindRespMD)
	}
	if len(enricher.pgPortals) != 1 {
		t.Fatalf("postgres portal cache len after bind complete = %d, want 1", len(enricher.pgPortals))
	}

	execReq := dataEventWithPayload(
		model.ProtoPgSQL,
		604,
		35,
		30_000,
		pgSemanticMessage('E', pgSemanticExecuteBody("portal-secret-name")),
	)
	execReqMD := enricher.enrich(execReq, pod)
	if execReqMD.SemanticProtocol != model.SemanticProtocolPostgreSQL ||
		execReqMD.SemanticOperation != "INSERT" ||
		execReqMD.SemanticResource != parseReqMD.SemanticResource ||
		execReqMD.SemanticAttributes["command"] != "EXECUTE" ||
		execReqMD.SemanticAttributes["table"] != "accounts" ||
		execReqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("execute request metadata = %+v", execReqMD)
	}
	for _, forbidden := range []string{"stmt-secret-name", "portal-secret-name", "secret-token", "secret", "1"} {
		if strings.Contains(execReqMD.SemanticResource, forbidden) ||
			strings.Contains(execReqMD.SemanticAttributes["command"], forbidden) ||
			strings.Contains(execReqMD.SemanticAttributes["table"], forbidden) {
			t.Fatalf("execute request metadata leaked %q: %+v", forbidden, execReqMD)
		}
	}

	execResp := dataEventWithPayload(
		model.ProtoPgSQL,
		604,
		35,
		36_000,
		pgSemanticMessage('C', []byte("INSERT 0 1\x00")),
	)
	execResp.Direction = 1
	execRespMD := enricher.enrich(execResp, pod)
	if execRespMD.SemanticProtocol != model.SemanticProtocolPostgreSQL ||
		execRespMD.SemanticOperation != "INSERT" ||
		execRespMD.SemanticResource != parseReqMD.SemanticResource ||
		execRespMD.SemanticStatus != "OK" ||
		execRespMD.SemanticAttributes["command"] != "EXECUTE" ||
		execRespMD.SemanticAttributes["table"] != "accounts" ||
		execRespMD.SemanticResult != model.SemanticResultSuccess ||
		execRespMD.LatencyNs != 6_000 {
		t.Fatalf("execute response metadata = %+v", execRespMD)
	}
	for _, forbidden := range []string{"stmt-secret-name", "portal-secret-name", "secret-token", "secret"} {
		if strings.Contains(execRespMD.SemanticResource, forbidden) ||
			strings.Contains(execRespMD.SemanticAttributes["command"], forbidden) ||
			strings.Contains(execRespMD.SemanticAttributes["table"], forbidden) {
			t.Fatalf("execute response metadata leaked %q: %+v", forbidden, execRespMD)
		}
	}
}

func TestSemanticEnricherPostgreSQLTruncatedBindCreatesPortal(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "postgres-client-abc12-def34"

	parseReq := dataEventWithPayload(
		model.ProtoPgSQL,
		609,
		40,
		20_000,
		pgSemanticMessage('P', pgSemanticParseBody("stmt-secret-name", "INSERT INTO accounts VALUES (1, 'secret-token')")),
	)
	parseReqMD := enricher.enrich(parseReq, pod)
	if parseReqMD.SemanticProtocol != model.SemanticProtocolPostgreSQL ||
		parseReqMD.SemanticOperation != "INSERT" {
		t.Fatalf("parse request metadata = %+v", parseReqMD)
	}

	parseResp := dataEventWithPayload(model.ProtoPgSQL, 609, 40, 21_000, pgSemanticMessage('1', nil))
	parseResp.Direction = 1
	_ = enricher.enrich(parseResp, pod)

	truncatedBindPayload := pgSemanticMessage('B', pgSemanticBindBody("portal-secret-name", "stmt-secret-name"))
	truncatedBindPayload = truncatedBindPayload[:len(truncatedBindPayload)-2]
	bindReq := dataEventWithPayload(model.ProtoPgSQL, 609, 40, 22_000, truncatedBindPayload)
	bindMD := enricher.enrich(bindReq, pod)
	if bindMD.SemanticProtocol != "" || bindMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("bind metadata = %+v, want empty", bindMD)
	}

	bindResp := dataEventWithPayload(model.ProtoPgSQL, 609, 40, 23_000, pgSemanticMessage('2', nil))
	bindResp.Direction = 1
	_ = enricher.enrich(bindResp, pod)
	if len(enricher.pgPortals) != 1 {
		t.Fatalf("postgres portal cache len = %d, want 1", len(enricher.pgPortals))
	}

	execReq := dataEventWithPayload(
		model.ProtoPgSQL,
		609,
		40,
		24_000,
		pgSemanticMessage('E', pgSemanticExecuteBody("portal-secret-name")),
	)
	execReqMD := enricher.enrich(execReq, pod)
	if execReqMD.SemanticProtocol != model.SemanticProtocolPostgreSQL ||
		execReqMD.SemanticOperation != "INSERT" ||
		execReqMD.SemanticResource != parseReqMD.SemanticResource ||
		execReqMD.SemanticAttributes["command"] != "EXECUTE" ||
		execReqMD.SemanticAttributes["table"] != "accounts" ||
		execReqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("execute request metadata = %+v", execReqMD)
	}
}

func TestSemanticEnricherPostgreSQLExecuteFallsBackWithoutPortal(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "postgres-client-abc12-def34"

	execReq := dataEventWithPayload(
		model.ProtoPgSQL,
		605,
		36,
		40_000,
		pgSemanticMessage('E', pgSemanticExecuteBody("portal-secret-name")),
	)
	execMD := enricher.enrich(execReq, pod)
	if execMD.SemanticProtocol != model.SemanticProtocolPostgreSQL ||
		execMD.SemanticOperation != "EXECUTE" ||
		execMD.SemanticResource != "prepared" ||
		execMD.SemanticAttributes["command"] != "EXECUTE" {
		t.Fatalf("execute metadata without portal = %+v", execMD)
	}
}

func TestSemanticEnricherPostgreSQLTruncatedExecuteFallsBack(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "postgres-client-abc12-def34"

	payload := pgSemanticMessage('E', pgSemanticExecuteBody("portal-secret-name"))
	payload = payload[:len(payload)-4]
	execReq := dataEventWithPayload(model.ProtoPgSQL, 610, 41, 40_000, payload)
	execMD := enricher.enrich(execReq, pod)
	if execMD.SemanticProtocol != model.SemanticProtocolPostgreSQL ||
		execMD.SemanticOperation != "EXECUTE" ||
		execMD.SemanticResource != "prepared" ||
		execMD.SemanticAttributes["command"] != "EXECUTE" ||
		execMD.SemanticAttributes["truncated"] != "true" ||
		!execMD.SemanticTruncated {
		t.Fatalf("truncated execute metadata = %+v", execMD)
	}
}

func TestSemanticEnricherPostgreSQLBindErrorDoesNotCreatePortal(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "postgres-client-abc12-def34"
	key := semanticSQLKey{podName: pod, pid: 606, fd: 37, protocol: model.ProtoPgSQL}
	statementKey := pgsqlparse.Parse(pgSemanticMessage('P', pgSemanticParseBody("stmt-secret-name", "SELECT * FROM accounts"))).Request.StatementKey
	enricher.rememberPostgreSQLStatement(key, statementKey, semanticSQLEntry{
		protocol:        model.SemanticProtocolPostgreSQL,
		operation:       "SELECT",
		resource:        "query:prepared",
		command:         "PARSE",
		table:           "accounts",
		statementKey:    statementKey,
		hasStatementKey: true,
		expiresAt:       time.Now().Add(semanticPostgreSQLPreparedTTL),
	})

	bindReq := dataEventWithPayload(
		model.ProtoPgSQL,
		606,
		37,
		50_000,
		pgSemanticMessage('B', pgSemanticBindBody("portal-secret-name", "stmt-secret-name")),
	)
	bindMD := enricher.enrich(bindReq, pod)
	if bindMD.SemanticProtocol != "" || bindMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("bind metadata = %+v, want empty", bindMD)
	}

	bindErr := dataEventWithPayload(
		model.ProtoPgSQL,
		606,
		37,
		51_000,
		pgSemanticMessage('E', []byte("SERROR\x00C26000\x00Mmissing statement\x00\x00")),
	)
	bindErr.Direction = 1
	errMD := enricher.enrich(bindErr, pod)
	if errMD.SemanticProtocol != "" || errMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("bind error metadata = %+v, want empty", errMD)
	}
	if len(enricher.pgPortals) != 0 {
		t.Fatalf("postgres portal cache len = %d, want 0", len(enricher.pgPortals))
	}
}

func TestSemanticEnricherPostgreSQLMalformedResponseDoesNotPopRequest(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "postgres-client-abc12-def34"

	req := dataEventWithPayload(
		model.ProtoPgSQL,
		600,
		31,
		3_000,
		pgSemanticMessage('Q', []byte("SELECT * FROM accounts WHERE id = 1\x00")),
	)
	reqMD := enricher.enrich(req, pod)
	if reqMD.SemanticProtocol != model.SemanticProtocolPostgreSQL {
		t.Fatalf("request metadata = %+v, want postgres request", reqMD)
	}

	malformed := dataEventWithPayload(
		model.ProtoPgSQL,
		600,
		31,
		4_000,
		pgSemanticMessage('C', []byte("SELECT 1")),
	)
	malformed.Direction = 1
	malformedMD := enricher.enrich(malformed, pod)
	if malformedMD.SemanticProtocol != "" || malformedMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("malformed response metadata = %+v, want empty", malformedMD)
	}
	key := semanticSQLKey{podName: pod, pid: 600, fd: 31, protocol: model.ProtoPgSQL}
	if pending := len(enricher.sqlCache[key]); pending != 1 {
		t.Fatalf("pending postgres requests = %d, want 1", pending)
	}

	resp := dataEventWithPayload(
		model.ProtoPgSQL,
		600,
		31,
		8_000,
		pgSemanticMessage('C', []byte("SELECT 1\x00")),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, pod)
	if respMD.SemanticProtocol != model.SemanticProtocolPostgreSQL ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticResult != model.SemanticResultSuccess {
		t.Fatalf("response metadata = %+v", respMD)
	}
}

func TestSemanticEnricherPostgreSQLSameDirectionResponseDoesNotPopRequest(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "postgres-client-abc12-def34"

	req := dataEventWithPayload(
		model.ProtoPgSQL,
		607,
		38,
		3_000,
		pgSemanticMessage('Q', []byte("SELECT * FROM accounts WHERE id = 1\x00")),
	)
	req.Direction = 0
	reqMD := enricher.enrich(req, pod)
	if reqMD.SemanticProtocol != model.SemanticProtocolPostgreSQL ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("request metadata = %+v", reqMD)
	}

	sameDirectionResp := dataEventWithPayload(
		model.ProtoPgSQL,
		607,
		38,
		4_000,
		pgSemanticMessage('C', []byte("SELECT 1\x00")),
	)
	sameDirectionResp.Direction = 0
	sameDirectionMD := enricher.enrich(sameDirectionResp, pod)
	if sameDirectionMD.SemanticProtocol != "" || sameDirectionMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("same-direction postgres response metadata = %+v, want empty", sameDirectionMD)
	}
	key := semanticSQLKey{podName: pod, pid: 607, fd: 38, protocol: model.ProtoPgSQL}
	if pending := len(enricher.sqlCache[key]); pending != 1 {
		t.Fatalf("pending postgres requests = %d, want 1", pending)
	}

	resp := dataEventWithPayload(
		model.ProtoPgSQL,
		607,
		38,
		8_000,
		pgSemanticMessage('C', []byte("SELECT 1\x00")),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, pod)
	if respMD.SemanticProtocol != model.SemanticProtocolPostgreSQL ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticResult != model.SemanticResultSuccess ||
		respMD.LatencyNs != 5_000 {
		t.Fatalf("postgres response metadata = %+v", respMD)
	}
}

func TestSemanticEnricherPostgreSQLMsgResponseDoesNotCreateExecuteRequest(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "postgres-client-abc12-def34"

	resp := dataEventWithPayload(
		model.ProtoPgSQL,
		608,
		39,
		4_000,
		pgSemanticMessage('E', pgSemanticExecuteBody("portal-secret-name")),
	)
	resp.MsgType = model.MsgResponse
	resp.Direction = 1
	md := enricher.enrich(resp, pod)
	if md.SemanticProtocol != "" || md.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("response-shaped execute metadata = %+v, want empty", md)
	}
	key := semanticSQLKey{podName: pod, pid: 608, fd: 39, protocol: model.ProtoPgSQL}
	if pending := len(enricher.sqlCache[key]); pending != 0 {
		t.Fatalf("pending postgres requests = %d, want 0", pending)
	}
}

func TestSemanticEnricherPostgreSQLUnknownMsgTypeMalformedErrorDoesNotCreateExecuteRequest(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "postgres-client-abc12-def34"

	req := dataEventWithPayload(
		model.ProtoPgSQL,
		609,
		40,
		3_000,
		pgSemanticMessage('Q', []byte("SELECT * FROM accounts WHERE id = 1\x00")),
	)
	req.Direction = 0
	reqMD := enricher.enrich(req, pod)
	if reqMD.SemanticProtocol != model.SemanticProtocolPostgreSQL ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("request metadata = %+v", reqMD)
	}

	malformed := dataEventWithPayload(
		model.ProtoPgSQL,
		609,
		40,
		4_000,
		pgSemanticMessage('E', []byte("SERROR\x00C260")),
	)
	malformed.Direction = 1
	malformedMD := enricher.enrich(malformed, pod)
	if malformedMD.SemanticProtocol != "" || malformedMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("malformed postgres error metadata = %+v, want empty", malformedMD)
	}
	key := semanticSQLKey{podName: pod, pid: 609, fd: 40, protocol: model.ProtoPgSQL}
	if pending := len(enricher.sqlCache[key]); pending != 1 {
		t.Fatalf("pending postgres requests = %d, want 1", pending)
	}

	resp := dataEventWithPayload(
		model.ProtoPgSQL,
		609,
		40,
		8_000,
		pgSemanticMessage('C', []byte("SELECT 1\x00")),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, pod)
	if respMD.SemanticProtocol != model.SemanticProtocolPostgreSQL ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticResult != model.SemanticResultSuccess ||
		respMD.LatencyNs != 5_000 {
		t.Fatalf("postgres response metadata = %+v", respMD)
	}
}

func TestSemanticEnricherPostgreSQLErrorResponse(t *testing.T) {
	enricher := newSemanticEnricher()

	req := dataEventWithPayload(
		model.ProtoPgSQL,
		601,
		32,
		3_000,
		pgSemanticMessage('Q', []byte("INSERT INTO accounts VALUES (1)\x00")),
	)
	_ = enricher.enrich(req, "postgres-client-abc12-def34")

	resp := dataEventWithPayload(
		model.ProtoPgSQL,
		601,
		32,
		4_000,
		pgSemanticMessage('E', []byte("SERROR\x00C23505\x00Mduplicate key\x00\x00")),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, "postgres-client-abc12-def34")
	if respMD.SemanticProtocol != model.SemanticProtocolPostgreSQL ||
		respMD.SemanticOperation != "INSERT" ||
		respMD.SemanticStatus != "23505" ||
		respMD.SemanticStatusCode != 1 ||
		respMD.SemanticResult != model.SemanticResultError {
		t.Fatalf("response metadata = %+v", respMD)
	}
}

func TestSemanticEnricherMySQLResponseLatency(t *testing.T) {
	enricher := newSemanticEnricher()

	req := dataEventWithPayload(
		model.ProtoMySQL,
		610,
		41,
		5_000,
		mysqlSemanticPacket(append([]byte{0x03}, []byte("SELECT * FROM accounts WHERE token = 'secret' AND id = 123")...)),
	)
	reqMD := enricher.enrich(req, "mysql-client-abc12-def34")
	if reqMD.SemanticProtocol != model.SemanticProtocolMySQL ||
		reqMD.SemanticOperation != "SELECT" ||
		!strings.HasPrefix(reqMD.SemanticResource, "query:") ||
		reqMD.SemanticAttributes["command"] != "COM_QUERY" ||
		reqMD.SemanticAttributes["table"] != "accounts" {
		t.Fatalf("request metadata = %+v", reqMD)
	}
	for _, forbidden := range []string{"accounts", "secret", "123"} {
		if strings.Contains(reqMD.SemanticResource, forbidden) {
			t.Fatalf("request resource leaked %q: %q", forbidden, reqMD.SemanticResource)
		}
	}

	resp := dataEventWithPayload(
		model.ProtoMySQL,
		610,
		41,
		12_000,
		mysqlSemanticPacketWithSeq(1, []byte{0x00, 0x00, 0x00}),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, "mysql-client-abc12-def34")
	if respMD.SemanticProtocol != model.SemanticProtocolMySQL ||
		respMD.SemanticOperation != "SELECT" ||
		respMD.SemanticResource != reqMD.SemanticResource ||
		respMD.SemanticAttributes["operation"] != "SELECT" ||
		respMD.SemanticAttributes["command"] != "COM_QUERY" ||
		respMD.SemanticAttributes["table"] != "accounts" ||
		respMD.SemanticAttributes["status"] != "OK" ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticResult != model.SemanticResultSuccess {
		t.Fatalf("response metadata = %+v", respMD)
	}
	if respMD.LatencyNs != 7_000 {
		t.Fatalf("LatencyNs = %d, want 7000", respMD.LatencyNs)
	}
}

func TestSemanticEnricherMySQLStmtPrepareResponseLatency(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "mysql-client-abc12-def34"

	req := dataEventWithPayload(
		model.ProtoMySQL,
		612,
		45,
		11_000,
		mysqlSemanticPacket(append([]byte{0x16}, []byte("INSERT INTO accounts VALUES (1, 'secret-token')")...)),
	)
	reqMD := enricher.enrich(req, pod)
	if reqMD.SemanticProtocol != model.SemanticProtocolMySQL ||
		reqMD.SemanticOperation != "INSERT" ||
		!strings.HasPrefix(reqMD.SemanticResource, "query:") ||
		reqMD.SemanticAttributes["command"] != "COM_STMT_PREPARE" ||
		reqMD.SemanticAttributes["table"] != "accounts" ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("request metadata = %+v", reqMD)
	}
	for _, forbidden := range []string{"secret-token", "secret", "1"} {
		if strings.Contains(reqMD.SemanticResource, forbidden) ||
			strings.Contains(reqMD.SemanticAttributes["command"], forbidden) ||
			strings.Contains(reqMD.SemanticAttributes["status"], forbidden) {
			t.Fatalf("request metadata leaked %q: %+v", forbidden, reqMD)
		}
	}

	resp := dataEventWithPayload(
		model.ProtoMySQL,
		612,
		45,
		17_000,
		mysqlSemanticPacketWithSeq(1, []byte{0x00, 0x01, 0x00}),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, pod)
	if respMD.SemanticProtocol != model.SemanticProtocolMySQL ||
		respMD.SemanticOperation != "INSERT" ||
		respMD.SemanticResource != reqMD.SemanticResource ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticAttributes["command"] != "COM_STMT_PREPARE" ||
		respMD.SemanticAttributes["table"] != "accounts" ||
		respMD.SemanticResult != model.SemanticResultSuccess ||
		respMD.LatencyNs != 6_000 {
		t.Fatalf("response metadata = %+v", respMD)
	}
	for _, forbidden := range []string{"secret-token", "secret"} {
		if strings.Contains(respMD.SemanticResource, forbidden) ||
			strings.Contains(respMD.SemanticAttributes["command"], forbidden) ||
			strings.Contains(respMD.SemanticAttributes["status"], forbidden) {
			t.Fatalf("response metadata leaked %q: %+v", forbidden, respMD)
		}
	}
}

func TestSemanticEnricherMySQLStmtExecuteUsesPreparedMetadata(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "mysql-client-abc12-def34"
	statementID := uint32(0x11223344)

	prepareReq := dataEventWithPayload(
		model.ProtoMySQL,
		615,
		47,
		31_000,
		mysqlSemanticPacket(append([]byte{0x16}, []byte("INSERT INTO accounts VALUES (1, 'secret-token')")...)),
	)
	prepareReqMD := enricher.enrich(prepareReq, pod)
	if prepareReqMD.SemanticProtocol != model.SemanticProtocolMySQL ||
		prepareReqMD.SemanticOperation != "INSERT" ||
		!strings.HasPrefix(prepareReqMD.SemanticResource, "query:") ||
		prepareReqMD.SemanticAttributes["command"] != "COM_STMT_PREPARE" ||
		prepareReqMD.SemanticAttributes["table"] != "accounts" {
		t.Fatalf("prepare request metadata = %+v", prepareReqMD)
	}

	prepareResp := dataEventWithPayload(
		model.ProtoMySQL,
		615,
		47,
		33_000,
		mysqlSemanticPacketWithSeq(1, mysqlSemanticStmtPrepareOK(statementID)),
	)
	prepareResp.Direction = 1
	prepareRespMD := enricher.enrich(prepareResp, pod)
	if prepareRespMD.SemanticProtocol != model.SemanticProtocolMySQL ||
		prepareRespMD.SemanticOperation != "INSERT" ||
		prepareRespMD.SemanticResource != prepareReqMD.SemanticResource ||
		prepareRespMD.SemanticStatus != "OK" ||
		prepareRespMD.SemanticAttributes["command"] != "COM_STMT_PREPARE" ||
		prepareRespMD.SemanticAttributes["table"] != "accounts" ||
		prepareRespMD.LatencyNs != 2_000 {
		t.Fatalf("prepare response metadata = %+v", prepareRespMD)
	}
	if len(enricher.mysqlPrepared) != 1 {
		t.Fatalf("mysql prepared cache len = %d, want 1", len(enricher.mysqlPrepared))
	}

	execReq := dataEventWithPayload(
		model.ProtoMySQL,
		615,
		47,
		41_000,
		mysqlSemanticPacket(mysqlSemanticStmtExecuteBody(statementID, "secret-bind-value")),
	)
	execReqMD := enricher.enrich(execReq, pod)
	if execReqMD.SemanticProtocol != model.SemanticProtocolMySQL ||
		execReqMD.SemanticOperation != "INSERT" ||
		execReqMD.SemanticResource != prepareReqMD.SemanticResource ||
		execReqMD.SemanticAttributes["command"] != "COM_STMT_EXECUTE" ||
		execReqMD.SemanticAttributes["table"] != "accounts" ||
		execReqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("execute request metadata = %+v", execReqMD)
	}
	for _, forbidden := range []string{"secret-token", "secret-bind-value", "secret", "bind", "11223344"} {
		if strings.Contains(execReqMD.SemanticResource, forbidden) ||
			strings.Contains(execReqMD.SemanticAttributes["command"], forbidden) ||
			strings.Contains(execReqMD.SemanticAttributes["table"], forbidden) {
			t.Fatalf("execute request metadata leaked %q: %+v", forbidden, execReqMD)
		}
	}

	execResp := dataEventWithPayload(
		model.ProtoMySQL,
		615,
		47,
		45_000,
		mysqlSemanticPacketWithSeq(1, []byte{0x00, 0x00, 0x00}),
	)
	execResp.Direction = 1
	execRespMD := enricher.enrich(execResp, pod)
	if execRespMD.SemanticProtocol != model.SemanticProtocolMySQL ||
		execRespMD.SemanticOperation != "INSERT" ||
		execRespMD.SemanticResource != prepareReqMD.SemanticResource ||
		execRespMD.SemanticStatus != "OK" ||
		execRespMD.SemanticAttributes["command"] != "COM_STMT_EXECUTE" ||
		execRespMD.SemanticAttributes["table"] != "accounts" ||
		execRespMD.SemanticResult != model.SemanticResultSuccess ||
		execRespMD.LatencyNs != 4_000 {
		t.Fatalf("execute response metadata = %+v", execRespMD)
	}
	for _, forbidden := range []string{"secret-token", "secret-bind-value", "secret", "bind", "11223344"} {
		if strings.Contains(execRespMD.SemanticResource, forbidden) ||
			strings.Contains(execRespMD.SemanticAttributes["command"], forbidden) ||
			strings.Contains(execRespMD.SemanticAttributes["table"], forbidden) {
			t.Fatalf("execute response metadata leaked %q: %+v", forbidden, execRespMD)
		}
	}
}

func TestSemanticEnricherMySQLTruncatedStmtExecuteUsesPreparedMetadata(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "mysql-client-abc12-def34"
	statementID := uint32(0x11223344)
	key := semanticSQLKey{podName: pod, pid: 619, fd: 51, protocol: model.ProtoMySQL}
	enricher.rememberMySQLPrepared(key, statementID, semanticSQLEntry{
		protocol:  model.SemanticProtocolMySQL,
		operation: "INSERT",
		resource:  "query:prepared",
		command:   "COM_STMT_PREPARE",
		table:     "accounts",
		expiresAt: time.Now().Add(semanticMySQLPreparedTTL),
	})

	body := []byte{0x17, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(body[1:5], statementID)
	payload := mysqlSemanticPacket(body)
	payload[0] = 10
	execReq := dataEventWithPayload(model.ProtoMySQL, 619, 51, 41_000, payload)
	execMD := enricher.enrich(execReq, pod)
	if execMD.SemanticProtocol != model.SemanticProtocolMySQL ||
		execMD.SemanticOperation != "INSERT" ||
		execMD.SemanticResource != "query:prepared" ||
		execMD.SemanticAttributes["command"] != "COM_STMT_EXECUTE" ||
		execMD.SemanticAttributes["table"] != "accounts" ||
		execMD.SemanticAttributes["truncated"] != "true" ||
		!execMD.SemanticTruncated ||
		execMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("truncated execute metadata = %+v", execMD)
	}
}

func TestSemanticEnricherMySQLStmtCloseForgetsPreparedMetadata(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "mysql-client-abc12-def34"
	statementID := uint32(0x11223344)
	key := semanticSQLKey{podName: pod, pid: 616, fd: 48, protocol: model.ProtoMySQL}
	enricher.rememberMySQLPrepared(key, statementID, semanticSQLEntry{
		protocol:  model.SemanticProtocolMySQL,
		operation: "SELECT",
		resource:  "query:prepared",
		command:   "COM_STMT_PREPARE",
		table:     "accounts",
		expiresAt: time.Now().Add(semanticMySQLPreparedTTL),
	})

	closeReq := dataEventWithPayload(
		model.ProtoMySQL,
		616,
		48,
		51_000,
		mysqlSemanticPacket(mysqlSemanticStmtCloseBody(statementID)),
	)
	closeMD := enricher.enrich(closeReq, pod)
	if closeMD.SemanticProtocol != "" || closeMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("close metadata = %+v, want empty", closeMD)
	}
	if len(enricher.mysqlPrepared) != 0 {
		t.Fatalf("mysql prepared cache len = %d, want 0", len(enricher.mysqlPrepared))
	}

	execReq := dataEventWithPayload(
		model.ProtoMySQL,
		616,
		48,
		52_000,
		mysqlSemanticPacket(mysqlSemanticStmtExecuteBody(statementID, "secret-bind-value")),
	)
	execMD := enricher.enrich(execReq, pod)
	if execMD.SemanticProtocol != model.SemanticProtocolMySQL ||
		execMD.SemanticOperation != "EXECUTE" ||
		execMD.SemanticResource != "prepared" ||
		execMD.SemanticAttributes["command"] != "COM_STMT_EXECUTE" {
		t.Fatalf("execute metadata after close = %+v", execMD)
	}
}

func TestSemanticEnricherMySQLExpiredPreparedMetadataFallsBack(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "mysql-client-abc12-def34"
	statementID := uint32(0x11223344)
	enricher.mysqlPrepared[semanticMySQLPreparedKey{podName: pod, pid: 617, fd: 49, statementID: statementID}] = semanticSQLEntry{
		protocol:  model.SemanticProtocolMySQL,
		operation: "SELECT",
		resource:  "query:expired",
		command:   "COM_STMT_PREPARE",
		table:     "accounts",
		expiresAt: time.Now().Add(-time.Second),
	}

	execReq := dataEventWithPayload(
		model.ProtoMySQL,
		617,
		49,
		61_000,
		mysqlSemanticPacket(mysqlSemanticStmtExecuteBody(statementID, "secret-bind-value")),
	)
	execMD := enricher.enrich(execReq, pod)
	if execMD.SemanticProtocol != model.SemanticProtocolMySQL ||
		execMD.SemanticOperation != "EXECUTE" ||
		execMD.SemanticResource != "prepared" ||
		execMD.SemanticAttributes["command"] != "COM_STMT_EXECUTE" {
		t.Fatalf("execute metadata with expired prepared cache = %+v", execMD)
	}
	if len(enricher.mysqlPrepared) != 0 {
		t.Fatalf("mysql prepared cache len = %d, want 0", len(enricher.mysqlPrepared))
	}
}

func TestSemanticEnricherMySQLStmtExecuteResponseLatency(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "mysql-client-abc12-def34"
	execBody := mysqlSemanticStmtExecuteBody(0x11223344, "secret-bind-value")

	req := dataEventWithPayload(
		model.ProtoMySQL,
		614,
		46,
		21_000,
		mysqlSemanticPacket(execBody),
	)
	reqMD := enricher.enrich(req, pod)
	if reqMD.SemanticProtocol != model.SemanticProtocolMySQL ||
		reqMD.SemanticOperation != "EXECUTE" ||
		reqMD.SemanticResource != "prepared" ||
		reqMD.SemanticAttributes["command"] != "COM_STMT_EXECUTE" ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("request metadata = %+v", reqMD)
	}
	for _, forbidden := range []string{"secret-bind-value", "secret", "bind", "11223344"} {
		if strings.Contains(reqMD.SemanticResource, forbidden) ||
			strings.Contains(reqMD.SemanticAttributes["command"], forbidden) ||
			strings.Contains(reqMD.SemanticAttributes["status"], forbidden) {
			t.Fatalf("request metadata leaked %q: %+v", forbidden, reqMD)
		}
	}

	resp := dataEventWithPayload(
		model.ProtoMySQL,
		614,
		46,
		25_000,
		mysqlSemanticPacketWithSeq(1, []byte{0x00, 0x00, 0x00}),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, pod)
	if respMD.SemanticProtocol != model.SemanticProtocolMySQL ||
		respMD.SemanticOperation != "EXECUTE" ||
		respMD.SemanticResource != "prepared" ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticAttributes["command"] != "COM_STMT_EXECUTE" ||
		respMD.SemanticResult != model.SemanticResultSuccess ||
		respMD.LatencyNs != 4_000 {
		t.Fatalf("response metadata = %+v", respMD)
	}
	for _, forbidden := range []string{"secret-bind-value", "secret", "bind", "11223344"} {
		if strings.Contains(respMD.SemanticResource, forbidden) ||
			strings.Contains(respMD.SemanticAttributes["command"], forbidden) ||
			strings.Contains(respMD.SemanticAttributes["status"], forbidden) {
			t.Fatalf("response metadata leaked %q: %+v", forbidden, respMD)
		}
	}
}

func TestSemanticEnricherMySQLErrorResponse(t *testing.T) {
	enricher := newSemanticEnricher()

	req := dataEventWithPayload(
		model.ProtoMySQL,
		611,
		42,
		5_000,
		mysqlSemanticPacket(append([]byte{0x03}, []byte("INSERT INTO accounts VALUES (1)")...)),
	)
	_ = enricher.enrich(req, "mysql-client-abc12-def34")

	resp := dataEventWithPayload(
		model.ProtoMySQL,
		611,
		42,
		6_000,
		mysqlSemanticPacketWithSeq(1, []byte{0xff, 0x62, 0x04, '#', '2', '3', '0', '0', '0'}),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, "mysql-client-abc12-def34")
	if respMD.SemanticProtocol != model.SemanticProtocolMySQL ||
		respMD.SemanticOperation != "INSERT" ||
		respMD.SemanticStatus != "23000" ||
		respMD.SemanticStatusCode != 1122 ||
		respMD.SemanticResult != model.SemanticResultError {
		t.Fatalf("response metadata = %+v", respMD)
	}
}

func TestSemanticEnricherMySQLUnsupportedCommandDoesNotPopPending(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "mysql-client-abc12-def34"

	req := dataEventWithPayload(
		model.ProtoMySQL,
		612,
		43,
		5_000,
		mysqlSemanticPacket(append([]byte{0x03}, []byte("SELECT * FROM accounts WHERE id = 1")...)),
	)
	reqMD := enricher.enrich(req, pod)
	if reqMD.SemanticProtocol != model.SemanticProtocolMySQL ||
		reqMD.SemanticOperation != "SELECT" ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("request metadata = %+v", reqMD)
	}

	unsupported := dataEventWithPayload(
		model.ProtoMySQL,
		612,
		43,
		6_000,
		mysqlSemanticPacket([]byte{0x19, 0, 0, 0, 1}),
	)
	unsupportedMD := enricher.enrich(unsupported, pod)
	if unsupportedMD.SemanticProtocol != "" || unsupportedMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("unsupported command metadata = %+v, want empty", unsupportedMD)
	}

	resp := dataEventWithPayload(
		model.ProtoMySQL,
		612,
		43,
		9_000,
		mysqlSemanticPacketWithSeq(1, []byte{0x00, 0x00, 0x00}),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, pod)
	if respMD.SemanticProtocol != model.SemanticProtocolMySQL ||
		respMD.SemanticOperation != "SELECT" ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticResult != model.SemanticResultSuccess {
		t.Fatalf("response metadata = %+v", respMD)
	}
	if respMD.LatencyNs != 4_000 {
		t.Fatalf("LatencyNs = %d, want 4000", respMD.LatencyNs)
	}
}

func TestSemanticEnricherMySQLMalformedResponseDoesNotPopPending(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "mysql-client-abc12-def34"

	req := dataEventWithPayload(
		model.ProtoMySQL,
		613,
		44,
		5_000,
		mysqlSemanticPacket(append([]byte{0x03}, []byte("SELECT * FROM accounts WHERE id = 1")...)),
	)
	reqMD := enricher.enrich(req, pod)
	if reqMD.SemanticProtocol != model.SemanticProtocolMySQL ||
		reqMD.SemanticOperation != "SELECT" ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("request metadata = %+v", reqMD)
	}

	malformed := dataEventWithPayload(
		model.ProtoMySQL,
		613,
		44,
		6_000,
		mysqlSemanticPacketWithSeq(1, []byte{0xff, 0x62}),
	)
	malformed.Direction = 1
	malformedMD := enricher.enrich(malformed, pod)
	if malformedMD.SemanticProtocol != "" || malformedMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("malformed response metadata = %+v, want empty", malformedMD)
	}
	key := semanticSQLKey{podName: pod, pid: 613, fd: 44, protocol: model.ProtoMySQL}
	if pending := len(enricher.sqlCache[key]); pending != 1 {
		t.Fatalf("pending mysql requests = %d, want 1", pending)
	}

	resp := dataEventWithPayload(
		model.ProtoMySQL,
		613,
		44,
		9_000,
		mysqlSemanticPacketWithSeq(1, []byte{0x00, 0x00, 0x00}),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, pod)
	if respMD.SemanticProtocol != model.SemanticProtocolMySQL ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticResult != model.SemanticResultSuccess {
		t.Fatalf("response metadata = %+v", respMD)
	}
}

func TestSemanticEnricherMySQLNonZeroSequenceRequestLikeResponseDoesNotCreateRequest(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "mysql-client-abc12-def34"

	req := dataEventWithPayload(
		model.ProtoMySQL,
		619,
		51,
		5_000,
		mysqlSemanticPacket(append([]byte{0x03}, []byte("SELECT * FROM accounts WHERE id = 1")...)),
	)
	req.Direction = 0
	reqMD := enricher.enrich(req, pod)
	if reqMD.SemanticProtocol != model.SemanticProtocolMySQL ||
		reqMD.SemanticOperation != "SELECT" ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("request metadata = %+v", reqMD)
	}

	requestLikeResponse := dataEventWithPayload(
		model.ProtoMySQL,
		619,
		51,
		6_000,
		mysqlSemanticPacketWithSeq(1, append([]byte{0x03}, []byte("INSERT INTO accounts VALUES (1)")...)),
	)
	requestLikeResponse.Direction = 1
	requestLikeMD := enricher.enrich(requestLikeResponse, pod)
	if requestLikeMD.SemanticProtocol != "" || requestLikeMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("request-like mysql response metadata = %+v, want empty", requestLikeMD)
	}
	key := semanticSQLKey{podName: pod, pid: 619, fd: 51, protocol: model.ProtoMySQL}
	if pending := len(enricher.sqlCache[key]); pending != 1 {
		t.Fatalf("pending mysql requests = %d, want 1", pending)
	}

	resp := dataEventWithPayload(
		model.ProtoMySQL,
		619,
		51,
		9_000,
		mysqlSemanticPacketWithSeq(1, []byte{0x00, 0x00, 0x00}),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, pod)
	if respMD.SemanticProtocol != model.SemanticProtocolMySQL ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticResult != model.SemanticResultSuccess ||
		respMD.LatencyNs != 4_000 {
		t.Fatalf("mysql response metadata = %+v", respMD)
	}
}

func TestSemanticEnricherMySQLSameDirectionResponseDoesNotPopPending(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "mysql-client-abc12-def34"

	req := dataEventWithPayload(
		model.ProtoMySQL,
		618,
		50,
		5_000,
		mysqlSemanticPacket(append([]byte{0x03}, []byte("SELECT * FROM accounts WHERE id = 1")...)),
	)
	req.Direction = 0
	reqMD := enricher.enrich(req, pod)
	if reqMD.SemanticProtocol != model.SemanticProtocolMySQL ||
		reqMD.SemanticOperation != "SELECT" ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("request metadata = %+v", reqMD)
	}

	sameDirectionResp := dataEventWithPayload(
		model.ProtoMySQL,
		618,
		50,
		6_000,
		mysqlSemanticPacketWithSeq(1, []byte{0x00, 0x00, 0x00}),
	)
	sameDirectionResp.Direction = 0
	sameDirectionMD := enricher.enrich(sameDirectionResp, pod)
	if sameDirectionMD.SemanticProtocol != "" || sameDirectionMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("same-direction mysql response metadata = %+v, want empty", sameDirectionMD)
	}
	key := semanticSQLKey{podName: pod, pid: 618, fd: 50, protocol: model.ProtoMySQL}
	if pending := len(enricher.sqlCache[key]); pending != 1 {
		t.Fatalf("pending mysql requests = %d, want 1", pending)
	}

	resp := dataEventWithPayload(
		model.ProtoMySQL,
		618,
		50,
		9_000,
		mysqlSemanticPacketWithSeq(1, []byte{0x00, 0x00, 0x00}),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, pod)
	if respMD.SemanticProtocol != model.SemanticProtocolMySQL ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticResult != model.SemanticResultSuccess ||
		respMD.LatencyNs != 4_000 {
		t.Fatalf("mysql response metadata = %+v", respMD)
	}
}

func TestSemanticEnricherKafkaResponseLatency(t *testing.T) {
	enricher := newSemanticEnricher()

	req := dataEventWithPayload(
		model.ProtoKafka,
		620,
		51,
		7_000,
		kafkaSemanticProduceRequest(77, "orders.secret-tenant"),
	)
	reqMD := enricher.enrich(req, "kafka-client-abc12-def34")
	if reqMD.SemanticProtocol != model.SemanticProtocolKafka ||
		reqMD.SemanticOperation != "PRODUCE" ||
		reqMD.SemanticResource != "topic:orders.secret-tenant" ||
		reqMD.SemanticAttributes["api"] != "PRODUCE" ||
		reqMD.SemanticAttributes["direction"] != "producer" ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("request metadata = %+v", reqMD)
	}
	for _, forbidden := range []string{"record-payload", "client-a"} {
		if strings.Contains(reqMD.SemanticResource, forbidden) {
			t.Fatalf("request resource leaked %q: %q", forbidden, reqMD.SemanticResource)
		}
	}

	resp := dataEventWithPayload(
		model.ProtoKafka,
		620,
		51,
		15_000,
		kafkaSemanticProduceResponse(77, "orders.secret-tenant", 0),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, "kafka-client-abc12-def34")
	if respMD.SemanticProtocol != model.SemanticProtocolKafka ||
		respMD.SemanticOperation != "PRODUCE" ||
		respMD.SemanticResource != reqMD.SemanticResource ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticAttributes["api"] != "PRODUCE" ||
		respMD.SemanticAttributes["direction"] != "producer" ||
		respMD.SemanticAttributes["topic"] != "orders.secret-tenant" ||
		respMD.SemanticAttributes["status"] != "OK" ||
		respMD.SemanticResult != model.SemanticResultSuccess {
		t.Fatalf("response metadata = %+v", respMD)
	}
	if respMD.LatencyNs != 8_000 {
		t.Fatalf("LatencyNs = %d, want 8000", respMD.LatencyNs)
	}
}

func TestSemanticEnricherKafkaFlexibleResponseLatency(t *testing.T) {
	enricher := newSemanticEnricher()

	req := dataEventWithPayload(
		model.ProtoKafka,
		624,
		55,
		7_000,
		kafkaSemanticFlexibleProduceRequest(88, "orders.secret-tenant"),
	)
	reqMD := enricher.enrich(req, "kafka-client-abc12-def34")
	if reqMD.SemanticProtocol != model.SemanticProtocolKafka ||
		reqMD.SemanticOperation != "PRODUCE" ||
		reqMD.SemanticResource != "topic:orders.secret-tenant" ||
		reqMD.SemanticAttributes["api"] != "PRODUCE" ||
		reqMD.SemanticAttributes["direction"] != "producer" ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("request metadata = %+v", reqMD)
	}
	for _, forbidden := range []string{"record-payload", "client-a"} {
		if strings.Contains(reqMD.SemanticResource, forbidden) {
			t.Fatalf("request resource leaked %q: %q", forbidden, reqMD.SemanticResource)
		}
	}

	resp := dataEventWithPayload(
		model.ProtoKafka,
		624,
		55,
		16_000,
		kafkaSemanticFlexibleProduceResponse(88, "orders.secret-tenant", 0),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, "kafka-client-abc12-def34")
	if respMD.SemanticProtocol != model.SemanticProtocolKafka ||
		respMD.SemanticOperation != "PRODUCE" ||
		respMD.SemanticResource != reqMD.SemanticResource ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticAttributes["direction"] != "producer" ||
		respMD.SemanticResult != model.SemanticResultSuccess {
		t.Fatalf("response metadata = %+v", respMD)
	}
	if respMD.LatencyNs != 9_000 {
		t.Fatalf("LatencyNs = %d, want 9000", respMD.LatencyNs)
	}
}

func TestSemanticEnricherKafkaErrorResponse(t *testing.T) {
	enricher := newSemanticEnricher()

	req := dataEventWithPayload(
		model.ProtoKafka,
		621,
		52,
		7_000,
		kafkaSemanticProduceRequest(78, "orders"),
	)
	_ = enricher.enrich(req, "kafka-client-abc12-def34")

	resp := dataEventWithPayload(
		model.ProtoKafka,
		621,
		52,
		8_000,
		kafkaSemanticProduceResponse(78, "orders", 3),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, "kafka-client-abc12-def34")
	if respMD.SemanticProtocol != model.SemanticProtocolKafka ||
		respMD.SemanticOperation != "PRODUCE" ||
		respMD.SemanticStatus != "ERROR_3" ||
		respMD.SemanticStatusCode != 3 ||
		respMD.SemanticAttributes["direction"] != "producer" ||
		respMD.SemanticResult != model.SemanticResultError {
		t.Fatalf("response metadata = %+v", respMD)
	}
}

func TestSemanticEnricherKafkaFetchResponseLatency(t *testing.T) {
	enricher := newSemanticEnricher()

	req := dataEventWithPayload(
		model.ProtoKafka,
		625,
		56,
		7_000,
		kafkaSemanticFetchRequest(90, "orders.secret-tenant"),
	)
	reqMD := enricher.enrich(req, "kafka-consumer-abc12-def34")
	if reqMD.SemanticProtocol != model.SemanticProtocolKafka ||
		reqMD.SemanticOperation != "FETCH" ||
		reqMD.SemanticResource != "topic:orders.secret-tenant" ||
		reqMD.SemanticAttributes["api"] != "FETCH" ||
		reqMD.SemanticAttributes["direction"] != "consumer" ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("request metadata = %+v", reqMD)
	}
	for _, forbidden := range []string{"record-payload", "client-a"} {
		if strings.Contains(reqMD.SemanticResource, forbidden) {
			t.Fatalf("request resource leaked %q: %q", forbidden, reqMD.SemanticResource)
		}
	}

	resp := dataEventWithPayload(
		model.ProtoKafka,
		625,
		56,
		15_000,
		kafkaSemanticFetchResponse(90, "orders.secret-tenant", 0),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, "kafka-consumer-abc12-def34")
	if respMD.SemanticProtocol != model.SemanticProtocolKafka ||
		respMD.SemanticOperation != "FETCH" ||
		respMD.SemanticResource != reqMD.SemanticResource ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticAttributes["api"] != "FETCH" ||
		respMD.SemanticAttributes["direction"] != "consumer" ||
		respMD.SemanticAttributes["topic"] != "orders.secret-tenant" ||
		respMD.SemanticAttributes["status"] != "OK" ||
		respMD.SemanticResult != model.SemanticResultSuccess {
		t.Fatalf("response metadata = %+v", respMD)
	}
	if respMD.LatencyNs != 8_000 {
		t.Fatalf("LatencyNs = %d, want 8000", respMD.LatencyNs)
	}
	for _, forbidden := range []string{"record-payload", "client-a"} {
		if strings.Contains(respMD.SemanticResource, forbidden) ||
			strings.Contains(respMD.SemanticStatus, forbidden) {
			t.Fatalf("response metadata leaked %q: %+v", forbidden, respMD)
		}
	}
}

func TestSemanticEnricherKafkaSkipsUnmatchedResponse(t *testing.T) {
	enricher := newSemanticEnricher()

	resp := dataEventWithPayload(
		model.ProtoKafka,
		622,
		53,
		8_000,
		kafkaSemanticProduceResponse(79, "orders", 0),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, "kafka-client-abc12-def34")
	if respMD.SemanticProtocol != "" || respMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("unmatched response metadata = %+v, want empty", respMD)
	}
}

func TestSemanticEnricherKafkaRejectsRequestWithoutTopic(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "kafka-client-abc12-def34"

	body := make([]byte, 0, 32)
	body = binary.BigEndian.AppendUint16(body, uint16(kafkaparse.APIProduce))
	body = binary.BigEndian.AppendUint16(body, 2)
	body = binary.BigEndian.AppendUint32(body, 81)
	body = append(body, kafkaSemanticString("client-a")...)
	body = binary.BigEndian.AppendUint16(body, 1)
	body = binary.BigEndian.AppendUint32(body, 1000)
	body = binary.BigEndian.AppendUint32(body, 0) // topic_data count
	req := dataEventWithPayload(model.ProtoKafka, 622, 53, 7_000, kafkaSemanticFrame(body))

	md := enricher.enrich(req, pod)
	if md.SemanticProtocol != "" || md.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("topicless request metadata = %+v, want empty", md)
	}
	key := semanticKafkaKey{podName: pod, pid: 622, fd: 53, correlationID: 81}
	if _, ok := enricher.kafkaCache[key]; ok {
		t.Fatal("topicless kafka request created pending cache entry")
	}
}

func TestSemanticEnricherKafkaMatchesTopiclessResponseByDirection(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "kafka-client-abc12-def34"
	key := semanticKafkaKey{podName: pod, pid: 622, fd: 53, correlationID: 79}
	enricher.setKafka(key, semanticKafkaEntry{
		apiKey:     kafkaparse.APIProduce,
		apiVersion: 2,
		operation:  "PRODUCE",
		resource:   "api:PRODUCE",
		direction:  0,
		timestamp:  1_000,
		expiresAt:  time.Now().Add(semanticCacheTTL),
	})

	resp := dataEventWithPayload(
		model.ProtoKafka,
		622,
		53,
		8_000,
		kafkaSemanticProduceResponse(79, "orders", 0),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, pod)
	if respMD.SemanticProtocol != model.SemanticProtocolKafka ||
		respMD.SemanticResource != "api:PRODUCE" ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticResult != model.SemanticResultSuccess ||
		respMD.LatencyNs != 7_000 {
		t.Fatalf("topicless response match metadata = %+v", respMD)
	}
	if _, ok := enricher.kafkaCache[key]; ok {
		t.Fatal("topicless kafka cache entry was not popped by matched response")
	}
}

func TestSemanticEnricherKafkaSameDirectionAvoidsTopiclessResponseMatch(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "kafka-client-abc12-def34"
	key := semanticKafkaKey{podName: pod, pid: 622, fd: 53, correlationID: 79}
	enricher.setKafka(key, semanticKafkaEntry{
		apiKey:     kafkaparse.APIProduce,
		apiVersion: 2,
		operation:  "PRODUCE",
		resource:   "api:PRODUCE",
		direction:  0,
		timestamp:  1_000,
		expiresAt:  time.Now().Add(semanticCacheTTL),
	})

	req := dataEventWithPayload(
		model.ProtoKafka,
		622,
		53,
		8_000,
		kafkaSemanticProduceRequest(79, "orders"),
	)
	req.Direction = 0
	reqMD := enricher.enrich(req, pod)
	if reqMD.SemanticProtocol != model.SemanticProtocolKafka ||
		reqMD.SemanticResource != "topic:orders" ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("same-direction request metadata = %+v", reqMD)
	}
}

func TestSemanticEnricherKafkaRequestMsgTypeAvoidsResponseMisclassification(t *testing.T) {
	enricher := newSemanticEnricher()

	pending := dataEventWithPayload(
		model.ProtoKafka,
		623,
		54,
		1_000,
		kafkaSemanticProduceRequest(2, "old-topic"),
	)
	pending.MsgType = model.MsgRequest
	_ = enricher.enrich(pending, "kafka-client-abc12-def34")

	req := dataEventWithPayload(
		model.ProtoKafka,
		623,
		54,
		2_000,
		kafkaSemanticProduceRequest(100, "new-topic"),
	)
	req.MsgType = model.MsgRequest
	reqMD := enricher.enrich(req, "kafka-client-abc12-def34")
	if reqMD.SemanticProtocol != model.SemanticProtocolKafka ||
		reqMD.SemanticResource != "topic:new-topic" ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("request metadata = %+v", reqMD)
	}
}

func TestSemanticEnricherKafkaUnknownMsgTypeKeepsRequestCorrelation(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "kafka-client-abc12-def34"

	pending := dataEventWithPayload(
		model.ProtoKafka,
		627,
		58,
		1_000,
		kafkaSemanticProduceRequest(2, "old-topic"),
	)
	_ = enricher.enrich(pending, pod)

	req := dataEventWithPayload(
		model.ProtoKafka,
		627,
		58,
		2_000,
		kafkaSemanticProduceRequest(100, "new-topic"),
	)
	reqMD := enricher.enrich(req, pod)
	if reqMD.SemanticProtocol != model.SemanticProtocolKafka ||
		reqMD.SemanticResource != "topic:new-topic" ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("unknown msg_type request metadata = %+v", reqMD)
	}

	resp := dataEventWithPayload(
		model.ProtoKafka,
		627,
		58,
		3_000,
		kafkaSemanticProduceResponse(2, "old-topic", 0),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, pod)
	if respMD.SemanticProtocol != model.SemanticProtocolKafka ||
		respMD.SemanticResource != "topic:old-topic" ||
		respMD.SemanticStatus != "OK" ||
		respMD.LatencyNs != 2_000 {
		t.Fatalf("old response metadata = %+v", respMD)
	}
}

func TestSemanticEnricherKafkaUnknownMsgTypeMalformedResponseDoesNotCreateRequest(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "kafka-client-abc12-def34"

	pending := dataEventWithPayload(
		model.ProtoKafka,
		628,
		59,
		1_000,
		kafkaSemanticProduceRequest(2, "old-topic"),
	)
	pending.Direction = 0
	pendingMD := enricher.enrich(pending, pod)
	if pendingMD.SemanticProtocol != model.SemanticProtocolKafka ||
		pendingMD.SemanticResource != "topic:old-topic" ||
		pendingMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("pending request metadata = %+v", pendingMD)
	}

	malformed := dataEventWithPayload(
		model.ProtoKafka,
		628,
		59,
		2_000,
		kafkaSemanticProduceRequest(100, "new-topic"),
	)
	malformed.Direction = 1
	malformedMD := enricher.enrich(malformed, pod)
	if malformedMD.SemanticProtocol != "" || malformedMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("malformed kafka response metadata = %+v, want empty", malformedMD)
	}
	oldKey := semanticKafkaKey{podName: pod, pid: 628, fd: 59, correlationID: 2}
	if _, ok := enricher.kafkaCache[oldKey]; !ok {
		t.Fatal("old pending kafka request was dropped")
	}
	newKey := semanticKafkaKey{podName: pod, pid: 628, fd: 59, correlationID: 100}
	if _, ok := enricher.kafkaCache[newKey]; ok {
		t.Fatal("malformed kafka response created a new request cache entry")
	}

	resp := dataEventWithPayload(
		model.ProtoKafka,
		628,
		59,
		3_000,
		kafkaSemanticProduceResponse(2, "old-topic", 0),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, pod)
	if respMD.SemanticProtocol != model.SemanticProtocolKafka ||
		respMD.SemanticResource != "topic:old-topic" ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticResult != model.SemanticResultSuccess ||
		respMD.LatencyNs != 2_000 {
		t.Fatalf("old response metadata = %+v", respMD)
	}
}

func TestSemanticEnricherKafkaSkipsUnsupportedSemanticAPI(t *testing.T) {
	enricher := newSemanticEnricher()

	req := dataEventWithPayload(
		model.ProtoKafka,
		626,
		57,
		7_000,
		kafkaSemanticMetadataRequest(91, "orders.secret-tenant"),
	)
	reqMD := enricher.enrich(req, "kafka-client-abc12-def34")
	if reqMD.SemanticProtocol != "" || reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("metadata request semantic metadata = %+v, want empty", reqMD)
	}
	if len(enricher.kafkaCache) != 0 {
		t.Fatalf("kafka cache size = %d, want 0", len(enricher.kafkaCache))
	}
}

func TestSemanticEnricherAMQPPublish(t *testing.T) {
	enricher := newSemanticEnricher()

	ev := dataEventWithPayload(
		model.ProtoAMQP,
		630,
		61,
		9_000,
		amqpSemanticPublishFrame("events", "tenant.order.created"),
	)
	md := enricher.enrich(ev, "amqp-client-abc12-def34")
	if md.SemanticProtocol != model.SemanticProtocolAMQP ||
		md.SemanticOperation != "PUBLISH" ||
		md.SemanticResource != "routing:tenant.order.created" ||
		md.SemanticStatus != "OBSERVED" ||
		md.SemanticResult != model.SemanticResultObserved ||
		md.SemanticAttributes["direction"] != "producer" ||
		md.SemanticAttributes["exchange"] != "events" ||
		md.SemanticAttributes["routing_key"] != "tenant.order.created" {
		t.Fatalf("metadata = %+v", md)
	}
}

func TestSemanticEnricherAMQPDeliver(t *testing.T) {
	enricher := newSemanticEnricher()

	ev := dataEventWithPayload(
		model.ProtoAMQP,
		630,
		61,
		9_100,
		amqpSemanticDeliverFrame("events", "tenant.order.created"),
	)
	md := enricher.enrich(ev, "amqp-consumer-abc12-def34")
	if md.SemanticProtocol != model.SemanticProtocolAMQP ||
		md.SemanticOperation != "DELIVER" ||
		md.SemanticResource != "routing:tenant.order.created" ||
		md.SemanticStatus != "OBSERVED" ||
		md.SemanticResult != model.SemanticResultObserved ||
		md.SemanticAttributes["direction"] != "consumer" ||
		md.SemanticAttributes["exchange"] != "events" ||
		md.SemanticAttributes["routing_key"] != "tenant.order.created" {
		t.Fatalf("metadata = %+v", md)
	}
	if strings.Contains(md.SemanticResource, "consumer-a") {
		t.Fatalf("amqp deliver metadata leaked consumer tag: %+v", md)
	}
}

func TestSemanticEnricherAMQPReturnError(t *testing.T) {
	enricher := newSemanticEnricher()

	ev := dataEventWithPayload(
		model.ProtoAMQP,
		631,
		62,
		9_500,
		amqpSemanticReturnFrame(312, "NO_ROUTE secret-token", "events", "tenant.order.created"),
	)
	md := enricher.enrich(ev, "amqp-client-abc12-def34")
	if md.SemanticProtocol != model.SemanticProtocolAMQP ||
		md.SemanticOperation != "RETURN" ||
		md.SemanticResource != "routing:tenant.order.created" ||
		md.SemanticStatus != "RETURN_312" ||
		md.SemanticStatusCode != 312 ||
		md.SemanticResult != model.SemanticResultError ||
		md.SemanticAttributes["status_code"] != "312" ||
		md.SemanticAttributes["routing_key"] != "tenant.order.created" {
		t.Fatalf("metadata = %+v", md)
	}
	if strings.Contains(md.SemanticResource, "secret-token") || strings.Contains(md.SemanticStatus, "secret-token") {
		t.Fatalf("amqp error metadata leaked reply text: %+v", md)
	}
}

func TestSemanticEnricherAMQPCloseClearsOnlyMatchingState(t *testing.T) {
	for _, tc := range []struct {
		name       string
		connection bool
		code       uint16
	}{
		{"normal-channel", false, 200}, {"error-channel", false, 404},
		{"normal-connection", true, 200}, {"error-connection", true, 320},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enricher := newSemanticEnricher()
			base := semanticAMQPChannelKey{podName: "amqp-pod", pid: 100, fd: 10, channel: 1}
			otherChannel, otherFD, otherPID, otherPod := base, base, base, base
			otherChannel.channel = 2
			otherFD.fd = 11
			otherPID.pid = 101
			otherPod.podName = "other-pod"
			for _, key := range []semanticAMQPChannelKey{base, otherChannel, otherFD, otherPID, otherPod} {
				enricher.setAMQPChannel(key, semanticAMQPChannelState{nextSeq: 2, expiresAt: time.Now().Add(semanticCacheTTL)})
				enricher.setAMQPPublish(semanticAMQPPublishKey{podName: key.podName, pid: key.pid, fd: key.fd, channel: key.channel, seq: 1}, semanticAMQPPublishEntry{
					operation: "PUBLISH", resource: "routing:old", timestamp: 100, direction: 0, expiresAt: time.Now().Add(semanticCacheTTL),
				})
			}
			channel := uint16(1)
			if tc.connection {
				channel = 0
			}
			ev := dataEventWithPayload(model.ProtoAMQP, 100, 10, 200, amqpSemanticCloseFrame(channel, tc.connection, tc.code))
			md := enricher.enrich(ev, base.podName)
			if tc.code == 200 {
				if hasSemanticTraceMetadata(md) || shouldSendTraceEvent(model.ProtoAMQP, md) {
					t.Fatalf("normal close produced a semantic metric candidate: %+v", md)
				}
			} else if md.SemanticResult != model.SemanticResultError || md.SemanticStatusCode != int32(tc.code) {
				t.Fatalf("error close was lost: %+v", md)
			}
			for _, key := range []semanticAMQPChannelKey{base, otherChannel, otherFD, otherPID, otherPod} {
				keep := key != base && (!tc.connection || key == otherFD || key == otherPID || key == otherPod)
				_, stateOK := enricher.amqpChannels[key]
				_, pendingOK := enricher.amqpCache[semanticAMQPPublishKey{podName: key.podName, pid: key.pid, fd: key.fd, channel: key.channel, seq: 1}]
				if stateOK != keep || pendingOK != keep {
					t.Fatalf("key=%+v state=%v pending=%v want kept=%v", key, stateOK, pendingOK, keep)
				}
			}
			ack := dataEventWithPayload(model.ProtoAMQP, 100, 10, 300, amqpSemanticAckFrame(1, 1, false))
			ack.Direction = 1
			if got := enricher.enrich(ack, base.podName); hasSemanticTraceMetadata(got) {
				t.Fatalf("stale ACK completed a closed-channel publish: %+v", got)
			}
			selectEvent := dataEventWithPayload(model.ProtoAMQP, 100, 10, 400, amqpSemanticConfirmSelectFrame(1))
			enricher.enrich(selectEvent, base.podName)
			if enricher.amqpChannels[base].nextSeq != 1 {
				t.Fatal("reopened channel did not restart its publish sequence")
			}
			publish := dataEventWithPayload(model.ProtoAMQP, 100, 10, 500, amqpSemanticPublishFrame("events", "new.route"))
			enricher.enrich(publish, base.podName)
			ack.TimestampNs = 700
			got := enricher.enrich(ack, base.podName)
			if got.SemanticResult != model.SemanticResultSuccess || got.SemanticResource != "routing:new.route" || got.LatencyNs != 200 {
				t.Fatalf("new ACK did not complete the new publish: %+v", got)
			}
		})
	}
}

func TestSemanticEnricherAMQPConfirmAckLatency(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "amqp-client-abc12-def34"

	selectEv := dataEventWithPayload(
		model.ProtoAMQP,
		632,
		63,
		9_000,
		amqpSemanticConfirmSelectFrame(1),
	)
	if md := enricher.enrich(selectEv, pod); md.SemanticProtocol != "" {
		t.Fatalf("confirm select metadata = %+v, want empty", md)
	}

	req := dataEventWithPayload(
		model.ProtoAMQP,
		632,
		63,
		10_000,
		amqpSemanticPublishFrame("events", "tenant.order.created"),
	)
	req.Direction = 0
	reqMD := enricher.enrich(req, pod)
	if reqMD.SemanticProtocol != model.SemanticProtocolAMQP ||
		reqMD.SemanticOperation != "PUBLISH" ||
		reqMD.SemanticResource != "routing:tenant.order.created" ||
		reqMD.SemanticResult != model.SemanticResultUnknown ||
		reqMD.SemanticAttributes["direction"] != "producer" ||
		reqMD.SemanticAttributes["exchange"] != "events" ||
		reqMD.SemanticAttributes["routing_key"] != "tenant.order.created" {
		t.Fatalf("request metadata = %+v", reqMD)
	}

	resp := dataEventWithPayload(
		model.ProtoAMQP,
		632,
		63,
		16_500,
		amqpSemanticAckFrame(1, 1, false),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, pod)
	if respMD.SemanticProtocol != model.SemanticProtocolAMQP ||
		respMD.SemanticOperation != "PUBLISH" ||
		respMD.SemanticResource != reqMD.SemanticResource ||
		respMD.SemanticStatus != "ACK" ||
		respMD.SemanticResult != model.SemanticResultSuccess ||
		respMD.SemanticAttributes["method"] != "PUBLISH" ||
		respMD.SemanticAttributes["direction"] != "producer" ||
		respMD.SemanticAttributes["exchange"] != "events" ||
		respMD.SemanticAttributes["status"] != "ACK" ||
		respMD.SemanticAttributes["routing_key"] != "tenant.order.created" {
		t.Fatalf("response metadata = %+v", respMD)
	}
	if respMD.LatencyNs != 6_500 {
		t.Fatalf("LatencyNs = %d, want 6500", respMD.LatencyNs)
	}
	assertNoSemanticAttributes(t, reqMD.SemanticAttributes, "channel", "delivery_tag", "multiple")
	assertNoSemanticAttributes(t, respMD.SemanticAttributes, "channel", "delivery_tag", "multiple")
}

func assertNoSemanticAttributes(t *testing.T, attrs map[string]string, keys ...string) {
	t.Helper()
	for _, key := range keys {
		if _, ok := attrs[key]; ok {
			t.Fatalf("semantic attribute %q should not be exposed: %+v", key, attrs)
		}
	}
}

func TestSemanticAttributesIncludeResponseTruncation(t *testing.T) {
	cases := map[string]map[string]string{
		"sql": sqlAttributes(semanticSQLEntry{
			operation: "SELECT",
			resource:  "query:abc",
			table:     "orders",
		}, "OK", true),
		"kafka": kafkaAttributes(semanticKafkaEntry{
			operation: "PRODUCE",
			resource:  "topic:orders",
			topic:     "orders",
		}, "OK", true),
		"amqp": amqpPublishAttributes(semanticAMQPPublishEntry{
			operation:  "PUBLISH",
			resource:   "routing:orders.created",
			exchange:   "events",
			routingKey: "orders.created",
		}, "ACK", true),
		"nats": natsAttributes(semanticNATSEntry{
			operation: "REQUEST",
			resource:  "subject:svc.lookup",
			subject:   "svc.lookup",
			replyTo:   "_INBOX.reply.1",
		}, "OK", true),
		"mongo": mongoAttributes(semanticMongoEntry{
			command:    "FIND",
			database:   "nefi",
			collection: "orders",
		}, "OK", true),
		"cql": cqlAttributes(semanticCQLEntry{
			operation: "SELECT",
			keyspace:  "nefi_demo",
			table:     "orders",
		}, "OK", true),
	}
	for name, attrs := range cases {
		if attrs["truncated"] != "true" {
			t.Fatalf("%s truncated attribute = %q in %+v, want true", name, attrs["truncated"], attrs)
		}
	}

	standalone := semanticStandaloneMetadata(
		model.SemanticProtocolAMQP,
		"RETURN",
		"routing:orders.created",
		"RETURN_312",
		312,
		true,
		true,
		nil,
	)
	if !standalone.SemanticTruncated || standalone.SemanticAttributes["truncated"] != "true" {
		t.Fatalf("standalone truncation metadata = %+v", standalone)
	}
}

func TestSemanticEnricherAMQPConfirmNackAndMultipleAck(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "amqp-client-abc12-def34"

	_ = enricher.enrich(dataEventWithPayload(model.ProtoAMQP, 633, 64, 10_000, amqpSemanticConfirmSelectFrame(1)), pod)
	pubOne := dataEventWithPayload(model.ProtoAMQP, 633, 64, 11_000, amqpSemanticPublishFrame("events", "tenant.one"))
	pubOne.Direction = 0
	_ = enricher.enrich(pubOne, pod)
	pubTwo := dataEventWithPayload(model.ProtoAMQP, 633, 64, 12_000, amqpSemanticPublishFrame("events", "tenant.two"))
	pubTwo.Direction = 0
	_ = enricher.enrich(pubTwo, pod)

	resp := dataEventWithPayload(model.ProtoAMQP, 633, 64, 20_000, amqpSemanticNackFrame(1, 2, true))
	resp.Direction = 1
	respMD := enricher.enrich(resp, pod)
	if respMD.SemanticProtocol != model.SemanticProtocolAMQP ||
		respMD.SemanticOperation != "PUBLISH" ||
		respMD.SemanticResource != "routing:tenant.two" ||
		respMD.SemanticStatus != "NACK" ||
		respMD.SemanticStatusCode != 1 ||
		respMD.SemanticResult != model.SemanticResultError {
		t.Fatalf("nack metadata = %+v", respMD)
	}
	if respMD.LatencyNs != 8_000 {
		t.Fatalf("LatencyNs = %d, want 8000", respMD.LatencyNs)
	}
	if len(enricher.amqpCache) != 0 {
		t.Fatalf("amqp cache len = %d, want 0 after multiple nack", len(enricher.amqpCache))
	}
}

func TestSemanticEnricherAMQPSameDirectionAckDoesNotClosePublishConfirm(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "amqp-client-abc12-def34"

	_ = enricher.enrich(dataEventWithPayload(model.ProtoAMQP, 635, 66, 9_000, amqpSemanticConfirmSelectFrame(1)), pod)

	req := dataEventWithPayload(model.ProtoAMQP, 635, 66, 10_000, amqpSemanticPublishFrame("events", "tenant.order.created"))
	req.Direction = 0
	reqMD := enricher.enrich(req, pod)
	if reqMD.SemanticProtocol != model.SemanticProtocolAMQP ||
		reqMD.SemanticOperation != "PUBLISH" ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("publish metadata = %+v", reqMD)
	}

	consumerAck := dataEventWithPayload(model.ProtoAMQP, 635, 66, 11_000, amqpSemanticAckFrame(1, 1, false))
	consumerAck.Direction = 0
	consumerAckMD := enricher.enrich(consumerAck, pod)
	if consumerAckMD.SemanticProtocol != "" || consumerAckMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("same-direction ack metadata = %+v, want empty", consumerAckMD)
	}
	if len(enricher.amqpCache) != 1 {
		t.Fatalf("amqp cache len = %d, want pending publish preserved", len(enricher.amqpCache))
	}

	brokerAck := dataEventWithPayload(model.ProtoAMQP, 635, 66, 16_000, amqpSemanticAckFrame(1, 1, false))
	brokerAck.Direction = 1
	brokerAckMD := enricher.enrich(brokerAck, pod)
	if brokerAckMD.SemanticProtocol != model.SemanticProtocolAMQP ||
		brokerAckMD.SemanticOperation != "PUBLISH" ||
		brokerAckMD.SemanticResource != reqMD.SemanticResource ||
		brokerAckMD.SemanticStatus != "ACK" ||
		brokerAckMD.SemanticResult != model.SemanticResultSuccess ||
		brokerAckMD.LatencyNs != 6_000 {
		t.Fatalf("broker ack metadata = %+v", brokerAckMD)
	}
	if len(enricher.amqpCache) != 0 {
		t.Fatalf("amqp cache len = %d, want empty after broker confirm", len(enricher.amqpCache))
	}
}

func TestSemanticEnricherAMQPUnmatchedAckIsIgnored(t *testing.T) {
	enricher := newSemanticEnricher()

	md := enricher.enrich(
		dataEventWithPayload(model.ProtoAMQP, 634, 65, 10_000, amqpSemanticAckFrame(1, 99, false)),
		"amqp-client-abc12-def34",
	)
	if md.SemanticProtocol != "" || md.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("unmatched ack metadata = %+v, want empty", md)
	}
}

func TestSemanticEnricherAMQPMultipleAckCleansEarlierPublishesWithoutExactMatch(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "amqp-client-abc12-def34"

	_ = enricher.enrich(dataEventWithPayload(model.ProtoAMQP, 636, 67, 9_000, amqpSemanticConfirmSelectFrame(1)), pod)
	pubOne := dataEventWithPayload(model.ProtoAMQP, 636, 67, 10_000, amqpSemanticPublishFrame("events", "tenant.one"))
	pubOne.Direction = 0
	_ = enricher.enrich(pubOne, pod)
	pubTwo := dataEventWithPayload(model.ProtoAMQP, 636, 67, 11_000, amqpSemanticPublishFrame("events", "tenant.two"))
	pubTwo.Direction = 0
	_ = enricher.enrich(pubTwo, pod)
	if len(enricher.amqpCache) != 2 {
		t.Fatalf("amqp cache len before ack = %d, want 2", len(enricher.amqpCache))
	}

	ack := dataEventWithPayload(model.ProtoAMQP, 636, 67, 15_000, amqpSemanticAckFrame(1, 3, true))
	ack.Direction = 1
	ackMD := enricher.enrich(ack, pod)
	if ackMD.SemanticProtocol != "" || ackMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("multiple ack without exact match metadata = %+v, want empty", ackMD)
	}
	if len(enricher.amqpCache) != 0 {
		t.Fatalf("amqp cache len after multiple ack = %d, want 0", len(enricher.amqpCache))
	}
}

func TestSemanticEnricherNATSPublishAndError(t *testing.T) {
	enricher := newSemanticEnricher()

	pub := dataEventWithPayload(
		model.ProtoNATS,
		640,
		71,
		10_000,
		[]byte("PUB tenant.orders 14\r\nsecret-payload\r\n"),
	)
	pubMD := enricher.enrich(pub, "nats-client-abc12-def34")
	if pubMD.SemanticProtocol != model.SemanticProtocolNATS ||
		pubMD.SemanticOperation != "PUBLISH" ||
		pubMD.SemanticResource != "subject:tenant.orders" ||
		pubMD.SemanticResult != model.SemanticResultObserved ||
		pubMD.SemanticAttributes["direction"] != "producer" {
		t.Fatalf("publish metadata = %+v", pubMD)
	}
	if strings.Contains(pubMD.SemanticResource, "secret-payload") {
		t.Fatalf("publish resource leaked payload: %q", pubMD.SemanticResource)
	}

	errEv := dataEventWithPayload(
		model.ProtoNATS,
		640,
		71,
		11_000,
		[]byte("-ERR 'authorization violation'\r\n"),
	)
	errMD := enricher.enrich(errEv, "nats-client-abc12-def34")
	if errMD.SemanticProtocol != model.SemanticProtocolNATS ||
		errMD.SemanticOperation != "ERROR" ||
		errMD.SemanticStatusCode != 1 ||
		errMD.SemanticStatus != "ERROR" ||
		errMD.SemanticResult != model.SemanticResultError ||
		errMD.SemanticAttributes["status"] != "ERROR" {
		t.Fatalf("error metadata = %+v", errMD)
	}
}

func TestSemanticEnricherNATSRequestReplyLatency(t *testing.T) {
	enricher := newSemanticEnricher()

	req := dataEventWithPayload(
		model.ProtoNATS,
		641,
		72,
		20_000,
		[]byte("PUB svc.lookup _INBOX.reply.1 14\r\nsecret-payload\r\n"),
	)
	req.Direction = 0
	reqMD := enricher.enrich(req, "nats-client-abc12-def34")
	if reqMD.SemanticProtocol != model.SemanticProtocolNATS ||
		reqMD.SemanticOperation != "REQUEST" ||
		reqMD.SemanticResource != "subject:svc.lookup" ||
		reqMD.SemanticResult != model.SemanticResultUnknown ||
		reqMD.SemanticAttributes["direction"] != "producer" ||
		reqMD.SemanticAttributes["subject"] != "svc.lookup" ||
		reqMD.SemanticAttributes["reply_to"] != "_INBOX.reply.1" {
		t.Fatalf("request metadata = %+v", reqMD)
	}
	if strings.Contains(reqMD.SemanticResource, "secret-payload") {
		t.Fatalf("request resource leaked payload: %q", reqMD.SemanticResource)
	}

	resp := dataEventWithPayload(
		model.ProtoNATS,
		641,
		72,
		27_500,
		[]byte("MSG _INBOX.reply.1 sid-1 15\r\nsecret-response\r\n"),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, "nats-client-abc12-def34")
	if respMD.SemanticProtocol != model.SemanticProtocolNATS ||
		respMD.SemanticOperation != "REQUEST" ||
		respMD.SemanticResource != reqMD.SemanticResource ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticResult != model.SemanticResultSuccess ||
		respMD.SemanticAttributes["command"] != "REQUEST" ||
		respMD.SemanticAttributes["direction"] != "producer" ||
		respMD.SemanticAttributes["subject"] != "svc.lookup" ||
		respMD.SemanticAttributes["status"] != "OK" ||
		respMD.SemanticAttributes["reply_to"] != "_INBOX.reply.1" {
		t.Fatalf("response metadata = %+v", respMD)
	}
	if respMD.LatencyNs != 7_500 {
		t.Fatalf("LatencyNs = %d, want 7500", respMD.LatencyNs)
	}
	if strings.Contains(respMD.SemanticResource, "secret-response") {
		t.Fatalf("response resource leaked payload: %q", respMD.SemanticResource)
	}
}

func TestSemanticEnricherNATSSameDirectionMessageDoesNotCloseRequest(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "nats-client-abc12-def34"

	req := dataEventWithPayload(
		model.ProtoNATS,
		643,
		74,
		20_000,
		[]byte("PUB svc.lookup _INBOX.reply.1 14\r\nsecret-payload\r\n"),
	)
	req.Direction = 0
	reqMD := enricher.enrich(req, pod)
	if reqMD.SemanticProtocol != model.SemanticProtocolNATS ||
		reqMD.SemanticOperation != "REQUEST" ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("request metadata = %+v", reqMD)
	}

	sameDirectionMsg := dataEventWithPayload(
		model.ProtoNATS,
		643,
		74,
		21_000,
		[]byte("MSG _INBOX.reply.1 sid-1 15\r\nsecret-response\r\n"),
	)
	sameDirectionMsg.Direction = 0
	sameDirectionMD := enricher.enrich(sameDirectionMsg, pod)
	if sameDirectionMD.SemanticProtocol != model.SemanticProtocolNATS ||
		sameDirectionMD.SemanticOperation != "MESSAGE" ||
		sameDirectionMD.SemanticResource != "subject:_INBOX.reply.1" ||
		sameDirectionMD.SemanticResult != model.SemanticResultObserved ||
		sameDirectionMD.LatencyNs != 0 {
		t.Fatalf("same-direction message metadata = %+v", sameDirectionMD)
	}
	key := semanticNATSKey{podName: pod, pid: 643, fd: 74, replyTo: "_INBOX.reply.1"}
	if _, ok := enricher.natsCache[key]; !ok {
		t.Fatal("same-direction NATS message closed pending request")
	}

	reply := dataEventWithPayload(
		model.ProtoNATS,
		643,
		74,
		27_500,
		[]byte("MSG _INBOX.reply.1 sid-1 15\r\nsecret-response\r\n"),
	)
	reply.Direction = 1
	replyMD := enricher.enrich(reply, pod)
	if replyMD.SemanticProtocol != model.SemanticProtocolNATS ||
		replyMD.SemanticOperation != "REQUEST" ||
		replyMD.SemanticResource != reqMD.SemanticResource ||
		replyMD.SemanticStatus != "OK" ||
		replyMD.SemanticResult != model.SemanticResultSuccess ||
		replyMD.LatencyNs != 7_500 {
		t.Fatalf("reply metadata = %+v", replyMD)
	}
}

func TestSemanticEnricherNATSSkipsUnmatchedReplyMessage(t *testing.T) {
	enricher := newSemanticEnricher()

	resp := dataEventWithPayload(
		model.ProtoNATS,
		642,
		73,
		20_000,
		[]byte("MSG _INBOX.missing sid-1 15\r\nsecret-response\r\n"),
	)
	respMD := enricher.enrich(resp, "nats-client-abc12-def34")
	if respMD.SemanticProtocol != model.SemanticProtocolNATS ||
		respMD.SemanticOperation != "MESSAGE" ||
		respMD.SemanticResource != "subject:_INBOX.missing" ||
		respMD.SemanticResult != model.SemanticResultObserved ||
		respMD.SemanticAttributes["direction"] != "consumer" ||
		respMD.LatencyNs != 0 {
		t.Fatalf("unmatched response metadata = %+v", respMD)
	}
}

func TestSemanticEnricherNATSSkipsBodyFragmentBeforeProtocolLikeLine(t *testing.T) {
	enricher := newSemanticEnricher()

	ev := dataEventWithPayload(
		model.ProtoNATS,
		644,
		75,
		20_000,
		[]byte("secret-body-fragment\r\nPUB tenant.orders 14\r\nsecret-payload\r\n"),
	)
	md := enricher.enrich(ev, "nats-client-abc12-def34")
	if md.SemanticProtocol != "" || md.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("body fragment metadata = %+v, want empty", md)
	}
	if len(enricher.natsCache) != 0 {
		t.Fatalf("nats cache len = %d, want 0", len(enricher.natsCache))
	}
}

func TestSemanticEnricherMongoOPMsgResponseLatency(t *testing.T) {
	enricher := newSemanticEnricher()

	req := dataEventWithPayload(
		model.ProtoMongo,
		650,
		81,
		12_000,
		mongoSemanticOPMsgWithIDs(101, 0, "find", "orders", "secret-token"),
	)
	reqMD := enricher.enrich(req, "mongo-client-abc12-def34")
	if reqMD.SemanticProtocol != model.SemanticProtocolMongoDB ||
		reqMD.SemanticOperation != "FIND" ||
		reqMD.SemanticResource != "collection:orders" ||
		reqMD.SemanticResult != model.SemanticResultUnknown ||
		reqMD.SemanticAttributes["database"] != "nefi" ||
		reqMD.SemanticAttributes["collection"] != "orders" {
		t.Fatalf("request metadata = %+v", reqMD)
	}
	if strings.Contains(reqMD.SemanticResource, "secret-token") {
		t.Fatalf("mongo request resource leaked document value: %q", reqMD.SemanticResource)
	}

	resp := dataEventWithPayload(
		model.ProtoMongo,
		650,
		81,
		18_500,
		mongoSemanticOPMsgResponse(201, 101, 1, 0, "secret-response"),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, "mongo-client-abc12-def34")
	if respMD.SemanticProtocol != model.SemanticProtocolMongoDB ||
		respMD.SemanticOperation != "FIND" ||
		respMD.SemanticResource != reqMD.SemanticResource ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticResult != model.SemanticResultSuccess ||
		respMD.SemanticAttributes["command"] != "FIND" ||
		respMD.SemanticAttributes["database"] != "nefi" ||
		respMD.SemanticAttributes["collection"] != "orders" ||
		respMD.SemanticAttributes["status"] != "OK" {
		t.Fatalf("response metadata = %+v", respMD)
	}
	if respMD.LatencyNs != 6_500 {
		t.Fatalf("LatencyNs = %d, want 6500", respMD.LatencyNs)
	}
	if strings.Contains(respMD.SemanticResource, "secret-response") {
		t.Fatalf("mongo response resource leaked document value: %q", respMD.SemanticResource)
	}
}

func TestSemanticEnricherMongoOPMsgSkipsDocumentSequences(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "mongo-client-abc12-def34"

	req := dataEventWithPayload(
		model.ProtoMongo,
		650,
		81,
		12_000,
		mongoSemanticOPMsgWithSequenceBeforeBody(108, 0, "find", "orders", "secret-command"),
	)
	reqMD := enricher.enrich(req, pod)
	if reqMD.SemanticProtocol != model.SemanticProtocolMongoDB ||
		reqMD.SemanticOperation != "FIND" ||
		reqMD.SemanticResource != "collection:orders" ||
		reqMD.SemanticAttributes["database"] != "nefi" ||
		reqMD.SemanticAttributes["collection"] != "orders" {
		t.Fatalf("request metadata = %+v", reqMD)
	}
	for _, forbidden := range []string{"secret-doc", "secret-token", "secret-command"} {
		if strings.Contains(reqMD.SemanticResource, forbidden) ||
			strings.Contains(reqMD.SemanticAttributes["collection"], forbidden) {
			t.Fatalf("request leaked document sequence value %q: %+v", forbidden, reqMD)
		}
	}

	resp := dataEventWithPayload(
		model.ProtoMongo,
		650,
		81,
		18_500,
		mongoSemanticOPMsgResponseWithSequenceBeforeBody(208, 108, 1, 0, "secret-response"),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, pod)
	if respMD.SemanticProtocol != model.SemanticProtocolMongoDB ||
		respMD.SemanticOperation != "FIND" ||
		respMD.SemanticResource != reqMD.SemanticResource ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticResult != model.SemanticResultSuccess ||
		respMD.SemanticAttributes["status"] != "OK" {
		t.Fatalf("response metadata = %+v", respMD)
	}
	if respMD.LatencyNs != 6_500 {
		t.Fatalf("LatencyNs = %d, want 6500", respMD.LatencyNs)
	}
	for _, forbidden := range []string{"secret-response-doc", "secret-token", "secret-response"} {
		if strings.Contains(respMD.SemanticResource, forbidden) ||
			strings.Contains(respMD.SemanticAttributes["status"], forbidden) {
			t.Fatalf("response leaked document sequence value %q: %+v", forbidden, respMD)
		}
	}
}

func TestSemanticEnricherMongoShortOPReplyDoesNotPopRequest(t *testing.T) {
	enricher := newSemanticEnricher()
	podName := "mongo-client-abc12-def34"

	req := dataEventWithPayload(
		model.ProtoMongo,
		650,
		81,
		12_000,
		mongoSemanticOPMsgWithIDs(104, 0, "find", "orders", "secret-token"),
	)
	reqMD := enricher.enrich(req, podName)
	if reqMD.SemanticProtocol != model.SemanticProtocolMongoDB {
		t.Fatalf("request metadata = %+v, want mongo request", reqMD)
	}

	shortResp := dataEventWithPayload(
		model.ProtoMongo,
		650,
		81,
		13_000,
		mongoSemanticHeader(1, 204, 104, make([]byte, 19)),
	)
	shortResp.Direction = 1
	shortMD := enricher.enrich(shortResp, podName)
	if shortMD.SemanticProtocol != "" || shortMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("short OP_REPLY metadata = %+v, want empty", shortMD)
	}
	key := semanticMongoKey{podName: podName, pid: 650, fd: 81, requestID: 104}
	if _, ok := enricher.mongoCache[key]; !ok {
		t.Fatal("short OP_REPLY response popped pending mongo request")
	}

	resp := dataEventWithPayload(
		model.ProtoMongo,
		650,
		81,
		18_500,
		mongoSemanticOPMsgResponse(205, 104, 1, 0, "secret-response"),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, podName)
	if respMD.SemanticProtocol != model.SemanticProtocolMongoDB ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticResult != model.SemanticResultSuccess {
		t.Fatalf("response metadata = %+v", respMD)
	}
}

func TestSemanticEnricherMongoSameDirectionResponseDoesNotPopRequest(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "mongo-client-abc12-def34"

	req := dataEventWithPayload(
		model.ProtoMongo,
		654,
		85,
		12_000,
		mongoSemanticOPMsgWithIDs(106, 0, "find", "orders", "secret-token"),
	)
	req.Direction = 0
	reqMD := enricher.enrich(req, pod)
	if reqMD.SemanticProtocol != model.SemanticProtocolMongoDB ||
		reqMD.SemanticOperation != "FIND" ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("request metadata = %+v", reqMD)
	}

	sameDirectionResp := dataEventWithPayload(
		model.ProtoMongo,
		654,
		85,
		13_000,
		mongoSemanticOPMsgResponse(206, 106, 1, 0, "secret-response"),
	)
	sameDirectionResp.Direction = 0
	sameDirectionMD := enricher.enrich(sameDirectionResp, pod)
	if sameDirectionMD.SemanticProtocol != "" || sameDirectionMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("same-direction mongo response metadata = %+v, want empty", sameDirectionMD)
	}
	key := semanticMongoKey{podName: pod, pid: 654, fd: 85, requestID: 106}
	if _, ok := enricher.mongoCache[key]; !ok {
		t.Fatal("same-direction MongoDB response closed pending request")
	}

	resp := dataEventWithPayload(
		model.ProtoMongo,
		654,
		85,
		18_500,
		mongoSemanticOPMsgResponse(207, 106, 1, 0, "secret-response"),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, pod)
	if respMD.SemanticProtocol != model.SemanticProtocolMongoDB ||
		respMD.SemanticOperation != "FIND" ||
		respMD.SemanticResource != reqMD.SemanticResource ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticResult != model.SemanticResultSuccess ||
		respMD.LatencyNs != 6_500 {
		t.Fatalf("response metadata = %+v", respMD)
	}
}

func TestSemanticEnricherMongoErrorResponse(t *testing.T) {
	enricher := newSemanticEnricher()

	req := dataEventWithPayload(
		model.ProtoMongo,
		651,
		82,
		12_000,
		mongoSemanticOPMsgWithIDs(102, 0, "insert", "orders", "secret-token"),
	)
	_ = enricher.enrich(req, "mongo-client-abc12-def34")

	resp := dataEventWithPayload(
		model.ProtoMongo,
		651,
		82,
		13_000,
		mongoSemanticOPMsgResponse(202, 102, 0, 13, "secret-response"),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, "mongo-client-abc12-def34")
	if respMD.SemanticProtocol != model.SemanticProtocolMongoDB ||
		respMD.SemanticOperation != "INSERT" ||
		respMD.SemanticStatus != "ERROR" ||
		respMD.SemanticStatusCode != 13 ||
		respMD.SemanticResult != model.SemanticResultError {
		t.Fatalf("response metadata = %+v", respMD)
	}
}

func TestSemanticEnricherMongoSkipsUnmatchedResponse(t *testing.T) {
	enricher := newSemanticEnricher()

	resp := dataEventWithPayload(
		model.ProtoMongo,
		652,
		83,
		13_000,
		mongoSemanticOPMsgResponse(203, 999, 1, 0, ""),
	)
	respMD := enricher.enrich(resp, "mongo-client-abc12-def34")
	if respMD.SemanticProtocol != "" || respMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("unmatched response metadata = %+v, want empty", respMD)
	}
}

func TestSemanticEnricherMongoSkipsCompressedFrames(t *testing.T) {
	enricher := newSemanticEnricher()

	req := dataEventWithPayload(
		model.ProtoMongo,
		653,
		84,
		12_000,
		mongoSemanticHeader(2012, 103, 0, []byte{1, 2, 3, 4}),
	)
	reqMD := enricher.enrich(req, "mongo-client-abc12-def34")
	if reqMD.SemanticProtocol != "" || reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("compressed request metadata = %+v, want empty", reqMD)
	}

	resp := dataEventWithPayload(
		model.ProtoMongo,
		653,
		84,
		13_000,
		mongoSemanticHeader(2012, 203, 103, []byte{1, 2, 3, 4}),
	)
	respMD := enricher.enrich(resp, "mongo-client-abc12-def34")
	if respMD.SemanticProtocol != "" || respMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("compressed response metadata = %+v, want empty", respMD)
	}
	if len(enricher.mongoCache) != 0 {
		t.Fatalf("mongo cache len = %d, want 0", len(enricher.mongoCache))
	}
}

func TestSemanticEnricherCQLResponseLatency(t *testing.T) {
	enricher := newSemanticEnricher()

	req := dataEventWithPayload(
		model.ProtoCQL,
		660,
		91,
		20_000,
		cqlSemanticFrame(false, 7, 0x07, cqlSemanticLongString("SELECT * FROM nefi_demo.accounts WHERE token = 'secret' AND id = 123")),
	)
	reqMD := enricher.enrich(req, "cql-client-abc12-def34")
	if reqMD.SemanticProtocol != model.SemanticProtocolCassandra ||
		reqMD.SemanticOperation != "SELECT" ||
		!strings.HasPrefix(reqMD.SemanticResource, "query:") ||
		reqMD.SemanticAttributes["keyspace"] != "nefi_demo" ||
		reqMD.SemanticAttributes["table"] != "accounts" ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("request metadata = %+v", reqMD)
	}
	for _, forbidden := range []string{"secret", "123"} {
		if strings.Contains(reqMD.SemanticResource, forbidden) {
			t.Fatalf("request resource leaked %q: %q", forbidden, reqMD.SemanticResource)
		}
	}

	resp := dataEventWithPayload(
		model.ProtoCQL,
		660,
		91,
		29_000,
		cqlSemanticFrame(true, 7, 0x08, []byte{0, 0, 0, 1}),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, "cql-client-abc12-def34")
	if respMD.SemanticProtocol != model.SemanticProtocolCassandra ||
		respMD.SemanticOperation != "SELECT" ||
		respMD.SemanticResource != reqMD.SemanticResource ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticAttributes["operation"] != "SELECT" ||
		respMD.SemanticAttributes["keyspace"] != "nefi_demo" ||
		respMD.SemanticAttributes["table"] != "accounts" ||
		respMD.SemanticAttributes["status"] != "OK" ||
		respMD.SemanticResult != model.SemanticResultSuccess {
		t.Fatalf("response metadata = %+v", respMD)
	}
	if respMD.LatencyNs != 9_000 {
		t.Fatalf("LatencyNs = %d, want 9000", respMD.LatencyNs)
	}
}

func TestSemanticEnricherCQLShortResultDoesNotPopRequest(t *testing.T) {
	enricher := newSemanticEnricher()
	podName := "cql-client-abc12-def34"

	req := dataEventWithPayload(
		model.ProtoCQL,
		660,
		91,
		20_000,
		cqlSemanticFrame(false, 7, 0x07, cqlSemanticLongString("SELECT * FROM nefi_demo.accounts")),
	)
	reqMD := enricher.enrich(req, podName)
	if reqMD.SemanticProtocol != model.SemanticProtocolCassandra {
		t.Fatalf("request metadata = %+v, want cql request", reqMD)
	}

	shortResp := dataEventWithPayload(
		model.ProtoCQL,
		660,
		91,
		21_000,
		cqlSemanticFrame(true, 7, 0x08, []byte{0, 0, 0}),
	)
	shortResp.Direction = 1
	shortMD := enricher.enrich(shortResp, podName)
	if shortMD.SemanticProtocol != "" || shortMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("short result metadata = %+v, want empty", shortMD)
	}
	key := semanticCQLKey{podName: podName, pid: 660, fd: 91, streamID: 7}
	if _, ok := enricher.cqlCache[key]; !ok {
		t.Fatal("short result response popped pending cql request")
	}

	resp := dataEventWithPayload(
		model.ProtoCQL,
		660,
		91,
		29_000,
		cqlSemanticFrame(true, 7, 0x08, []byte{0, 0, 0, 1}),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, podName)
	if respMD.SemanticProtocol != model.SemanticProtocolCassandra ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticResult != model.SemanticResultSuccess {
		t.Fatalf("response metadata = %+v", respMD)
	}
}

func TestSemanticEnricherCQLShortErrorDoesNotPopRequest(t *testing.T) {
	enricher := newSemanticEnricher()
	podName := "cql-client-abc12-def34"

	req := dataEventWithPayload(
		model.ProtoCQL,
		660,
		91,
		20_000,
		cqlSemanticFrame(false, 13, 0x07, cqlSemanticLongString("SELECT * FROM nefi_demo.accounts")),
	)
	reqMD := enricher.enrich(req, podName)
	if reqMD.SemanticProtocol != model.SemanticProtocolCassandra {
		t.Fatalf("request metadata = %+v, want cql request", reqMD)
	}

	shortResp := dataEventWithPayload(
		model.ProtoCQL,
		660,
		91,
		21_000,
		cqlSemanticFrame(true, 13, 0x00, []byte{0, 0, 0x10}),
	)
	shortResp.Direction = 1
	shortMD := enricher.enrich(shortResp, podName)
	if shortMD.SemanticProtocol != "" || shortMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("short error metadata = %+v, want empty", shortMD)
	}
	key := semanticCQLKey{podName: podName, pid: 660, fd: 91, streamID: 13}
	if _, ok := enricher.cqlCache[key]; !ok {
		t.Fatal("short error response popped pending cql request")
	}

	resp := dataEventWithPayload(
		model.ProtoCQL,
		660,
		91,
		29_000,
		cqlSemanticFrame(true, 13, 0x00, []byte{0, 0, 0x10, 0x00}),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, podName)
	if respMD.SemanticProtocol != model.SemanticProtocolCassandra ||
		respMD.SemanticStatus != "ERROR_4096" ||
		respMD.SemanticStatusCode != 4096 ||
		respMD.SemanticResult != model.SemanticResultError {
		t.Fatalf("response metadata = %+v", respMD)
	}
}

func TestSemanticEnricherCQLSameDirectionResponseDoesNotPopRequest(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "cql-client-abc12-def34"

	req := dataEventWithPayload(
		model.ProtoCQL,
		664,
		95,
		20_000,
		cqlSemanticFrame(false, 12, 0x07, cqlSemanticLongString("SELECT * FROM nefi_demo.accounts")),
	)
	req.Direction = 0
	reqMD := enricher.enrich(req, pod)
	if reqMD.SemanticProtocol != model.SemanticProtocolCassandra ||
		reqMD.SemanticOperation != "SELECT" ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("request metadata = %+v", reqMD)
	}

	sameDirectionResp := dataEventWithPayload(
		model.ProtoCQL,
		664,
		95,
		21_000,
		cqlSemanticFrame(true, 12, 0x08, []byte{0, 0, 0, 1}),
	)
	sameDirectionResp.Direction = 0
	sameDirectionMD := enricher.enrich(sameDirectionResp, pod)
	if sameDirectionMD.SemanticProtocol != "" || sameDirectionMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("same-direction cql response metadata = %+v, want empty", sameDirectionMD)
	}
	key := semanticCQLKey{podName: pod, pid: 664, fd: 95, streamID: 12}
	if _, ok := enricher.cqlCache[key]; !ok {
		t.Fatal("same-direction CQL response closed pending request")
	}

	resp := dataEventWithPayload(
		model.ProtoCQL,
		664,
		95,
		29_000,
		cqlSemanticFrame(true, 12, 0x08, []byte{0, 0, 0, 1}),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, pod)
	if respMD.SemanticProtocol != model.SemanticProtocolCassandra ||
		respMD.SemanticOperation != "SELECT" ||
		respMD.SemanticResource != reqMD.SemanticResource ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticResult != model.SemanticResultSuccess ||
		respMD.LatencyNs != 9_000 {
		t.Fatalf("response metadata = %+v", respMD)
	}
}

func TestSemanticEnricherCQLFlaggedResponseDoesNotPopRequest(t *testing.T) {
	enricher := newSemanticEnricher()
	pod := "cql-client-abc12-def34"

	req := dataEventWithPayload(
		model.ProtoCQL,
		665,
		96,
		20_000,
		cqlSemanticFrame(false, 12, 0x07, cqlSemanticLongString("SELECT * FROM nefi_demo.accounts")),
	)
	req.Direction = 0
	reqMD := enricher.enrich(req, pod)
	if reqMD.SemanticProtocol != model.SemanticProtocolCassandra ||
		reqMD.SemanticOperation != "SELECT" ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("request metadata = %+v", reqMD)
	}

	flaggedRespPayload := cqlSemanticFrame(true, 12, 0x08, []byte{0, 0, 0, 1})
	flaggedRespPayload[1] = 0x01 // compression flag changes the body layout.
	flaggedResp := dataEventWithPayload(model.ProtoCQL, 665, 96, 21_000, flaggedRespPayload)
	flaggedResp.Direction = 1
	flaggedMD := enricher.enrich(flaggedResp, pod)
	if flaggedMD.SemanticProtocol != "" || flaggedMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("flagged cql response metadata = %+v, want empty", flaggedMD)
	}
	key := semanticCQLKey{podName: pod, pid: 665, fd: 96, streamID: 12}
	if _, ok := enricher.cqlCache[key]; !ok {
		t.Fatal("flagged CQL response closed pending request")
	}

	resp := dataEventWithPayload(
		model.ProtoCQL,
		665,
		96,
		29_000,
		cqlSemanticFrame(true, 12, 0x08, []byte{0, 0, 0, 1}),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, pod)
	if respMD.SemanticProtocol != model.SemanticProtocolCassandra ||
		respMD.SemanticOperation != "SELECT" ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticResult != model.SemanticResultSuccess ||
		respMD.LatencyNs != 9_000 {
		t.Fatalf("response metadata = %+v", respMD)
	}
}

func TestSemanticEnricherCQLErrorResponse(t *testing.T) {
	enricher := newSemanticEnricher()

	req := dataEventWithPayload(
		model.ProtoCQL,
		661,
		92,
		20_000,
		cqlSemanticFrame(false, 8, 0x09, cqlSemanticLongString("INSERT INTO nefi_demo.accounts VALUES (1)")),
	)
	_ = enricher.enrich(req, "cql-client-abc12-def34")

	resp := dataEventWithPayload(
		model.ProtoCQL,
		661,
		92,
		21_000,
		cqlSemanticFrame(true, 8, 0x00, []byte{0, 0, 0x10, 0x00}),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, "cql-client-abc12-def34")
	if respMD.SemanticProtocol != model.SemanticProtocolCassandra ||
		respMD.SemanticOperation != "PREPARE" ||
		respMD.SemanticStatus != "ERROR_4096" ||
		respMD.SemanticStatusCode != 4096 ||
		respMD.SemanticResult != model.SemanticResultError {
		t.Fatalf("response metadata = %+v", respMD)
	}
}

func TestSemanticEnricherCQLExecuteRedactsPreparedIDAndBindValues(t *testing.T) {
	enricher := newSemanticEnricher()
	podName := "cql-client-abc12-def34"

	req := dataEventWithPayload(
		model.ProtoCQL,
		662,
		93,
		30_000,
		cqlSemanticFrame(false, 9, 0x0a, cqlSemanticExecuteBody("prepared-secret-id", "secret-bind-value")),
	)
	reqMD := enricher.enrich(req, podName)
	if reqMD.SemanticProtocol != model.SemanticProtocolCassandra ||
		reqMD.SemanticOperation != "EXECUTE" ||
		reqMD.SemanticResource != "prepared" ||
		reqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("request metadata = %+v", reqMD)
	}
	if reqMD.SemanticAttributes["operation"] != "EXECUTE" ||
		reqMD.SemanticAttributes["keyspace"] != "" ||
		reqMD.SemanticAttributes["table"] != "" {
		t.Fatalf("request attributes = %+v", reqMD.SemanticAttributes)
	}
	for _, forbidden := range []string{"prepared-secret-id", "secret-bind-value", "secret", "bind"} {
		if strings.Contains(reqMD.SemanticResource, forbidden) ||
			strings.Contains(reqMD.SemanticOperation, forbidden) ||
			strings.Contains(reqMD.SemanticAttributes["operation"], forbidden) ||
			strings.Contains(reqMD.SemanticAttributes["keyspace"], forbidden) ||
			strings.Contains(reqMD.SemanticAttributes["table"], forbidden) {
			t.Fatalf("request metadata leaked %q: %+v", forbidden, reqMD)
		}
	}

	resp := dataEventWithPayload(
		model.ProtoCQL,
		662,
		93,
		39_000,
		cqlSemanticFrame(true, 9, 0x08, []byte{0, 0, 0, 1}),
	)
	resp.Direction = 1
	respMD := enricher.enrich(resp, podName)
	if respMD.SemanticProtocol != model.SemanticProtocolCassandra ||
		respMD.SemanticOperation != "EXECUTE" ||
		respMD.SemanticResource != "prepared" ||
		respMD.SemanticStatus != "OK" ||
		respMD.SemanticResult != model.SemanticResultSuccess ||
		respMD.LatencyNs != 9_000 {
		t.Fatalf("response metadata = %+v", respMD)
	}
	for _, forbidden := range []string{"prepared-secret-id", "secret-bind-value", "secret", "bind"} {
		if strings.Contains(respMD.SemanticResource, forbidden) ||
			strings.Contains(respMD.SemanticOperation, forbidden) ||
			strings.Contains(respMD.SemanticAttributes["operation"], forbidden) ||
			strings.Contains(respMD.SemanticAttributes["status"], forbidden) {
			t.Fatalf("response metadata leaked %q: %+v", forbidden, respMD)
		}
	}
}

func TestSemanticEnricherCQLMalformedExecuteIsIgnored(t *testing.T) {
	enricher := newSemanticEnricher()

	md := enricher.enrich(
		dataEventWithPayload(
			model.ProtoCQL,
			662,
			93,
			30_000,
			cqlSemanticFrame(false, 9, 0x0a, []byte{0, 9, 'p', 'r', 'e'}),
		),
		"cql-client-abc12-def34",
	)
	if md.SemanticProtocol != "" || md.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("malformed execute metadata = %+v, want empty", md)
	}
}

func TestSemanticEnricherCQLPrepareExecuteUsesPreparedMetadata(t *testing.T) {
	enricher := newSemanticEnricher()
	podName := "cql-client-abc12-def34"
	preparedID := "prepared-secret-id"
	query := "INSERT INTO nefi_demo.accounts (id, token) VALUES (1, 'secret-token')"

	prepareReq := dataEventWithPayload(
		model.ProtoCQL,
		663,
		94,
		20_000,
		cqlSemanticFrame(false, 10, 0x09, cqlSemanticLongString(query)),
	)
	prepareReqMD := enricher.enrich(prepareReq, podName)
	if prepareReqMD.SemanticProtocol != model.SemanticProtocolCassandra ||
		prepareReqMD.SemanticOperation != "PREPARE" ||
		!strings.HasPrefix(prepareReqMD.SemanticResource, "query:") ||
		prepareReqMD.SemanticAttributes["operation"] != "PREPARE" ||
		prepareReqMD.SemanticAttributes["keyspace"] != "nefi_demo" ||
		prepareReqMD.SemanticAttributes["table"] != "accounts" {
		t.Fatalf("prepare request metadata = %+v", prepareReqMD)
	}
	for _, forbidden := range []string{"secret-token", preparedID} {
		if strings.Contains(prepareReqMD.SemanticResource, forbidden) {
			t.Fatalf("prepare request resource leaked %q: %q", forbidden, prepareReqMD.SemanticResource)
		}
	}

	prepareResp := dataEventWithPayload(
		model.ProtoCQL,
		663,
		94,
		21_000,
		cqlSemanticFrame(true, 10, 0x08, cqlSemanticPreparedResultBody(preparedID)),
	)
	prepareResp.Direction = 1
	prepareRespMD := enricher.enrich(prepareResp, podName)
	if prepareRespMD.SemanticProtocol != model.SemanticProtocolCassandra ||
		prepareRespMD.SemanticOperation != "PREPARE" ||
		prepareRespMD.SemanticResource != prepareReqMD.SemanticResource ||
		prepareRespMD.SemanticStatus != "OK" ||
		prepareRespMD.SemanticResult != model.SemanticResultSuccess ||
		prepareRespMD.LatencyNs != 1_000 {
		t.Fatalf("prepare response metadata = %+v", prepareRespMD)
	}
	if len(enricher.cqlPrepared) != 1 {
		t.Fatalf("cql prepared cache len = %d, want 1", len(enricher.cqlPrepared))
	}

	executeReq := dataEventWithPayload(
		model.ProtoCQL,
		663,
		94,
		30_000,
		cqlSemanticFrame(false, 11, 0x0a, cqlSemanticExecuteBody(preparedID, "secret-bind-value")),
	)
	executeReqMD := enricher.enrich(executeReq, podName)
	if executeReqMD.SemanticProtocol != model.SemanticProtocolCassandra ||
		executeReqMD.SemanticOperation != "INSERT" ||
		executeReqMD.SemanticResource != prepareReqMD.SemanticResource ||
		executeReqMD.SemanticAttributes["operation"] != "INSERT" ||
		executeReqMD.SemanticAttributes["keyspace"] != "nefi_demo" ||
		executeReqMD.SemanticAttributes["table"] != "accounts" ||
		executeReqMD.SemanticResult != model.SemanticResultUnknown {
		t.Fatalf("execute request metadata = %+v", executeReqMD)
	}
	for _, forbidden := range []string{preparedID, "secret-bind-value", "secret", "bind"} {
		if strings.Contains(executeReqMD.SemanticResource, forbidden) ||
			strings.Contains(executeReqMD.SemanticOperation, forbidden) ||
			strings.Contains(executeReqMD.SemanticAttributes["operation"], forbidden) ||
			strings.Contains(executeReqMD.SemanticAttributes["keyspace"], forbidden) ||
			strings.Contains(executeReqMD.SemanticAttributes["table"], forbidden) {
			t.Fatalf("execute request metadata leaked %q: %+v", forbidden, executeReqMD)
		}
	}

	executeResp := dataEventWithPayload(
		model.ProtoCQL,
		663,
		94,
		39_000,
		cqlSemanticFrame(true, 11, 0x08, []byte{0, 0, 0, 1}),
	)
	executeResp.Direction = 1
	executeRespMD := enricher.enrich(executeResp, podName)
	if executeRespMD.SemanticProtocol != model.SemanticProtocolCassandra ||
		executeRespMD.SemanticOperation != "INSERT" ||
		executeRespMD.SemanticResource != prepareReqMD.SemanticResource ||
		executeRespMD.SemanticStatus != "OK" ||
		executeRespMD.SemanticResult != model.SemanticResultSuccess ||
		executeRespMD.LatencyNs != 9_000 {
		t.Fatalf("execute response metadata = %+v", executeRespMD)
	}
}

func TestSemanticEnricherGRPCHeaderResponseLatency(t *testing.T) {
	enricher := newSemanticEnricher()

	req := dataEventWithPayload(
		model.ProtoGRPCHeader,
		200,
		3,
		10_000,
		[]byte(":path\x00/grpcbin.GRPCBin/Empty?token=secret\x00"),
	)
	reqMD := enricher.enrich(req, "grpcbin-abc12-def34")
	if reqMD.GRPCPath != "/grpcbin.GRPCBin/Empty" || reqMD.GRPCStatus != -1 || reqMD.GRPCStreamID != 3 {
		t.Fatalf("request metadata = path=%q status=%d stream=%d",
			reqMD.GRPCPath, reqMD.GRPCStatus, reqMD.GRPCStreamID)
	}
	if strings.Contains(reqMD.GRPCPath, "secret") {
		t.Fatalf("grpc path leaked query string: %q", reqMD.GRPCPath)
	}

	resp := dataEventWithPayload(
		model.ProtoGRPCHeader,
		200,
		3,
		15_000,
		[]byte("grpc-status\x000\x00"),
	)
	respMD := enricher.enrich(resp, "grpcbin-abc12-def34")
	if respMD.GRPCPath != "/grpcbin.GRPCBin/Empty" || respMD.GRPCStatus != 0 || respMD.GRPCStreamID != 3 {
		t.Fatalf("response metadata = path=%q status=%d stream=%d",
			respMD.GRPCPath, respMD.GRPCStatus, respMD.GRPCStreamID)
	}
	if respMD.LatencyNs != 5_000 {
		t.Fatalf("LatencyNs = %d, want 5000", respMD.LatencyNs)
	}
}

func TestSemanticEnricherGRPCHeaderInvalidStatusDoesNotCloseStream(t *testing.T) {
	enricher := newSemanticEnricher()

	req := dataEventWithPayload(
		model.ProtoGRPCHeader,
		200,
		3,
		10_000,
		[]byte(":path\x00/grpcbin.GRPCBin/Empty\x00"),
	)
	reqMD := enricher.enrich(req, "grpcbin-abc12-def34")
	if reqMD.GRPCPath != "/grpcbin.GRPCBin/Empty" || reqMD.GRPCStatus != -1 || reqMD.GRPCStreamID != 3 {
		t.Fatalf("request metadata = path=%q status=%d stream=%d",
			reqMD.GRPCPath, reqMD.GRPCStatus, reqMD.GRPCStreamID)
	}

	invalidResp := dataEventWithPayload(
		model.ProtoGRPCHeader,
		200,
		3,
		12_000,
		[]byte("grpc-status\x0017\x00"),
	)
	invalidMD := enricher.enrich(invalidResp, "grpcbin-abc12-def34")
	if invalidMD.GRPCPath != "" || invalidMD.GRPCStreamID != 0 || invalidMD.LatencyNs != 0 {
		t.Fatalf("invalid status should not produce grpc metadata: %+v", invalidMD)
	}

	resp := dataEventWithPayload(
		model.ProtoGRPCHeader,
		200,
		3,
		15_000,
		[]byte("grpc-status\x000\x00"),
	)
	respMD := enricher.enrich(resp, "grpcbin-abc12-def34")
	if respMD.GRPCPath != "/grpcbin.GRPCBin/Empty" || respMD.GRPCStatus != 0 || respMD.GRPCStreamID != 3 {
		t.Fatalf("response metadata = path=%q status=%d stream=%d",
			respMD.GRPCPath, respMD.GRPCStatus, respMD.GRPCStreamID)
	}
	if respMD.LatencyNs != 5_000 {
		t.Fatalf("LatencyNs = %d, want 5000", respMD.LatencyNs)
	}
}

func TestSemanticEnricherHTTP2GRPCResponseLatency(t *testing.T) {
	enricher := newSemanticEnricher()
	const flagEndStream = 0x01
	const flagEndHeaders = 0x04

	reqPayload := buildSemanticHeadersFrame(9, flagEndHeaders, []hpack.HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":path", Value: "/pkg.Service/Call?token=secret"},
		{Name: "content-type", Value: "application/grpc"},
	})
	req := dataEventWithPayload(model.ProtoHTTP2, 300, 11, 1_000, reqPayload)
	reqMD := enricher.enrich(req, "grpc-client-abc12-def34")
	if reqMD.GRPCPath != "/pkg.Service/Call" || reqMD.GRPCStatus != -1 || reqMD.GRPCStreamID != 9 {
		t.Fatalf("request metadata = path=%q status=%d stream=%d",
			reqMD.GRPCPath, reqMD.GRPCStatus, reqMD.GRPCStreamID)
	}
	if strings.Contains(reqMD.GRPCPath, "secret") {
		t.Fatalf("http2 grpc path leaked query string: %q", reqMD.GRPCPath)
	}

	respPayload := buildSemanticHeadersFrame(9, flagEndStream|flagEndHeaders, []hpack.HeaderField{
		{Name: "grpc-status", Value: "0"},
	})
	resp := dataEventWithPayload(model.ProtoHTTP2, 300, 11, 9_000, respPayload)
	resp.Direction = 1
	respMD := enricher.enrich(resp, "grpc-client-abc12-def34")
	if respMD.GRPCPath != "/pkg.Service/Call" || respMD.GRPCStatus != 0 || respMD.GRPCStreamID != 9 {
		t.Fatalf("response metadata = path=%q status=%d stream=%d",
			respMD.GRPCPath, respMD.GRPCStatus, respMD.GRPCStreamID)
	}
	if respMD.LatencyNs != 8_000 {
		t.Fatalf("LatencyNs = %d, want 8000", respMD.LatencyNs)
	}
}

func TestSemanticEnricherHTTP2GRPCSeparatesConnections(t *testing.T) {
	enricher := newSemanticEnricher()
	const flagEndStream = 0x01
	const flagEndHeaders = 0x04
	const podName = "grpc-client-abc12-def34"

	request := func(fd uint32, ts uint64, path string) {
		ev := dataEventWithPayload(model.ProtoHTTP2, 301, fd, ts, buildSemanticHeadersFrame(1, flagEndHeaders, []hpack.HeaderField{
			{Name: ":method", Value: "POST"},
			{Name: ":path", Value: path},
			{Name: "content-type", Value: "application/grpc"},
		}))
		md := enricher.enrich(ev, podName)
		if md.GRPCPath != path || md.GRPCStatus != -1 || md.GRPCStreamID != 1 {
			t.Fatalf("fd %d request metadata = %+v", fd, md)
		}
	}
	response := func(fd uint32, ts uint64, wantPath string, wantLatency uint64) {
		ev := dataEventWithPayload(model.ProtoHTTP2, 301, fd, ts, buildSemanticHeadersFrame(1, flagEndStream|flagEndHeaders, []hpack.HeaderField{
			{Name: "grpc-status", Value: "0"},
		}))
		ev.Direction = 1
		md := enricher.enrich(ev, podName)
		if md.GRPCPath != wantPath || md.GRPCStatus != 0 || md.GRPCStreamID != 1 || md.LatencyNs != wantLatency {
			t.Fatalf("fd %d response metadata = %+v, want path=%q latency=%d", fd, md, wantPath, wantLatency)
		}
	}

	request(11, 1_000, "/pkg.First/Call")
	request(12, 2_000, "/pkg.Second/Call")
	response(11, 5_000, "/pkg.First/Call", 4_000)
	response(12, 7_000, "/pkg.Second/Call", 5_000)
}

func TestSemanticEnricherHTTP2HPACKSeparatesDirections(t *testing.T) {
	enricher := newSemanticEnricher()
	const flagEndStream = 0x01
	const flagEndHeaders = 0x04
	const podName = "grpc-client-abc12-def34"

	var requestBlocks bytes.Buffer
	requestEncoder := hpack.NewEncoder(&requestBlocks)
	writeRequest := func(streamID uint32) []byte {
		requestBlocks.Reset()
		_ = requestEncoder.WriteField(hpack.HeaderField{Name: ":path", Value: "/pkg.Service/Call"})
		return buildSemanticHeadersFrameFromBlock(streamID, flagEndHeaders, requestBlocks.Bytes())
	}
	var responseBlocks bytes.Buffer
	responseEncoder := hpack.NewEncoder(&responseBlocks)
	writeResponse := func(streamID uint32) []byte {
		responseBlocks.Reset()
		_ = responseEncoder.WriteField(hpack.HeaderField{Name: "grpc-status", Value: "0"})
		return buildSemanticHeadersFrameFromBlock(streamID, flagEndStream|flagEndHeaders, responseBlocks.Bytes())
	}

	request1 := dataEventWithPayload(model.ProtoHTTP2, 302, 13, 1_000, writeRequest(1))
	if md := enricher.enrich(request1, podName); md.GRPCPath != "/pkg.Service/Call" {
		t.Fatalf("first request metadata = %+v", md)
	}
	response1 := dataEventWithPayload(model.ProtoHTTP2, 302, 13, 2_000, writeResponse(1))
	response1.Direction = 1
	if md := enricher.enrich(response1, podName); md.GRPCPath != "/pkg.Service/Call" || md.GRPCStatus != 0 {
		t.Fatalf("first response metadata = %+v", md)
	}

	request2 := dataEventWithPayload(model.ProtoHTTP2, 302, 13, 3_000, writeRequest(3))
	if md := enricher.enrich(request2, podName); md.GRPCPath != "/pkg.Service/Call" || md.GRPCStatus != -1 {
		t.Fatalf("second request metadata = %+v", md)
	}
}

func TestSemanticEnricherTLSHTTP2GRPCResponseLatency(t *testing.T) {
	enricher := newSemanticEnricher()
	const flagEndStream = 0x01
	const flagEndHeaders = 0x04
	const podName = "openssl-h2-client-abc12-def34"
	preface := dataEventWithPayload(model.ProtoTLS, 303, 14, 500, http2Preface)
	prefaceMD := enricher.enrich(preface, podName)
	if prefaceMD.HTTPMethod != "" || prefaceMD.HTTPPath != "" || prefaceMD.GRPCPath != "" ||
		shouldSendTraceEvent(model.ProtoTLS, prefaceMD) {
		t.Fatalf("TLS HTTP/2 preface should only reset connection-local parser state: %+v", prefaceMD)
	}
	if len(enricher.httpCache) != 0 {
		t.Fatalf("TLS HTTP/2 preface was cached as HTTP/1 request: %+v", enricher.httpCache)
	}

	request := dataEventWithPayload(model.ProtoTLS, 303, 14, 1_000, buildSemanticHeadersFrame(5, flagEndHeaders, []hpack.HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":path", Value: "/grpcbin.GRPCBin/Empty?token=secret"},
		{Name: "content-type", Value: "application/grpc"},
	}))
	requestMD := enricher.enrich(request, podName)
	if requestMD.GRPCPath != "/grpcbin.GRPCBin/Empty" || requestMD.GRPCStatus != -1 || requestMD.GRPCStreamID != 5 {
		t.Fatalf("TLS HTTP/2 request metadata = %+v", requestMD)
	}
	if shouldSendTraceEvent(model.ProtoTLS, requestMD) {
		t.Fatalf("incomplete TLS HTTP/2 request should remain agent-local: %+v", requestMD)
	}

	response := dataEventWithPayload(model.ProtoTLS, 303, 14, 9_000, buildSemanticHeadersFrame(5, flagEndStream|flagEndHeaders, []hpack.HeaderField{
		{Name: "grpc-status", Value: "0"},
	}))
	response.Direction = 1
	responseMD := enricher.enrich(response, podName)
	if responseMD.GRPCPath != "/grpcbin.GRPCBin/Empty" || responseMD.GRPCStatus != 0 ||
		responseMD.GRPCStreamID != 5 || responseMD.LatencyNs != 8_000 {
		t.Fatalf("TLS HTTP/2 response metadata = %+v", responseMD)
	}
	if !shouldSendTraceEvent(model.ProtoTLS, responseMD) {
		t.Fatalf("completed TLS HTTP/2 response should be sent: %+v", responseMD)
	}
}

func TestSemanticEnricherTLSHTTP2ReassemblesAcrossEvents(t *testing.T) {
	enricher := newSemanticEnricher()
	const flagEndStream = 0x01
	const flagEndHeaders = 0x04
	const podName = "openssl-h2-split-client-abc12-def34"

	oppositeKey := semanticHpackKey{podName: podName, pid: 304, fd: 15, direction: 1}
	_, _ = enricher.hpackParser(oppositeKey).Feed([]byte{0}, false)
	prefaceFirst := dataEventWithPayload(model.ProtoTLS, 304, 15, 100, http2Preface[:7])
	if md := enricher.enrich(prefaceFirst, podName); shouldSendTraceEvent(model.ProtoTLS, md) {
		t.Fatalf("partial preface should stay local: %+v", md)
	}
	prefaceRest := dataEventWithPayload(model.ProtoTLS, 304, 15, 200, http2Preface[7:])
	if md := enricher.enrich(prefaceRest, podName); shouldSendTraceEvent(model.ProtoTLS, md) {
		t.Fatalf("completed preface should stay local: %+v", md)
	}
	if _, ok := enricher.hpackDecoders[oppositeKey]; ok {
		t.Fatal("new connection preface did not clear the opposite-direction HPACK state")
	}

	requestFrame := buildSemanticHeadersFrame(7, flagEndHeaders, []hpack.HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":path", Value: "/grpcbin.GRPCBin/Split?token=secret"},
		{Name: "content-type", Value: "application/grpc"},
	})
	requestFirst := dataEventWithPayload(model.ProtoTLS, 304, 15, 1_000, requestFrame[:11])
	if md := enricher.enrich(requestFirst, podName); shouldSendTraceEvent(model.ProtoTLS, md) {
		t.Fatalf("partial request should stay local: %+v", md)
	}
	requestRest := dataEventWithPayload(model.ProtoTLS, 304, 15, 2_000, requestFrame[11:])
	requestMD := enricher.enrich(requestRest, podName)
	if requestMD.GRPCPath != "/grpcbin.GRPCBin/Split" || requestMD.GRPCStatus != -1 {
		t.Fatalf("reassembled request metadata = %+v", requestMD)
	}

	responseFrame := buildSemanticHeadersFrame(7, flagEndStream|flagEndHeaders, []hpack.HeaderField{
		{Name: "grpc-status", Value: "0"},
	})
	responseFirst := dataEventWithPayload(model.ProtoTLS, 304, 15, 8_000, responseFrame[:4])
	responseFirst.Direction = 1
	if md := enricher.enrich(responseFirst, podName); shouldSendTraceEvent(model.ProtoTLS, md) {
		t.Fatalf("partial response should stay local: %+v", md)
	}
	responseRest := dataEventWithPayload(model.ProtoTLS, 304, 15, 10_000, responseFrame[4:])
	responseRest.Direction = 1
	responseMD := enricher.enrich(responseRest, podName)
	if responseMD.GRPCPath != "/grpcbin.GRPCBin/Split" || responseMD.GRPCStatus != 0 ||
		responseMD.GRPCStreamID != 7 || responseMD.LatencyNs != 8_000 {
		t.Fatalf("reassembled response metadata = %+v", responseMD)
	}
	if !shouldSendTraceEvent(model.ProtoTLS, responseMD) {
		t.Fatalf("completed response should be sent: %+v", responseMD)
	}
}
