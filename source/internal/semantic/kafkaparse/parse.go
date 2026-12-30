// Package kafkaparse extracts metadata-only Kafka protocol summaries.
package kafkaparse

import (
	"encoding/binary"
	"fmt"
	"strconv"
)

const (
	kafkaFrameHeaderLen = 4
	kafkaRequestMinLen  = 8
	kafkaResponseMinLen = 4
	kafkaTopicIDLen     = 16
	maxKafkaTopicLen    = 96
	maxKafkaErrorCode   = 200
)

const (
	APIProduce  int16 = 0
	APIFetch    int16 = 1
	APIMetadata int16 = 3
	APIVersions int16 = 18
)

type Request struct {
	NoReply       bool // Produce with required_acks=0
	APIKey        int16
	APIVersion    int16
	CorrelationID int32
	Operation     string
	Resource      string
	Topic         string
	Truncated     bool
}

type Response struct {
	CorrelationID int32
	Topic         string
	Status        string
	StatusCode    int32
	Error         bool
	Truncated     bool
}

// ParseRequest returns metadata for a Kafka request frame. It does not expose
// record keys, values, headers, or payload bytes.
func ParseRequest(payload []byte) *Request {
	frame, truncated, ok := frameBody(payload)
	if !ok || len(frame) < kafkaRequestMinLen {
		return nil
	}
	apiKey := int16(binary.BigEndian.Uint16(frame[0:2]))
	apiVersion := int16(binary.BigEndian.Uint16(frame[2:4]))
	correlationID := int32(binary.BigEndian.Uint32(frame[4:8]))
	if apiKey < 0 || apiKey > 62 || apiVersion < 0 || apiVersion > 32 || correlationID < 0 {
		return nil
	}
	if !isSemanticRequestAPI(apiKey) {
		return nil
	}

	operation := APIName(apiKey)
	off := kafkaRequestMinLen
	if requestHeaderFlexible(apiKey, apiVersion) {
		var okHeader bool
		_, off, okHeader, truncated = readCompactNullableString(frame, off, truncated)
		if !okHeader {
			return nil
		}
		var okTags bool
		off, okTags, truncated = skipTaggedFields(frame, off, truncated)
		if !okTags {
			return nil
		}
	} else {
		var okHeader bool
		_, off, okHeader, truncated = readNullableString(frame, off, truncated)
		if !okHeader {
			return nil
		}
	}

	var topic string
	var topicTruncated, noReply bool
	switch apiKey {
	case APIProduce:
		topic, topicTruncated, noReply = firstProduceTopic(apiVersion, frame, off)
	case APIFetch:
		topic, topicTruncated = firstFetchTopic(apiVersion, frame, off)
	}
	if topic == "" {
		return nil
	}
	truncated = truncated || topicTruncated
	return &Request{
		NoReply:       noReply,
		APIKey:        apiKey,
		APIVersion:    apiVersion,
		CorrelationID: correlationID,
		Operation:     operation,
		Resource:      kafkaResource(operation, topic),
		Topic:         topic,
		Truncated:     truncated,
	}
}

// ParseResponseCorrelationID extracts the Kafka response correlation id without
// interpreting protocol-specific response bodies.
func ParseResponseCorrelationID(payload []byte) (int32, bool) {
	frame, _, ok := frameBody(payload)
	if !ok || len(frame) < kafkaResponseMinLen {
		return 0, false
	}
	correlationID := int32(binary.BigEndian.Uint32(frame[0:4]))
	if correlationID < 0 {
		return 0, false
	}
	return correlationID, true
}

// ParseResponse returns metadata for a Kafka response frame. The request API key
// is needed because Kafka response bodies are API-specific.
func ParseResponse(payload []byte, apiKey int16) *Response {
	return ParseResponseWithVersion(payload, apiKey, -1)
}

// ParseResponseWithVersion returns metadata for a Kafka response frame. The
// request API version lets the parser account for flexible response headers and
// compact body encodings without exposing record payloads.
func ParseResponseWithVersion(payload []byte, apiKey int16, apiVersion int16) *Response {
	frame, truncated, ok := frameBody(payload)
	if !ok || len(frame) < kafkaResponseMinLen {
		return nil
	}
	correlationID := int32(binary.BigEndian.Uint32(frame[0:4]))
	if correlationID < 0 {
		return nil
	}
	bodyOff := kafkaResponseMinLen
	if responseHeaderFlexible(apiKey, apiVersion) {
		var okTags bool
		bodyOff, okTags, truncated = skipTaggedFields(frame, bodyOff, truncated)
		if !okTags {
			return nil
		}
	}
	topic, statusCode, found, errorTruncated := responseErrorCode(apiKey, apiVersion, frame[bodyOff:])
	truncated = truncated || errorTruncated
	if !found {
		return nil
	}
	if !validKafkaErrorCode(statusCode) {
		return nil
	}
	status := "OK"
	isError := false
	if found && statusCode != 0 {
		status = "ERROR_" + strconv.Itoa(int(statusCode))
		isError = true
	}
	return &Response{
		CorrelationID: correlationID,
		Topic:         topic,
		Status:        status,
		StatusCode:    int32(statusCode),
		Error:         isError,
		Truncated:     truncated,
	}
}

func validKafkaErrorCode(code int16) bool {
	return code >= -1 && code <= maxKafkaErrorCode
}

func requestHeaderFlexible(apiKey int16, apiVersion int16) bool {
	switch apiKey {
	case APIProduce:
		return apiVersion >= 9
	case APIFetch:
		return apiVersion >= 12
	case APIMetadata:
		return apiVersion >= 9
	case APIVersions:
		return apiVersion >= 3
	default:
		return false
	}
}

func responseHeaderFlexible(apiKey int16, apiVersion int16) bool {
	return requestHeaderFlexible(apiKey, apiVersion)
}

func isSemanticRequestAPI(apiKey int16) bool {
	switch apiKey {
	case APIProduce, APIFetch:
		return true
	default:
		return false
	}
}

func frameBody(payload []byte) ([]byte, bool, bool) {
	if len(payload) < kafkaFrameHeaderLen {
		return nil, false, false
	}
	declared := int(int32(binary.BigEndian.Uint32(payload[:4])))
	if declared <= 0 {
		return nil, false, false
	}
	end := kafkaFrameHeaderLen + declared
	truncated := false
	if end > len(payload) {
		end = len(payload)
		truncated = true
	}
	if end <= kafkaFrameHeaderLen {
		return nil, truncated, false
	}
	return payload[kafkaFrameHeaderLen:end], truncated, true
}

func firstProduceTopic(apiVersion int16, frame []byte, off int) (string, bool, bool) {
	truncated := false
	if apiVersion >= 3 {
		read := readNullableString
		if apiVersion >= 9 {
			read = readCompactNullableString
		}
		var ok bool
		_, off, ok, truncated = read(frame, off, false)
		if !ok {
			return "", truncated, false
		}
	}
	if off+6 > len(frame) {
		return "", true, false
	}
	noReply := binary.BigEndian.Uint16(frame[off:]) == 0
	off += 6 // required_acks INT16 + timeout_ms INT32
	if apiVersion >= 9 {
		topic, t := firstFlexibleProduceTopic(frame, off)
		return topic, truncated || t, noReply
	}
	topic, t := firstTopicFromArray(frame, off)
	return topic, truncated || t, noReply
}

func firstFlexibleProduceTopic(frame []byte, off int) (string, bool) {
	truncated := false
	topicCount, off, ok, t := readCompactArrayLength(frame, off, truncated)
	truncated = truncated || t
	if !ok {
		return "", truncated
	}
	if topicCount <= 0 {
		return "", truncated
	}
	topic, _, ok, t := readCompactString(frame, off, truncated)
	if !ok {
		return "", t
	}
	return topic, t
}

func firstFetchTopic(apiVersion int16, frame []byte, off int) (string, bool) {
	if apiVersion >= 12 {
		return firstFlexibleFetchTopic(apiVersion, frame, off)
	}
	if off+12 > len(frame) {
		return "", true
	}
	off += 12 // replica_id INT32 + max_wait_ms INT32 + min_bytes INT32
	if apiVersion >= 3 {
		if off+4 > len(frame) {
			return "", true
		}
		off += 4 // max_bytes INT32
	}
	if apiVersion >= 4 {
		if off+1 > len(frame) {
			return "", true
		}
		off++ // isolation_level INT8
	}
	topic, truncated := firstTopicFromArray(frame, off)
	return topic, truncated
}

func firstFlexibleFetchTopic(apiVersion int16, frame []byte, off int) (string, bool) {
	if off+25 > len(frame) {
		return "", true
	}
	off += 25 // replica_id, max_wait_ms, min_bytes, max_bytes, isolation_level, session_id, session_epoch
	topicCount, off, ok, truncated := readCompactArrayLength(frame, off, false)
	if !ok {
		return "", truncated
	}
	if topicCount <= 0 {
		return "", truncated
	}
	if apiVersion >= 13 {
		if off+kafkaTopicIDLen > len(frame) {
			return "", true
		}
		return kafkaTopicIDLabel(frame[off : off+kafkaTopicIDLen]), truncated
	}
	topic, _, ok, truncated := readCompactString(frame, off, truncated)
	if !ok {
		return "", truncated
	}
	return topic, truncated
}

func firstTopicFromArray(frame []byte, off int) (string, bool) {
	count, next, ok := readInt32(frame, off)
	if !ok {
		return "", true
	}
	if count <= 0 {
		return "", false
	}
	topic, _, ok, truncated := readString(frame, next, false)
	if !ok {
		return "", truncated
	}
	return topic, truncated
}

func responseErrorCode(apiKey int16, apiVersion int16, body []byte) (string, int16, bool, bool) {
	switch apiKey {
	case APIProduce:
		if apiVersion >= 9 {
			return firstFlexibleTopicPartitionError(body)
		}
		return firstTopicPartitionError(body)
	case APIFetch:
		if apiVersion >= 12 {
			return firstFlexibleFetchError(apiVersion, body)
		}
		if apiVersion >= 1 {
			if len(body) < 4 {
				return "", 0, false, true
			}
			body = body[4:] // throttle_time_ms
		}
		return firstTopicPartitionError(body)
	default:
		return "", 0, false, false
	}
}

func firstTopicPartitionError(body []byte) (string, int16, bool, bool) {
	topicCount, off, ok := readInt32(body, 0)
	if !ok {
		return "", 0, false, true
	}
	if topicCount <= 0 {
		return "", 0, false, false
	}
	topic, off, ok, truncated := readString(body, off, false)
	if !ok {
		return "", 0, false, truncated
	}
	partitionCount, off, ok := readInt32(body, off)
	if !ok {
		return topic, 0, false, true
	}
	if partitionCount <= 0 {
		return topic, 0, false, false
	}
	if off+6 > len(body) {
		return topic, 0, false, true
	}
	off += 4 // partition INT32
	return topic, int16(binary.BigEndian.Uint16(body[off : off+2])), true, truncated
}

func firstFlexibleTopicPartitionError(body []byte) (string, int16, bool, bool) {
	if len(body) < 4 {
		return "", 0, false, true
	}
	off := 4 // throttle_time_ms INT32
	topicCount, next, ok, truncated := readCompactArrayLength(body, off, false)
	if !ok {
		return "", 0, false, truncated
	}
	off = next
	if topicCount <= 0 {
		return "", 0, false, truncated
	}
	topic, off, ok, truncated := readCompactString(body, off, truncated)
	if !ok {
		return "", 0, false, truncated
	}
	partitionCount, off, ok, truncated := readCompactArrayLength(body, off, truncated)
	if !ok {
		return topic, 0, false, truncated
	}
	if partitionCount <= 0 {
		return topic, 0, false, truncated
	}
	if off+6 > len(body) {
		return topic, 0, false, true
	}
	off += 4 // partition_index INT32
	return topic, int16(binary.BigEndian.Uint16(body[off : off+2])), true, truncated
}

func firstFlexibleFetchError(apiVersion int16, body []byte) (string, int16, bool, bool) {
	if len(body) < 10 {
		return "", 0, false, true
	}
	off := 4 // throttle_time_ms
	topLevelError := int16(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	off += 4 // session_id
	if topLevelError != 0 {
		return "", topLevelError, true, false
	}
	topicCount, next, ok, truncated := readCompactArrayLength(body, off, false)
	if !ok {
		return "", 0, false, truncated
	}
	off = next
	if topicCount <= 0 {
		return "", 0, true, truncated
	}
	var topic string
	if apiVersion >= 13 {
		if off+kafkaTopicIDLen > len(body) {
			return "", 0, false, true
		}
		topic = kafkaTopicIDLabel(body[off : off+kafkaTopicIDLen])
		off += kafkaTopicIDLen
	} else {
		topic, off, ok, truncated = readCompactString(body, off, truncated)
		if !ok {
			return "", 0, false, truncated
		}
	}
	partitionCount, off, ok, truncated := readCompactArrayLength(body, off, truncated)
	if !ok {
		return topic, 0, false, truncated
	}
	if partitionCount <= 0 {
		return topic, 0, true, truncated
	}
	if off+6 > len(body) {
		return topic, 0, false, true
	}
	off += 4 // partition_index
	return topic, int16(binary.BigEndian.Uint16(body[off : off+2])), true, truncated
}

func readInt32(buf []byte, off int) (int32, int, bool) {
	if off+4 > len(buf) {
		return 0, off, false
	}
	return int32(binary.BigEndian.Uint32(buf[off : off+4])), off + 4, true
}

func readNullableString(buf []byte, off int, truncated bool) (string, int, bool, bool) {
	if off+2 > len(buf) {
		return "", off, false, true
	}
	n := int(int16(binary.BigEndian.Uint16(buf[off : off+2])))
	off += 2
	if n < 0 {
		return "", off, true, truncated
	}
	if off+n > len(buf) {
		n = len(buf) - off
		truncated = true
	}
	value, capped := sanitizeKafkaTopic(buf[off : off+n])
	return value, off + n, true, truncated || capped
}

func readString(buf []byte, off int, truncated bool) (string, int, bool, bool) {
	if off+2 > len(buf) {
		return "", off, false, true
	}
	n := int(int16(binary.BigEndian.Uint16(buf[off : off+2])))
	off += 2
	if n < 0 {
		return "", off, false, truncated
	}
	if off+n > len(buf) {
		n = len(buf) - off
		truncated = true
	}
	value, capped := sanitizeKafkaTopic(buf[off : off+n])
	return value, off + n, true, truncated || capped
}

func readCompactNullableString(buf []byte, off int, truncated bool) (string, int, bool, bool) {
	n, off, ok := readUnsignedVarint(buf, off)
	if !ok {
		return "", off, false, true
	}
	if n == 0 {
		return "", off, true, truncated
	}
	length := int(n - 1)
	if off+length > len(buf) {
		length = len(buf) - off
		truncated = true
	}
	value, capped := sanitizeKafkaTopic(buf[off : off+length])
	return value, off + length, true, truncated || capped
}

func readCompactString(buf []byte, off int, truncated bool) (string, int, bool, bool) {
	value, next, ok, truncated := readCompactNullableString(buf, off, truncated)
	if !ok || next == off+1 {
		return "", next, false, truncated
	}
	return value, next, true, truncated
}

func readCompactArrayLength(buf []byte, off int, truncated bool) (int, int, bool, bool) {
	n, next, ok := readUnsignedVarint(buf, off)
	if !ok {
		return 0, next, false, true
	}
	if n == 0 {
		return -1, next, true, truncated
	}
	if n > 1_000_000 {
		return 0, next, false, true
	}
	return int(n - 1), next, true, truncated
}

func skipTaggedFields(buf []byte, off int, truncated bool) (int, bool, bool) {
	count, off, ok := readUnsignedVarint(buf, off)
	if !ok {
		return off, false, true
	}
	if count > 64 {
		return off, false, true
	}
	for i := uint64(0); i < count; i++ {
		_, next, ok := readUnsignedVarint(buf, off)
		if !ok {
			return next, false, true
		}
		off = next
		size, next, ok := readUnsignedVarint(buf, off)
		if !ok {
			return next, false, true
		}
		off = next
		if size > uint64(len(buf)-off) {
			return len(buf), false, true
		}
		off += int(size)
	}
	return off, true, truncated
}

func readUnsignedVarint(buf []byte, off int) (uint64, int, bool) {
	var value uint64
	for shift := uint(0); shift < 35; shift += 7 {
		if off >= len(buf) {
			return 0, off, false
		}
		b := buf[off]
		off++
		value |= uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			return value, off, true
		}
	}
	return 0, off, false
}

func kafkaResource(operation string, topic string) string {
	if topic != "" {
		return "topic:" + topic
	}
	if operation == "" {
		return "api:unknown"
	}
	return "api:" + operation
}

func kafkaTopicIDLabel(id []byte) string {
	if len(id) != kafkaTopicIDLen {
		return ""
	}
	return fmt.Sprintf("id:%x-%x-%x-%x-%x", id[0:4], id[4:6], id[6:8], id[8:10], id[10:16])
}

func sanitizeKafkaTopic(raw []byte) (string, bool) {
	truncated := false
	if len(raw) > maxKafkaTopicLen {
		raw = raw[:maxKafkaTopicLen]
		truncated = true
	}
	out := make([]byte, 0, len(raw)+4)
	for _, c := range raw {
		switch {
		case c >= 'a' && c <= 'z':
			out = append(out, c)
		case c >= 'A' && c <= 'Z':
			out = append(out, c)
		case c >= '0' && c <= '9':
			out = append(out, c)
		case c == '.' || c == '_' || c == '-':
			out = append(out, c)
		default:
			out = append(out, '_')
		}
	}
	if truncated {
		out = append(out, "..."...)
	}
	return string(out), truncated
}

func APIName(apiKey int16) string {
	switch apiKey {
	case 0:
		return "PRODUCE"
	case 1:
		return "FETCH"
	case 2:
		return "LIST_OFFSETS"
	case 3:
		return "METADATA"
	case 8:
		return "OFFSET_COMMIT"
	case 9:
		return "OFFSET_FETCH"
	case 10:
		return "FIND_COORDINATOR"
	case 11:
		return "JOIN_GROUP"
	case 12:
		return "HEARTBEAT"
	case 13:
		return "LEAVE_GROUP"
	case 14:
		return "SYNC_GROUP"
	case 18:
		return "API_VERSIONS"
	case 36:
		return "SASL_AUTHENTICATE"
	default:
		return fmt.Sprintf("API_%d", apiKey)
	}
}
