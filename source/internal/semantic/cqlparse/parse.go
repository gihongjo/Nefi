// Package cqlparse extracts metadata-only Cassandra CQL protocol summaries.
package cqlparse

import (
	"encoding/binary"
	"hash/fnv"
	"strconv"
	"strings"

	"github.com/gihongjo/nefi/internal/semantic/sqlparse"
)

const cqlHeaderLen = 9
const maxCQLIdentifierLen = 96

const (
	opError         = 0x00
	opStartup       = 0x01
	opReady         = 0x02
	opAuthenticate  = 0x03
	opOptions       = 0x05
	opSupported     = 0x06
	opQuery         = 0x07
	opResult        = 0x08
	opPrepare       = 0x09
	opExecute       = 0x0a
	opRegister      = 0x0b
	opEvent         = 0x0c
	opBatch         = 0x0d
	opAuthChallenge = 0x0e
	opAuthResponse  = 0x0f
	opAuthSuccess   = 0x10
)

const resultKindPrepared = 0x0004

type Message struct {
	Request  *Request
	Response *Response
}

type Request struct {
	StreamID          int16
	Operation         string
	Resource          string
	Keyspace          string
	Table             string
	PreparedOperation string
	PreparedKey       uint64
	HasPreparedKey    bool
	Truncated         bool
}

type Response struct {
	StreamID       int16
	Status         string
	StatusCode     int32
	PreparedKey    uint64
	HasPreparedKey bool
	Error          bool
	Truncated      bool
}

// Parse returns metadata for Cassandra native protocol frames. It never returns
// raw CQL text or bind values.
func Parse(payload []byte) *Message {
	if len(payload) < cqlHeaderLen {
		return nil
	}
	version := payload[0] & 0x7f
	isResponse := (payload[0] & 0x80) != 0
	if version < 3 || version > 5 {
		return nil
	}
	if payload[1] != 0 {
		return nil
	}
	streamID := int16(binary.BigEndian.Uint16(payload[2:4]))
	opcode := payload[4]
	declared := int(int32(binary.BigEndian.Uint32(payload[5:9])))
	if declared < 0 {
		return nil
	}
	end := cqlHeaderLen + declared
	truncated := false
	if end > len(payload) {
		end = len(payload)
		truncated = true
	}
	body := payload[cqlHeaderLen:end]
	if isResponse {
		resp := parseResponse(streamID, opcode, body, truncated)
		if resp == nil {
			return nil
		}
		return &Message{Response: resp}
	}
	req := parseRequest(streamID, opcode, body, truncated)
	if req == nil {
		return nil
	}
	return &Message{Request: req}
}

func parseRequest(streamID int16, opcode byte, body []byte, truncated bool) *Request {
	switch opcode {
	case opQuery:
		summary, t := summarizeLongString(body, truncated)
		if summary == nil {
			return nil
		}
		return &Request{
			StreamID:  streamID,
			Operation: summary.Operation,
			Resource:  summary.Resource,
			Keyspace:  summary.Keyspace,
			Table:     summary.Table,
			Truncated: summary.Truncated || t,
		}
	case opPrepare:
		summary, t := summarizeLongString(body, truncated)
		if summary == nil {
			return nil
		}
		return &Request{
			StreamID:          streamID,
			Operation:         "PREPARE",
			Resource:          summary.Resource,
			Keyspace:          summary.Keyspace,
			Table:             summary.Table,
			PreparedOperation: summary.Operation,
			Truncated:         summary.Truncated || t,
		}
	case opExecute:
		preparedKey, next, ok := shortBytesKey(body, 0)
		if !ok {
			return nil
		}
		req := &Request{
			StreamID:       streamID,
			Operation:      "EXECUTE",
			Resource:       "prepared",
			PreparedKey:    preparedKey,
			HasPreparedKey: true,
			Truncated:      truncated,
		}
		if next+2 > len(body) {
			if truncated {
				req.Truncated = true
				return req
			}
			return nil
		}
		return req
	case opBatch:
		return &Request{StreamID: streamID, Operation: "BATCH", Resource: "batch", Truncated: truncated}
	case opStartup, opOptions, opRegister, opAuthResponse:
		return nil
	default:
		return nil
	}
}

func parseResponse(streamID int16, opcode byte, body []byte, truncated bool) *Response {
	switch opcode {
	case opError:
		if len(body) < 4 {
			return nil
		}
		code := int32(binary.BigEndian.Uint32(body[:4]))
		return &Response{StreamID: streamID, Status: "ERROR_" + strconv.Itoa(int(code)), StatusCode: code, Error: true, Truncated: truncated}
	case opResult:
		if len(body) < 4 {
			return nil
		}
		resp := &Response{StreamID: streamID, Status: "OK", StatusCode: 0, Truncated: truncated}
		if binary.BigEndian.Uint32(body[:4]) == resultKindPrepared {
			if preparedKey, _, ok := shortBytesKey(body, 4); ok {
				resp.PreparedKey = preparedKey
				resp.HasPreparedKey = true
			}
		}
		return resp
	default:
		return nil
	}
}

func shortBytesKey(body []byte, off int) (uint64, int, bool) {
	if off < 0 || off+2 > len(body) {
		return 0, off, false
	}
	n := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if n <= 0 || off+n > len(body) {
		return 0, off, false
	}
	return stableKey(body[off : off+n]), off + n, true
}

func stableKey(value []byte) uint64 {
	h := fnv.New64a()
	_, _ = h.Write(value)
	return h.Sum64()
}

type querySummary struct {
	Operation string
	Resource  string
	Keyspace  string
	Table     string
	Truncated bool
}

func summarizeLongString(body []byte, truncated bool) (*querySummary, bool) {
	if len(body) < 4 {
		return nil, true
	}
	n := int(int32(binary.BigEndian.Uint32(body[:4])))
	if n <= 0 {
		return nil, false
	}
	start := 4
	end := start + n
	if end > len(body) {
		end = len(body)
		truncated = true
	}
	query := body[start:end]
	summary := sqlparse.Summarize(query, truncated)
	if summary == nil {
		return nil, truncated
	}
	keyspace, table, targetTruncated := inferCQLTarget(query)
	return &querySummary{
		Operation: summary.Operation,
		Resource:  summary.Resource,
		Keyspace:  keyspace,
		Table:     table,
		Truncated: summary.Truncated || targetTruncated,
	}, truncated
}

func inferCQLTarget(query []byte) (string, string, bool) {
	var buf [16]string
	tokens := cqlTokens(query, buf[:0], 96)
	if len(tokens) == 0 {
		return "", "", false
	}
	switch upperASCIIString(tokens[0]) {
	case "SELECT", "DELETE":
		if idx := indexCQLKeyword(tokens, "FROM", 1); idx >= 0 {
			return splitCQLQualifiedName(tokens, idx+1)
		}
	case "INSERT":
		if idx := indexCQLKeyword(tokens, "INTO", 1); idx >= 0 {
			return splitCQLQualifiedName(tokens, idx+1)
		}
	case "UPDATE":
		return splitCQLQualifiedName(tokens, 1)
	case "TRUNCATE":
		idx := 1
		if idx < len(tokens) && upperASCIIString(tokens[idx]) == "TABLE" {
			idx++
		}
		return splitCQLQualifiedName(tokens, idx)
	case "CREATE", "ALTER", "DROP":
		return inferCQLSchemaTarget(tokens)
	}
	return "", "", false
}

func inferCQLSchemaTarget(tokens []string) (string, string, bool) {
	for i := 1; i < len(tokens); i++ {
		switch upperASCIIString(tokens[i]) {
		case "KEYSPACE":
			keyspace, _, truncated := splitCQLQualifiedName(tokens, skipOptionalIfNotExists(tokens, i+1))
			return keyspace, "", truncated
		case "TABLE":
			return splitCQLQualifiedName(tokens, skipOptionalIfNotExists(tokens, i+1))
		case "VIEW":
			return splitCQLQualifiedName(tokens, skipOptionalIfNotExists(tokens, i+1))
		}
	}
	return "", "", false
}

func skipOptionalIfNotExists(tokens []string, idx int) int {
	if idx+2 < len(tokens) &&
		upperASCIIString(tokens[idx]) == "IF" &&
		upperASCIIString(tokens[idx+1]) == "NOT" &&
		upperASCIIString(tokens[idx+2]) == "EXISTS" {
		return idx + 3
	}
	return idx
}

func indexCQLKeyword(tokens []string, keyword string, start int) int {
	for i := start; i < len(tokens); i++ {
		if upperASCIIString(tokens[i]) == keyword {
			return i
		}
	}
	return -1
}

func splitCQLQualifiedName(tokens []string, idx int) (string, string, bool) {
	if idx >= len(tokens) || isCQLStopKeyword(tokens[idx]) {
		return "", "", false
	}
	first, firstTruncated := sanitizeCQLIdentifier(tokens[idx])
	if first == "" {
		return "", "", firstTruncated
	}
	if idx+2 < len(tokens) && tokens[idx+1] == "." && !isCQLStopKeyword(tokens[idx+2]) {
		second, secondTruncated := sanitizeCQLIdentifier(tokens[idx+2])
		if second == "" {
			return first, "", firstTruncated || secondTruncated
		}
		return first, second, firstTruncated || secondTruncated
	}
	return "", first, firstTruncated
}

func isCQLStopKeyword(token string) bool {
	switch upperASCIIString(token) {
	case "WHERE", "USING", "VALUES", "SET", "WITH", "IF", "PRIMARY", "TTL", "TIMESTAMP":
		return true
	default:
		return false
	}
}

func cqlTokens(query []byte, tokens []string, maxTokens int) []string {
	for i := 0; i < len(query) && len(tokens) < maxTokens; {
		c := query[i]
		switch {
		case isCQLSpace(c):
			i++
		case c == '-' && i+1 < len(query) && query[i+1] == '-':
			i += 2
			for i < len(query) && query[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(query) && query[i+1] == '*':
			i += 2
			for i+1 < len(query) && !(query[i] == '*' && query[i+1] == '/') {
				i++
			}
			if i+1 < len(query) {
				i += 2
			}
		case c == '\'':
			i = skipCQLSingleQuoted(query, i+1)
		case c == '"':
			start := i + 1
			next := skipCQLDoubleQuoted(query, start)
			end := next
			if end > start && query[end-1] == '"' {
				end--
			}
			if end >= start {
				tokens = append(tokens, string(query[start:end]))
			}
			i = next
		case c == '.':
			tokens = append(tokens, ".")
			i++
		case isCQLIdentByte(c):
			start := i
			for i < len(query) && isCQLIdentByte(query[i]) {
				i++
			}
			tokens = append(tokens, string(query[start:i]))
		default:
			i++
		}
	}
	return tokens
}

func skipCQLSingleQuoted(query []byte, i int) int {
	for i < len(query) {
		if query[i] == '\'' {
			if i+1 < len(query) && query[i+1] == '\'' {
				i += 2
				continue
			}
			return i + 1
		}
		i++
	}
	return i
}

func skipCQLDoubleQuoted(query []byte, i int) int {
	for i < len(query) {
		if query[i] == '"' {
			if i+1 < len(query) && query[i+1] == '"' {
				i += 2
				continue
			}
			return i + 1
		}
		i++
	}
	return i
}

func sanitizeCQLIdentifier(raw string) (string, bool) {
	truncated := false
	if len(raw) > maxCQLIdentifierLen {
		raw = raw[:maxCQLIdentifierLen]
		truncated = true
	}
	out := make([]byte, 0, len(raw)+3)
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c >= 'a' && c <= 'z':
			out = append(out, c)
		case c >= 'A' && c <= 'Z':
			out = append(out, c)
		case c >= '0' && c <= '9':
			out = append(out, c)
		case c == '_' || c == '-':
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

func upperASCIIString(in string) string {
	return strings.ToUpper(in)
}

func isCQLIdentByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func isCQLSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}
