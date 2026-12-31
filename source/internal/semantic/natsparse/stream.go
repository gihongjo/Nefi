package natsparse

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
)

const (
	MaxStreamControlLine = 1024
	MaxStreamBodyBytes   = 64 << 20
	MaxStreamHeaderBytes = 16 << 10
	MaxStreamChunkBytes  = 64 << 10
	MaxStreamMessages    = 1024
)

// StreamMessage contains only metadata and the timestamp of its first header byte.
type StreamMessage struct {
	Message     Message
	TimestampNs uint64
	// HeaderStatusCode is an observed NATS header status, not an RPC result.
	// In particular, 1xx control messages must not complete a pending request.
	HeaderStatusCode int32
}

// StreamParser frames one already-identified NATS connection direction. It skips
// bodies by byte count, retaining at most one bounded control line and metadata.
// Capture loss or malformed framing invalidates the parser; create a new parser
// only when a new connection boundary is known, never to resync on payload text.
type StreamParser struct {
	line      [MaxStreamControlLine]byte
	lineSize  int
	startedAt uint64
	remaining uint64
	trailer   uint8
	pending   *Message
	failed    bool
	headers   headerScanner
}

// Feed accepts contiguous captured bytes. A false result invalidates all output
// from this call and every later call on this parser. A split read is not capture
// loss; truncated must be true only when bytes are known to be missing.
func (p *StreamParser) Feed(payload []byte, timestampNs uint64, truncated bool) ([]StreamMessage, bool) {
	if p.failed {
		return nil, false
	}
	if truncated || len(payload) > MaxStreamChunkBytes {
		return p.invalidate()
	}
	var out []StreamMessage
	for len(payload) > 0 {
		if p.headers.remaining > 0 {
			n, ok := p.headers.feed(payload)
			if !ok {
				return p.invalidate()
			}
			payload = payload[n:]
			if p.headers.remaining == 0 {
				if p.pending.Operation == operationMessage && p.headers.status >= 400 && p.headers.status < 600 {
					p.pending.Status, p.pending.StatusCode, p.pending.Error = statusError, p.headers.status, true
				}
				if p.remaining == 0 {
					p.trailer = 1
				}
			}
			continue
		}
		if p.remaining > 0 {
			n := min(p.remaining, uint64(len(payload)))
			p.remaining -= n
			payload = payload[int(n):]
			if p.remaining == 0 {
				p.trailer = 1
			}
			continue
		}
		if p.trailer != 0 {
			want := byte('\r')
			if p.trailer == 2 {
				want = '\n'
			}
			if payload[0] != want {
				return p.invalidate()
			}
			payload = payload[1:]
			p.trailer++
			if p.trailer == 3 {
				if p.pending != nil {
					out = append(out, StreamMessage{Message: *p.pending, TimestampNs: p.startedAt, HeaderStatusCode: p.headers.status})
				}
				p.pending = nil
				p.trailer = 0
				p.headers = headerScanner{}
			}
		} else {
			if p.lineSize == 0 {
				p.startedAt = timestampNs
			}
			b := payload[0]
			payload = payload[1:]
			if p.lineSize == len(p.line) || p.lineSize > 0 && p.line[p.lineSize-1] == '\r' && b != '\n' {
				return p.invalidate()
			}
			p.line[p.lineSize] = b
			p.lineSize++
			if b != '\n' {
				continue
			}
			if p.lineSize < 2 || p.line[p.lineSize-2] != '\r' {
				return p.invalidate()
			}
			msg, size, headerSize, body, ok := parseStreamHeader(p.line[:p.lineSize-2])
			clear(p.line[:p.lineSize])
			p.lineSize = 0
			if !ok {
				return p.invalidate()
			}
			if body {
				p.pending = msg
				p.remaining = size - headerSize
				p.headers = headerScanner{remaining: headerSize, first: true}
				if size == 0 {
					p.trailer = 1
				}
			} else if msg != nil {
				out = append(out, StreamMessage{Message: *msg, TimestampNs: p.startedAt})
			}
		}
		if len(out) > MaxStreamMessages {
			return p.invalidate()
		}
	}
	return out, true
}

func (p *StreamParser) invalidate() ([]StreamMessage, bool) {
	*p = StreamParser{failed: true}
	return nil, false
}

// Validate the entire INFO/CONNECT object, including spaces in strings.
// Go 1.27's json.Valid can make its argument escape. Keep that cost local to
// setup, and clear the temporary copy since CONNECT can contain credentials.
func validSetupObject(data []byte) bool {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' {
		return false
	}
	object := bytes.Clone(data)
	valid := json.Valid(object)
	clear(object)
	return valid
}

func parseStreamHeader(line []byte) (*Message, uint64, uint64, bool, bool) {
	if len(line) > 0 {
		switch line[0] {
		case 'I', 'i', 'C', 'c':
			end := bytes.IndexAny(line, " \t")
			if end < 0 || !(bytes.EqualFold(line[:end], []byte("INFO")) || bytes.EqualFold(line[:end], []byte("CONNECT"))) {
				return nil, 0, 0, false, false
			}
			return nil, 0, 0, false, validSetupObject(line[end:])
		}
	}
	fields := strings.Fields(string(line))
	if len(fields) == 0 {
		return nil, 0, 0, false, false
	}
	command := strings.ToUpper(fields[0])
	switch command {
	case "PUB", "MSG":
		msg := parseFields(command, fields, false)
		if msg == nil {
			return nil, 0, 0, false, false
		}
		size, err := strconv.ParseUint(fields[len(fields)-1], 10, 64)
		return msg, size, 0, true, err == nil && size <= MaxStreamBodyBytes
	case "HPUB", "HMSG":
		minimum := 4
		if command == "HMSG" {
			minimum = 5
		}
		if len(fields) != minimum && len(fields) != minimum+1 {
			return nil, 0, 0, false, false
		}
		headerSize, errHeader := strconv.ParseUint(fields[len(fields)-2], 10, 64)
		totalSize, errTotal := strconv.ParseUint(fields[len(fields)-1], 10, 64)
		if errHeader != nil || errTotal != nil || headerSize < uint64(len("NATS/1.0\r\n\r\n")) || headerSize > MaxStreamHeaderBytes || headerSize > totalSize || totalSize > MaxStreamBodyBytes {
			return nil, 0, 0, false, false
		}
		reply := ""
		if len(fields) == minimum+1 {
			reply = fields[minimum-2]
		}
		operation := operationPublish
		if command == "HMSG" {
			operation = operationMessage
		} else if reply != "" {
			operation = operationRequest
		}
		return subjectMessage(operation, fields[1], "", reply, false), totalSize, headerSize, true, true
	case "SUB", "-ERR":
		msg := parseFields(command, fields, false)
		return msg, 0, 0, false, msg != nil
	case "UNSUB":
		if len(fields) == 2 {
			return nil, 0, 0, false, true
		}
		if len(fields) == 3 {
			_, err := strconv.ParseUint(fields[2], 10, 64)
			return nil, 0, 0, false, err == nil
		}
	case "PING", "PONG", "+OK":
		return nil, 0, 0, false, len(fields) == 1
	}
	return nil, 0, 0, false, false
}
