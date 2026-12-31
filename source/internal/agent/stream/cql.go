package stream

import (
	"encoding/binary"

	"github.com/gihongjo/nefi/internal/semantic/cqlparse"
)

type cql struct {
	client, version byte
	pending         table[int16, cqlCall]
	prepared        table[uint64, cqlparse.Request]
}

type cqlCall struct {
	req    *cqlparse.Request
	opcode byte
	start  uint64
}

func cqlSession(first uint8) session {
	return &packets{header: 9, packetCodec: &cql{client: first}}
}
func (*cql) length(h []byte) int { return 9 + int(binary.BigEndian.Uint32(h[5:])) }
func (c *cql) retained() int     { return 64 + 512*(cap(c.pending)+cap(c.prepared)) }
func (c *cql) expired(now uint64) bool {
	return len(c.pending) > 0 && stale(now, c.pending[0].value.start)
}

func (c *cql) frame(b []byte, dir uint8, at uint64, out *Result) bool {
	version, response := b[0]&0x7f, b[0]&0x80 != 0
	// v5 switches to a different transport framing after startup.
	if version < 3 || version > 4 || b[1] != 0 || c.version != 0 && c.version != version || response != (dir != c.client) {
		return false
	}
	c.version = version
	id, op := int16(binary.BigEndian.Uint16(b[2:])), b[4]
	if id < 0 {
		return response && op == 0x0c && id == -1
	} // unsolicited EVENT
	call := c.pending.get(id)
	if !response {
		if call != nil {
			return false
		}
		next := cqlCall{opcode: op, start: at}
		switch op {
		case 1, 5, 11, 15: // STARTUP, OPTIONS, REGISTER and AUTH_RESPONSE reserve IDs only
		default:
			msg := cqlparse.Parse(b)
			if msg == nil || msg.Request == nil || msg.Request.Truncated {
				return false
			}
			r := msg.Request
			if r.HasPreparedKey {
				if stmt := c.prepared.get(r.PreparedKey); stmt != nil {
					r.Operation, r.Resource, r.Keyspace, r.Table = stmt.PreparedOperation, stmt.Resource, stmt.Keyspace, stmt.Table
				}
			}
			next.req = r
			if out.First.Operation == "" {
				out.First = cqlMessage(r, "", 0)
			}
		}
		return c.pending.put(id, next)
	}
	if call == nil {
		return false
	}
	req, start, requestOp := call.req, call.start, call.opcode
	c.pending.remove(id)
	if req == nil {
		return op == 0 || requestOp == 1 && (op == 2 || op == 3) || requestOp == 5 && op == 6 ||
			requestOp == 11 && op == 2 || requestOp == 15 && (op == 14 || op == 16)
	}
	msg := cqlparse.Parse(b)
	if msg == nil || msg.Response == nil || msg.Response.Truncated {
		return false
	}
	r := msg.Response
	if r.Error {
		if r.StatusCode == 0x2500 && req.HasPreparedKey {
			c.prepared.remove(req.PreparedKey)
		}
	} else {
		kind := binary.BigEndian.Uint32(b[9:])
		if kind < 1 || kind > 5 || (kind == 4) != (requestOp == 9) {
			return false
		}
		if kind == 4 && (!r.HasPreparedKey || !c.prepared.put(r.PreparedKey, *req)) {
			return false
		}
	}
	return out.complete(cqlMessage(req, r.Status, r.StatusCode), start, at)
}

func cqlMessage(r *cqlparse.Request, status string, code int32) Message {
	attrs := map[string]string{"operation": r.Operation}
	if r.Keyspace != "" {
		attrs["keyspace"] = r.Keyspace
	}
	if r.Table != "" {
		attrs["table"] = r.Table
	}
	if status != "" {
		attrs["status"] = status
	}
	return Message{Operation: r.Operation, Resource: r.Resource, Attributes: attrs, Status: status, Code: code}
}
