package stream

import (
	"encoding/binary"

	"github.com/gihongjo/nefi/internal/semantic/mongoparse"
)

type mongoCall struct {
	request *mongoparse.Message
	start   uint64
}

type mongo struct {
	client  uint8
	pending table[int32, mongoCall]
}

func mongoSession(first uint8) session {
	return &packets{header: 16, packetCodec: &mongo{client: first}}
}
func (*mongo) length(h []byte) int { return int(binary.LittleEndian.Uint32(h)) }
func (m *mongo) retained() int     { return 64 + cap(m.pending)*640 }
func (m *mongo) expired(now uint64) bool {
	return len(m.pending) > 0 && stale(now, m.pending[0].value.start)
}

func (m *mongo) frame(b []byte, dir uint8, at uint64, out *Result) bool {
	frame := mongoparse.ParseFrame(b)
	if frame == nil || frame.IsResponse == (dir == m.client) {
		return false
	}
	if !frame.IsResponse {
		if frame.RequestID == 0 || m.pending.get(frame.RequestID) != nil {
			return false
		}
		if frame.NoReply {
			switch frame.Operation {
			case "INSERT", "UPDATE", "DELETE", "BULKWRITE":
				return out.observe(mongoMessage(frame))
			default:
				return false
			}
		}
		frame.Status = ""
		if out.First.Operation == "" {
			out.First = mongoMessage(frame)
		}
		return m.pending.put(frame.RequestID, mongoCall{frame, at})
	}
	call := m.pending.get(frame.ResponseTo)
	if call == nil || call.request.Legacy != frame.Legacy {
		return false
	}
	req, start := call.request, call.start
	m.pending.remove(frame.ResponseTo)
	req.Status, req.StatusCode = frame.Status, frame.StatusCode
	if frame.Legacy && !frame.Error && req.Operation != "QUERY" {
		var ok bool
		req.Status, req.StatusCode, ok = mongoparse.LegacyCommandStatus(b)
		if !ok {
			return false
		}
	}
	return out.complete(mongoMessage(req), start, at)
}

func mongoMessage(m *mongoparse.Message) Message {
	return Message{Operation: m.Operation, Resource: m.Resource, Status: m.Status, Code: m.StatusCode, Attributes: mongoparse.Attributes(m)}
}
