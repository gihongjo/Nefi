package stream

import (
	"encoding/binary"

	"github.com/gihongjo/nefi/internal/semantic/kafkaparse"
)

type kafkaCall struct {
	request *kafkaparse.Request
	start   uint64
}
type kafka struct {
	client  byte
	pending table[int32, kafkaCall]
}

func kafkaSession(first uint8) session {
	return &packets{header: 4, packetCodec: &kafka{client: first}}
}
func (*kafka) length(h []byte) int { return 4 + int(binary.BigEndian.Uint32(h)) }
func (k *kafka) retained() int     { return 64 + cap(k.pending)*512 }
func (k *kafka) expired(now uint64) bool {
	return len(k.pending) != 0 && stale(now, k.pending[0].value.start)
}

func (k *kafka) frame(b []byte, dir uint8, at uint64, out *Result) bool {
	if dir == k.client {
		if len(b) < 14 {
			return false
		}
		id := int32(binary.BigEndian.Uint32(b[8:]))
		if id < 0 || k.pending.get(id) != nil {
			return false
		}
		// Keep control correlations only to disambiguate their replies.
		api := int16(binary.BigEndian.Uint16(b[4:]))
		req := kafkaparse.ParseRequest(b)
		if api == kafkaparse.APIProduce || api == kafkaparse.APIFetch {
			if req == nil || req.Truncated {
				return false
			}
			if out.First.Operation == "" {
				out.First = kafkaMessage(req, "", 0)
				if req.NoReply {
					out.First.Status = "OBSERVED"
				}
			}
			if req.NoReply {
				return true
			}
		}
		return k.pending.put(id, kafkaCall{req, at})
	}
	id, ok := kafkaparse.ParseResponseCorrelationID(b)
	call := k.pending.get(id)
	if !ok || call == nil {
		return false
	}
	req, start := call.request, call.start
	k.pending.remove(id)
	if req == nil {
		return true
	}
	r := kafkaparse.ParseResponseWithVersion(b, req.APIKey, req.APIVersion)
	if r == nil || r.Truncated || r.Topic != "" && req.Topic != r.Topic {
		return false
	}
	return out.complete(kafkaMessage(req, r.Status, r.StatusCode), start, at)
}

func kafkaMessage(r *kafkaparse.Request, status string, code int32) Message {
	dir := "producer"
	if r.APIKey == kafkaparse.APIFetch {
		dir = "consumer"
	}
	a := map[string]string{"api": r.Operation, "direction": dir, "topic": r.Topic}
	if status != "" {
		a["status"] = status
	}
	return Message{Operation: r.Operation, Resource: r.Resource, Status: status, Code: code, Attributes: a}
}
