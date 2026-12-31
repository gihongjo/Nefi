package stream

import (
	"unsafe"

	"github.com/gihongjo/nefi/internal/model"
	"github.com/gihongjo/nefi/internal/semantic/natsparse"
)

type nats struct {
	dirs    [2]natsparse.StreamParser
	pending table[string, natsCall]
}

type natsCall struct {
	request natsparse.Message
	start   uint64
	dir     uint8
}

func natsSession(uint8) session { return &nats{} }

func (n *nats) retained() int {
	// Reserve two partial messages and bounded subject/resource strings.
	return int(unsafe.Sizeof(*n)) + (2+cap(n.pending))*512
}

func (n *nats) expired(now uint64) bool {
	return len(n.pending) > 0 && stale(now, n.pending[0].value.start)
}

func (n *nats) feed(ev *model.DataEvent, out *Result) bool {
	b := ev.Payload()
	frames, ok := n.dirs[ev.Direction].Feed(b, ev.TimestampNs, len(b) != int(ev.MsgSize))
	if !ok || len(frames) > maxFrames {
		return false
	}
	for _, f := range frames {
		m := f.Message
		switch m.Operation {
		case "REQUEST":
			if !m.InexactReply && m.ReplyTo != "" {
				// Two outstanding calls to one inbox cannot be disambiguated.
				if n.pending.get(m.ReplyTo) != nil {
					return false
				}
				m.Status = ""
				if !n.pending.put(m.ReplyTo, natsCall{m, f.TimestampNs, ev.Direction}) {
					return false
				}
			}
		case "MESSAGE":
			call := n.pending.get(m.Subject)
			if call != nil && !m.InexactSubject && call.dir != ev.Direction && (f.HeaderStatusCode == 0 || f.HeaderStatusCode >= 200) {
				req, start := call.request, call.start
				n.pending.remove(m.Subject)
				req.Status = "OK"
				if m.Error {
					req.Status, req.StatusCode = m.Status, m.StatusCode
				}
				if !out.complete(natsMessage(req), start, f.TimestampNs) {
					return false
				}
				continue
			}
		}
		if m.Error {
			if !out.complete(natsMessage(m), f.TimestampNs, f.TimestampNs) {
				return false
			}
		} else if m.Status == "OBSERVED" {
			if !out.observe(natsMessage(m)) {
				return false
			}
		} else if out.First.Operation == "" {
			out.First = natsMessage(m)
		}
	}
	return true
}

func natsMessage(m natsparse.Message) Message {
	return Message{Operation: m.Operation, Resource: m.Resource, Status: m.Status, Code: m.StatusCode,
		Truncated: m.Truncated, Attributes: natsparse.Attributes(&m)}
}
