package stream

import (
	"encoding/binary"
	"slices"

	"github.com/gihongjo/nefi/internal/semantic/amqpparse"
)

const amqpHeader = "AMQP\x00\x00\x09\x01"

type publish struct {
	msg        *amqpparse.Message
	tag, start uint64
}
type amqp struct {
	client  byte
	seen    bool
	next    table[uint16, uint64]
	pending []publish
}

func amqpSession(first uint8) session { return &packets{header: 7, packetCodec: &amqp{client: first}} }
func (*amqp) length(h []byte) int {
	if string(h) == amqpHeader[:7] {
		return 8
	}
	return 8 + int(binary.BigEndian.Uint32(h[3:]))
}
func (a *amqp) retained() int           { return 128 + cap(a.pending)*640 + cap(a.next)*16 }
func (a *amqp) expired(now uint64) bool { return len(a.pending) > 0 && stale(now, a.pending[0].start) }

func (a *amqp) frame(b []byte, dir uint8, at uint64, out *Result) bool {
	if !a.seen {
		a.seen = true
		if string(b) == amqpHeader {
			return true
		}
	}
	if len(b) < 8 || b[len(b)-1] != 0xce {
		return false
	}
	if b[0] != 1 {
		return b[0] == 2 || b[0] == 3 || b[0] == 8
	}
	if len(b) < 12 {
		return false
	}
	m := amqpparse.Parse(b)
	if m == nil {
		// Never skip an undecodable publish: doing so would shift all tags.
		method := binary.BigEndian.Uint32(b[7:])
		return method != 60<<16|40 && method != 20<<16|40 && method != 10<<16|50 && method != 85<<16|10
	}
	if m.Truncated {
		return false
	}
	ch := m.Channel
	switch m.Operation {
	case "CONFIRM_SELECT":
		return dir == a.client && ch != 0 && a.next.get(ch) == nil && a.next.put(ch, 1)
	case "CONFIRM_SELECT_OK":
		return dir != a.client && a.next.get(ch) != nil
	case "PUBLISH":
		if dir != a.client || ch == 0 {
			return false
		}
		next := a.next.get(ch)
		if next != nil {
			if len(a.pending) >= maxPending || *next == 0 {
				return false
			}
			a.pending = append(a.pending, publish{m, *next, at})
			(*next)++
			m.Status = ""
		}
	case "ACK", "NACK":
		if dir == a.client { // consumer acknowledgements
			return true
		}
		return a.confirm(m, at, out)
	case "CHANNEL_CLOSE":
		a.next.remove(ch)
		a.pending = slices.DeleteFunc(a.pending, func(p publish) bool { return p.msg.Channel == ch })
	case "CONNECTION_CLOSE":
		a.next = nil
		a.pending = nil
	}
	if m.Error {
		// A broker return/close is independently observable. It has no
		// proven publish timestamp and must not pop a confirm.
		return out.complete(amqpMessage(m), at, at)
	}
	if m.Status == "OBSERVED" {
		return out.observe(amqpMessage(m))
	}
	if out.First.Operation == "" {
		out.First = amqpMessage(m)
	}
	return true
}

func amqpMessage(m *amqpparse.Message) Message {
	return Message{Operation: m.Operation, Resource: m.Resource, Status: m.Status, Code: m.StatusCode, Attributes: amqpparse.Attributes(m)}
}
func (a *amqp) confirm(m *amqpparse.Message, at uint64, out *Result) bool {
	next := a.next.get(m.Channel)
	if next == nil || m.DeliveryTag >= *next || m.DeliveryTag == 0 && !m.Multiple {
		return false
	}
	// One multiple ACK may complete several publishes, even with intervening
	// publishes on other channels. Compact in place in original request order.
	keep := a.pending[:0]
	for _, p := range a.pending {
		if p.msg.Channel != m.Channel || (p.tag != m.DeliveryTag && !(m.Multiple && (m.DeliveryTag == 0 || p.tag < m.DeliveryTag))) {
			keep = append(keep, p)
			continue
		}
		p.msg.Status, p.msg.StatusCode = m.Status, m.StatusCode
		if !out.complete(amqpMessage(p.msg), p.start, at) {
			return false
		}
	}
	clear(a.pending[len(keep):])
	a.pending = keep
	return true
}
