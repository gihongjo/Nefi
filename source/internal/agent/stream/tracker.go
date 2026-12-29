// Package stream owns bounded parsing state for one capture consumer.
// Only validated TCP syscall segments can enter it; pointers into the ring
// are borrowed for the duration of Feed.
package stream

import (
	"time"

	"github.com/gihongjo/nefi/internal/model"
)

const (
	maxConnections = 1024
	maxPending     = 64
	maxFragment    = 8192
	maxFrames      = 64
	maxRetained    = 2 << 20 // variable storage, excluding fixed connection structs
	ttl            = uint64(30 * time.Second)
)

type key struct {
	cookie uint64
	epoch  uint32
}

type Tracker struct {
	conns     map[key]*connection
	nextSweep uint64
	retained  int
	Stats     Counters
}

type Counters struct {
	Ambiguous, Gap, Midstream, Expired, Limit, Invalid uint64
}

type connection struct {
	position [2]uint64
	last     uint64
	protocol model.Protocol
	session
}

// Protocol state is owned by one socket generation. Nothing survives discard.
type session interface {
	feed(*model.DataEvent, *Result) bool
	retained() int
	expired(uint64) bool
}

type factory func(uint8) session

var sessions = [256]factory{
	model.ProtoHTTP:  orderedSession,
	model.ProtoHTTP2: http2Session,
	model.ProtoRedis: orderedSession,
	model.ProtoPgSQL: postgresSession,
	model.ProtoMySQL: mysqlSession,
	model.ProtoKafka: kafkaSession,
	model.ProtoAMQP:  amqpSession,
}

func orderedSession(first uint8) session { return &ordered{request: first} }

func Supports(protocol model.Protocol) bool { return sessions[protocol] != nil }

func newSession(protocol model.Protocol, first uint8) session {
	if f := sessions[protocol]; f != nil {
		return f(first)
	}
	return nil
}

func (t *Tracker) discard(k key, c *connection) {
	if c != nil {
		t.retained -= c.retained()
		delete(t.conns, k)
	}
}

// Feed processes one syscall synchronously. The result outlives the reader;
// no raw body, key, user buffer or socket identity is exported.
func (t *Tracker) Feed(ev *model.DataEvent, p model.TCPProof) Result {
	k, c := t.admit(ev, p)
	if c == nil {
		if ev.Protocol == model.ProtoHTTP && p.Present && !p.Ambiguous && p.Cookie != 0 &&
			ev.Direction <= 1 && p.Position[ev.Direction] == 0 && p.Position[1-ev.Direction] != 0 {
			return observedStatus(ev.Payload())
		}
		return Result{}
	}
	before := c.retained()
	var result Result
	ok := c.feed(ev, &result)
	t.retained += c.retained() - before
	if !ok || t.retained > maxRetained {
		if !ok {
			t.Stats.Invalid++
		} else {
			t.Stats.Limit++
		}
		t.discard(k, c)
		return Result{}
	}
	return result
}

// No socket pointers, PID/FD or endpoint guesses. Both cursors must agree:
// even a missing request followed by a contiguous response breaks matching.
func (t *Tracker) admit(ev *model.DataEvent, p model.TCPProof) (key, *connection) {
	k := key{p.Cookie, p.Generation}
	now := ev.TimestampNs
	if now >= t.nextSweep {
		t.nextSweep = now + uint64(time.Second)
		for id, c := range t.conns {
			if now >= c.last && now-c.last >= ttl {
				t.discard(id, c)
				t.Stats.Expired++
			}
		}
	}
	c := t.conns[k]
	if !p.Present || p.Cookie == 0 || p.Ambiguous || p.Bytes == 0 ||
		p.Bytes != ev.MsgSize || ev.Direction > 1 || p.Position[ev.Direction] > ^uint64(0)-uint64(p.Bytes) {
		t.discard(k, c)
		t.Stats.Ambiguous++
		return k, nil
	}
	if c != nil && c.expired(now) {
		t.discard(k, c)
		t.Stats.Expired++
		return k, nil
	}
	if c != nil && (now < c.last || now-c.last >= ttl || c.protocol != ev.Protocol || c.position != p.Position) {
		t.discard(k, c)
		t.Stats.Gap++
		return k, nil
	}
	if c == nil {
		if p.Position != [2]uint64{} {
			t.Stats.Midstream++
			return k, nil
		}
		if len(t.conns) >= maxConnections {
			t.Stats.Limit++
			return k, nil
		}
		if t.conns == nil {
			t.conns = make(map[key]*connection)
		}
		s := newSession(ev.Protocol, ev.Direction)
		if s == nil {
			return k, nil
		}
		c = &connection{protocol: ev.Protocol, session: s}
		t.retained += c.retained()
		t.conns[k] = c
	}
	c.position[ev.Direction] += uint64(p.Bytes)
	c.last = now
	return k, c
}
