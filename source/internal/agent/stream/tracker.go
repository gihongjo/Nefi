// Package stream owns bounded parsing state for one capture consumer.
// Only validated TCP segments or bound TLS plaintext calls can enter it; pointers into the ring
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
	fd     uint32 // nonzero only for TLS, whose binding has a separate namespace
}

type Tracker struct {
	conns     map[key]*connection
	nextSweep uint64
	retained  int
	Stats     Counters
	// One synchronous consumer. Passing a local Result through the session
	// interface otherwise allocates on every I/O, including partial frames.
	scratch Result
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
	model.ProtoHTTP:  func(first uint8) session { return &ordered{request: first, isHTTP: true} },
	model.ProtoHTTP2: http2Session,
	model.ProtoRedis: func(first uint8) session { return &ordered{request: first} },
	model.ProtoPgSQL: postgresSession,
	model.ProtoMySQL: mysqlSession,
	model.ProtoKafka: kafkaSession,
	model.ProtoAMQP:  amqpSession,
	model.ProtoNATS:  natsSession,
	model.ProtoMongo: mongoSession,
	model.ProtoCQL:   cqlSession,
}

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
	return t.parse(k, c, ev)
}

func (t *Tracker) parse(k key, c *connection, ev *model.DataEvent) Result {
	before := c.retained()
	ok := c.feed(ev, &t.scratch)
	result := t.scratch
	t.scratch = Result{} // detach maps and overflow slices owned by the caller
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
	k := key{cookie: p.Cookie, epoch: p.Generation}
	if !p.Present || p.Cookie == 0 || p.Ambiguous || p.Bytes == 0 ||
		p.Bytes != ev.MsgSize || ev.Direction > 1 || p.Position[ev.Direction] > ^uint64(0)-uint64(p.Bytes) {
		t.discard(k, t.conns[k])
		t.Stats.Ambiguous++
		return k, nil
	}
	next := p.Position
	next[ev.Direction] += uint64(p.Bytes)
	return k, t.advance(k, ev, ev.Protocol, p.Position, next)
}

func (t *Tracker) advance(k key, ev *model.DataEvent, protocol model.Protocol, pos, next [2]uint64) *connection {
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
	if c != nil && c.expired(now) {
		t.discard(k, c)
		t.Stats.Expired++
		return nil
	}
	if c != nil && (now < c.last || now-c.last >= ttl || c.protocol != protocol || c.position != pos) {
		t.discard(k, c)
		t.Stats.Gap++
		return nil
	}
	if c == nil {
		if pos != [2]uint64{} {
			t.Stats.Midstream++
			return nil
		}
		if len(t.conns) >= maxConnections {
			t.Stats.Limit++
			return nil
		}
		if t.conns == nil {
			t.conns = make(map[key]*connection)
		}
		s := newSession(protocol, ev.Direction)
		if s == nil {
			return nil
		}
		c = &connection{protocol: protocol, session: s}
		t.retained += c.retained()
		t.conns[k] = c
	}
	c.position = next
	c.last = now
	return c
}
