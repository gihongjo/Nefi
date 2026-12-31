package stream

import (
	"slices"
	"unsafe"

	"github.com/gihongjo/nefi/internal/model"
)

// One event may finish multiple replies, but is never counted as multiple
// socket operations. The common case uses no result slice.
type Result struct {
	First Message
	More  []Message
}

type Message struct {
	Operation, Resource, ContentType, Status string
	Code                                     int32
	StreamID                                 uint32
	Latency                                  uint64
	Complete                                 bool
	KeyCount                                 int
	Truncated                                bool
	Attributes                               map[string]string
}

type request struct {
	operation, resource string
	start               uint64
	keyCount            int
	truncated           bool
}

type ordered struct {
	request uint8
	isHTTP  bool
	half    [2]half
	pending []request
	strings int
}

func (c *ordered) feed(ev *model.DataEvent, out *Result) bool {
	if c.isHTTP {
		return c.http(ev, out)
	}
	return c.redis(ev, out)
}

func (c *ordered) retained() int {
	return c.strings + len(c.half[0].reply.ContentType) + len(c.half[1].reply.ContentType) +
		cap(c.half[0].fragment) + cap(c.half[1].fragment) +
		cap(c.pending)*int(unsafe.Sizeof(request{}))
}

func (c *ordered) expired(now uint64) bool {
	return len(c.pending) > 0 && stale(now, c.pending[0].start)
}

func stale(now, start uint64) bool { return now >= start && now-start >= ttl }

func (c *ordered) push(r request) bool {
	if len(c.pending) == maxPending {
		return false
	}
	c.pending = append(c.pending, r)
	c.strings += len(r.operation) + len(r.resource)
	return true
}

func (c *ordered) finish(out *Result, msg Message, at uint64) bool {
	if len(c.pending) == 0 || at < c.pending[0].start {
		return false
	}
	r := c.pending[0]
	c.strings -= len(r.operation) + len(r.resource)
	copy(c.pending, c.pending[1:])
	c.pending[len(c.pending)-1] = request{}
	c.pending = c.pending[:len(c.pending)-1]
	msg.Operation, msg.Resource = r.operation, r.resource
	msg.KeyCount, msg.Truncated = r.keyCount, r.truncated
	return out.complete(msg, r.start, at)
}

// Keep the first confirmed reply in the primary slot for older readers.
// Pending requests are already held by the session; observations are not.
func (out *Result) observe(msg Message) bool {
	msg.Status = "OBSERVED"
	if !out.First.Complete && out.First.Status != "OBSERVED" {
		out.First = msg
		return true
	}
	if len(out.More) >= maxFrames-1 {
		return false
	}
	out.More = append(out.More, msg)
	return true
}

func (out *Result) complete(msg Message, start, at uint64) bool {
	if at < start || len(out.More) >= maxFrames-1 {
		return false
	}
	msg.Latency, msg.Complete = at-start, true
	if out.First.Complete {
		out.More = append(out.More, msg)
	} else {
		if out.First.Status == "OBSERVED" {
			out.More = slices.Insert(out.More, 0, out.First)
		}
		out.First = msg
	}
	return true
}
