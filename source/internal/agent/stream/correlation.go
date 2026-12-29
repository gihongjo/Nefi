package stream

// One event may finish multiple replies, but is never counted as multiple
// socket operations. The common case uses no result slice.
type Result struct {
	First Message
	More  []Message
}

type Message struct {
	Operation, Resource, ContentType, Status string
	Code                                     int32
	Latency                                  uint64
	Complete                                 bool
	KeyCount                                 int
	Truncated                                bool
}

type request struct {
	operation, resource string
	start               uint64
	keyCount            int
	truncated           bool
}

func (c *connection) push(r request) bool {
	if len(c.pending) == maxPending {
		return false
	}
	c.pending = append(c.pending, r)
	c.strings += len(r.operation) + len(r.resource)
	return true
}

func (c *connection) finish(out *Result, msg Message, at uint64) bool {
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
	msg.Latency, msg.Complete = at-r.start, true
	if out.First.Complete {
		out.More = append(out.More, msg)
	} else {
		out.First = msg
	}
	return true
}
