package grpc

import (
	"encoding/binary"
	"log"
	"sync"

	nefiv1 "github.com/gihongjo/nefi/gen/go/nefi/v1"
	"google.golang.org/protobuf/proto"
)

const (
	overflowLimit = 4 << 20
	blockSize     = 64 << 10
)

// Only sanitized TraceEvent messages enter this FIFO. Bound backing storage
// (including frame lengths and unused space), not just protobuf payload sizes.
type overflowQueue struct {
	mu              sync.Mutex
	head, tail      *frameBlock
	limit, reserved int
	buffered        int
}

type frameBlock struct {
	data []byte
	read int
	next *frameBlock
}

// enqueue serializes producers, never network I/O. Once spilling, new events
// must follow the backlog even when a channel slot becomes available.
func (s *Sender) enqueue(ev *nefiv1.TraceEvent) bool {
	q := &s.overflow
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.head == nil {
		select {
		case s.ch <- ev:
			return true
		default:
		}
	}
	size := proto.Size(ev)
	frame := 4 + size
	b := q.tail
	newBlock := b == nil || cap(b.data)-len(b.data) < frame
	if newBlock {
		free := q.limit - q.reserved
		if frame > free {
			return false
		}
		b = &frameBlock{data: make([]byte, 0, min(free, max(blockSize, frame)))}
	}
	start := len(b.data)
	data, err := proto.MarshalOptions{}.MarshalAppend(b.data[:start+4], ev)
	if err != nil {
		return false
	}
	binary.LittleEndian.PutUint32(data[start:], uint32(len(data)-start-4))
	b.data = data
	q.buffered++
	if newBlock {
		if q.tail == nil {
			q.head = b
		} else {
			q.tail.next = b
		}
		q.tail = b
		q.reserved += cap(data)
	}
	return true
}

// The sender is the only consumer. Read channel entries first, then frames.
// Consumed bytes are never overwritten, so decoding can run outside the lock.
func (s *Sender) next() *nefiv1.TraceEvent {
	for {
		ev, data := s.take()
		if data == nil {
			return ev
		}
		ev = new(nefiv1.TraceEvent)
		if err := proto.Unmarshal(data, ev); err == nil {
			return ev
		}
		// Never forward partial data or stop draining subsequent records.
		s.metrics.IncEventsDropped()
	}
}

func (s *Sender) take() (*nefiv1.TraceEvent, []byte) {
	select {
	case <-s.done:
		return nil, nil
	default:
	}
	select {
	case ev := <-s.ch:
		return ev, nil
	default:
	}
	q := &s.overflow
	q.mu.Lock()
	// A producer may have filled the channel since the fast path.
	b := q.head
	if b == nil || len(s.ch) > 0 {
		q.mu.Unlock()
		select {
		case <-s.done:
			return nil, nil
		case ev := <-s.ch:
			return ev, nil
		}
	}
	size := int(binary.LittleEndian.Uint32(b.data[b.read:]))
	start := b.read + 4
	b.read = start + size
	data := b.data[start:b.read:b.read]
	var drained int
	if b.read == len(b.data) {
		q.reserved -= cap(b.data)
		q.head = b.next
		if q.head == nil {
			q.tail = nil
			drained, q.buffered = q.buffered, 0
		}
	}
	q.mu.Unlock()
	if drained >= DefaultQueueSize {
		log.Printf("[sender] overflow dequeued: messages=%d", drained)
	}
	return nil, data
}
