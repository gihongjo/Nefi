package stream

import "github.com/gihongjo/nefi/internal/model"

// packetCodec sees only complete frames, borrowed until frame returns.
// length includes the header. An invalid boundary invalidates the session.
type packetCodec interface {
	length(header []byte) int
	frame(b []byte, dir uint8, start uint64, out *Result) bool
	expired(now uint64) bool
	retained() int
}

type packets struct {
	packetCodec
	header int
	dirs   [2]partial
}

type partial struct {
	buf   []byte
	start uint64
}

func (p *packets) retained() int {
	return p.packetCodec.retained() + cap(p.dirs[0].buf) + cap(p.dirs[1].buf)
}

func (p *packets) feed(ev *model.DataEvent, out *Result) bool {
	b := ev.Payload()
	if len(b) != int(ev.MsgSize) {
		return false
	}
	d := &p.dirs[ev.Direction]
	for i := 0; len(b) > 0; i++ {
		if i >= maxFrames {
			return false
		}
		if len(d.buf) == 0 {
			d.start = ev.TimestampNs
		}
		head := b
		if len(d.buf) > 0 || len(b) < p.header {
			if len(d.buf) < p.header {
				n := min(p.header-len(d.buf), len(b))
				d.buf = append(d.buf, b[:n]...)
				b = b[n:]
				if len(d.buf) < p.header {
					return true
				}
			}
			head = d.buf
		}
		size := p.length(head[:p.header])
		if size < p.header || size > maxFragment || size < len(d.buf) {
			return false
		}
		var frame []byte
		if len(d.buf) > 0 || len(b) < size {
			n := min(size-len(d.buf), len(b))
			d.buf = append(d.buf, b[:n]...)
			b = b[n:]
			if len(d.buf) < size {
				return true
			}
			frame, d.buf = d.buf, nil
		} else {
			frame, b = b[:size], b[size:]
		}
		if !p.frame(frame, ev.Direction, d.start, out) {
			return false
		}
	}
	return true
}

// Bounded tables use slices: no connection-specific maps to retain after
// close, no capacity eviction that could silently shift a reply queue.
type table[K comparable, V any] []struct {
	key   K
	value V
}

func (t table[K, V]) get(k K) *V {
	for i := range t {
		if t[i].key == k {
			return &t[i].value
		}
	}
	return nil
}
func (t *table[K, V]) put(k K, v V) bool {
	if old := t.get(k); old != nil {
		*old = v
		return true
	}
	if len(*t) >= maxPending {
		return false
	}
	*t = append(*t, struct {
		key   K
		value V
	}{k, v})
	return true
}
func (t *table[K, V]) remove(k K) {
	for i, e := range *t {
		if e.key == k {
			*t = removeIndex(*t, i)
			return
		}
	}
}
func removeIndex[T any](s []T, i int) []T {
	copy(s[i:], s[i+1:])
	clear(s[len(s)-1:])
	return s[:len(s)-1]
}
