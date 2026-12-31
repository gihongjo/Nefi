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

// A codec may explicitly accept just the header of a data-only frame.
// Even then frame is called only after accounting for every byte on the wire.
type headerOnlyCodec interface {
	headerOnly(header []byte, dir uint8) bool
}

type packets struct {
	packetCodec
	header int
	dirs   [2]partial
}

type partial struct {
	buf   []byte
	start uint64
	left  int
}

func (p *packets) retained() int {
	return p.packetCodec.retained() + cap(p.dirs[0].buf) + cap(p.dirs[1].buf)
}

func (p *packets) feed(ev *model.DataEvent, out *Result) bool {
	b := ev.Payload()
	missing := int(ev.MsgSize) - len(b)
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
					return missing == 0
				}
			}
			head = d.buf
		}
		size := p.length(head[:p.header])
		if size < p.header || size < len(d.buf) {
			return false
		}
		var frame []byte
		if d.left != 0 || size > maxFragment || missing != 0 && size > len(d.buf)+len(b) {
			if d.left == 0 {
				codec, ok := p.packetCodec.(headerOnlyCodec)
				if !ok || !codec.headerOnly(head[:p.header], ev.Direction) {
					return false
				}
				d.left = size - len(d.buf)
			}
			n := min(d.left, len(b))
			b, d.left = b[n:], d.left-n
			if len(b) == 0 {
				if missing > d.left {
					return false // the omission may hide the next frame
				}
				d.left, missing = d.left-missing, 0
			}
			if d.left != 0 {
				if len(d.buf) != p.header {
					d.buf = append([]byte(nil), head[:p.header]...)
				}
				return true
			}
			frame, d.buf = head[:p.header], nil
		} else if len(d.buf) > 0 || len(b) < size {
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
	return missing == 0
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
