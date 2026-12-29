package ebpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"sync/atomic"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/gihongjo/nefi/internal/model"
)

type CaptureOptions struct {
	TrackTCP        bool // opt in to verified syscall/TCP binding
	TrackTCPRingMiB int  // zero uses the embedded main ring size
	BodyRingMiB     int  // zero leaves the optional slot empty
	ForceInline     bool // explicit payload debugging only
}

func (o CaptureOptions) Validate() error {
	if n := o.TrackTCPRingMiB; n != 0 && n != 4 && !(n == 8 && o.TrackTCP) {
		return fmt.Errorf("--track-tcp-ring-mib must be 4 or 8 (8 requires --track-tcp)")
	}
	n := o.BodyRingMiB
	if n < 0 || n > 32 || n&(n-1) != 0 {
		return fmt.Errorf("HTTP body ring must be disabled or a power of two up to 32 MiB")
	}
	if o.ForceInline && n != 0 {
		return fmt.Errorf("--log-payload uses inline capture and cannot be combined with --http-body")
	}
	return nil
}

type bodyReader struct {
	*ringbuf.Reader
	ring   *ciliumebpf.Map
	done   chan struct{}
	read   atomic.Uint64
	failed atomic.Bool
}

func (l *Loader) openBodyRing(mib int) (*bodyReader, error) {
	m, err := ciliumebpf.NewMap(&ciliumebpf.MapSpec{
		Name: "http_body", Type: ciliumebpf.RingBuf, MaxEntries: uint32(mib) << 20,
	})
	if err != nil {
		return nil, err
	}
	reader, err := ringbuf.NewReader(m)
	if err != nil {
		m.Close()
		return nil, err
	}
	if err := l.objs.BodyRings.Put(uint32(0), m); err != nil {
		reader.Close()
		m.Close()
		return nil, err
	}
	return &bodyReader{Reader: reader, ring: m, done: make(chan struct{})}, nil
}

// The returned slice is valid only until the next read. Keep raw bytes
// local: a body alone has not passed the userspace process policy.
func (r *bodyReader) next(rec *ringbuf.Record) (uint64, []byte, error) {
	if err := r.ReadInto(rec); err != nil {
		return 0, nil, err
	}
	if len(rec.RawSample) != 8+model.MaxMsgSize {
		return 0, nil, fmt.Errorf("unexpected HTTP body record size %d", len(rec.RawSample))
	}
	return binary.LittleEndian.Uint64(rec.RawSample), rec.RawSample[8:], nil
}

func (l *Loader) startBodyReader(mib int) error {
	r, err := l.openBodyRing(mib)
	if err != nil {
		return err
	}
	l.body = r
	go func() {
		defer close(r.done)
		var rec ringbuf.Record
		for {
			if _, _, err := r.next(&rec); err != nil {
				if !errors.Is(err, ringbuf.ErrClosed) {
					r.failed.Store(true)
					log.Printf("[BPF] HTTP body reader stopped: %v", err)
					_ = l.objs.BodyRings.Delete(uint32(0))
				}
				return
			}
			r.read.Add(1)
		}
	}()
	return nil
}

func (l *Loader) readBodyStats(s *BPFStatsSnapshot) error {
	if l.objs.BodyStats == nil {
		return nil
	}
	var values []nefiTraceBodyStatsT
	if err := l.objs.BodyStats.Lookup(uint32(0), &values); err != nil {
		return fmt.Errorf("reading HTTP body stats: %w", err)
	}
	for _, v := range values {
		s.BodyOmitted += v.Omitted
		s.BodySubmitted += v.Submitted
		s.BodyDropped += v.Dropped
	}
	if r := l.body; r != nil {
		s.BodyRingMiB = uint32(r.ring.MaxEntries()) >> 20
		s.BodyRead = r.read.Load()
		if r.failed.Load() {
			return errors.New("HTTP body reader stopped")
		}
	}
	return nil
}
