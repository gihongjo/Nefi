package ebpf

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/gihongjo/nefi/internal/model"
)

func TestRingPeakIncludesCurrentRecordAndResets(t *testing.T) {
	l := Loader{pressureAt: 3 << 20}
	rec := ringbuf.Record{RawSample: make([]byte, 4160), Remaining: 1005 * 4168}
	e := model.DataEvent{Protocol: model.ProtoHTTP, MsgSize: 100}
	l.observeBacklog(&rec, &e)
	e.Protocol = model.ProtoDNS
	rec.Remaining = 0
	l.observeBacklog(&rec, &e)
	if got := l.TakeRingPeak(); got.Bytes != 4193008 || got.HeadProtocol != model.ProtoHTTP || got.HeadCaptureBytes != 100 {
		t.Fatalf("peak=%+v", got)
	}
	if got := l.TakeRingPeak().Bytes; got != 0 {
		t.Fatalf("idle window peak=%d", got)
	}
	rec.RawSample = rec.RawSample[:65]
	l.observeBacklog(&rec, &e)
	if got := l.TakeRingPeak().Bytes; got != 80 {
		t.Fatalf("unaligned peak=%d", got)
	}
}

func BenchmarkRingPeak(b *testing.B) {
	l := Loader{pressureAt: 3 << 20}
	rec := ringbuf.Record{RawSample: make([]byte, 4160)}
	var e model.DataEvent
	for b.Loop() {
		l.observeBacklog(&rec, &e)
	}
}

func TestPressureCountsOnlyHighOccupancyReads(t *testing.T) {
	l := Loader{pressureAt: 3 << 20}
	rec := ringbuf.Record{RawSample: make([]byte, 4160), Remaining: 3<<20 - 4168}
	e := model.DataEvent{Protocol: model.ProtoHTTP, MsgSize: 8192}
	l.observeBacklog(&rec, &e)
	e.Protocol = model.ProtoTLS
	l.observeBacklog(&rec, &e)
	e.Protocol = model.ProtoHTTP
	e.MsgSize = 4095
	l.observeBacklog(&rec, &e)
	rec.Remaining -= 8
	l.observeBacklog(&rec, &e)
	if p := l.TakeRingPeak(); p.PressureReads != 3 || p.PressureHTTPMax != 1 {
		t.Fatalf("wrong pressure counters: %+v", p)
	}
	if p := l.TakeRingPeak(); p != (RingPeak{}) {
		t.Fatalf("stale window: %+v", p)
	}
}

func TestDecodePackedEvent(t *testing.T) {
	var got, want model.DataEvent
	data := make([]byte, binary.Size(want))
	for i := range data {
		data[i] = byte(i*13 + 7)
	}
	clear(data[45:47])
	for _, size := range []int{model.MaxMsgSize + 90, model.MaxMsgSize, 4095, 100, 3, 0} {
		binary.LittleEndian.PutUint32(data[16:], uint32(size))
		end := 64 + min(size, model.MaxMsgSize)
		clear(data[end:])
		if err := binary.Read(bytes.NewReader(data), binary.LittleEndian, &want); err != nil {
			t.Fatal(err)
		}
		if err := decodeEvent(&got, data[:end]); err != nil || got != want {
			t.Fatalf("packed decode mismatch at payload size %d: %v", size, err)
		}
		if decodeEvent(&got, data[:end-1]) == nil || got != want {
			t.Fatalf("truncation accepted or mutated event at size %d", size)
		}
	}
	for _, invalid := range [][]byte{nil, data[:len(data)-1], append(data, 0)} {
		if decodeEvent(&got, invalid) == nil {
			t.Fatalf("accepted record of length %d", len(invalid))
		}
	}
}

func BenchmarkEventDecode(b *testing.B) {
	var e model.DataEvent
	data := make([]byte, binary.Size(e))
	binary.LittleEndian.PutUint32(data[16:], model.MaxMsgSize)
	b.Run("binary.Read", func(b *testing.B) {
		for b.Loop() {
			if err := binary.Read(bytes.NewReader(data), binary.LittleEndian, &e); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("packed", func(b *testing.B) {
		for b.Loop() {
			if err := decodeEvent(&e, data); err != nil {
				b.Fatal(err)
			}
		}
	})
}
