package ebpf

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/gihongjo/nefi/internal/model"
)

func TestContinuationDecode(t *testing.T) {
	var e model.DataEvent
	b := make([]byte, 64+model.MaxMsgSize)
	b[21] = byte(model.ProtoHTTP)
	binary.LittleEndian.PutUint32(b[16:], 8192)
	for i := range b[64:] {
		b[64+i] = 0xff
	}
	if err := decodeEvent(&e, b); err != nil {
		t.Fatal(err)
	}
	b[45] = 2
	binary.LittleEndian.PutUint64(b[64:], 123)
	if err := decodeEvent(&e, b[:72]); err != nil {
		t.Fatal(err)
	}
	if id, ok := e.BodyID(); !ok || id != 123 || len(e.Payload()) != 0 || e.MsgSize != 8192 || !bytes.Equal(e.Msg[8:], make([]byte, 4088)) {
		t.Fatal("bad detached record or stale data")
	}
	b[45] = 1
	if err := decodeEvent(&e, b[:64]); err != nil || e.Msg != [4096]byte{} || len(e.Payload()) != 0 {
		t.Fatal("omitted continuation retained ID or data")
	}
	prev := e
	for _, c := range []struct {
		flag, proto byte
		length      int
		size        uint32
	}{
		{0, 1, 64, 4096}, {1, 1, 72, 4096}, {2, 1, 64, 4096},
		{1, 1, 64, 4095}, {1, 2, 64, 4096}, {3, 1, 64, 4096},
	} {
		b[45], b[21] = c.flag, c.proto
		binary.LittleEndian.PutUint32(b[16:], c.size)
		if decodeEvent(&e, b[:c.length]) == nil || e != prev {
			t.Fatal("accepted invalid continuation or mutated last record")
		}
	}
}

func liveBody(t *testing.T, l *Loader, tx, rx net.Conn) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	data := bytes.Repeat([]byte{'x'}, 4096)
	dst := make([]byte, len(data))
	deadline := time.Now().Add(5 * time.Second)
	must(rx.SetReadDeadline(deadline))
	l.reader.SetDeadline(deadline)
	var rec EventRecord
	transfer := func(want uint16) [2]uint64 {
		t.Helper()
		n, err := tx.Write(data)
		must(err)
		m, err := rx.Read(dst)
		must(err)
		if n != len(data) || m != n {
			t.Fatal("short fixture I/O")
		}
		var ids [2]uint64
		for i := range ids {
			must(l.ReadInto(&rec))
			e := &rec.Event
			if e.Direction != uint8(i) || e.Protocol != model.ProtoHTTP || e.PID != uint32(os.Getpid()) ||
				e.MsgSize != 4096 || e.Capture != want {
				t.Fatalf("invalid primary event: capture=%d want=%d", e.Capture, want)
			}
			if want == model.CaptureInline && !bytes.Equal(e.Payload(), data) {
				t.Fatal("header candidate modified")
			}
			ids[i], _ = e.BodyID()
		}
		return ids
	}
	transfer(model.CaptureOmitted)
	r, err := l.openBodyRing(1)
	must(err)
	defer r.ring.Close()
	defer r.Close()
	r.SetDeadline(deadline)
	before, err := l.BPFStats()
	must(err)
	must(l.ReplaceAllowedPIDs(nil))
	_, err = tx.Write(data)
	must(err)
	_, err = rx.Read(dst)
	must(err)
	blocked, err := l.BPFStats()
	must(err)
	if blocked != before {
		t.Fatal("excluded process reached a capture ring")
	}
	must(l.ReplaceAllowedPIDs([]uint32{uint32(os.Getpid())}))
	for _, prefix := range []string{"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "PATCH ", "OPTIONS ", "CONNECT ", "TRACE ", "HTTP/"} {
		copy(data, prefix)
		transfer(model.CaptureInline)
	}
	copy(data, "xxxxxxxx")
	var raw ringbuf.Record
	for _, want := range transfer(model.CaptureBodyID) {
		id, body, err := r.next(&raw)
		must(err)
		if id != want || !bytes.Equal(body, data) {
			t.Fatal("detached ID or bytes differ")
		}
	}
	// Leave the body ring unread while draining every primary event.
	before, err = l.BPFStats()
	must(err)
	for range 200 {
		transfer(model.CaptureBodyID)
	}
	after, err := l.BPFStats()
	must(err)
	if after.BodyDropped == 0 || after.BodySubmitted-before.BodySubmitted+after.BodyDropped-before.BodyDropped != 400 ||
		after.MainEventsSubmitted-before.MainEventsSubmitted != 400 || after.MainRingbufReserveFailed != before.MainRingbufReserveFailed {
		t.Fatalf("ring isolation failed: before=%+v after=%+v", before, after)
	}
}
