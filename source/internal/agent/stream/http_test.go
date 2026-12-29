package stream

import (
	"strings"
	"testing"

	"github.com/gihongjo/nefi/internal/model"
)

type replay struct {
	Tracker
	p     model.TCPProof
	ts    uint64
	proto model.Protocol
}

func (r *replay) io(d uint8, b string) Result {
	r.ts++
	if r.proto == 0 {
		r.proto = model.ProtoHTTP
	}
	ev := model.DataEvent{TimestampNs: r.ts, Protocol: r.proto, Direction: d, MsgSize: uint32(len(b))}
	copy(ev.Msg[:], b)
	r.p.Present, r.p.Cookie, r.p.Bytes = true, 1, ev.MsgSize
	out := r.Feed(&ev, r.p)
	r.p.Position[d] += uint64(len(b))
	return out
}

const get = "GET /one?secret=hidden HTTP/1.1\r\nHost: test\r\n\r\n"
const ok = "HTTP/1.1 204 No Content\r\n\r\n"

func TestEverySplitAndBody(t *testing.T) {
	for _, body := range []string{
		"Content-Length: 4\r\n\r\nbody",
		"Transfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\nX-End: yes\r\n\r\n",
	} {
		wire := "HTTP/1.1 200 OK\r\n" + body
		for i := 1; i < len(wire); i++ {
			var r replay
			for j := range len(get) {
				r.io(1, get[j:j+1])
			}
			if r.io(0, wire[:i]).First.Complete {
				t.Fatal("premature result")
			}
			got := r.io(0, wire[i:]).First
			if !got.Complete || got.Resource != "/one" || got.Latency != uint64(len(get)) {
				t.Fatalf("split %d: %+v %+v", i, got, r.Stats)
			}
		}
	}
}

func TestDroppedRequestCannotShiftFIFO(t *testing.T) {
	var r replay
	r.io(0, get)
	r.p.Position[0] += uint64(len(get))
	if r.io(1, ok).First.Complete || r.io(0, get).First.Operation != "" || r.Stats.Gap != 1 {
		t.Fatal("missing request attributed to older entry")
	}
}

func TestLimitsAndInvalidFraming(t *testing.T) {
	for _, wire := range []string{
		"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n",
		"HTTP/1.1 101 Switching Protocols\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Length: -2\r\n\r\n",
	} {
		var r replay
		r.io(0, get)
		if r.io(1, wire).First.Complete || len(r.conns) != 0 || r.retained != 0 {
			t.Fatal("unsafe frame accepted")
		}
	}
	var r replay
	for range 3 {
		r.io(0, strings.Repeat("a", 4096))
	}
	if len(r.conns) != 0 || r.retained != 0 {
		t.Fatal("fragment not bounded")
	}
	var pipeline replay
	for range maxPending + 1 {
		pipeline.io(0, get)
	}
	if pipeline.io(1, ok).First.Complete || pipeline.retained != 0 {
		t.Fatal("overflow shifted pending requests")
	}
}

func TestOmissionOnlyInsideBody(t *testing.T) {
	for _, n := range []int{4095, 4096} {
		var r replay
		r.io(0, get)
		h := "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n"
		ev := model.DataEvent{Direction: 1, Protocol: model.ProtoHTTP, TimestampNs: 2, Capture: model.CaptureHTTPHeader | uint16(len(h)), MsgSize: uint32(len(h) + n)}
		copy(ev.Msg[:], h)
		r.p.Bytes = ev.MsgSize
		if got := r.Feed(&ev, r.p); got.First.Complete != (n == 4096) {
			t.Fatal("wrong body completion")
		}
	}
}
