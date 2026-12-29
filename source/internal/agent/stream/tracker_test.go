package stream

import (
	"testing"

	"github.com/gihongjo/nefi/internal/model"
)

func TestAdmission(t *testing.T) {
	for _, fault := range []string{"cookie", "epoch", "send gap", "recv gap", "overlap", "length", "reverse", "expired", "protocol"} {
		t.Run(fault, func(t *testing.T) {
			var tr Tracker
			ev := model.DataEvent{TimestampNs: 10, FD: 42, Protocol: model.ProtoHTTP, MsgSize: 17}
			p := model.TCPProof{Present: true, Cookie: 7, Bytes: 17}
			_, c := tr.admit(&ev, p)
			ev.FD++ // dup: the same kernel socket
			ev.Direction = 1
			p.Position[0] = 17
			if _, next := tr.admit(&ev, p); c == nil || next != c {
				t.Fatal("alias lost its connection")
			}
			p.Position[1] = 17
			switch fault {
			case "cookie":
				p.Cookie++
			case "epoch":
				p.Generation++
			case "send gap":
				p.Position[0]++
			case "recv gap":
				p.Position[1]--
			case "overlap":
				p.Ambiguous = true
			case "length":
				p.Bytes++
			case "reverse":
				ev.TimestampNs--
			case "expired":
				ev.TimestampNs += ttl
			case "protocol":
				ev.Protocol = model.ProtoRedis
			}
			if _, next := tr.admit(&ev, p); next != nil {
				t.Fatal("unsafe continuation")
			}
		})
	}
}

func TestAdmissionLimit(t *testing.T) {
	var tr Tracker
	ev := model.DataEvent{TimestampNs: 1, MsgSize: 3, Protocol: model.ProtoHTTP}
	p := model.TCPProof{Present: true, Bytes: 3}
	for i := 1; i <= maxConnections+1; i++ {
		p.Cookie = uint64(i)
		tr.admit(&ev, p)
	}
	if len(tr.conns) != maxConnections || tr.Stats.Limit != 1 {
		t.Fatal("connection limit not enforced")
	}
	ev.TimestampNs += ttl
	p.Position[0] = 3
	if _, c := tr.admit(&ev, p); c != nil || len(tr.conns) != 0 {
		t.Fatal("midstream admission after expiry")
	}
}

func TestRetainedLimitAndActiveExpiry(t *testing.T) {
	var tr Tracker
	ev := model.DataEvent{TimestampNs: 1, MsgSize: 4096, Protocol: model.ProtoHTTP}
	for i := uint64(1); i <= maxConnections; i++ {
		tr.Feed(&ev, model.TCPProof{Present: true, Bytes: 4096, Cookie: i})
	}
	if tr.retained > maxRetained || tr.Stats.Limit == 0 {
		t.Fatal("fragment budget not enforced")
	}
	var r replay
	r.io(0, get)
	r.ts += ttl / 2
	r.io(0, get)
	r.ts += ttl / 2
	if r.io(1, ok).First.Complete || r.Stats.Expired != 1 {
		t.Fatal("stale pending survived traffic")
	}
}
