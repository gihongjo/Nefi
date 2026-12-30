package stream

import (
	"testing"

	"github.com/gihongjo/nefi/internal/model"
)

func TestPlaintextBinding(t *testing.T) {
	var tr Tracker
	ev := model.DataEvent{Protocol: model.ProtoTLS, PID: 1, FD: 8}
	send := func(binding, ordinal uint64, d byte, b string) Message {
		ev.TimestampNs++
		ev.Direction = d
		ev.MsgSize = uint32(copy(ev.Msg[:], b))
		_, r := tr.FeedTLS(&ev, model.TLSProof{Binding: binding, Ordinal: ordinal})
		if ev.Protocol != model.ProtoTLS {
			t.Fatal("changed wire protocol")
		}
		return r.First
	}
	send(10, 1, 0, get)
	if send(11, 1, 1, ok).Complete || send(10, 3, 1, ok).Complete {
		t.Fatal("matched across rebind or missing call")
	}
	send(12, 1, 0, get[:7])
	send(12, 2, 0, get[7:])
	if got := send(12, 3, 1, ok); !got.Complete || got.Resource != "/one" || got.Latency != 2 {
		t.Fatal(got)
	}
}
