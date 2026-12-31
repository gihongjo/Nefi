package stream

import (
	"testing"

	"github.com/gihongjo/nefi/internal/model"
)

func TestMySQLMultipleResults(t *testing.T) {
	p := func(seq byte, body string) string {
		return string([]byte{byte(len(body)), 0, 0, seq}) + body
	}
	call := p(0, "\x03CALL report()")
	const okPacket = "\x00\x00\x00\x02\x00\x00\x00"
	// A length-encoded affected row count moves the status field.
	first := p(1, "\x00\xfc\x00\x01\x00\x0a\x00\x00\x00")
	rows := p(2, "\x01") + p(3, "column") + p(4, "\xfe\x00\x00\x02\x00") +
		p(5, "\x00") + p(6, "\xfe\x00\x00\x0a\x00")
	for _, tc := range []struct {
		final  string
		status string
	}{
		{p(7, okPacket), "OK"},
		{p(7, "\xff\x10\x04#23000"), "23000"},
	} {
		wire := first + rows + tc.final
		for i := 1; i < len(wire); i++ {
			r := replay{proto: model.ProtoMySQL}
			r.io(0, call)
			if r.io(1, wire[:i]).First.Complete {
				t.Fatalf("early completion at %d", i)
			}
			got := r.io(1, wire[i:])
			if !got.First.Complete || got.First.Status != tc.status || got.First.Operation != "CALL" || got.First.Latency != 1 || len(got.More) != 0 {
				t.Fatalf("lost or duplicated result at %d", i)
			}
			r.io(0, p(0, "\x03SELECT 1"))
			if next := r.io(1, p(1, okPacket)).First; !next.Complete || next.Operation != "SELECT" {
				t.Fatal("next command misaligned")
			}
		}
	}
	r := replay{proto: model.ProtoMySQL}
	r.io(0, call)
	if r.io(1, first+p(1, okPacket)).First.Complete || r.Stats.Invalid != 1 {
		t.Fatal("accepted a restarted sequence before final result")
	}
	// CLIENT_DEPRECATE_EOF: no column EOF; rows end with an 0xfe OK.
	r = replay{proto: model.ProtoMySQL}
	r.io(1, p(0, "\x0a8.0\x00"+string(make([]byte, 32))))
	r.io(0, p(1, "\x00\x00\x00\x01"+string(make([]byte, 28))))
	r.io(1, p(2, okPacket))
	r.io(0, call)
	sets := p(1, "\x01") + p(2, "column") + p(3, "\x00") + p(4, "\xfe\x00\x00\x0a\x00\x00\x00")
	if r.io(1, sets).First.Complete || !r.io(1, p(5, okPacket)).First.Complete {
		t.Fatal("incorrect deprecate-EOF transition")
	}
}
