package ebpf

import (
	"encoding/binary"
	"testing"

	"github.com/gihongjo/nefi/internal/model"
)

func TestTCPEnvelopeIsProducerLocal(t *testing.T) {
	wire := make([]byte, 104+8)
	binary.LittleEndian.PutUint64(wire, 0xff4e454649000001)
	binary.LittleEndian.PutUint64(wire[8:], 123)
	binary.LittleEndian.PutUint64(wire[16:], 1<<34+42)
	binary.LittleEndian.PutUint64(wire[24:], 19)
	binary.LittleEndian.PutUint32(wire[32:], 9)
	binary.LittleEndian.PutUint32(wire[36:], 0x80000010)
	binary.LittleEndian.PutUint32(wire[56:], 8)
	wire[61] = byte(model.ProtoHTTP)
	var r EventRecord
	for _, end := range []int{8, 16, 39, 40, 103, 104, 111} {
		if r.decode(wire[:end]) == nil {
			t.Fatalf("truncated record accepted at %d", end)
		}
	}
	if err := r.decode(wire); err != nil {
		t.Fatal(err)
	}
	if r.TCP != (model.TCPProof{Cookie: 123, Generation: 9, Position: [2]uint64{1<<34 + 42, 19}, Bytes: 16, Present: true, Ambiguous: true}) {
		t.Fatal("bad TCP proof")
	}
	wire[61] = byte(model.ProtoTLS)
	if err := r.decode(wire[40:]); err != nil || r.TCP != (model.TCPProof{}) {
		t.Fatal("TLS record inherited previous TCP identity")
	}
}

func TestUDPCookieIsProducerLocal(t *testing.T) {
	wire := make([]byte, 104+12)
	binary.LittleEndian.PutUint64(wire, 0xff4e454649000003)
	binary.LittleEndian.PutUint32(wire[56:], 12)
	wire[61] = byte(model.ProtoDNS)
	var r EventRecord
	if r.decode(wire) == nil {
		t.Fatal("accepted missing UDP cookie")
	}
	binary.LittleEndian.PutUint64(wire[8:], 42)
	if r.decode(wire) != nil || r.UDPCookie != 42 || r.TCP.Present {
		t.Fatal("wrong datagram identity")
	}
	wire[61] = byte(model.ProtoHTTP2)
	if r.decode(wire) == nil || r.decode(wire[40:]) != nil || r.UDPCookie != 0 {
		t.Fatal("non-DNS record inherited datagram identity")
	}
}
