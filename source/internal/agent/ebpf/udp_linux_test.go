package ebpf

import (
	"net"
	"testing"
	"time"

	"github.com/gihongjo/nefi/internal/model"
	"github.com/gihongjo/nefi/internal/semantic/dnsparse"
)

func liveDNS(t *testing.T, l *Loader) {
	s, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c, err := net.DialUDP("udp4", nil, s.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	deadline := time.Now().Add(3 * time.Second)
	c.SetDeadline(deadline)
	s.SetDeadline(deadline)
	l.reader.SetDeadline(deadline)
	req := []byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x04test\x00\x00\x01\x00\x01")
	if _, err = c.Write(req); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	n, peer, err := s.ReadFromUDP(buf)
	if err != nil || n != len(req) {
		t.Fatalf("udp read: %d %v", n, err)
	}
	buf[2] |= 0x80
	if _, err = s.WriteToUDP(buf[:n], peer); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Read(buf); err != nil {
		t.Fatal(err)
	}
	for i := range 4 {
		var rec EventRecord
		if err = l.ReadInto(&rec); err != nil {
			t.Fatalf("datagram %d: %v", i, err)
		}
		ev := &rec.Event
		q := dnsparse.Parse(ev.Payload())
		if ev.Protocol != model.ProtoDNS || rec.TCP.Cookie != 0 || int(ev.MsgSize) != n || q == nil || q.ID != 0x1234 || q.QClass != 1 || q.IsResponse != (i >= 2) {
			t.Fatalf("misclassified datagram %d protocol=%v", i, ev.Protocol)
		}
	}
}
