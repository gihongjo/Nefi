package ebpf

import (
	"net"
	"testing"
	"time"

	"github.com/gihongjo/nefi/internal/model"
	"github.com/gihongjo/nefi/internal/semantic/dnsparse"
)

func liveDNS(t *testing.T, l *Loader) {
	for _, addr := range []string{"127.0.0.1", "::1"} {
		t.Run(addr, func(t *testing.T) { liveDatagram(t, l, addr) })
	}
}

func liveDatagram(t *testing.T, l *Loader, addr string) {
	s, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(addr)})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c, err := net.DialUDP("udp", nil, s.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	deadline := time.Now().Add(3 * time.Second)
	c.SetDeadline(deadline)
	s.SetDeadline(deadline)
	l.reader.SetDeadline(deadline)
	// A zero ID also resembles an HTTP/2 DATA frame with stream 0x01000000.
	req := []byte("\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x04test\x00\x00\x01\x00\x01")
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
	var cookies [2]uint64
	for i := range 4 {
		var rec EventRecord
		if err = l.ReadInto(&rec); err != nil {
			t.Fatalf("datagram %d: %v", i, err)
		}
		ev := &rec.Event
		endpoint := [4]int{0, 1, 1, 0}[i]
		port := s.LocalAddr().(*net.UDPAddr).Port
		if endpoint == 1 {
			port = c.LocalAddr().(*net.UDPAddr).Port
		}
		if i < 2 {
			cookies[endpoint] = rec.UDPCookie
		}
		if rec.UDPCookie == 0 || rec.UDPCookie != cookies[endpoint] || cookies[0] == cookies[1] ||
			ev.RemoteAddressString() != addr || int(ev.RemotePort) != port {
			t.Errorf("datagram %d: cookie present=%t stable=%t unique=%t addr ok=%t port ok=%t family=%d", i,
				rec.UDPCookie != 0, rec.UDPCookie == cookies[endpoint], cookies[0] != cookies[1],
				ev.RemoteAddressString() == addr, int(ev.RemotePort) == port, ev.RemoteFamily)
		}
		q := dnsparse.Parse(ev.Payload())
		if ev.Protocol != model.ProtoDNS || rec.TCP.Cookie != 0 || int(ev.MsgSize) != n || q == nil || q.ID != 0 || q.QClass != 1 || q.IsResponse != (i >= 2) {
			t.Fatalf("misclassified datagram %d protocol=%v", i, ev.Protocol)
		}
	}
}
