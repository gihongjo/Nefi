package main

import (
	"testing"

	agentebpf "github.com/gihongjo/nefi/internal/agent/ebpf"
	"github.com/gihongjo/nefi/internal/model"
)

func TestDNSReuseAcrossSockets(t *testing.T) {
	e := newSemanticEnricher()
	frame := func(cookie, ts uint64, dir byte) uint64 {
		ev := dataEventWithPayload(model.ProtoDNS, 1, 8, ts, dnsSemanticPayload(0, uint16(dir)<<15, "a.test", 1))
		ev.RemoteIP, ev.RemotePort, ev.Direction = 0x7f000001, 53, dir
		return e.enrichRecord(&agentebpf.EventRecord{Event: *ev, UDPCookie: cookie}, "pod").LatencyNs
	}
	frame(1, 10, 0)
	if frame(2, 20, 1) != 0 || frame(0, 30, 1) != 0 {
		t.Fatal("paired reply across FD reuse or missing socket identity")
	}
	frame(2, 40, 0)
	if frame(2, 43, 1) != 3 {
		t.Fatal("old socket made a fresh query ambiguous")
	}
}

func TestDNSIDReuse(t *testing.T) {
	e := newSemanticEnricher()
	question := func(name string, typ uint16, ts uint64, reply bool) uint64 {
		var flags uint16
		if reply {
			flags = 0x8000
		}
		ev := dataEventWithPayload(model.ProtoDNS, 1, 8, ts, dnsSemanticPayload(9, flags, name, typ))
		ev.RemoteIP, ev.RemotePort = 0x7f000001, 53
		if reply {
			ev.Direction = 1
		}
		return e.enrich(ev, "pod").LatencyNs
	}
	question("a.test", 1, 100, false)
	question("a.test", 28, 200, false)
	question("b.test", 1, 300, false)
	if question("A.test", 28, 400, true) != 200 || question("a.test", 1, 500, true) != 400 || question("b.test", 1, 600, true) != 300 {
		t.Fatal("shared id or reordered response changed latency")
	}
	question("a.test", 1, 700, false)
	question("a.test", 1, 800, false)
	if question("a.test", 1, 900, true) != 0 {
		t.Fatal("ambiguous retransmit matched")
	}
	question("expired.test", 1, 1000, false)
	if question("expired.test", 1, 1000+uint64(semanticCacheTTL), true) != 0 {
		t.Fatal("matched expired question")
	}
}
