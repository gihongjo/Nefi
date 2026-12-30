package main

import (
	"testing"

	"github.com/gihongjo/nefi/internal/model"
)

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
