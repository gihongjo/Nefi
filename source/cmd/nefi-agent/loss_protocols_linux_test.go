//go:build nefi_diagnostic

package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	agentebpf "github.com/gihongjo/nefi/internal/agent/ebpf"
	agentgrpc "github.com/gihongjo/nefi/internal/agent/grpc"
	"github.com/gihongjo/nefi/internal/model"
)

// One writer and one reader per transfer, both in the allowlisted process.
// Keep the sockets open across rounds. Setup is real I/O, not a transaction.
type protocolMix struct {
	frames []streamPair
	setup  [2]streamPair
	start  [2]uint64
	want   agentebpf.BPFStatsSnapshot
	proto  model.Protocol
	delay  uint64
}

func newProtocolMix() *protocolMix {
	m := &protocolMix{frames: streamPairs(true)}
	m.setup[0] = streamPair{p: model.ProtoHTTP2, req: http2Preface}
	m.setup[1] = streamPair{p: model.ProtoAMQP, req: append([]byte("AMQP\x00\x00\x09\x01"), amqpSemanticConfirmSelectFrame(1)...)}
	for i := range m.frames {
		f := &m.frames[i]
		if f.p == model.ProtoDNS {
			f.req = dnsSemanticPayload(0, 0x0100, "fixture.test", 1)
			f.resp = dnsSemanticPayload(0, 0x8180, "fixture.test", 1)
		}
	}
	return m
}

func (m *protocolMix) transfer(i int) (model.Protocol, []byte, bool) {
	if i < len(m.setup) {
		return m.setup[i].p, m.setup[i].req, false
	}
	i -= len(m.setup)
	f := m.frames[i/2%len(m.frames)]
	data := f.req
	if i%2 != 0 {
		data = f.resp
	}
	round := i / (2 * len(m.frames))
	switch f.p {
	case model.ProtoHTTP2:
		binary.BigEndian.PutUint32(data[5:], uint32(2*round+1))
	case model.ProtoDNS:
		binary.BigEndian.PutUint16(data, uint16(round))
	}
	return f.p, data, i%2 != 0
}

func generateProtocols(t *testing.T, c lossCase) int64 {
	m := newProtocolMix()
	if (c.Events-4)%(4*len(m.frames)) != 0 || c.Events < 48 || c.Millis < 1 || c.Millis > 60000 {
		t.Fatal("invalid protocol mix")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	requireOK(t, err)
	defer ln.Close()
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	requireOK(t, err)
	defer server.Close()
	client, err := net.DialUDP("udp4", nil, server.LocalAddr().(*net.UDPAddr))
	requireOK(t, err)
	defer client.Close()
	window := time.Duration(c.Millis) * time.Millisecond
	deadline := time.Now().Add(window + 10*time.Second)
	var sockets [model.ProtoTLS + 1][2]net.Conn
	for _, f := range m.frames {
		a, b := net.Conn(client), net.Conn(server)
		if f.p != model.ProtoDNS {
			a, err = net.DialTimeout("tcp4", ln.Addr().String(), time.Second)
			requireOK(t, err)
			defer a.Close()
			b, err = ln.Accept()
			requireOK(t, err)
			defer b.Close()
		}
		requireOK(t, a.SetDeadline(deadline))
		requireOK(t, b.SetDeadline(deadline))
		sockets[f.p] = [2]net.Conn{a, b}
	}
	var dst [4096]byte
	start := time.Now()
	for i := range c.Events / 2 {
		if d := time.Until(start.Add(window * time.Duration(i) / time.Duration(c.Events/2))); d > 0 {
			time.Sleep(d)
		}
		p, data, reply := m.transfer(i)
		tx, rx := sockets[p][0], sockets[p][1]
		if reply {
			tx, rx = rx, tx
		}
		var n int
		if tx == server {
			n, err = server.WriteToUDP(data, client.LocalAddr().(*net.UDPAddr))
		} else {
			n, err = tx.Write(data)
		}
		requireOK(t, err)
		if n != len(data) {
			t.Fatal("split write")
		}
		if rx == server {
			n, _, err = server.ReadFromUDPAddrPort(dst[:])
		} else {
			n, err = rx.Read(dst[:])
		}
		requireOK(t, err)
		if n != len(data) {
			t.Fatal("split read")
		}
	}
	return time.Since(start).Microseconds()
}

func (m *protocolMix) checkEvent(t *testing.T, index uint64, e *model.DataEvent, pid uint32) {
	p, data, reply := m.transfer(int(index / 2))
	if e.Protocol != p || e.PID != pid || uint64(e.Direction) != index%2 ||
		int(e.MsgSize) != len(data) || !bytes.Equal(e.Payload(), data) {
		t.Fatalf("event %d: expected protocol %d size %d, got %d size %d direction %d", index, p, len(data), e.Protocol, e.MsgSize, e.Direction)
	}
	io := &m.want.IO[p][e.Direction]
	io.Submitted++
	io.Bytes += uint64(len(data))
	m.proto, m.delay = p, 0
	if reply {
		m.delay = e.TimestampNs - m.start[1-e.Direction]
		if m.delay == 0 {
			t.Fatal("zero fixture response delay")
		}
	} else {
		m.start[e.Direction] = e.TimestampNs
	}
}

var mixOperation = [...]string{
	model.ProtoRedis: "PING", model.ProtoPgSQL: "SELECT", model.ProtoMySQL: "UPDATE",
	model.ProtoKafka: "PRODUCE", model.ProtoAMQP: "PUBLISH", model.ProtoDNS: "A",
	model.ProtoNATS: "REQUEST", model.ProtoMongo: "FIND", model.ProtoCQL: "UPDATE",
}

func (m *protocolMix) checkResult(t *testing.T, r *lossReport, md agentgrpc.EventMetadata) {
	if md.LatencyNs != m.delay {
		t.Fatalf("event %d protocol %d: wrong request timestamp (missing=%t)", r.Read, m.proto, md.LatencyNs == 0)
	}
	if m.delay == 0 {
		return
	}
	var ok bool
	switch m.proto {
	case model.ProtoHTTP:
		ok = md.HTTPMethod == "GET" && md.HTTPPath == "/one" && md.HTTPStatus == 204
	case model.ProtoHTTP2:
		ok = md.GRPCPath == "/svc/Call" && md.GRPCStatus == 0 && md.GRPCStreamID == uint32(1+2*((r.Read-5)/44))
	default:
		ok = md.SemanticOperation == mixOperation[m.proto] && md.SemanticResult == model.SemanticResultSuccess
	}
	if !ok {
		t.Fatalf("event %d protocol %d: wrong completion metadata", r.Read, m.proto)
	}
	r.Completed++
}

func (m *protocolMix) checkTotals(t *testing.T, before, after agentebpf.BPFStatsSnapshot, r *lossReport) {
	for _, f := range m.frames {
		for d, want := range m.want.IO[f.p] {
			a, b := after.IO[f.p][d], before.IO[f.p][d]
			if a.Submitted-b.Submitted != want.Submitted || a.Bytes-b.Bytes != want.Bytes || a.Failed != b.Failed {
				t.Fatalf("protocol %d direction %d: I/O or byte discrepancy", f.p, d)
			}
		}
	}
	if r.Completed != uint64((r.Events-4)/2) || r.SetupFiltered != 2 {
		t.Fatal("incomplete protocol mix")
	}
}
