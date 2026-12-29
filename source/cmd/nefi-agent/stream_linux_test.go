package main

import (
	"bytes"
	"testing"

	agentgrpc "github.com/gihongjo/nefi/internal/agent/grpc"
	"github.com/gihongjo/nefi/internal/model"
)

type wireReplay struct {
	e     semanticEnricher
	proto model.Protocol
	pos   [2]uint64
	ts    uint64
}

func TestTrackedMySQL(t *testing.T) {
	p := mysqlSemanticPacketWithSeq
	w := wireReplay{proto: model.ProtoMySQL}
	w.send(0, p(0, []byte("\x16SELECT id FROM accounts")))
	if w.send(1, p(1, mysqlSemanticStmtPrepareOK(7))).SemanticResult != model.SemanticResultSuccess {
		t.Fatal("prepare")
	}
	w.send(0, p(0, mysqlSemanticStmtExecuteBody(7, "private")))
	eof := []byte{254, 0, 0, 2, 0}
	if w.send(1, p(1, []byte{1}), p(2, []byte("column")), p(3, eof), p(4, []byte{0, 0})).SemanticResult != 0 {
		t.Fatal("row treated as completion")
	}
	md := w.send(1, p(5, eof))
	if md.SemanticOperation != "SELECT" || md.LatencyNs != 1 || md.SemanticAttributes["command"] != "COM_STMT_EXECUTE" {
		t.Fatal(md)
	}
	w.send(0, p(0, mysqlSemanticStmtCloseBody(7)))
	if w.send(0, p(0, mysqlSemanticStmtExecuteBody(7, "private"))).SemanticOperation != "" {
		t.Fatal("stale execute")
	}
	w = wireReplay{proto: model.ProtoMySQL}
	w.send(0, p(0, []byte("\x03SELECT 1")))
	if w.send(1, p(2, []byte{255, 1, 0})).SemanticResult != 0 {
		t.Fatal("wrong sequence accepted")
	}
}

func (w *wireReplay) send(d uint8, b ...[]byte) agentgrpc.EventMetadata {
	w.ts++
	ev := dataEventWithPayload(w.proto, 7, 9, w.ts, bytes.Join(b, nil))
	ev.Direction = d
	p := model.TCPProof{Cookie: 11, Present: true, Position: w.pos, Bytes: ev.MsgSize}
	w.pos[d] += uint64(ev.MsgSize)
	return w.e.enrichCapture(ev, "test", p)
}

func TestTrackedPostgres(t *testing.T) {
	pg := pgSemanticMessage
	q := pg('Q', []byte("SELECT id FROM accounts\x00"))
	done := pg('C', []byte("SELECT 1\x00"))
	for i := 1; i < len(q); i++ {
		w := wireReplay{proto: model.ProtoPgSQL}
		w.send(1, q[:i])
		w.send(1, q[i:], q)
		w.send(0, done[:4])
		md := w.send(0, done[4:], pg('Z', []byte("I")), pg('E', []byte("C23505\x00\x00")))
		if md.SemanticOperation != "SELECT" || md.LatencyNs != 2 || len(md.Additional) != 1 || md.Additional[0].Status != "23505" || md.HTTPStatus != 0 {
			t.Fatalf("split %d: %+v", i, md)
		}
	}
	w := wireReplay{proto: model.ProtoPgSQL}
	w.send(0, pg('P', pgSemanticParseBody("s", "SELECT id FROM accounts")), pg('B', pgSemanticBindBody("p", "s")), pg('E', pgSemanticExecuteBody("p")), pg('S', nil))
	md := w.send(1, pg('1', nil), pg('2', nil), done)
	if len(md.Additional) != 1 || md.Additional[0].Operation != "SELECT" {
		t.Fatal(md)
	}
	w.send(0, q)
	w.pos[0]++
	if w.send(1, done).SemanticResult != 0 {
		t.Fatal("paired across loss")
	}
}
