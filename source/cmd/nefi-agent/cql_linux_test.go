package main

import (
	"testing"

	"github.com/gihongjo/nefi/internal/model"
)

func TestCQLStreamReuse(t *testing.T) {
	w := wireReplay{proto: model.ProtoCQL}
	w.send(0, cqlSemanticFrame(false, 1, 5, nil))
	w.send(1, cqlSemanticFrame(true, 1, 6, []byte{0, 0}))
	q := cqlSemanticFrame(false, 1, 9, cqlSemanticLongString("SELECT value FROM demo.items WHERE id=?"))
	w.send(0, q[:4])
	w.send(0, q[4:])
	w.send(1, cqlSemanticFrame(true, 1, 8, cqlSemanticPreparedResultBody("id")))
	exec := cqlSemanticFrame(false, 2, 10, cqlSemanticExecuteBody("id", "private"))
	other := cqlSemanticFrame(false, 1, 7, append(cqlSemanticLongString("DELETE FROM demo.jobs WHERE id=1"), 0, 1, 0))
	w.send(0, exec, other)
	fail := cqlSemanticFrame(true, 1, 0, []byte{0, 0, 0, 0, 0, 0})
	ok := cqlSemanticFrame(true, 2, 8, []byte{0, 0, 0, 1})
	w.send(1, fail[:9])
	md := w.send(1, fail[9:], ok)
	if md.SemanticOperation != "DELETE" || md.SemanticResult != model.SemanticResultError || md.SemanticStatus != "ERROR_0" || md.LatencyNs != 1 ||
		len(md.Additional) != 1 || md.Additional[0].Operation != "SELECT" || md.Additional[0].LatencyNs != 2 {
		t.Fatal("mixed CQL results", w.e.streams.Stats)
	}
	if got := w.send(0, exec); got.SemanticAttributes["table"] != "items" || got.SemanticAttributes["keyspace"] != "demo" {
		t.Fatal("prepared metadata missing")
	}
	w.send(1, cqlSemanticFrame(true, 2, 0, []byte{0, 0, 0x25, 0, 0, 0, 0, 2, 'i', 'd'}))
	if got := w.send(0, exec); got.SemanticOperation != "EXECUTE" || got.SemanticResource != "prepared" {
		t.Fatal("stale UNPREPARED entry")
	}
}

func TestCQLBatchAcrossAsyncEvent(t *testing.T) {
	w := wireReplay{proto: model.ProtoCQL}
	// Logged batch, one query, zero bound values, consistency ONE.
	body := append([]byte{0, 0, 1, 0}, cqlSemanticLongString("DELETE FROM demo.items WHERE id=1")...)
	batch := cqlSemanticFrame(false, 3, 13, append(body, 0, 0, 0, 1, 0))
	if got := w.send(0, batch); got.SemanticOperation != "BATCH" || got.SemanticResource != "batch" {
		t.Fatal("batch metadata missing")
	}
	event := cqlSemanticFrame(true, -1, 12, []byte("\x00\x0dSTATUS_CHANGE\x00\x02UP\x04\x7f\x00\x00\x01\x00\x00\x23\x52"))
	if got := w.send(1, event); got.SemanticResult != 0 {
		t.Fatal("unsolicited event completed a batch")
	}
	got := w.send(1, cqlSemanticFrame(true, 3, 8, []byte{0, 0, 0, 1}))
	if got.SemanticResult != model.SemanticResultSuccess || got.LatencyNs != 2 || got.SemanticOperation != "BATCH" {
		t.Fatal("batch reply lost")
	}
}

func TestCQLRejectsAmbiguousStream(t *testing.T) {
	q := cqlSemanticFrame(false, 3, 7, append(cqlSemanticLongString("SELECT id FROM demo.items"), 0, 1, 0))
	r := cqlSemanticFrame(true, 3, 8, []byte{0, 0, 0, 1})
	for _, fault := range []string{"duplicate", "same direction", "gap", "flags", "version", "unmatched"} {
		w := wireReplay{proto: model.ProtoCQL}
		w.send(0, q)
		resp := append([]byte(nil), r...)
		dir := uint8(1)
		switch fault {
		case "duplicate":
			w.send(0, q)
		case "same direction":
			dir = 0
		case "gap":
			w.pos[0]++
		case "flags":
			resp[1] = 1
		case "version":
			resp[0] = 0x83
		case "unmatched":
			resp[3] = 4
		}
		if w.send(dir, resp).SemanticResult != 0 || w.send(1, r).SemanticResult != 0 {
			t.Fatal(fault)
		}
	}
}
