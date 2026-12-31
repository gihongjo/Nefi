package stream

import (
	"encoding/binary"
	"strings"
	"testing"

	"github.com/gihongjo/nefi/internal/model"
)

func pg(kind byte, body string) string {
	return string(binary.BigEndian.AppendUint32([]byte{kind}, uint32(len(body)+4))) + body
}

func TestLargeDataRowWithBoundedCapture(t *testing.T) {
	q, done := pg('Q', "SELECT id FROM accounts\x00"), pg('C', "SELECT 1\x00")
	row := pg('D', "\x00\x01\x00\x00\x40\x00"+strings.Repeat("x", 16384))
	for _, split := range []int{1, 4, 5, 6, 4096, 8193, len(row) - 1} {
		r := replay{proto: model.ProtoPgSQL}
		r.io(0, q)
		before := r.retained
		if r.io(1, row[:split]).First.Complete || r.retained > before+16 {
			t.Fatalf("retained row or completed early at %d", split)
		}
		r.io(1, row[split:])
		if msg := r.io(1, done).First; !msg.Complete || msg.Operation != "SELECT" {
			t.Fatalf("lost row boundary at %d", split)
		}
	}
	r := replay{proto: model.ProtoPgSQL}
	r.io(0, q)
	r.io(1, row[:4])
	r.io(1, row[4:5000])
	r.io(1, row[5000:14000])
	if !r.io(1, row[14000:]+done).First.Complete || r.Stats != (Counters{}) {
		t.Fatal("lost coalesced completion")
	}
	for _, d := range []uint8{0, 1} {
		r := replay{proto: model.ProtoPgSQL}
		r.io(0, q)
		if d == 1 {
			r.io(1, done)
		}
		r.io(d, row)
		if r.Stats.Invalid != 1 || r.retained != 0 {
			t.Fatal("skipped client data or unsolicited row")
		}
	}
	for _, body := range []string{row + done, pg('E', row), pg('C', row)} {
		r := replay{proto: model.ProtoPgSQL}
		r.io(0, q)
		r.io(1, body)
		if r.io(1, done).First.Complete || r.Stats.Invalid != 1 {
			t.Fatal("accepted omitted framing or a status-bearing frame")
		}
	}
}

func TestLargeHTTP2DataEnd(t *testing.T) {
	const request = "\x00\x00\x06\x01\x05\x00\x00\x00\x01\x82\x04\x03/ok"
	const status = "\x00\x00\x01\x01\x04\x00\x00\x00\x01\x88"
	data := "\x00\x40\x00\x00\x01\x00\x00\x00\x01" + strings.Repeat("x", 16384)
	for _, split := range []int{1, 8, 9, 10, 9000, len(data) - 1} {
		r := replay{proto: model.ProtoHTTP2}
		r.io(0, preface+request)
		if r.io(1, status+data[:split]).First.Complete {
			t.Fatalf("early END_STREAM at %d", split)
		}
		if got := r.io(1, data[split:]).First; !got.Complete || got.Code != 200 || got.Resource != "/ok" || got.Latency != 1 {
			t.Fatalf("lost END_STREAM at %d", split)
		}
	}
	for offset, mask := range map[int]byte{3: 1, 4: 8, 8: 2} {
		invalid := []byte(data)
		invalid[offset] |= mask
		r := replay{proto: model.ProtoHTTP2}
		r.io(0, preface+request)
		if r.io(1, status+string(invalid)).First.Complete || r.Stats.Invalid != 1 || r.retained != 0 {
			t.Fatalf("skipped HEADERS, padding or unknown stream at %d", offset)
		}
	}
	r := replay{proto: model.ProtoHTTP2}
	r.io(0, preface+request)
	r.io(1, status+data[:12000])
	r.p.Position[1]++
	if r.io(1, data[12001:]).First.Complete || r.Stats.Gap != 1 || r.retained != 0 {
		t.Fatal("ignored byte gap inside DATA")
	}
}
