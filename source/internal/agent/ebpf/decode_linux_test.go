package ebpf

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/gihongjo/nefi/internal/model"
)

func TestDecodePackedEvent(t *testing.T) {
	var got, want model.DataEvent
	data := make([]byte, binary.Size(want))
	for i := range data {
		data[i] = byte(i*13 + 7)
	}
	for _, size := range []int{model.MaxMsgSize, 3, 0} {
		binary.LittleEndian.PutUint32(data[16:], uint32(size))
		clear(data[64+size:])
		if err := binary.Read(bytes.NewReader(data), binary.LittleEndian, &want); err != nil {
			t.Fatal(err)
		}
		if err := decodeEvent(&got, data); err != nil || got != want {
			t.Fatalf("packed decode mismatch at payload size %d: %v", size, err)
		}
	}
	for _, invalid := range [][]byte{nil, data[:len(data)-1], append(data, 0)} {
		if decodeEvent(&got, invalid) == nil {
			t.Fatalf("accepted record of length %d", len(invalid))
		}
	}
}

func BenchmarkEventDecode(b *testing.B) {
	var e model.DataEvent
	data := make([]byte, binary.Size(e))
	b.Run("binary.Read", func(b *testing.B) {
		for b.Loop() {
			if err := binary.Read(bytes.NewReader(data), binary.LittleEndian, &e); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("packed", func(b *testing.B) {
		for b.Loop() {
			if err := decodeEvent(&e, data); err != nil {
				b.Fatal(err)
			}
		}
	})
}
