package model

import (
	"encoding/binary"
	"reflect"
	"testing"
)

const dataEventBinarySize = 4160

func TestDataEventBinaryLayout(t *testing.T) {
	if got := binary.Size(DataEvent{}); got != dataEventBinarySize {
		t.Fatalf("DataEvent binary size = %d, want %d", got, dataEventBinarySize)
	}

	typ := reflect.TypeOf(DataEvent{})
	fields := []struct {
		name string
		kind reflect.Kind
		size uintptr
	}{
		{"TimestampNs", reflect.Uint64, 8},
		{"PID", reflect.Uint32, 4},
		{"FD", reflect.Uint32, 4},
		{"MsgSize", reflect.Uint32, 4},
		{"Direction", reflect.Uint8, 1},
		{"Protocol", reflect.Uint8, 1},
		{"MsgType", reflect.Uint8, 1},
		{"Comm", reflect.Array, 16},
		{"RemoteIP", reflect.Uint32, 4},
		{"RemotePort", reflect.Uint16, 2},
		{"Capture", reflect.Uint16, 2},
		{"RemoteFamily", reflect.Uint8, 1},
		{"RemoteAddr", reflect.Array, 16},
		{"Msg", reflect.Array, MaxMsgSize},
	}

	if typ.NumField() != len(fields) {
		t.Fatalf("DataEvent field count = %d, want %d", typ.NumField(), len(fields))
	}

	for i, want := range fields {
		got := typ.Field(i)
		if got.Name != want.name {
			t.Fatalf("field %d name = %s, want %s", i, got.Name, want.name)
		}
		if got.Type.Kind() != want.kind {
			t.Fatalf("field %s kind = %s, want %s", got.Name, got.Type.Kind(), want.kind)
		}
		if got.Type.Size() != want.size {
			t.Fatalf("field %s size = %d, want %d", got.Name, got.Type.Size(), want.size)
		}
	}
}
