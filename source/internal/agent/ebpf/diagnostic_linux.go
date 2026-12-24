//go:build nefi_diagnostic

package ebpf

import "github.com/cilium/ebpf/ringbuf"

// DiagnosticReader is the sole reader of the fixture's private ring.
func (l *Loader) DiagnosticReader() *ringbuf.Reader { return l.reader }

func DecodeDiagnosticRecord(e *EventRecord, raw []byte) error {
	return decodeEvent(&e.Event, raw)
}
