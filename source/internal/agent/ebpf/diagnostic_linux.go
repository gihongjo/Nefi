//go:build nefi_diagnostic

package ebpf

import (
	"fmt"

	"github.com/cilium/ebpf/ringbuf"
)

// NewDiagnosticLoader only changes the private fixture's ring. Zero tests the
// embedded production size; an explicit size is for controlled comparisons.
func NewDiagnosticLoader(mib int, opts CaptureOptions) (*Loader, error) {
	if opts.TrackTCP {
		opts.TrackTCPRingMiB = mib
		return NewWithCapture(opts)
	}
	if mib == 0 {
		return NewWithCapture(opts)
	}
	if mib != 4 && mib != 8 {
		return nil, fmt.Errorf("invalid diagnostic ring size: %d MiB", mib)
	}
	spec, err := loadNefiTrace()
	if err != nil {
		return nil, err
	}
	spec.Maps["events"].MaxEntries = uint32(mib) << 20
	return loadWithCapture(spec, opts)
}

// DiagnosticReader is the sole reader of the fixture's private ring.
func (l *Loader) DiagnosticReader() *ringbuf.Reader { return l.reader }

func DecodeDiagnosticRecord(e *EventRecord, raw []byte) error {
	return e.decode(raw)
}
