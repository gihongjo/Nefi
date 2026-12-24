package ebpf

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strconv"

	"github.com/cilium/ebpf/btf"
)

const forkType = "trace_event_raw_sched_process_fork"

// Both loaders use the same CO-RE program on kernels with and without BTF.
// If the kernel doesn't export the event type, tracefs is the authoritative
// layout for this tracepoint. Never guess offsets from a kernel release.
func forkKernelTypes() (*btf.Spec, error) {
	spec, err := btf.LoadKernelSpec()
	if err == nil {
		var event *btf.Struct
		err = spec.TypeByName(forkType, &event)
		if err == nil {
			log.Print("[BPF] fork CO-RE source=kernel-btf")
			return spec, nil
		}
	}
	if !errors.Is(err, btf.ErrNotSupported) && !errors.Is(err, btf.ErrNotFound) {
		return nil, fmt.Errorf("sched_process_fork kernel BTF: %w", err)
	}

	format, readErr := tracepointFormat("sched/sched_process_fork")
	if readErr != nil {
		return nil, fmt.Errorf("sched_process_fork: %v; reading tracefs format: %w", err, readErr)
	}
	spec, err = forkTypesFromFormat(format)
	if err == nil {
		log.Print("[BPF] fork CO-RE source=tracefs")
	}
	return spec, err
}

var forkPIDField = regexp.MustCompile(`(?m)^[ \t]*field:(?:pid_t|int)\s+(parent_pid|child_pid);\s*offset:\s*(\d+);\s*size:\s*4;\s*signed:\s*1;`)

// Build only the two members read by nefi_kernel.h, in bits as required by BTF.
func forkTypesFromFormat(format []byte) (*btf.Spec, error) {
	fields := forkPIDField.FindAllSubmatch(format, -1)
	if len(fields) != 2 || bytes.Equal(fields[0][1], fields[1][1]) {
		return nil, errors.New("sched_process_fork: expected two distinct signed 32-bit PID fields in tracefs")
	}
	pid := &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}
	event := &btf.Struct{Name: forkType}
	for _, field := range fields {
		offset, err := strconv.ParseUint(string(field[2]), 10, 15)
		if err != nil || offset%4 != 0 || offset < 8 || uint32(offset) < event.Size {
			return nil, fmt.Errorf("sched_process_fork: invalid %s offset %s", field[1], field[2])
		}
		event.Members = append(event.Members, btf.Member{
			Name: string(field[1]), Type: pid, Offset: btf.Bits(offset * 8),
		})
		event.Size = uint32(offset) + pid.Size
	}
	builder, err := btf.NewBuilder([]btf.Type{event})
	if err != nil {
		return nil, err
	}
	raw, err := builder.Marshal(nil, nil)
	if err != nil {
		return nil, err
	}
	return btf.LoadSpecFromReader(bytes.NewReader(raw))
}
