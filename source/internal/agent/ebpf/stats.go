package ebpf

import "github.com/gihongjo/nefi/internal/model"

// SocketIO counts qualified syscall exits, before userspace policy.
// Bytes includes failed submissions and is independent of the capture cap.
type SocketIO struct {
	Submitted, Failed, Bytes, FailedBytes uint64
}

// IOArgsFailures counts failed registrations, not completed socket I/O.
type IOArgsFailures struct {
	Full, NoMemory, Other uint64
}

type BPFStatsSnapshot struct {
	Traffic                  [2]struct{ Calls, Bytes uint64 }
	IO                       [model.ProtoTLS + 1][2]SocketIO
	ArgsFailures             IOArgsFailures
	MainEventsSubmitted      uint64
	MainRingbufReserveFailed uint64
	GRPCEventsSubmitted      uint64
	GRPCRingbufReserveFailed uint64
	SSLEventsSubmitted       uint64
	SSLRingbufReserveFailed  uint64
	BodyRingMiB              uint32
	BodyOmitted              uint64
	BodySubmitted            uint64
	BodyDropped              uint64
	BodyRead                 uint64
}
