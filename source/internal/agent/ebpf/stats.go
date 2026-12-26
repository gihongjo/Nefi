package ebpf

import "github.com/gihongjo/nefi/internal/model"

// SocketIO counts qualified syscall exits, before userspace policy.
// Bytes includes failed submissions and is independent of the capture cap.
type SocketIO struct {
	Submitted, Failed, Bytes, FailedBytes uint64
}

type BPFStatsSnapshot struct {
	IO                       [model.ProtoTLS + 1][2]SocketIO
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
