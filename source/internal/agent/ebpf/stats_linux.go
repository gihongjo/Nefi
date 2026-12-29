package ebpf

import (
	"fmt"

	ciliumebpf "github.com/cilium/ebpf"
)

func readBPFStats(m *ciliumebpf.Map) (BPFStatsSnapshot, error) {
	var s BPFStatsSnapshot
	if m == nil {
		return s, nil
	}
	var cpus []nefiTraceEventStatsT
	if err := m.Lookup(uint32(0), &cpus); err != nil {
		return s, fmt.Errorf("reading event stats: %w", err)
	}
	for i := range cpus {
		s.addCPU(&cpus[i])
	}
	return s, nil
}

func (s *BPFStatsSnapshot) addCPU(cpu *nefiTraceEventStatsT) {
	for dir, traffic := range cpu.Traffic {
		s.Traffic[dir].Calls += traffic.Calls
		s.Traffic[dir].Bytes += traffic.Bytes
	}
	for protocol := range cpu.Io {
		for dir, counters := range cpu.Io[protocol] {
			v := &s.IO[protocol][dir]
			v.Submitted += counters.Events.Submitted
			v.Failed += counters.Events.Failed
			v.Bytes += counters.Bytes
			v.FailedBytes += counters.FailedBytes
			s.MainEventsSubmitted += counters.Events.Submitted
			s.MainRingbufReserveFailed += counters.Events.Failed
		}
	}
	s.GRPCEventsSubmitted += cpu.Grpc.Submitted
	s.GRPCRingbufReserveFailed += cpu.Grpc.Failed
	s.SSLEventsSubmitted += cpu.Ssl.Submitted
	s.SSLRingbufReserveFailed += cpu.Ssl.Failed
	s.ArgsFailures.Full += cpu.ArgsFull
	s.ArgsFailures.NoMemory += cpu.ArgsNomem
	s.ArgsFailures.Other += cpu.ArgsOther
}
