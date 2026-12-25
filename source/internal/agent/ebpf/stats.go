package ebpf

import (
	"errors"
	"fmt"

	ciliumebpf "github.com/cilium/ebpf"
)

const (
	eventStatMainSubmitted uint32 = iota
	eventStatMainReserveFailed
	eventStatGRPCSubmitted
	eventStatGRPCReserveFailed
	eventStatSSLSubmitted
	eventStatSSLReserveFailed
)

type BPFStatsSnapshot struct {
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

func readBPFStats(m *ciliumebpf.Map) (BPFStatsSnapshot, error) {
	if m == nil {
		return BPFStatsSnapshot{}, nil
	}

	mainSubmitted, err := readPerCPUStat(m, eventStatMainSubmitted)
	if err != nil {
		return BPFStatsSnapshot{}, err
	}
	mainReserveFailed, err := readPerCPUStat(m, eventStatMainReserveFailed)
	if err != nil {
		return BPFStatsSnapshot{}, err
	}
	grpcSubmitted, err := readPerCPUStat(m, eventStatGRPCSubmitted)
	if err != nil {
		return BPFStatsSnapshot{}, err
	}
	grpcReserveFailed, err := readPerCPUStat(m, eventStatGRPCReserveFailed)
	if err != nil {
		return BPFStatsSnapshot{}, err
	}
	sslSubmitted, err := readPerCPUStat(m, eventStatSSLSubmitted)
	if err != nil {
		return BPFStatsSnapshot{}, err
	}
	sslReserveFailed, err := readPerCPUStat(m, eventStatSSLReserveFailed)
	if err != nil {
		return BPFStatsSnapshot{}, err
	}

	return BPFStatsSnapshot{
		MainEventsSubmitted:      mainSubmitted,
		MainRingbufReserveFailed: mainReserveFailed,
		GRPCEventsSubmitted:      grpcSubmitted,
		GRPCRingbufReserveFailed: grpcReserveFailed,
		SSLEventsSubmitted:       sslSubmitted,
		SSLRingbufReserveFailed:  sslReserveFailed,
	}, nil
}

func readPerCPUStat(m *ciliumebpf.Map, key uint32) (uint64, error) {
	var values []uint64
	if err := m.Lookup(key, &values); err != nil {
		if errors.Is(err, ciliumebpf.ErrKeyNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("reading BPF stat %d: %w", key, err)
	}
	var total uint64
	for _, value := range values {
		total += value
	}
	return total, nil
}
