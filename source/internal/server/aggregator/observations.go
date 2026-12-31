package aggregator

import (
	"sort"

	"github.com/gihongjo/nefi/internal/model"
)

type ObservationKey struct {
	Protocol  string
	Operation string
	Resource  string
}

type ObservationSummary struct {
	Protocol  string `json:"protocol"`
	Operation string `json:"operation"`
	Resource  string `json:"resource"`
	Count     int64  `json:"count"`
}

func ObservationSummaryLimit() int { return model.SemanticOperationResourceKeyLimit }

func observationIsClientCommand(protocol, operation string) bool {
	switch protocol {
	case model.SemanticProtocolNATS:
		return operation == "PUBLISH" || operation == "SUBSCRIBE" || operation == "REQUEST"
	case model.SemanticProtocolAMQP:
		return operation == "PUBLISH"
	case model.SemanticProtocolKafka:
		return operation == "PRODUCE"
	case model.SemanticProtocolMongoDB:
		return true // OP_MSG moreToCome request
	default:
		return false
	}
}

func (ec *EdgeCounts) countProtocol(protocol string) {
	if ec.ProtocolCounts == nil {
		ec.ProtocolCounts = make(map[string]int64, 1)
	}
	ec.ProtocolCounts[protocol]++
}

func (ec *EdgeCounts) addObservation(protocol, operation, resource string) {
	ec.ObservedCount++
	ec.countProtocol(protocol)
	if ec.ProtocolStats == nil {
		ec.ProtocolStats = make(map[string]EdgeProtocolCounts, 1)
	}
	counts := ec.ProtocolStats[protocol]
	counts.ObservedCount++
	ec.ProtocolStats[protocol] = counts
	key := ObservationKey{protocol, operation, resource}
	if ec.ObservationKeys == nil {
		ec.ObservationKeys = make(map[ObservationKey]int64, 1)
	}
	if _, exists := ec.ObservationKeys[key]; !exists && len(ec.ObservationKeys) >= ObservationSummaryLimit() {
		ec.ObservationsTruncated = true
		return
	}
	ec.ObservationKeys[key]++
}

func (ec EdgeCounts) ObservedProtocolCounts() map[string]int64 {
	if ec.ObservedCount == 0 {
		return nil
	}
	result := make(map[string]int64)
	for protocol, counts := range ec.ProtocolStats {
		if counts.ObservedCount > 0 {
			result[protocol] = counts.ObservedCount
		}
	}
	return result
}

func mergeObservationKeys(dst, src map[ObservationKey]int64) (map[ObservationKey]int64, bool) {
	if len(src) == 0 {
		return dst, false
	}
	if dst == nil {
		dst = make(map[ObservationKey]int64, min(len(src), ObservationSummaryLimit()))
	}
	truncated := false
	for key, count := range src {
		if _, exists := dst[key]; !exists && len(dst) >= ObservationSummaryLimit() {
			truncated = true
			continue
		}
		dst[key] += count
	}
	return dst, truncated
}

func (ec EdgeCounts) ObservationSummaries() []ObservationSummary {
	if len(ec.ObservationKeys) == 0 {
		return nil
	}
	result := make([]ObservationSummary, 0, len(ec.ObservationKeys))
	for key, count := range ec.ObservationKeys {
		result = append(result, ObservationSummary{key.Protocol, key.Operation, key.Resource, count})
	}
	sort.Slice(result, func(i, j int) bool {
		a, b := result[i], result[j]
		if a.Protocol != b.Protocol {
			return a.Protocol < b.Protocol
		}
		if a.Operation != b.Operation {
			return a.Operation < b.Operation
		}
		return a.Resource < b.Resource
	})
	return result
}
