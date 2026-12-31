package main

import (
	"strings"
	"time"

	agentgrpc "github.com/gihongjo/nefi/internal/agent/grpc"
	"github.com/gihongjo/nefi/internal/model"
	"github.com/gihongjo/nefi/internal/semantic/dnsparse"
)

// Multiple questions may share a 16-bit ID on the same socket. Include the
// complete question, peer and request direction rather than overwriting one.
type semanticDNSKey struct {
	cookie                       uint64
	podName, remoteAddr, name    string
	pid, fd, remoteIP            uint32
	id, remotePort, qtype, class uint16
	direction                    uint8
}
type semanticDNSEntry struct {
	timestamp uint64
	expiresAt time.Time
	ambiguous bool
}

func (e *semanticEnricher) setDNS(key semanticDNSKey, entry semanticDNSEntry) {
	evictOneIfFull(e.dnsCache, key, semanticDNSMaxEntries)
	e.dnsCache[key] = entry
}

func (e *semanticEnricher) enrichDNS(ev *model.DataEvent, podName string, cookie uint64) agentgrpc.EventMetadata {
	q := dnsparse.Parse(ev.Payload())
	if q == nil {
		return agentgrpc.EventMetadata{}
	}
	md := agentgrpc.EventMetadata{
		SemanticProtocol: model.SemanticProtocolDNS, SemanticOperation: q.QTypeName, SemanticResource: q.QueryName,
		SemanticStatusCode: int32(q.RCode), SemanticStatus: q.RCodeName, SemanticTruncated: q.Truncated,
		SemanticAttributes: dnsSemanticAttributes(q),
	}
	if md.SemanticOperation == "" {
		md.SemanticOperation = "QUERY"
	}
	if md.SemanticResource == "" {
		md.SemanticResource = "(unknown)"
	}
	// RCODE is visible on the datagram even when no latency can be proven.
	if q.IsResponse {
		md.SemanticResult = model.SemanticResultSuccess
		if q.RCode != 0 {
			md.SemanticResult = model.SemanticResultError
		}
	}
	if q.ParsePartial || q.Truncated || strings.Contains(q.QueryName, "?") || ev.Direction > 1 || ev.RemotePort == 0 {
		return md
	}
	key := semanticDNSKey{cookie: cookie, podName: podName, pid: ev.PID, fd: ev.FD, remoteIP: ev.RemoteIP, remoteAddr: ev.RemoteAddressString(), remotePort: ev.RemotePort,
		id: q.ID, name: q.QueryName, qtype: q.QType, class: q.QClass, direction: ev.Direction}
	if key.remoteAddr == "" {
		return md
	}
	if q.IsResponse {
		key.direction ^= 1
	}
	now := time.Now()
	entry, ok := e.dnsCache[key]
	valid := ok && now.Before(entry.expiresAt) && ev.TimestampNs >= entry.timestamp && ev.TimestampNs-entry.timestamp < uint64(semanticCacheTTL)
	if !q.IsResponse {
		e.setDNS(key, semanticDNSEntry{timestamp: ev.TimestampNs, expiresAt: now.Add(semanticCacheTTL), ambiguous: valid})
	} else if valid && !entry.ambiguous && entry.timestamp != 0 {
		delete(e.dnsCache, key)
		md.LatencyNs = ev.TimestampNs - entry.timestamp
	}
	return md
}

func dnsSemanticAttributes(parsed *dnsparse.Message) map[string]string {
	attrs := make(map[string]string, 3)
	if parsed.QTypeName != "" {
		attrs["qtype"] = parsed.QTypeName
	}
	if parsed.RCodeName != "" {
		attrs["rcode"] = parsed.RCodeName
	}
	if parsed.Truncated {
		attrs["truncated"] = "true"
	}
	return attrs
}
