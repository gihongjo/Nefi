package main

import (
	"time"

	nefiv1 "github.com/gihongjo/nefi/gen/go/nefi/v1"
	agentebpf "github.com/gihongjo/nefi/internal/agent/ebpf"
	agentgrpc "github.com/gihongjo/nefi/internal/agent/grpc"
	"github.com/gihongjo/nefi/internal/agent/stream"
	"github.com/gihongjo/nefi/internal/model"
	"github.com/gihongjo/nefi/internal/semantic/redisparse"
)

func (e *semanticEnricher) enrichRecord(rec *agentebpf.EventRecord, pod string) agentgrpc.EventMetadata {
	if rec.UDPCookie != 0 {
		e.cleanupIfNeeded(time.Now())
		return e.enrichDNS(&rec.Event, pod, rec.UDPCookie)
	}
	return e.enrichCapture(&rec.Event, pod, rec.TCP)
}

// Never fall back to an FD cache for an unverified segment on a tracked
// source. Uprobe and decoded gRPC records have no TCP envelope.
func (e *semanticEnricher) enrichCapture(ev *model.DataEvent, pod string, p model.TCPProof) agentgrpc.EventMetadata {
	if !p.Present || !stream.Supports(ev.Protocol) {
		return e.enrich(ev, pod)
	}
	return streamMetadata(ev.Protocol, e.streams.Feed(ev, p))
}

func streamMetadata(protocol model.Protocol, results stream.Result) agentgrpc.EventMetadata {
	m := results.First
	md := agentgrpc.EventMetadata{LatencyNs: m.Latency}
	if protocol == model.ProtoHTTP2 && m.Complete && m.StreamID == 0 {
		protocol = model.ProtoHTTP
	}
	switch protocol {
	case model.ProtoHTTP2:
		md.GRPCStreamID, md.GRPCPath, md.GRPCStatus = m.StreamID, m.Resource, m.Code
		if !m.Complete {
			md.GRPCStatus = -1
		}
	case model.ProtoHTTP:
		md.HTTPMethod, md.HTTPPath, md.HTTPContentType = m.Operation, m.Resource, m.ContentType
		md.HTTPStatus, md.UnmatchedHTTP = m.Code, m.Code != 0 && !m.Complete
	case model.ProtoRedis:
		if m.Operation == "" {
			return agentgrpc.EventMetadata{}
		}
		if !m.Complete {
			req := redisparse.Request{Command: m.Operation, Resource: m.Resource, KeyCount: m.KeyCount, Truncated: m.Truncated}
			return agentgrpc.EventMetadata{SemanticProtocol: model.SemanticProtocolRedis, SemanticOperation: m.Operation,
				SemanticResource: m.Resource, SemanticAttributes: redisRequestAttributes(&req), SemanticTruncated: m.Truncated}
		}
		entry := semanticRedisEntry{operation: m.Operation, resource: m.Resource, keyCount: m.KeyCount, truncated: m.Truncated}
		md = redisResponseMetadata(entry, &redisparse.Response{Status: m.Status, Error: m.Code != 0}, 0)
		md.LatencyNs = m.Latency
	default:
		if m.Operation == "" {
			return agentgrpc.EventMetadata{}
		}
		md.SemanticProtocol = model.SemanticProtocolLabel(protocol)
		md.SemanticOperation, md.SemanticResource = m.Operation, m.Resource
		md.SemanticAttributes, md.SemanticTruncated = m.Attributes, m.Truncated
		md.SemanticStatus, md.SemanticStatusCode = m.Status, m.Code
		if m.Status == "OBSERVED" {
			md.SemanticResult = model.SemanticResultObserved
		}
		if m.Complete {
			md.SemanticResult = model.CompletedResult(protocol, m.Status, m.Code)
		}
	}
	for _, v := range results.More {
		if !v.Complete {
			md.Observations = append(md.Observations, &nefiv1.Observation{
				Operation: v.Operation, Resource: model.FilterSemanticFieldValue(v.Resource), Truncated: v.Truncated,
			})
			continue
		}
		md.Additional = append(md.Additional, &nefiv1.AdditionalResult{
			Operation: v.Operation, Resource: v.Resource, StatusCode: v.Code, LatencyNs: v.Latency, Status: v.Status, GrpcStreamId: v.StreamID,
		})
	}
	return md
}
