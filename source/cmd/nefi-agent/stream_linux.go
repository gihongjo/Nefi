package main

import (
	nefiv1 "github.com/gihongjo/nefi/gen/go/nefi/v1"
	agentgrpc "github.com/gihongjo/nefi/internal/agent/grpc"
	"github.com/gihongjo/nefi/internal/agent/stream"
	"github.com/gihongjo/nefi/internal/model"
)

// Never fall back to an FD cache for an unverified segment on a tracked
// source. Uprobe and decoded gRPC records have no TCP envelope.
func (e *semanticEnricher) enrichCapture(ev *model.DataEvent, pod string, p model.TCPProof) agentgrpc.EventMetadata {
	if !p.Present || ev.Protocol != model.ProtoHTTP {
		return e.enrich(ev, pod)
	}
	return streamMetadata(e.streams.Feed(ev, p))
}

func streamMetadata(results stream.Result) agentgrpc.EventMetadata {
	m := results.First
	md := agentgrpc.EventMetadata{
		HTTPMethod: m.Operation, HTTPPath: m.Resource, HTTPContentType: m.ContentType,
		HTTPStatus: m.Code, LatencyNs: m.Latency, UnmatchedHTTP: m.Code != 0 && !m.Complete,
	}
	for _, v := range results.More {
		md.Additional = append(md.Additional, &nefiv1.AdditionalResult{
			Operation: v.Operation, Resource: v.Resource, StatusCode: v.Code, LatencyNs: v.Latency, Status: v.Status,
		})
	}
	return md
}
