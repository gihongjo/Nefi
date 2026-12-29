package aggregator

import (
	nefiv1 "github.com/gihongjo/nefi/gen/go/nefi/v1"
	"github.com/gihongjo/nefi/internal/model"
)

// EachResult projects transaction metadata without duplicating stored
// events, socket bytes, or capture counters. Never mutate the shared event.
func EachResult(ev *nefiv1.TraceEvent, visit func(*nefiv1.TraceEvent)) {
	if ev == nil || ev.UnmatchedHttp {
		return
	}
	visit(ev)
	for _, r := range ev.AdditionalResults {
		v := &nefiv1.TraceEvent{
			Namespace: ev.Namespace, PodName: ev.PodName, NodeName: ev.NodeName,
			RemoteNs: ev.RemoteNs, RemotePod: ev.RemotePod, RemoteKind: ev.RemoteKind,
			RemoteAddr: ev.RemoteAddr, RemoteIp: ev.RemoteIp, RemotePort: ev.RemotePort,
			Protocol: ev.Protocol, Direction: ev.Direction, LatencyNs: r.LatencyNs,
		}
		switch model.Protocol(ev.Protocol) {
		case model.ProtoHTTP2:
			v.GrpcPath, v.GrpcStatus, v.GrpcStreamId = r.Resource, r.StatusCode, r.GrpcStreamId
		case model.ProtoHTTP:
			v.HttpMethod, v.HttpPath, v.HttpStatus = r.Operation, r.Resource, r.StatusCode
		case model.ProtoRedis, model.ProtoPgSQL, model.ProtoMySQL, model.ProtoKafka, model.ProtoAMQP:
			v.SemanticProtocol = model.SemanticProtocolLabel(model.Protocol(ev.Protocol))
			v.SemanticOperation, v.SemanticResource = r.Operation, r.Resource
			v.SemanticStatus, v.SemanticStatusCode = r.Status, r.StatusCode
			v.SemanticResult = uint32(model.SemanticResultSuccess)
			if r.StatusCode != 0 {
				v.SemanticResult = uint32(model.SemanticResultError)
			}
		default:
			continue
		}
		visit(v)
	}
}
