package aggregator

import (
	nefiv1 "github.com/gihongjo/nefi/gen/go/nefi/v1"
	"github.com/gihongjo/nefi/internal/model"
)

// ResultProtocol identifies the inner protocol of a completed TLS event.
// The outer protocol stays TLS for accounting.
func ResultProtocol(ev *nefiv1.TraceEvent) model.Protocol {
	if ev.Protocol != uint32(model.ProtoTLS) {
		return model.Protocol(ev.Protocol)
	}
	switch {
	case ev.HttpMethod != "":
		return model.ProtoHTTP
	case ev.GrpcPath != "":
		return model.ProtoHTTP2
	}
	for _, p := range []model.Protocol{model.ProtoRedis, model.ProtoPgSQL, model.ProtoMySQL} {
		if ev.SemanticProtocol == model.SemanticProtocolLabel(p) {
			return p
		}
	}
	return 0
}

func projection(ev *nefiv1.TraceEvent) *nefiv1.TraceEvent {
	return &nefiv1.TraceEvent{
		Namespace: ev.Namespace, PodName: ev.PodName, NodeName: ev.NodeName,
		RemoteNs: ev.RemoteNs, RemotePod: ev.RemotePod, RemoteKind: ev.RemoteKind,
		RemoteAddr: ev.RemoteAddr, RemoteIp: ev.RemoteIp, RemotePort: ev.RemotePort,
		Protocol: ev.Protocol, Direction: ev.Direction,
	}
}

// EachResult projects transaction metadata without duplicating stored
// events, socket bytes, or capture counters. Never mutate the shared event.
func EachResult(ev *nefiv1.TraceEvent, visit func(*nefiv1.TraceEvent)) {
	if ev == nil || ev.UnmatchedHttp {
		return
	}
	visit(ev)
	for _, r := range ev.AdditionalResults {
		v := projection(ev)
		v.LatencyNs = r.LatencyNs
		protocol := ResultProtocol(ev)
		switch protocol {
		case model.ProtoHTTP2, model.ProtoHTTP:
			if r.GrpcStreamId != 0 {
				v.GrpcPath, v.GrpcStatus, v.GrpcStreamId = r.Resource, r.StatusCode, r.GrpcStreamId
			} else {
				v.HttpMethod, v.HttpPath, v.HttpStatus = r.Operation, r.Resource, r.StatusCode
			}
		case model.ProtoRedis, model.ProtoPgSQL, model.ProtoMySQL, model.ProtoKafka, model.ProtoAMQP, model.ProtoNATS, model.ProtoMongo:
			v.SemanticProtocol = model.SemanticProtocolLabel(protocol)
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
