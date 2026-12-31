// Package collector implements the gRPC ingestion boundary for nefi agents.
// Agents send structured semantic metadata; captured payload bytes are ignored
// and cleared before events enter the server store.
package collector

import (
	"io"
	"log"
	"strconv"

	nefiv1 "github.com/gihongjo/nefi/gen/go/nefi/v1"
	"github.com/gihongjo/nefi/internal/model"
	"github.com/gihongjo/nefi/internal/server/agentstate"
	"github.com/gihongjo/nefi/internal/server/aggregator"
	"github.com/gihongjo/nefi/internal/server/connstore"
	"github.com/gihongjo/nefi/internal/server/store"
	"google.golang.org/grpc/peer"
)

// Service implements the NefiCollectorServer interface.
type Service struct {
	nefiv1.UnimplementedNefiCollectorServer
	store     store.Store
	connStore *connstore.Store
	agents    *agentstate.Registry
	peers     *grpcPeerTracker
}

// New returns a collector backed by the supplied stores.
func New(s store.Store, cs *connstore.Store, registries ...*agentstate.Registry) *Service {
	var agents *agentstate.Registry
	if len(registries) > 0 {
		agents = registries[0]
	}
	return &Service{
		store:     s,
		connStore: cs,
		agents:    agents,
		peers:     newGRPCPeerTracker(),
	}
}

// SendEvents receives an agent event stream.
func (s *Service) SendEvents(stream nefiv1.NefiCollector_SendEventsServer) error {
	addr := ""
	if p, ok := peer.FromContext(stream.Context()); ok {
		addr = p.Addr.String()
	}
	agentID := ""
	if s.agents != nil {
		agentID = s.agents.Connect(addr)
		defer s.agents.Disconnect(agentID)
	}
	log.Printf("[collector] agent connected: %s", addr)

	var received uint64
	for {
		event, err := stream.Recv()
		if err == io.EOF {
			break
		}
		if err != nil {
			log.Printf("[collector] stream error from %s: %v", addr, err)
			return err
		}
		// Drop the legacy wire field before any server component observes the
		// message. processTraceEvent repeats this for direct callers and tests.
		event.Payload = nil
		if event.AgentTelemetry != nil {
			if s.agents != nil {
				s.agents.RecordTelemetry(agentID, event.NodeName, event.AgentTelemetry)
			}
			received++
			continue
		}
		event.RemoteAddr = model.CanonicalRemoteAddress(event.RemoteAddr, event.RemoteIp)
		if s.agents != nil {
			s.agents.RecordEvent(agentID, event)
		}
		if event.IsConnHint && s.connStore != nil {
			s.connStore.AddHint(event)
			received++
			continue
		}
		s.processTraceEvent(event)
		received++
	}

	log.Printf("[collector] agent %s disconnected — received %d events", addr, received)
	return stream.SendAndClose(&nefiv1.CollectSummary{Received: received})
}

func (s *Service) processTraceEvent(event *nefiv1.TraceEvent) {
	// Payload is a legacy wire field. Clear it before any enrichment or storage
	// so a stale or third-party sender cannot re-enable server-side parsing.
	event.Payload = nil
	if event.UnmatchedHttp {
		event.HttpMethod, event.HttpPath, event.LatencyNs = "", "", 0
		event.AdditionalResults = nil
	}
	if len(event.AdditionalResults) != 0 {
		event.AdditionalResults = cleanResults(event)
	}
	if len(event.AdditionalObservations) != 0 && !validObservations(event) {
		event.AdditionalObservations = nil
	}
	if event.SemanticResult == uint32(model.SemanticResultObserved) {
		event.HttpMethod, event.HttpPath, event.HttpContentType, event.HttpStatus = "", "", "", 0
		event.GrpcPath, event.GrpcStreamId, event.GrpcStatus = "", 0, -1
	}
	s.enrichGRPCPeer(event)
	event.HttpPath = model.FilterHTTPPath(event.HttpPath)
	event.GrpcPath = model.FilterGRPCPath(event.GrpcPath)
	event.SemanticOperation = model.FilterSemanticFieldValue(event.SemanticOperation)
	event.SemanticResource = model.FilterSemanticFieldValue(event.SemanticResource)
	event.SemanticStatus = model.FilterSemanticFieldValue(event.SemanticStatus)
	event.SemanticAttributes = model.FilterSemanticProtocolAttributes(event.SemanticProtocol, event.SemanticAttributes)
	if event.SemanticResult == uint32(model.SemanticResultObserved) {
		event.LatencyNs = 0
		event.SemanticStatusCode, event.SemanticStatus = 0, "OBSERVED"
		delete(event.SemanticAttributes, "status")
		delete(event.SemanticAttributes, "status_code")
	}
	s.store.Add(event)
}

// The two lists share a single per-I/O budget. An observation has no result
// code or latency on the wire, even when it travels with a confirmed reply.
func validObservations(ev *nefiv1.TraceEvent) bool {
	p := model.Protocol(ev.Protocol)
	if ev.UnmatchedHttp || ev.Direction > 1 || uint32(p) != ev.Protocol ||
		ev.SemanticProtocol != model.SemanticProtocolLabel(p) ||
		len(ev.AdditionalResults)+len(ev.AdditionalObservations) > 63 ||
		!model.IsKnownSemanticResult(ev.SemanticResult) {
		return false
	}
	for _, o := range ev.AdditionalObservations {
		if o == nil {
			return false
		}
		switch p {
		case model.ProtoNATS:
			if o.Operation != "PUBLISH" && o.Operation != "SUBSCRIBE" && o.Operation != "MESSAGE" && o.Operation != "REQUEST" {
				return false
			}
		case model.ProtoAMQP:
			if o.Operation != "PUBLISH" && o.Operation != "DELIVER" && o.Operation != "CHANNEL_CLOSE" && o.Operation != "CONNECTION_CLOSE" {
				return false
			}
		case model.ProtoKafka:
			if o.Operation != "PRODUCE" {
				return false
			}
		case model.ProtoMongo:
			if o.Operation != "INSERT" && o.Operation != "UPDATE" && o.Operation != "DELETE" && o.Operation != "BULKWRITE" {
				return false
			}
		default:
			return false
		}
		o.Resource = model.FilterSemanticFieldValue(o.Resource)
	}
	return true
}

func cleanResults(ev *nefiv1.TraceEvent) []*nefiv1.AdditionalResult {
	if len(ev.AdditionalResults) > 63 {
		return nil
	}
	if uint32(model.Protocol(ev.Protocol)) != ev.Protocol {
		return nil
	}
	protocol := aggregator.ResultProtocol(ev)
	http := (protocol == model.ProtoHTTP || protocol == model.ProtoHTTP2) && ev.HttpStatus >= 200 && ev.HttpStatus <= 599 && ev.HttpMethod != ""
	semantic := false
	switch protocol {
	case model.ProtoRedis, model.ProtoPgSQL, model.ProtoMySQL, model.ProtoKafka, model.ProtoAMQP, model.ProtoNATS, model.ProtoMongo, model.ProtoCQL:
		semantic = ev.SemanticProtocol == model.SemanticProtocolLabel(protocol) && model.IsCompletedSemanticResult(ev.SemanticResult)
	}
	grpc := protocol == model.ProtoHTTP2 && ev.GrpcStreamId != 0 && model.FilterGRPCPath(ev.GrpcPath) != "" && model.IsValidGRPCStatus(ev.GrpcStatus)
	if (!http && !semantic && !grpc) || ev.SemanticResult == uint32(model.SemanticResultObserved) {
		return nil
	}
	for _, r := range ev.AdditionalResults {
		if r == nil || r.Operation == "" || len(r.Operation) > 32 {
			return nil
		}
		r.Operation = model.FilterSemanticFieldValue(r.Operation)
		if (grpc || http) && r.GrpcStreamId != 0 {
			if ev.Protocol == uint32(model.ProtoHTTP) || !model.IsValidGRPCStatus(r.StatusCode) {
				return nil
			}
			r.Operation, r.Resource, r.Status = "gRPC", model.FilterGRPCPath(r.Resource), ""
			if r.Resource == "" {
				return nil
			}
		} else if http || grpc {
			if r.StatusCode < 200 || r.StatusCode > 599 {
				return nil
			}
			r.Resource, r.Status = model.FilterHTTPPath(r.Resource), ""
		} else {
			if protocol == model.ProtoCQL && !(r.Status == "OK" && r.StatusCode == 0 || r.StatusCode >= 0 && r.Status == "ERROR_"+strconv.Itoa(int(r.StatusCode))) {
				return nil
			}
			if protocol == model.ProtoNATS && !((r.Operation == "REQUEST" && r.Status == "OK" && r.StatusCode == 0) ||
				(r.Status == "ERROR" && r.StatusCode > 0 && (r.Operation == "REQUEST" || r.Operation == "MESSAGE" || r.Operation == "ERROR"))) {
				return nil
			}
			if protocol == model.ProtoMongo {
				if r.StatusCode == 0 && r.Status != "OK" || r.StatusCode != 0 && r.Status != "ERROR" {
					return nil
				}
			} else if r.StatusCode < -1 || r.StatusCode > 65535 || (protocol == model.ProtoRedis || protocol == model.ProtoPgSQL) && (r.StatusCode < 0 || r.StatusCode > 1) {
				return nil
			}
			r.Resource = model.FilterSemanticFieldValue(r.Resource)
			r.Status = model.FilterSemanticFieldValue(r.Status)
		}
	}
	return ev.AdditionalResults
}

// enrichGRPCPeer uses a client-side request's remote server metadata to fill a
// missing remote workload on the corresponding server-side response. A key
// observed from multiple clients is treated as ambiguous and is not enriched.
func (s *Service) enrichGRPCPeer(event *nefiv1.TraceEvent) {
	if event.GrpcPath == "" || event.GrpcStreamId == 0 {
		return
	}

	if event.GrpcStatus == -1 && event.RemotePod != "" {
		s.rememberGRPCPeer(event)
		return
	}

	if !model.IsValidGRPCStatus(event.GrpcStatus) || event.RemotePod != "" || event.Direction != 0 {
		return
	}

	key := grpcPeerKey{
		ServerNs:       event.Namespace,
		ServerWorkload: aggregator.WorkloadName(event.PodName),
		StreamID:       event.GrpcStreamId,
	}
	if clientNs, clientWorkload, ok := s.peers.get(key); ok {
		event.RemoteNs = clientNs
		event.RemotePod = clientWorkload
	}
}

func (s *Service) rememberGRPCPeer(event *nefiv1.TraceEvent) {
	var serverNs, serverWorkload, clientNs, clientWorkload string

	switch event.Direction {
	case 0: // local client SEND request -> remote server
		serverNs = event.RemoteNs
		serverWorkload = aggregator.WorkloadName(event.RemotePod)
		clientNs = event.Namespace
		clientWorkload = aggregator.WorkloadName(event.PodName)
	case 1: // local server RECV request <- remote client
		serverNs = event.Namespace
		serverWorkload = aggregator.WorkloadName(event.PodName)
		clientNs = event.RemoteNs
		clientWorkload = aggregator.WorkloadName(event.RemotePod)
	default:
		return
	}

	s.peers.set(grpcPeerKey{
		ServerNs:       serverNs,
		ServerWorkload: serverWorkload,
		StreamID:       event.GrpcStreamId,
	}, clientNs, clientWorkload)
}
