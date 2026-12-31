// Package grpc는 nefi-agent에서 nefi-server로 이벤트를 전송하는 gRPC 클라이언트다.
//
// 역할:
//
//	agent의 이벤트 루프에서 DataEvent를 받아 TraceEvent proto로 변환한 뒤,
//	nefi-server의 NefiCollector.SendEvents 스트림에 전송한다.
//
// 재연결 전략:
//
//	연결이 끊기면 exponential backoff(최대 30초)로 재연결을 시도한다.
//	server가 잠시 내려가도 agent는 계속 캡처를 유지한다.
package grpc

import (
	"context"
	"log"
	"time"

	nefiv1 "github.com/gihongjo/nefi/gen/go/nefi/v1"
	agentmetrics "github.com/gihongjo/nefi/internal/agent/metrics"
	"github.com/gihongjo/nefi/internal/model"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

const (
	initialBackoff = 1 * time.Second
	maxBackoff     = 30 * time.Second
	// DefaultQueueSize is shared by the agent CLI and isolated diagnostics.
	DefaultQueueSize = 512
)

// Sender는 nefi-server로 이벤트를 스트리밍하는 gRPC 클라이언트다.
type Sender struct {
	serverAddr string
	nodeName   string
	ch         chan *nefiv1.TraceEvent
	overflow   overflowQueue
	done       chan struct{}
	metrics    *agentmetrics.Counters
}

type Options struct {
	Metrics   *agentmetrics.Counters
	QueueSize int
}

// EventMetadata contains application-level metadata derived agent-side from
// captured payloads. It lets the agent avoid forwarding raw payload bytes.
type EventMetadata struct {
	Additional      []*nefiv1.AdditionalResult
	Observations    []*nefiv1.Observation
	UnmatchedHTTP   bool
	HTTPMethod      string
	HTTPPath        string
	HTTPStatus      int32
	HTTPContentType string
	GRPCPath        string
	GRPCStatus      int32
	GRPCStreamID    uint32
	LatencyNs       uint64

	SemanticProtocol   string
	SemanticOperation  string
	SemanticResource   string
	SemanticStatusCode int32
	SemanticStatus     string
	SemanticResult     model.SemanticResult
	SemanticAttributes map[string]string
	SemanticTruncated  bool
}

// New는 Sender를 생성하고 백그라운드 전송 고루틴을 시작한다.
// serverAddr: nefi collector gRPC 주소 (예: "nefi-collector:9090")
// nodeName: 이 agent가 실행 중인 노드 이름
func New(serverAddr, nodeName string, opts Options) *Sender {
	s := &Sender{
		serverAddr: serverAddr,
		nodeName:   nodeName,
		ch:         make(chan *nefiv1.TraceEvent, queueSize(opts)),
		overflow:   overflowQueue{limit: overflowLimit},
		done:       make(chan struct{}),
		metrics:    opts.Metrics,
	}
	go s.run()
	return s
}

func queueSize(opts Options) int {
	if opts.QueueSize <= 0 {
		return DefaultQueueSize
	}
	return opts.QueueSize
}

// Send는 DataEvent를 TraceEvent로 변환해 전송 큐에 넣는다.
// 기본 큐와 메모리 임시 보관 한도가 모두 소진되면 drop한다.
func (s *Sender) Send(ev *model.DataEvent, namespace, podName, remoteNs, remotePod, remoteKind string) {
	s.SendWithMetadata(ev, namespace, podName, remoteNs, remotePod, remoteKind, EventMetadata{})
}

// SendWithMetadata is Send plus agent-side semantic metadata. Captured payload
// bytes never cross the agent/server boundary.
func (s *Sender) SendWithMetadata(ev *model.DataEvent, namespace, podName, remoteNs, remotePod, remoteKind string, metadata EventMetadata) {
	semanticResult := metadata.SemanticResult
	if !model.IsKnownSemanticResult(uint32(semanticResult)) {
		semanticResult = model.SemanticResultUnknown
	}
	remoteIP, remoteAddr := ev.RemoteAddressFields()
	proto := &nefiv1.TraceEvent{
		AdditionalResults: metadata.Additional,
		UnmatchedHttp:     metadata.UnmatchedHTTP,
		TimestampNs:       ev.TimestampNs,
		Pid:               ev.PID,
		Fd:                ev.FD,
		MsgSize:           ev.MsgSize,
		Direction:         uint32(ev.Direction),
		Protocol:          uint32(ev.Protocol),
		MsgType:           uint32(ev.MsgType),
		Comm:              ev.CommString(),
		Namespace:         namespace,
		PodName:           podName,
		NodeName:          s.nodeName,
		RemoteIp:          remoteIP,
		RemoteAddr:        remoteAddr,
		RemotePort:        uint32(ev.RemotePort),
		RemoteNs:          remoteNs,
		RemotePod:         remotePod,
		RemoteKind:        remoteKind,
		HttpMethod:        metadata.HTTPMethod,
		HttpPath:          model.FilterHTTPPath(metadata.HTTPPath),
		HttpStatus:        metadata.HTTPStatus,
		HttpContentType:   metadata.HTTPContentType,
		GrpcPath:          model.FilterGRPCPath(metadata.GRPCPath),
		GrpcStatus:        metadata.GRPCStatus,
		GrpcStreamId:      metadata.GRPCStreamID,
		LatencyNs:         metadata.LatencyNs,

		AdditionalObservations: metadata.Observations,

		SemanticProtocol:   metadata.SemanticProtocol,
		SemanticOperation:  model.FilterSemanticFieldValue(metadata.SemanticOperation),
		SemanticResource:   model.FilterSemanticFieldValue(metadata.SemanticResource),
		SemanticStatusCode: metadata.SemanticStatusCode,
		SemanticStatus:     model.FilterSemanticFieldValue(metadata.SemanticStatus),
		SemanticResult:     uint32(semanticResult),
		SemanticAttributes: model.FilterSemanticProtocolAttributes(metadata.SemanticProtocol, metadata.SemanticAttributes),
		SemanticTruncated:  metadata.SemanticTruncated,
	}
	if semanticResult == model.SemanticResultObserved {
		proto.LatencyNs = 0
		proto.HttpMethod, proto.HttpPath, proto.HttpContentType, proto.HttpStatus = "", "", "", 0
		proto.GrpcPath, proto.GrpcStreamId, proto.GrpcStatus = "", 0, -1
		proto.SemanticStatusCode, proto.SemanticStatus = 0, "OBSERVED"
		delete(proto.SemanticAttributes, "status")
		delete(proto.SemanticAttributes, "status_code")
	}
	if s.enqueue(proto) {
		s.metrics.IncEventsEnqueued()
	} else {
		s.metrics.IncEventsDropped()
	}
}

// SendConnHint sends a payload-free TCP connection hint. These hints let the
// server show topology edges for long-lived connections even before an
// application-level request/response record is parsed.
func (s *Sender) SendConnHint(pid, fd uint32, namespace, podName string, remoteIP uint32, remoteAddr string, remotePort uint16, remoteNs, remotePod, remoteKind string, connDirection uint32) {
	proto := &nefiv1.TraceEvent{
		TimestampNs:   uint64(time.Now().UnixNano()),
		Pid:           pid,
		Fd:            fd,
		Namespace:     namespace,
		PodName:       podName,
		NodeName:      s.nodeName,
		RemoteIp:      remoteIP,
		RemoteAddr:    model.CanonicalRemoteAddress(remoteAddr, remoteIP),
		RemotePort:    uint32(remotePort),
		RemoteNs:      remoteNs,
		RemotePod:     remotePod,
		RemoteKind:    remoteKind,
		IsConnHint:    true,
		ConnDirection: connDirection,
	}

	if s.enqueue(proto) {
		s.metrics.IncConnHintsEnqueued()
	} else {
		s.metrics.IncConnHintsDropped()
	}
}

func (s *Sender) SendTelemetry(telemetry *nefiv1.AgentTelemetry) {
	if telemetry == nil {
		return
	}
	proto := &nefiv1.TraceEvent{
		TimestampNs:    uint64(time.Now().UnixNano()),
		NodeName:       s.nodeName,
		AgentTelemetry: telemetry,
	}

	if s.enqueue(proto) {
		s.metrics.IncTelemetryEnqueued()
	} else {
		s.metrics.IncTelemetryDropped()
	}
}

// Close는 Sender를 종료하고 gRPC 연결을 닫는다.
func (s *Sender) Close() {
	close(s.done)
}

// run은 server에 연결하고 이벤트를 스트리밍한다.
// 연결이 끊기면 exponential backoff로 재연결한다.
func (s *Sender) run() {
	backoff := initialBackoff
	for {
		select {
		case <-s.done:
			return
		default:
		}

		connected, err := s.stream()
		if connected {
			// 연결에 성공했다가 끊어진 경우 backoff 초기화
			backoff = initialBackoff
		}
		if err != nil {
			log.Printf("[sender] stream error: %v — retrying in %v", err, backoff)
		}

		select {
		case <-s.done:
			return
		case <-time.After(backoff):
		}

		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

// stream은 서버에 연결하고 이벤트를 스트리밍한다.
// connected=true는 한 번이라도 스트림 전송에 성공했음을 의미하며,
// 호출자가 backoff를 리셋하는 데 사용된다.
func (s *Sender) stream() (connected bool, err error) {
	conn, dialErr := grpc.NewClient(s.serverAddr,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if dialErr != nil {
		return false, dialErr
	}
	defer conn.Close()

	client := nefiv1.NewNefiCollectorClient(conn)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, streamErr := client.SendEvents(ctx)
	if streamErr != nil {
		return false, streamErr
	}

	log.Printf("[sender] connected to server %s", s.serverAddr)
	connected = true

	for {
		ev := s.next()
		if ev == nil {
			_, err := st.CloseAndRecv()
			return connected, err
		}
		if err := st.Send(ev); err != nil {
			s.recordDropped(ev)
			return connected, err
		}
		s.recordSent(ev)
	}
}

func (s *Sender) recordDropped(ev *nefiv1.TraceEvent) {
	if ev == nil {
		return
	}
	switch {
	case ev.AgentTelemetry != nil:
		s.metrics.IncTelemetryDropped()
	case ev.IsConnHint:
		s.metrics.IncConnHintsDropped()
	default:
		s.metrics.IncEventsDropped()
	}
}

func (s *Sender) recordSent(ev *nefiv1.TraceEvent) {
	if ev == nil {
		return
	}
	switch {
	case ev.AgentTelemetry != nil:
		s.metrics.IncTelemetrySent()
	case ev.IsConnHint:
		s.metrics.IncConnHintsSent()
	default:
		s.metrics.IncEventsSent()
	}
}
