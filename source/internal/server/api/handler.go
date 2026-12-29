// Package api는 gin 기반 REST API 핸들러를 제공한다.
//
// 엔드포인트:
//
//	GET /healthz                         — 헬스체크
//	GET /api/v1/stats?window=60          — aggregator 슬라이딩 윈도우 집계 결과
//	GET /api/v1/events?limit=100         — store 최근 이벤트 목록
//	GET /api/v1/topology?limit=5000      — workload 간 트래픽 토폴로지
//	GET /api/v1/namespaces               — 알려진 namespace 목록
//	GET /api/v1/agents                   — collector에 연결된 agent 상태
package api

import (
	"net"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	nefiv1 "github.com/gihongjo/nefi/gen/go/nefi/v1"
	"github.com/gihongjo/nefi/internal/model"
	"github.com/gihongjo/nefi/internal/server/agentstate"
	"github.com/gihongjo/nefi/internal/server/aggregator"
	"github.com/gihongjo/nefi/internal/server/connstore"
	serverk8s "github.com/gihongjo/nefi/internal/server/k8s"
	servermetrics "github.com/gihongjo/nefi/internal/server/metrics"
	"github.com/gihongjo/nefi/internal/server/store"
	"github.com/gihongjo/nefi/internal/workload"
)

// ---- Request / Response 타입 ----

type statsQuery struct {
	Window int `form:"window" binding:"omitempty,min=1,max=300"`
}

type eventsQuery struct {
	Limit     int    `form:"limit" binding:"omitempty,min=1,max=10000"`
	Namespace string `form:"namespace"`
}

type statsResponse struct {
	WindowSec int                       `json:"window_sec"`
	Endpoints []aggregator.EndpointStat `json:"endpoints"`
}

type eventsResponse struct {
	Count  int             `json:"count"`
	Events []eventResponse `json:"events"`
}

type agentsResponse struct {
	Connected int             `json:"connected"`
	Total     int             `json:"total"`
	Agents    []agentResponse `json:"agents"`
	Server    *serverResponse `json:"server,omitempty"`
}

type namespacesResponse struct {
	Namespaces []string                `json:"namespaces"`
	Items      []namespaceItemResponse `json:"items,omitempty"`
}

type namespaceItemResponse struct {
	Namespace string   `json:"namespace"`
	Sources   []string `json:"sources"`
}

type serverResponse struct {
	StoreSubscriberDrops uint64 `json:"store_subscriber_drops"`
	HubClientDrops       uint64 `json:"hub_client_drops"`
}

type agentResponse struct {
	ID             string                  `json:"id"`
	NodeName       string                  `json:"node_name,omitempty"`
	PeerAddr       string                  `json:"peer_addr,omitempty"`
	Connected      bool                    `json:"connected"`
	ConnectedAt    int64                   `json:"connected_at,omitempty"`
	LastSeen       int64                   `json:"last_seen,omitempty"`
	DisconnectedAt int64                   `json:"disconnected_at,omitempty"`
	Received       uint64                  `json:"received"`
	ConnHints      uint64                  `json:"conn_hints_received,omitempty"`
	TelemetryCount uint64                  `json:"telemetry_received,omitempty"`
	Telemetry      *agentTelemetryResponse `json:"telemetry,omitempty"`
}

type agentTelemetryResponse struct {
	EventsRead                  uint64                     `json:"events_read"`
	EventsFiltered              uint64                     `json:"events_filtered"`
	EventsEnqueued              uint64                     `json:"events_enqueued"`
	EventsDropped               uint64                     `json:"events_dropped"`
	EventsSent                  uint64                     `json:"events_sent"`
	ConnHintsEnqueued           uint64                     `json:"conn_hints_enqueued"`
	ConnHintsDropped            uint64                     `json:"conn_hints_dropped"`
	ConnHintsSent               uint64                     `json:"conn_hints_sent"`
	TelemetryEnqueued           uint64                     `json:"telemetry_enqueued"`
	TelemetryDropped            uint64                     `json:"telemetry_dropped"`
	TelemetrySent               uint64                     `json:"telemetry_sent"`
	ResolverLastSuccessUnix     int64                      `json:"resolver_last_success_unix,omitempty"`
	ResolverLastError           string                     `json:"resolver_last_error,omitempty"`
	CreatedAtUnix               int64                      `json:"created_at_unix,omitempty"`
	BPFMainEventsSubmitted      uint64                     `json:"bpf_main_events_submitted"`
	BPFMainRingbufReserveFailed uint64                     `json:"bpf_main_ringbuf_reserve_failed"`
	SocketIO                    []agentstate.SocketIO      `json:"socket_io,omitempty"`
	SocketSendCalls             uint64                     `json:"socket_send_calls"`
	SocketSendBytes             uint64                     `json:"socket_send_bytes"`
	SocketRecvCalls             uint64                     `json:"socket_recv_calls"`
	SocketRecvBytes             uint64                     `json:"socket_recv_bytes"`
	HTTPBodyRingMiB             uint32                     `json:"http_body_ring_mib"`
	HTTPBodyOmitted             uint64                     `json:"http_body_omitted"`
	HTTPBodySubmitted           uint64                     `json:"http_body_submitted"`
	HTTPBodyDropped             uint64                     `json:"http_body_dropped"`
	HTTPBodyRead                uint64                     `json:"http_body_read"`
	BPFGRPCEventsSubmitted      uint64                     `json:"bpf_grpc_events_submitted"`
	BPFGRPCRingbufReserveFailed uint64                     `json:"bpf_grpc_ringbuf_reserve_failed"`
	BPFSSLEventsSubmitted       uint64                     `json:"bpf_ssl_events_submitted"`
	BPFSSLRingbufReserveFailed  uint64                     `json:"bpf_ssl_ringbuf_reserve_failed"`
	BPFStatsLastError           string                     `json:"bpf_stats_last_error,omitempty"`
	GRPCUprobeAttached          uint64                     `json:"grpc_uprobe_attached"`
	GRPCUprobeFailed            uint64                     `json:"grpc_uprobe_failed"`
	GRPCUprobeRetryPending      uint64                     `json:"grpc_uprobe_retry_pending"`
	GRPCUprobeFailureReasons    map[string]uint64          `json:"grpc_uprobe_failure_reasons,omitempty"`
	GRPCUprobeTargets           []grpcUprobeTargetResponse `json:"grpc_uprobe_targets,omitempty"`
	GRPCUprobeTargetsTruncated  bool                       `json:"grpc_uprobe_targets_truncated,omitempty"`
	UnavailableCaptureGroups    []string                   `json:"unavailable_capture_groups,omitempty"`
}

type grpcUprobeTargetResponse struct {
	Target        string `json:"target"`
	Status        string `json:"status"`
	Reason        string `json:"reason,omitempty"`
	Attempts      uint64 `json:"attempts,omitempty"`
	NextRetryUnix int64  `json:"next_retry_unix,omitempty"`
}

var procPathPattern = regexp.MustCompile(`/proc/[0-9]+(?:/root)?(?:/[^\s,"']*)?`)

type eventResponse struct {
	AdditionalResults []*nefiv1.AdditionalResult `json:"additional_results,omitempty"`
	UnmatchedHTTP     bool                       `json:"unmatched_http,omitempty"`
	TimestampNs       uint64                     `json:"ts"`
	PID               uint32                     `json:"pid"`
	FD                uint32                     `json:"fd"`
	MsgSize           uint32                     `json:"msg_size"`
	Direction         uint32                     `json:"direction"`
	Protocol          uint32                     `json:"protocol"`
	Comm              string                     `json:"comm"`
	Namespace         string                     `json:"namespace,omitempty"`
	PodName           string                     `json:"pod_name,omitempty"`
	NodeName          string                     `json:"node_name,omitempty"`
	HttpMethod        string                     `json:"http_method,omitempty"`
	HttpPath          string                     `json:"http_path,omitempty"`
	HttpStatus        int32                      `json:"http_status,omitempty"`
	HttpContentType   string                     `json:"http_content_type,omitempty"`
	LatencyMs         float64                    `json:"latency_ms,omitempty"`
	RemotePod         string                     `json:"remote_pod,omitempty"`
	RemoteNs          string                     `json:"remote_ns,omitempty"`
	RemoteKind        string                     `json:"remote_kind,omitempty"`
	RemoteIp          uint32                     `json:"remote_ip,omitempty"`
	RemoteAddr        string                     `json:"remote_addr,omitempty"`
	RemotePort        uint32                     `json:"remote_port,omitempty"`
	GrpcPath          string                     `json:"grpc_path,omitempty"`
	GrpcStatus        *int32                     `json:"grpc_status,omitempty"`
	GrpcStreamId      uint32                     `json:"grpc_stream_id,omitempty"`

	SemanticProtocol   string            `json:"semantic_protocol,omitempty"`
	SemanticOperation  string            `json:"semantic_operation,omitempty"`
	SemanticResource   string            `json:"semantic_resource,omitempty"`
	SemanticStatusCode int32             `json:"semantic_status_code,omitempty"`
	SemanticStatus     string            `json:"semantic_status,omitempty"`
	SemanticResult     uint32            `json:"semantic_result,omitempty"`
	SemanticAttributes map[string]string `json:"semantic_attributes,omitempty"`
	SemanticTruncated  bool              `json:"semantic_truncated,omitempty"`
}

// ---- Handler ----

// PodLister는 K8s pod 정보를 조회하는 선택적 인터페이스다.
// nil이어도 무방하며, 없으면 store 이벤트에서 namespace를 추출한다.
type PodLister interface {
	ListNamespaces() []string
	ListServiceBackends(namespace string) []serverk8s.ServiceBackend
}

type AgentLister interface {
	Snapshot() []agentstate.Status
}

// Handler는 REST API 핸들러 의존성을 보유한다.
type Handler struct {
	store   store.Store
	agg     *aggregator.Aggregator
	conns   *connstore.Store
	pods    PodLister // nil if no K8s pod source
	agents  AgentLister
	metrics *servermetrics.Counters
}

// New는 Handler를 생성한다. pods는 nil이어도 된다.
func New(s store.Store, agg *aggregator.Aggregator, conns *connstore.Store, pods PodLister, agents ...AgentLister) *Handler {
	return newHandler(s, agg, conns, pods, nil, agents...)
}

func NewWithMetrics(s store.Store, agg *aggregator.Aggregator, conns *connstore.Store, pods PodLister, metrics *servermetrics.Counters, agents ...AgentLister) *Handler {
	return newHandler(s, agg, conns, pods, metrics, agents...)
}

func newHandler(s store.Store, agg *aggregator.Aggregator, conns *connstore.Store, pods PodLister, metrics *servermetrics.Counters, agents ...AgentLister) *Handler {
	var agentLister AgentLister
	if len(agents) > 0 {
		agentLister = agents[0]
	}
	return &Handler{store: s, agg: agg, conns: conns, pods: pods, agents: agentLister, metrics: metrics}
}

// Register는 라우터에 엔드포인트를 등록한다.
// gin.Engine 대신 gin.IRouter를 받아 RouterGroup에도 마운트 가능하다.
func (h *Handler) Register(r gin.IRouter) {
	r.GET("/healthz", h.healthz)

	v1 := r.Group("/api/v1")
	{
		v1.GET("/stats", h.getStats)
		v1.GET("/events", h.getEvents)
		v1.GET("/topology", h.getTopology)
		v1.GET("/topology/edge/latency", h.getEdgeLatency)
		v1.GET("/namespaces", h.getNamespaces)
		v1.GET("/agents", h.getAgents)
	}
}

// GET /healthz
func (h *Handler) healthz(c *gin.Context) {
	c.String(http.StatusOK, "ok")
}

// GET /api/v1/stats?window=60
// window: 1~300 (초), 기본값 60
func (h *Handler) getStats(c *gin.Context) {
	var q statsQuery
	if err := c.ShouldBindQuery(&q); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if q.Window == 0 {
		q.Window = aggregator.DefaultWindowSec
	}

	c.JSON(http.StatusOK, statsResponse{
		WindowSec: q.Window,
		Endpoints: h.agg.Snapshot(q.Window),
	})
}

// GET /api/v1/agents
func (h *Handler) getAgents(c *gin.Context) {
	if h.agents == nil {
		c.JSON(http.StatusOK, agentsResponse{Server: h.serverSnapshot()})
		return
	}

	statuses := h.agents.Snapshot()
	agents := make([]agentResponse, 0, len(statuses))
	connected := 0
	for _, status := range statuses {
		if status.Connected {
			connected++
		}
		agents = append(agents, agentResponse{
			ID:             status.ID,
			NodeName:       status.NodeName,
			PeerAddr:       status.PeerAddr,
			Connected:      status.Connected,
			ConnectedAt:    unixOrZero(status.ConnectedAt),
			LastSeen:       unixOrZero(status.LastSeen),
			DisconnectedAt: unixOrZero(status.DisconnectedAt),
			Received:       status.Received,
			ConnHints:      status.ConnHints,
			TelemetryCount: status.TelemetryCount,
			Telemetry:      telemetryResponse(status.Telemetry),
		})
	}

	c.JSON(http.StatusOK, agentsResponse{
		Connected: connected,
		Total:     len(agents),
		Agents:    agents,
		Server:    h.serverSnapshot(),
	})
}

func (h *Handler) serverSnapshot() *serverResponse {
	if h.metrics == nil {
		return nil
	}
	s := h.metrics.Snapshot()
	return &serverResponse{
		StoreSubscriberDrops: s.StoreSubscriberDrops,
		HubClientDrops:       s.HubClientDrops,
	}
}

func telemetryResponse(t agentstate.Telemetry) *agentTelemetryResponse {
	if t.CreatedAtUnix == 0 && t.EventsRead == 0 && t.EventsSent == 0 &&
		t.EventsDropped == 0 && t.ConnHintsSent == 0 && t.ConnHintsDropped == 0 &&
		t.TelemetrySent == 0 && t.TelemetryDropped == 0 && t.ResolverLastError == "" &&
		t.BPFMainEventsSubmitted == 0 && t.BPFMainRingbufReserveFailed == 0 && len(t.SocketIO) == 0 &&
		t.SocketSendCalls == 0 && t.SocketRecvCalls == 0 &&
		t.HTTPBodyRingMiB == 0 && t.HTTPBodyOmitted == 0 && t.HTTPBodySubmitted == 0 &&
		t.HTTPBodyDropped == 0 && t.HTTPBodyRead == 0 &&
		t.BPFGRPCEventsSubmitted == 0 && t.BPFGRPCRingbufReserveFailed == 0 &&
		t.BPFSSLEventsSubmitted == 0 && t.BPFSSLRingbufReserveFailed == 0 &&
		t.BPFStatsLastError == "" && t.GRPCUprobeAttached == 0 &&
		t.GRPCUprobeFailed == 0 && t.GRPCUprobeRetryPending == 0 &&
		len(t.GRPCUprobeFailureReasons) == 0 && len(t.GRPCUprobeTargets) == 0 &&
		!t.GRPCUprobeTargetsTruncated && len(t.UnavailableCaptureGroups) == 0 {
		return nil
	}
	return &agentTelemetryResponse{
		EventsRead:                  t.EventsRead,
		EventsFiltered:              t.EventsFiltered,
		EventsEnqueued:              t.EventsEnqueued,
		EventsDropped:               t.EventsDropped,
		EventsSent:                  t.EventsSent,
		ConnHintsEnqueued:           t.ConnHintsEnqueued,
		ConnHintsDropped:            t.ConnHintsDropped,
		ConnHintsSent:               t.ConnHintsSent,
		TelemetryEnqueued:           t.TelemetryEnqueued,
		TelemetryDropped:            t.TelemetryDropped,
		TelemetrySent:               t.TelemetrySent,
		ResolverLastSuccessUnix:     t.ResolverLastSuccessUnix,
		ResolverLastError:           redactDiagnosticString(t.ResolverLastError),
		CreatedAtUnix:               t.CreatedAtUnix,
		BPFMainEventsSubmitted:      t.BPFMainEventsSubmitted,
		BPFMainRingbufReserveFailed: t.BPFMainRingbufReserveFailed,
		SocketIO:                    t.SocketIO,
		SocketSendCalls:             t.SocketSendCalls,
		SocketSendBytes:             t.SocketSendBytes,
		SocketRecvCalls:             t.SocketRecvCalls,
		SocketRecvBytes:             t.SocketRecvBytes,
		HTTPBodyRingMiB:             t.HTTPBodyRingMiB,
		HTTPBodyOmitted:             t.HTTPBodyOmitted,
		HTTPBodySubmitted:           t.HTTPBodySubmitted,
		HTTPBodyDropped:             t.HTTPBodyDropped,
		HTTPBodyRead:                t.HTTPBodyRead,
		BPFGRPCEventsSubmitted:      t.BPFGRPCEventsSubmitted,
		BPFGRPCRingbufReserveFailed: t.BPFGRPCRingbufReserveFailed,
		BPFSSLEventsSubmitted:       t.BPFSSLEventsSubmitted,
		BPFSSLRingbufReserveFailed:  t.BPFSSLRingbufReserveFailed,
		BPFStatsLastError:           redactDiagnosticString(t.BPFStatsLastError),
		GRPCUprobeAttached:          t.GRPCUprobeAttached,
		GRPCUprobeFailed:            t.GRPCUprobeFailed,
		GRPCUprobeRetryPending:      t.GRPCUprobeRetryPending,
		GRPCUprobeFailureReasons:    t.GRPCUprobeFailureReasons,
		GRPCUprobeTargets:           grpcUprobeTargetResponses(t.GRPCUprobeTargets),
		GRPCUprobeTargetsTruncated:  t.GRPCUprobeTargetsTruncated,
		UnavailableCaptureGroups:    t.UnavailableCaptureGroups,
	}
}

func grpcUprobeTargetResponses(in []agentstate.GRPCUprobeTargetStatus) []grpcUprobeTargetResponse {
	if len(in) == 0 {
		return nil
	}
	out := make([]grpcUprobeTargetResponse, 0, len(in))
	for _, status := range in {
		out = append(out, grpcUprobeTargetResponse{
			Target:        redactDiagnosticString(status.Target),
			Status:        status.Status,
			Reason:        redactDiagnosticString(status.Reason),
			Attempts:      status.Attempts,
			NextRetryUnix: status.NextRetryUnix,
		})
	}
	return out
}

func redactDiagnosticString(value string) string {
	if value == "" {
		return ""
	}
	return procPathPattern.ReplaceAllString(value, "[redacted-proc-path]")
}

func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// GET /api/v1/events?limit=100&namespace=default
// limit: 1~10000, 기본값 100
// namespace: 특정 namespace만 반환 (빈 문자열이면 전체)
func (h *Handler) getEvents(c *gin.Context) {
	var q eventsQuery
	if err := c.ShouldBindQuery(&q); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if q.Limit == 0 {
		q.Limit = 100
	}

	events := h.store.RecentFiltered(q.Limit, q.Namespace)
	c.JSON(http.StatusOK, eventsResponse{
		Count:  len(events),
		Events: toEventList(events),
	})
}

func toEventList(events []*nefiv1.TraceEvent) []eventResponse {
	result := make([]eventResponse, 0, len(events))
	for _, ev := range events {
		latencyMs := 0.0
		if ev.LatencyNs > 0 {
			latencyMs = float64(ev.LatencyNs) / 1e6
		}
		var grpcStatus *int32
		grpcPath := model.FilterGRPCPath(ev.GrpcPath)
		if grpcPath != "" && model.IsValidGRPCStatus(ev.GrpcStatus) {
			status := ev.GrpcStatus
			grpcStatus = &status
		}
		result = append(result, eventResponse{
			TimestampNs:        ev.TimestampNs,
			PID:                ev.Pid,
			FD:                 ev.Fd,
			MsgSize:            ev.MsgSize,
			Direction:          ev.Direction,
			Protocol:           ev.Protocol,
			Comm:               ev.Comm,
			Namespace:          ev.Namespace,
			PodName:            ev.PodName,
			NodeName:           ev.NodeName,
			HttpMethod:         ev.HttpMethod,
			HttpPath:           model.FilterHTTPPath(ev.HttpPath),
			HttpStatus:         ev.HttpStatus,
			AdditionalResults:  ev.AdditionalResults,
			UnmatchedHTTP:      ev.UnmatchedHttp,
			HttpContentType:    ev.HttpContentType,
			LatencyMs:          latencyMs,
			GrpcPath:           grpcPath,
			GrpcStatus:         grpcStatus,
			GrpcStreamId:       ev.GrpcStreamId,
			SemanticProtocol:   ev.SemanticProtocol,
			SemanticOperation:  model.FilterSemanticFieldValue(ev.SemanticOperation),
			SemanticResource:   model.FilterSemanticFieldValue(ev.SemanticResource),
			SemanticStatusCode: ev.SemanticStatusCode,
			SemanticStatus:     model.FilterSemanticFieldValue(ev.SemanticStatus),
			SemanticResult:     ev.SemanticResult,
			SemanticAttributes: model.FilterSemanticProtocolAttributes(ev.SemanticProtocol, ev.SemanticAttributes),
			SemanticTruncated:  ev.SemanticTruncated,
			RemotePod:          ev.RemotePod,
			RemoteNs:           ev.RemoteNs,
			RemoteKind:         ev.RemoteKind,
			RemoteIp:           ev.RemoteIp,
			RemoteAddr:         model.CanonicalRemoteAddress(ev.RemoteAddr, ev.RemoteIp),
			RemotePort:         ev.RemotePort,
		})
	}
	return result
}

// ---- Topology ----

type topoQuery struct {
	Limit     int    `form:"limit" binding:"omitempty,min=1,max=50000"`
	Namespace string `form:"namespace"`
	Window    int    `form:"window" binding:"omitempty,min=1,max=300"`
}

type topoNode struct {
	ID           string `json:"id"`
	Namespace    string `json:"namespace"`
	Workload     string `json:"workload"`
	Name         string `json:"name"`
	DisplayName  string `json:"display_name"`
	Type         string `json:"type"`
	WorkloadKind string `json:"workload_kind,omitempty"`
}

type topoEdge struct {
	ID                            string                          `json:"id"`
	Source                        string                          `json:"source"`
	Target                        string                          `json:"target"`
	SourceType                    string                          `json:"source_type"`
	TargetType                    string                          `json:"target_type"`
	Kind                          string                          `json:"kind"`
	ObservedBy                    string                          `json:"observed_by"`
	ObservationSources            []string                        `json:"observation_sources,omitempty"`
	Protocols                     []string                        `json:"protocols,omitempty"`
	ConfirmedProtocols            []string                        `json:"confirmed_protocols,omitempty"`
	ObservedOnly                  bool                            `json:"observed_only"`
	HasSemanticMetrics            bool                            `json:"has_semantic_metrics"`
	SemanticCount                 int64                           `json:"semantic_count"`
	ObservedCount                 int64                           `json:"observed_count,omitempty"`
	ObservedProtocolCounts        map[string]int64                `json:"observed_protocol_counts,omitempty"`
	ObservationSummaries          []aggregator.ObservationSummary `json:"observation_summaries,omitempty"`
	ObservationSummaryLimit       int                             `json:"observation_summary_limit,omitempty"`
	ObservationSummariesTruncated bool                            `json:"observation_summaries_truncated,omitempty"`
	TCPHintCount                  int64                           `json:"tcp_hint_count"`
	MethodCount                   int                             `json:"method_count"`
	MethodKeyLimit                int                             `json:"method_key_limit,omitempty"`
	MethodKeysTruncated           bool                            `json:"method_keys_truncated,omitempty"`
	LastSeen                      int64                           `json:"last_seen,omitempty"`
	Total                         int64                           `json:"total"`
	Success                       int64                           `json:"success"`
	Error                         int64                           `json:"error"`
	SuccessRate                   float64                         `json:"success_rate"`
	AvgLatencyMs                  float64                         `json:"avg_latency_ms"` // 평균 레이턴시 (ms), 0이면 미측정
}

type topoResponse struct {
	Nodes []topoNode `json:"nodes"`
	Edges []topoEdge `json:"edges"`
}

const (
	edgeObservedByMetrics  = "metrics"
	edgeObservedByConnHint = "conn_hint"
	edgeObservedByBoth     = "both"
	edgeObservedByBackend  = "service_backend"
	edgeObservedByProtocol = "protocol_observation"

	edgeKindTrafficMetric       = "traffic_metric"
	edgeKindTCPHint             = "tcp_hint"
	edgeKindServiceBackend      = "service_backend"
	edgeKindProtocolObservation = "protocol_observation"
)

const (
	edgeProtocolHTTP = model.SemanticProtocolHTTP
	edgeProtocolGRPC = model.SemanticProtocolGRPC
	edgeProtocolTCP  = model.SemanticProtocolTCP
)

const (
	namespaceSourceMetrics             = "metrics"
	namespaceSourceTCPHint             = "tcp_hint"
	namespaceSourceServiceBackend      = "service_backend"
	namespaceSourceK8s                 = "k8s"
	namespaceSourceProtocolObservation = "protocol_observation"
)

// GET /api/v1/topology?limit=5000&namespace=default&window=300
// 노드: store 최근 이벤트에서 pod 노드 수집 (즉시 표시)
// 엣지: aggregator 5분 슬라이딩 윈도우에서 수집 (안정적, 링 버퍼 turnover 무관)
func (h *Handler) getTopology(c *gin.Context) {
	var q topoQuery
	if err := c.ShouldBindQuery(&q); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if q.Limit == 0 {
		q.Limit = 5000
	}
	if q.Window == 0 {
		q.Window = 300
	}

	// 노드 수집: store 최근 이벤트에서 PodName이 있는 로컬 노드
	events := h.store.RecentFiltered(q.Limit, q.Namespace)
	nodeSet := make(map[string]topoNode)
	for _, ev := range events {
		if ev.PodName == "" {
			continue
		}
		localID, workloadKind := h.workloadEndpoint(ev.Namespace, ev.PodName)
		upsertTopoNodeWithWorkloadKind(nodeSet, localID, model.EndpointKindWorkload, workloadKind)
		if ev.RemotePod != "" && aggregator.RemoteEndpointKind(ev) == model.EndpointKindWorkload {
			remoteID, remoteWorkloadKind := h.workloadEndpoint(ev.RemoteNs, ev.RemotePod)
			upsertTopoNodeWithWorkloadKind(nodeSet, remoteID, model.EndpointKindWorkload, remoteWorkloadKind)
		}
	}

	connEdges := make(map[string]connstore.Edge)
	if h.conns != nil {
		for _, edge := range h.conns.Snapshot(q.Namespace) {
			connEdges[topologyEdgeID(edge.Key.Src, edge.Key.Dst)] = edge
		}
	}

	// 엣지 수집: aggregator 슬라이딩 윈도우 (5분 기본) — 링 버퍼 turnover와 무관하게 안정적
	edgesRaw := h.agg.SnapshotEdges(q.Window)
	edges := make([]topoEdge, 0, len(edgesRaw)+len(connEdges))
	for ek, ec := range edgesRaw {
		// namespace 필터 적용
		if q.Namespace != "" {
			srcNs, dstNs := namespaceFromID(ek.Src), namespaceFromID(ek.Dst)
			if srcNs != q.Namespace && dstNs != q.Namespace {
				continue
			}
		}

		// 엣지 양 끝 노드가 nodeSet에 없으면 추가 (리모트 노드 포함)
		upsertTopoNode(nodeSet, ek.Src, ec.SrcType)
		upsertTopoNode(nodeSet, ek.Dst, ec.DstType)

		rate := 0.0
		if ec.Total > 0 {
			rate = float64(ec.Success) / float64(ec.Total) * 100
		}
		avgLatencyMs := 0.0
		if ec.LatencyCount > 0 {
			avgLatencyMs = float64(ec.LatencySum) / float64(ec.LatencyCount) / 1e6
		}
		id := topologyEdgeID(ek.Src, ek.Dst)
		observedBy := edgeObservedByMetrics
		kind := edgeKindTrafficMetric
		observationSources := []string{edgeObservedByMetrics}
		if ec.Total == 0 {
			kind, observedBy = edgeKindProtocolObservation, edgeObservedByProtocol
			observationSources = []string{edgeObservedByProtocol}
		} else if ec.ObservedCount > 0 {
			observationSources = append(observationSources, edgeObservedByProtocol)
		}
		observationLimit := 0
		var confirmedProtocols []string
		if ec.ObservedCount > 0 {
			observationLimit = aggregator.ObservationSummaryLimit()
			for protocol, counts := range ec.ProtocolStats {
				if counts.Total > 0 {
					confirmedProtocols = append(confirmedProtocols, protocol)
				}
			}
			sort.Strings(confirmedProtocols)
		}
		protocols := edgeProtocolsFromCounts(ec)
		tcpHintCount := int64(0)
		lastSeen := ec.LastSeen
		if connEdge, ok := connEdges[id]; ok {
			observedBy = edgeObservedByBoth
			observationSources = append(observationSources, edgeObservedByConnHint)
			protocols = appendProtocol(protocols, edgeProtocolTCP)
			tcpHintCount = 1
			lastSeen = max(lastSeen, connEdge.LastSeen.Unix())
			upsertTopoNodeWithWorkloadKind(nodeSet, connEdge.Key.Src, connEdge.SourceType, connEdge.SourceWorkloadKind)
			upsertTopoNodeWithWorkloadKind(nodeSet, connEdge.Key.Dst, connEdge.TargetType, connEdge.TargetWorkloadKind)
			delete(connEdges, id)
		}
		edges = append(edges, topoEdge{
			ID:                            id,
			Source:                        ek.Src,
			Target:                        ek.Dst,
			SourceType:                    endpointTypeFromID(ek.Src, ec.SrcType),
			TargetType:                    endpointTypeFromID(ek.Dst, ec.DstType),
			Kind:                          kind,
			ObservedBy:                    observedBy,
			ObservationSources:            observationSources,
			Protocols:                     protocols,
			ConfirmedProtocols:            confirmedProtocols,
			ObservedOnly:                  ec.Total == 0,
			HasSemanticMetrics:            ec.Total > 0,
			SemanticCount:                 ec.Total,
			ObservedCount:                 ec.ObservedCount,
			ObservedProtocolCounts:        ec.ObservedProtocolCounts(),
			ObservationSummaries:          ec.ObservationSummaries(),
			ObservationSummaryLimit:       observationLimit,
			ObservationSummariesTruncated: ec.ObservationsTruncated,
			TCPHintCount:                  tcpHintCount,
			MethodCount:                   len(ec.MethodKeys),
			MethodKeyLimit:                aggregator.EdgeMethodKeyLimit(),
			MethodKeysTruncated:           ec.MethodKeysTruncated,
			LastSeen:                      lastSeen,
			Total:                         ec.Total,
			Success:                       ec.Success,
			Error:                         ec.Error,
			SuccessRate:                   rate,
			AvgLatencyMs:                  avgLatencyMs,
		})
	}

	for id, edge := range connEdges {
		upsertTopoNodeWithWorkloadKind(nodeSet, edge.Key.Src, edge.SourceType, edge.SourceWorkloadKind)
		upsertTopoNodeWithWorkloadKind(nodeSet, edge.Key.Dst, edge.TargetType, edge.TargetWorkloadKind)
		edges = append(edges, topoEdge{
			ID:                 id,
			Source:             edge.Key.Src,
			Target:             edge.Key.Dst,
			SourceType:         endpointTypeFromID(edge.Key.Src, edge.SourceType),
			TargetType:         endpointTypeFromID(edge.Key.Dst, edge.TargetType),
			Kind:               edgeKindTCPHint,
			ObservedBy:         edgeObservedByConnHint,
			ObservationSources: []string{edgeObservedByConnHint},
			Protocols:          []string{edgeProtocolTCP},
			ObservedOnly:       true,
			TCPHintCount:       1,
			LastSeen:           edge.LastSeen.Unix(),
		})
	}

	if h.pods != nil {
		edges = append(edges, h.serviceBackendEdges(q.Namespace, nodeSet)...)
	}

	nodes := make([]topoNode, 0, len(nodeSet))
	for _, n := range nodeSet {
		nodes = append(nodes, n)
	}
	sortTopoNodes(nodes)
	sortTopoEdges(edges)

	c.JSON(http.StatusOK, topoResponse{Nodes: nodes, Edges: edges})
}

func sortTopoNodes(nodes []topoNode) {
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].ID != nodes[j].ID {
			return nodes[i].ID < nodes[j].ID
		}
		return nodes[i].Type < nodes[j].Type
	})
}

func sortTopoEdges(edges []topoEdge) {
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].Source != edges[j].Source {
			return edges[i].Source < edges[j].Source
		}
		if edges[i].Target != edges[j].Target {
			return edges[i].Target < edges[j].Target
		}
		if edges[i].Kind != edges[j].Kind {
			return edges[i].Kind < edges[j].Kind
		}
		return edges[i].ID < edges[j].ID
	})
}

func (h *Handler) serviceBackendEdges(namespace string, nodeSet map[string]topoNode) []topoEdge {
	backends := h.pods.ListServiceBackends(namespace)
	seen := make(map[string]struct{}, len(backends))
	edges := make([]topoEdge, 0, len(backends))
	for _, backend := range backends {
		serviceID := aggregator.EndpointIDForKind(
			model.EndpointKindService,
			backend.ServiceNamespace,
			backend.ServiceName,
		)
		workloadID := aggregator.EndpointIDForKind(
			model.EndpointKindWorkload,
			backend.BackendNamespace,
			backend.BackendPod,
		)
		if backend.BackendWorkload != "" {
			workloadID = workloadEndpointID(backend.BackendNamespace, backend.BackendWorkload)
		}
		if serviceID == "" || workloadID == "" {
			continue
		}
		if _, observed := nodeSet[serviceID]; !observed {
			continue
		}
		id := topologyEdgeID(serviceID, workloadID)
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}

		upsertTopoNode(nodeSet, serviceID, model.EndpointKindService)
		upsertTopoNodeWithWorkloadKind(nodeSet, workloadID, model.EndpointKindWorkload, backend.BackendKind)
		edges = append(edges, topoEdge{
			ID:                 id,
			Source:             serviceID,
			Target:             workloadID,
			SourceType:         model.EndpointKindService,
			TargetType:         model.EndpointKindWorkload,
			Kind:               edgeKindServiceBackend,
			ObservedBy:         edgeObservedByBackend,
			ObservationSources: []string{edgeObservedByBackend},
			ObservedOnly:       true,
		})
	}
	return edges
}

func (h *Handler) workloadEndpointID(namespace, podName string) string {
	id, _ := h.workloadEndpoint(namespace, podName)
	return id
}

func (h *Handler) workloadEndpoint(namespace, podName string) (string, string) {
	if h.pods != nil {
		if resolver, ok := h.pods.(workload.Resolver); ok {
			if identity, found := resolver.ResolveWorkload(namespace, podName); found && identity.Name != "" {
				ns := identity.Namespace
				if ns == "" {
					ns = namespace
				}
				return workloadEndpointID(ns, identity.Name), identity.Kind
			}
		}
	}
	return aggregator.EndpointIDForKind(model.EndpointKindWorkload, namespace, podName), ""
}

func workloadEndpointID(namespace, workloadName string) string {
	if workloadName == "" {
		return ""
	}
	if namespace == "" {
		return workloadName
	}
	return namespace + "/" + workloadName
}

func edgeProtocolsFromCounts(ec aggregator.EdgeCounts) []string {
	protocols := make([]string, 0, len(ec.ProtocolCounts))
	for _, protocol := range model.SemanticProtocolLabels() {
		if ec.ProtocolCounts[protocol] > 0 {
			protocols = append(protocols, protocol)
		}
	}
	if len(protocols) == 0 {
		if ec.HTTPCount > 0 {
			protocols = append(protocols, edgeProtocolHTTP)
		}
		if ec.GRPCCount > 0 {
			protocols = append(protocols, edgeProtocolGRPC)
		}
	}
	return protocols
}

func appendProtocol(protocols []string, protocol string) []string {
	if protocol == "" {
		return protocols
	}
	for _, existing := range protocols {
		if existing == protocol {
			return protocols
		}
	}
	return append(protocols, protocol)
}

func upsertTopoNode(nodeSet map[string]topoNode, id, typ string) {
	upsertTopoNodeWithWorkloadKind(nodeSet, id, typ, "")
}

func upsertTopoNodeWithWorkloadKind(nodeSet map[string]topoNode, id, typ, workloadKind string) {
	if id == "" {
		return
	}
	n, ok := nodeSet[id]
	if !ok {
		n = topoNodeFromID(id, typ)
		if n.Type == model.EndpointKindWorkload && workloadKind != "" {
			n.WorkloadKind = workloadKind
		}
		nodeSet[id] = n
		return
	}
	changed := false
	if typ != "" && n.Type != typ {
		n.Type = typ
		changed = true
	}
	if n.Type == model.EndpointKindWorkload && n.WorkloadKind == "" && workloadKind != "" {
		n.WorkloadKind = workloadKind
		changed = true
	}
	if changed {
		nodeSet[id] = n
	}
}

func topoNodeFromID(id, typ string) topoNode {
	ns, name := splitNodeID(id)
	displayName := name
	if ns == "" {
		displayName = id
	}
	if typ == "" {
		typ = endpointTypeFromID(id, "")
	}
	return topoNode{
		ID:          id,
		Namespace:   ns,
		Workload:    name,
		Name:        name,
		DisplayName: displayName,
		Type:        typ,
	}
}

func endpointTypeFromID(id, hint string) string {
	if hint != "" {
		return hint
	}
	if isKnownServiceEndpoint(id) {
		return model.EndpointKindService
	}
	namespace, _, kind := aggregator.SplitEndpointID(id)
	if kind != "" && kind != model.EndpointKindExternal {
		return kind
	}
	if namespace != "" {
		return model.EndpointKindWorkload
	}
	if ip := net.ParseIP(id); ip != nil {
		if ip.IsLoopback() {
			return model.EndpointKindLoopback
		}
		return model.EndpointKindExternalIP
	}
	return model.EndpointKindExternal
}

func isKnownServiceEndpoint(id string) bool {
	switch id {
	case "default/kubernetes":
		return true
	default:
		return false
	}
}

func topologyEdgeID(src, dst string) string {
	return src + "->" + dst
}

// namespaceFromID는 endpoint ID에서 실제 Kubernetes namespace를 반환한다.
func namespaceFromID(id string) string {
	ns, _, _ := aggregator.SplitEndpointID(id)
	return ns
}

// splitNodeID는 topology endpoint ID를 UI 표시용 namespace/name으로 분해한다.
func splitNodeID(id string) (ns, workload string) {
	ns, name, _ := aggregator.SplitEndpointID(id)
	return ns, name
}

// ---- Edge Latency ----

const (
	edgeLatencySampleLimit        = 1000
	edgeLatencyScanLimit          = 10000
	edgeLatencyMethodSummaryLimit = 8
	edgeMethodAttributeKeyLimit   = 8
	edgeMethodAttributeValueLimit = model.SemanticAttributeValueLimit
)

type edgeLatencyQuery struct {
	Src    string `form:"src" binding:"required"`
	Dst    string `form:"dst" binding:"required"`
	Window int    `form:"window" binding:"omitempty,min=1,max=300"`
}

type edgeLatencyResponse struct {
	Src                      string                       `json:"src"`
	Dst                      string                       `json:"dst"`
	WindowSec                int                          `json:"window_sec"`
	SampleCount              int                          `json:"sample_count"` // 응답에 포함된 LatencyNs>0 샘플 수
	SampleLimit              int                          `json:"sample_limit"`
	TotalLatencySamples      int                          `json:"total_latency_samples"` // 스캔한 이벤트 중 LatencyNs>0인 전체 수
	SamplesTruncated         bool                         `json:"samples_truncated"`
	MatchedEvents            int                          `json:"matched_events"` // 엣지 매칭 이벤트 수 (latency 유무 무관)
	ScannedEvents            int                          `json:"scanned_events"`
	ScanLimit                int                          `json:"scan_limit"`
	ScanLimited              bool                         `json:"scan_limited"`
	AvgLatencyMs             float64                      `json:"avg_latency_ms"`
	P50Ms                    float64                      `json:"p50_ms"`
	P95Ms                    float64                      `json:"p95_ms"`
	P99Ms                    float64                      `json:"p99_ms"`
	MethodSummaryCount       int                          `json:"method_summary_count"`
	MethodSummaryLimit       int                          `json:"method_summary_limit"`
	MethodSummariesTruncated bool                         `json:"method_summaries_truncated"`
	Methods                  []edgeMethodResponse         `json:"methods,omitempty"`
	Timeseries               []aggregator.TimeseriesPoint `json:"timeseries"`
}

type edgeMethodResponse struct {
	Protocol     string                    `json:"protocol"`
	Method       string                    `json:"method"`
	Path         string                    `json:"path"`
	Attributes   map[string]string         `json:"attributes,omitempty"`
	Total        int                       `json:"total"`
	Success      int                       `json:"success"`
	Error        int                       `json:"error"`
	SuccessRate  float64                   `json:"success_rate"`
	AvgLatencyMs float64                   `json:"avg_latency_ms"`
	StatusCounts []edgeStatusCountResponse `json:"status_counts,omitempty"`
}

type edgeStatusCountResponse struct {
	Status int32 `json:"status"`
	Count  int   `json:"count"`
}

type edgeMethodKey struct {
	protocol string
	method   string
	path     string
}

type edgeMethodAccumulator struct {
	total        int
	success      int
	err          int
	latencySum   uint64
	latencyCount int
	statusCounts map[int32]int
	attributes   map[string]string
}

// GET /api/v1/topology/edge/latency?src=ns/wl-a&dst=ns/wl-b&window=300&protocol=http
//
// raw 이벤트는 scan limit까지 훑고, latency percentile은 최신 sample limit 안에서 계산한다.
// 시계열 평균은 aggregator edgeBucket에서 가져온다.
func (h *Handler) getEdgeLatency(c *gin.Context) {
	var q edgeLatencyQuery
	if err := c.ShouldBindQuery(&q); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if q.Window == 0 {
		q.Window = 300
	}
	protocolFilter, protocolFilterActive, protocolFilterErr := edgeLatencyProtocolFilter(c)
	if protocolFilterErr != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": protocolFilterErr})
		return
	}

	srcNs := namespaceFromID(q.Src)
	dstNs := namespaceFromID(q.Dst)

	// 이벤트 수집 전략:
	// 이 엣지의 이벤트는 src ns(클라이언트)와 dst ns(서버) 양쪽에 존재한다.
	// Recent(all)은 다른 namespace 이벤트에 묻혀버리므로, namespace별로 스캔 후 합친다.
	var events []*nefiv1.TraceEvent
	scanLimited := false
	if srcNs == dstNs {
		// 같은 namespace: 한 번만 스캔
		events = h.store.RecentFiltered(edgeLatencyScanLimit, srcNs)
		scanLimited = len(events) >= edgeLatencyScanLimit
	} else {
		// 다른 namespace: 각각 절반씩 스캔 후 합산
		evSrc := h.store.RecentFiltered(edgeLatencyScanLimit/2, srcNs)
		evDst := h.store.RecentFiltered(edgeLatencyScanLimit/2, dstNs)
		scanLimited = len(evSrc) >= edgeLatencyScanLimit/2 || len(evDst) >= edgeLatencyScanLimit/2
		events = append(evSrc, evDst...)
	}

	// 최신 순으로 스캔한다. latency sample은 cap까지 보관하지만, matched
	// event와 method summary는 scan window 전체를 반영해 상세 생략과 aggregate
	// 누락을 구분한다.
	latencies := make([]float64, 0, edgeLatencySampleLimit)
	matchedEvents := 0
	totalLatencySamples := 0
	samplesTruncated := false
	methods := make(map[edgeMethodKey]edgeMethodAccumulator)
	var resolver workload.Resolver
	if h.pods != nil {
		resolver, _ = h.pods.(workload.Resolver)
	}
	for i := len(events) - 1; i >= 0; i-- {
		ev := events[i]
		if ev.UnmatchedHttp || ev.SemanticResult == uint32(model.SemanticResultObserved) {
			continue
		}
		localID, _ := aggregator.LocalEndpointIDWithResolver(ev, resolver)
		remoteID, _ := aggregator.RemoteEndpointIDWithResolver(ev, resolver)

		matched := false
		if ev.Direction == 1 {
			// RECV: 로컬=src → 리모트=dst
			matched = localID == q.Src && remoteID == q.Dst
		} else {
			// SEND: 로컬=dst, 리모트=src
			matched = localID == q.Dst && remoteID == q.Src
		}
		if !matched {
			continue
		}
		if protocolFilterActive {
			protocol, _, _, _, _, _, ok := edgeSemanticFields(ev)
			if !ok {
				continue
			}
			if _, ok := protocolFilter[protocol]; !ok {
				continue
			}
		}
		matchedEvents++
		aggregator.EachResult(ev, func(result *nefiv1.TraceEvent) {
			recordEdgeMethod(methods, result)
			if result.LatencyNs == 0 {
				return
			}
			totalLatencySamples++
			if len(latencies) < edgeLatencySampleLimit {
				latencies = append(latencies, float64(result.LatencyNs)/1e6)
			} else {
				samplesTruncated = true
			}
		})
	}

	sort.Float64s(latencies)
	p50, p95, p99 := percentile(latencies, 0.50), percentile(latencies, 0.95), percentile(latencies, 0.99)
	avg := 0.0
	if len(latencies) > 0 {
		sum := 0.0
		for _, v := range latencies {
			sum += v
		}
		avg = sum / float64(len(latencies))
	}

	ts := make([]aggregator.TimeseriesPoint, 0)
	if protocolFilterActive {
		ts = h.agg.SnapshotEdgeTimeseriesForProtocols(q.Src, q.Dst, q.Window, protocolFilter)
	} else {
		ts = h.agg.SnapshotEdgeTimeseries(q.Src, q.Dst, q.Window)
	}
	methodSummaryCount := len(methods)

	c.JSON(http.StatusOK, edgeLatencyResponse{
		Src:                      q.Src,
		Dst:                      q.Dst,
		WindowSec:                q.Window,
		SampleCount:              len(latencies),
		SampleLimit:              edgeLatencySampleLimit,
		TotalLatencySamples:      totalLatencySamples,
		SamplesTruncated:         samplesTruncated,
		MatchedEvents:            matchedEvents,
		ScannedEvents:            len(events),
		ScanLimit:                edgeLatencyScanLimit,
		ScanLimited:              scanLimited,
		AvgLatencyMs:             avg,
		P50Ms:                    p50,
		P95Ms:                    p95,
		P99Ms:                    p99,
		MethodSummaryCount:       methodSummaryCount,
		MethodSummaryLimit:       edgeLatencyMethodSummaryLimit,
		MethodSummariesTruncated: methodSummaryCount > edgeLatencyMethodSummaryLimit,
		Methods:                  edgeMethodResponses(methods, edgeLatencyMethodSummaryLimit),
		Timeseries:               ts,
	})
}

func edgeLatencyProtocolFilter(c *gin.Context) (map[string]struct{}, bool, string) {
	out := make(map[string]struct{})
	active := false
	for _, raw := range c.QueryArray("protocol") {
		for _, part := range strings.Split(raw, ",") {
			protocol := strings.ToLower(strings.TrimSpace(part))
			if protocol == "" {
				continue
			}
			active = true
			if protocol == model.SemanticProtocolTCP {
				continue
			}
			if !model.IsSemanticProtocolLabel(protocol) {
				return nil, false, "unknown protocol filter: " + protocol
			}
			out[protocol] = struct{}{}
		}
	}
	return out, active, ""
}

func recordEdgeMethod(methods map[edgeMethodKey]edgeMethodAccumulator, ev *nefiv1.TraceEvent) {
	if ev == nil {
		return
	}
	protocol, method, path, status, success, failed, ok := edgeSemanticFields(ev)
	if !ok {
		return
	}
	key := edgeMethodKey{protocol: protocol, method: method, path: path}
	acc := methods[key]
	acc.total++
	if success {
		acc.success++
	} else if failed {
		acc.err++
	}
	if ev.LatencyNs > 0 {
		acc.latencySum += ev.LatencyNs
		acc.latencyCount++
	}
	if acc.statusCounts == nil {
		acc.statusCounts = make(map[int32]int)
	}
	acc.statusCounts[status]++
	recordEdgeMethodAttributes(&acc, ev.SemanticProtocol, ev.SemanticAttributes)
	methods[key] = acc
}

func recordEdgeMethodAttributes(acc *edgeMethodAccumulator, protocol string, attrs map[string]string) {
	if acc == nil || len(attrs) == 0 {
		return
	}
	model.RangeSemanticProtocolAttributeKeys(protocol, func(key string) bool {
		value := strings.TrimSpace(attrs[key])
		if value == "" {
			return true
		}
		if len(value) > edgeMethodAttributeValueLimit {
			value = value[:edgeMethodAttributeValueLimit] + "..."
		}
		if acc.attributes == nil {
			acc.attributes = make(map[string]string, edgeMethodAttributeKeyLimit)
		}
		if existing, ok := acc.attributes[key]; ok {
			if existing != value {
				acc.attributes[key] = "(multiple)"
			}
			return true
		}
		if len(acc.attributes) >= edgeMethodAttributeKeyLimit {
			return false
		}
		acc.attributes[key] = value
		return true
	})
}

func edgeSemanticFields(ev *nefiv1.TraceEvent) (protocol, method, path string, status int32, success, failed, ok bool) {
	if ev.SemanticResult == uint32(model.SemanticResultObserved) {
		return "", "", "", 0, false, false, false
	}
	if ev.SemanticProtocol != "" && ev.SemanticResult != uint32(model.SemanticResultUnknown) {
		if !model.IsKnownSemanticResult(ev.SemanticResult) || !model.IsSemanticProtocolLabel(ev.SemanticProtocol) {
			return "", "", "", 0, false, false, false
		}
		return ev.SemanticProtocol,
			semanticOperationOrDefault(ev.SemanticOperation),
			semanticResourceOrDefault(ev.SemanticResource),
			ev.SemanticStatusCode,
			ev.SemanticResult == uint32(model.SemanticResultSuccess),
			ev.SemanticResult == uint32(model.SemanticResultError),
			true
	}

	switch {
	case ev.HttpStatus >= 200 && !ev.UnmatchedHttp:
		return "http", ev.HttpMethod, model.FilterHTTPPath(ev.HttpPath), ev.HttpStatus, ev.HttpStatus >= 200 && ev.HttpStatus < 400, ev.HttpStatus >= 400, true
	case model.IsValidGRPCStatus(ev.GrpcStatus) && ev.GrpcPath != "":
		path := model.FilterGRPCPath(ev.GrpcPath)
		if path == "" {
			return "", "", "", 0, false, false, false
		}
		return "grpc", "gRPC", path, ev.GrpcStatus, ev.GrpcStatus == 0, ev.GrpcStatus > 0, true
	default:
		return "", "", "", 0, false, false, false
	}
}

func semanticOperationOrDefault(operation string) string {
	operation = model.FilterSemanticFieldValue(operation)
	if operation == "" {
		return "operation"
	}
	return operation
}

func semanticResourceOrDefault(resource string) string {
	resource = model.FilterSemanticFieldValue(resource)
	if resource == "" {
		return "(unknown)"
	}
	return resource
}

func edgeMethodResponses(methods map[edgeMethodKey]edgeMethodAccumulator, limit int) []edgeMethodResponse {
	if len(methods) == 0 || limit == 0 {
		return nil
	}
	out := make([]edgeMethodResponse, 0, len(methods))
	for key, acc := range methods {
		successRate := 0.0
		if acc.total > 0 {
			successRate = float64(acc.success) / float64(acc.total) * 100
		}
		avgLatencyMs := 0.0
		if acc.latencyCount > 0 {
			avgLatencyMs = float64(acc.latencySum) / float64(acc.latencyCount) / 1e6
		}
		out = append(out, edgeMethodResponse{
			Protocol:     key.protocol,
			Method:       key.method,
			Path:         key.path,
			Attributes:   edgeMethodAttributes(acc.attributes),
			Total:        acc.total,
			Success:      acc.success,
			Error:        acc.err,
			SuccessRate:  successRate,
			AvgLatencyMs: avgLatencyMs,
			StatusCounts: edgeStatusCounts(acc.statusCounts),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Total != out[j].Total {
			return out[i].Total > out[j].Total
		}
		if out[i].Protocol != out[j].Protocol {
			return out[i].Protocol < out[j].Protocol
		}
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Method < out[j].Method
	})
	if limit > 0 && len(out) > limit {
		return out[:limit]
	}
	return out
}

func edgeMethodAttributes(attrs map[string]string) map[string]string {
	if len(attrs) == 0 {
		return nil
	}
	out := make(map[string]string, len(attrs))
	for key, value := range attrs {
		out[key] = value
	}
	return out
}

func edgeStatusCounts(counts map[int32]int) []edgeStatusCountResponse {
	if len(counts) == 0 {
		return nil
	}
	statuses := make([]int, 0, len(counts))
	for status := range counts {
		statuses = append(statuses, int(status))
	}
	sort.Ints(statuses)
	out := make([]edgeStatusCountResponse, 0, len(statuses))
	for _, status := range statuses {
		status32 := int32(status)
		out = append(out, edgeStatusCountResponse{
			Status: status32,
			Count:  counts[status32],
		})
	}
	return out
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(float64(len(sorted)-1) * p)
	return sorted[idx]
}

// GET /api/v1/namespaces
// metrics, TCP connection hints, service backend metadata, K8s pod metadata에서
// namespace 목록을 병합한다. 기존 UI 호환을 위해 namespaces 배열은 유지하고,
// items에는 각 namespace가 어떤 source에서 발견됐는지 함께 반환한다.
func (h *Handler) getNamespaces(c *gin.Context) {
	sources := make(map[string]map[string]struct{})

	stats := h.agg.Snapshot(300)
	for _, s := range stats {
		if s.Total > 0 {
			addNamespaceSource(sources, s.Namespace, namespaceSourceMetrics, true)
		}
		if s.ObservedCount > 0 {
			addNamespaceSource(sources, s.Namespace, namespaceSourceProtocolObservation, true)
		}
	}

	if h.conns != nil {
		for _, edge := range h.conns.Snapshot("") {
			addNamespaceSource(sources, namespaceFromID(edge.Key.Src), namespaceSourceTCPHint, true)
			addNamespaceSource(sources, namespaceFromID(edge.Key.Dst), namespaceSourceTCPHint, true)
		}
	}

	if h.pods != nil {
		for _, ns := range h.pods.ListNamespaces() {
			addNamespaceSource(sources, ns, namespaceSourceK8s, false)
		}
		for _, backend := range h.pods.ListServiceBackends("") {
			addNamespaceSource(sources, backend.ServiceNamespace, namespaceSourceServiceBackend, false)
			addNamespaceSource(sources, backend.BackendNamespace, namespaceSourceServiceBackend, false)
		}
	}

	items := namespaceItemsFromSources(sources)
	namespaces := make([]string, 0, len(items))
	for _, item := range items {
		namespaces = append(namespaces, item.Namespace)
	}
	c.JSON(http.StatusOK, namespacesResponse{Namespaces: namespaces, Items: items})
}

func addNamespaceSource(sources map[string]map[string]struct{}, namespace, source string, allowDefaultExcluded bool) {
	namespace = strings.TrimSpace(namespace)
	source = strings.TrimSpace(source)
	if namespace == "" || source == "" || namespace == model.NodeEndpointNamespace {
		return
	}
	if !allowDefaultExcluded && isDefaultExcludedNamespace(namespace) {
		return
	}
	sourceSet := sources[namespace]
	if sourceSet == nil {
		sourceSet = make(map[string]struct{})
		sources[namespace] = sourceSet
	}
	sourceSet[source] = struct{}{}
}

func namespaceItemsFromSources(sources map[string]map[string]struct{}) []namespaceItemResponse {
	items := make([]namespaceItemResponse, 0, len(sources))
	for namespace, sourceSet := range sources {
		sourceList := make([]string, 0, len(sourceSet))
		for source := range sourceSet {
			sourceList = append(sourceList, source)
		}
		sort.Strings(sourceList)
		items = append(items, namespaceItemResponse{
			Namespace: namespace,
			Sources:   sourceList,
		})
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].Namespace < items[j].Namespace
	})
	return items
}

func isDefaultExcludedNamespace(namespace string) bool {
	switch namespace {
	case "kube-system", "kube-public", "kube-node-lease", "nefi", "calico-system", "tigera-operator":
		return true
	default:
		return false
	}
}
