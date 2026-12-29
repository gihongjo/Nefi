// Package hub는 WebSocket 클라이언트에게 이벤트와 집계 통계를 broadcast하는 허브를 구현한다.
//
// 메시지 타입 (type 필드로 구분):
//
//	{"type":"event", ...}  — payload를 제외한 필터링된 metadata 이벤트 (실시간)
//	{"type":"stats", "window_sec":60, "endpoints":[...]}  — 1초마다 슬라이딩 윈도우 집계
//
// WebSocket 엔드포인트: GET /ws
//   - 연결 시 최근 100개 이벤트를 먼저 전송 (히스토리)
//   - 이후 실시간 이벤트 + 매 1초 통계 스트리밍
package hub

import (
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	nefiv1 "github.com/gihongjo/nefi/gen/go/nefi/v1"
	"github.com/gihongjo/nefi/internal/model"
	"github.com/gihongjo/nefi/internal/server/aggregator"
	servermetrics "github.com/gihongjo/nefi/internal/server/metrics"
	"github.com/gihongjo/nefi/internal/server/store"
)

const (
	historySize    = 100
	writeWait      = 10 * time.Second
	pongWait       = 60 * time.Second
	pingPeriod     = (pongWait * 9) / 10
	maxMessageSize = 512
)

// WsEvent는 payload를 제외한 필터링된 metadata WebSocket 메시지다. Type은 항상 "event".
type WsEvent struct {
	Type              string                     `json:"type"` // "event"
	TimestampNs       uint64                     `json:"ts"`
	PID               uint32                     `json:"pid"`
	FD                uint32                     `json:"fd"`
	MsgSize           uint32                     `json:"msg_size"`
	Direction         uint32                     `json:"direction"` // 0=send, 1=recv
	Protocol          uint32                     `json:"protocol"`
	MsgType           uint32                     `json:"msg_type"`
	Comm              string                     `json:"comm"`
	Namespace         string                     `json:"namespace,omitempty"`
	PodName           string                     `json:"pod_name,omitempty"`
	NodeName          string                     `json:"node_name,omitempty"`
	RemoteIP          uint32                     `json:"remote_ip,omitempty"`
	RemoteAddr        string                     `json:"remote_addr,omitempty"`
	RemotePort        uint32                     `json:"remote_port,omitempty"`
	RemoteNs          string                     `json:"remote_ns,omitempty"`
	RemotePod         string                     `json:"remote_pod,omitempty"`
	HttpMethod        string                     `json:"http_method,omitempty"`
	HttpPath          string                     `json:"http_path,omitempty"`
	HttpStatus        int32                      `json:"http_status,omitempty"`
	AdditionalResults []*nefiv1.AdditionalResult `json:"additional_results,omitempty"`
	UnmatchedHTTP     bool                       `json:"unmatched_http,omitempty"`
	HttpContentType   string                     `json:"http_content_type,omitempty"`
	GrpcPath          string                     `json:"grpc_path,omitempty"`
	GrpcStatus        *int32                     `json:"grpc_status,omitempty"`
	GrpcStreamID      uint32                     `json:"grpc_stream_id,omitempty"`

	SemanticProtocol   string            `json:"semantic_protocol,omitempty"`
	SemanticOperation  string            `json:"semantic_operation,omitempty"`
	SemanticResource   string            `json:"semantic_resource,omitempty"`
	SemanticStatusCode int32             `json:"semantic_status_code,omitempty"`
	SemanticStatus     string            `json:"semantic_status,omitempty"`
	SemanticResult     uint32            `json:"semantic_result,omitempty"`
	SemanticAttributes map[string]string `json:"semantic_attributes,omitempty"`
	SemanticTruncated  bool              `json:"semantic_truncated,omitempty"`
}

// WsStats는 슬라이딩 윈도우 집계 결과 WebSocket 메시지다. Type은 항상 "stats".
type WsStats struct {
	Type      string                    `json:"type"`       // "stats"
	WindowSec int                       `json:"window_sec"` // 집계 윈도우 (초)
	Endpoints []aggregator.EndpointStat `json:"endpoints"`
}

// Hub는 Store와 Aggregator를 구독하고 WebSocket 클라이언트에게 이벤트/통계를 broadcast한다.
type Hub struct {
	store           store.Store
	agg             *aggregator.Aggregator
	sub             <-chan *nefiv1.TraceEvent
	aggSub          <-chan []aggregator.EndpointStat
	clients         map[*client]struct{}
	mu              sync.Mutex
	done            chan struct{}
	origins         map[string]struct{}
	allowAllOrigins bool
	maxClients      int
	metrics         *servermetrics.Counters
}

type client struct {
	conn *websocket.Conn
	send chan []byte
}

// New는 Hub를 생성하고 Store/Aggregator 구독을 시작한다.
func New(s store.Store, agg *aggregator.Aggregator, allowedOrigins []string, metrics ...*servermetrics.Counters) *Hub {
	return NewWithLimit(s, agg, allowedOrigins, 0, metrics...)
}

// NewWithLimit는 WebSocket client 상한을 포함해 Hub를 생성한다. maxClients <= 0은 무제한이다.
func NewWithLimit(s store.Store, agg *aggregator.Aggregator, allowedOrigins []string, maxClients int, metrics ...*servermetrics.Counters) *Hub {
	var m *servermetrics.Counters
	if len(metrics) > 0 {
		m = metrics[0]
	}
	if maxClients < 0 {
		maxClients = 0
	}
	h := &Hub{
		store:      s,
		agg:        agg,
		sub:        s.Subscribe(),
		aggSub:     agg.Subscribe(),
		clients:    make(map[*client]struct{}),
		done:       make(chan struct{}),
		origins:    make(map[string]struct{}),
		maxClients: maxClients,
		metrics:    m,
	}
	for _, origin := range allowedOrigins {
		origin = strings.TrimRight(strings.TrimSpace(origin), "/")
		if origin == "" {
			continue
		}
		if origin == "*" {
			h.allowAllOrigins = true
			continue
		}
		h.origins[origin] = struct{}{}
	}
	go h.run()
	return h
}

// ServeHTTP는 WebSocket 업그레이드 핸들러다.
// GET /ws 로 마운트하면 된다.
func (h *Hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !h.canAcceptClient() {
		http.Error(w, "websocket client limit reached", http.StatusServiceUnavailable)
		return
	}

	upgrader := websocket.Upgrader{
		CheckOrigin: h.checkOrigin,
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("[hub] upgrade error: %v", err)
		return
	}

	c := &client{conn: conn, send: make(chan []byte, 256)}
	h.mu.Lock()
	if h.clients == nil {
		h.clients = make(map[*client]struct{})
	}
	if h.maxClients > 0 && len(h.clients) >= h.maxClients {
		h.mu.Unlock()
		conn.Close()
		return
	}
	h.clients[c] = struct{}{}
	h.mu.Unlock()

	// 히스토리 먼저 전송
	for _, ev := range h.store.Recent(historySize) {
		if data, err := marshalEvent(ev); err == nil {
			c.send <- data
		}
	}

	go c.writePump()
	c.readPump(func() {
		h.mu.Lock()
		delete(h.clients, c)
		h.mu.Unlock()
		close(c.send)
	})
}

func (h *Hub) canAcceptClient() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.maxClients <= 0 || len(h.clients) < h.maxClients
}

func (h *Hub) checkOrigin(r *http.Request) bool {
	origin := strings.TrimRight(r.Header.Get("Origin"), "/")
	if origin == "" {
		return true
	}
	if h.allowAllOrigins {
		return true
	}
	if _, ok := h.origins[origin]; ok {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

// Close는 Hub와 Store/Aggregator 구독을 종료한다.
func (h *Hub) Close() {
	close(h.done)
	h.store.Unsubscribe(h.sub)
	h.agg.Unsubscribe(h.aggSub)
}

// run은 Store 이벤트와 Aggregator 통계를 받아 모든 클라이언트에게 전송한다.
func (h *Hub) run() {
	for {
		select {
		case <-h.done:
			return
		case ev, ok := <-h.sub:
			if !ok {
				return
			}
			data, err := marshalEvent(ev)
			if err != nil {
				continue
			}
			h.broadcast(data)
		case stats, ok := <-h.aggSub:
			if !ok {
				return
			}
			data, err := marshalStats(stats)
			if err != nil {
				continue
			}
			h.broadcast(data)
		}
	}
}

func (h *Hub) broadcast(data []byte) {
	h.mu.Lock()
	for c := range h.clients {
		select {
		case c.send <- data:
		default:
			// 클라이언트가 느리면 drop
			if h.metrics != nil {
				h.metrics.IncHubClientDrops()
			}
		}
	}
	h.mu.Unlock()
}

func (c *client) writePump() {
	ticker := time.NewTicker(pingPeriod)
	defer func() {
		ticker.Stop()
		c.conn.Close()
	}()
	for {
		select {
		case msg, ok := <-c.send:
			c.conn.SetWriteDeadline(time.Now().Add(writeWait))
			if !ok {
				c.conn.WriteMessage(websocket.CloseMessage, []byte{})
				return
			}
			if err := c.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				return
			}
		case <-ticker.C:
			c.conn.SetWriteDeadline(time.Now().Add(writeWait))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

func (c *client) readPump(onClose func()) {
	defer func() {
		onClose()
		c.conn.Close()
	}()
	c.conn.SetReadLimit(maxMessageSize)
	c.conn.SetReadDeadline(time.Now().Add(pongWait))
	c.conn.SetPongHandler(func(string) error {
		c.conn.SetReadDeadline(time.Now().Add(pongWait))
		return nil
	})
	for {
		if _, _, err := c.conn.ReadMessage(); err != nil {
			break
		}
	}
}

func marshalStats(stats []aggregator.EndpointStat) ([]byte, error) {
	return json.Marshal(WsStats{
		Type:      "stats",
		WindowSec: aggregator.DefaultWindowSec,
		Endpoints: stats,
	})
}

func marshalEvent(ev *nefiv1.TraceEvent) ([]byte, error) {
	grpcPath := model.FilterGRPCPath(ev.GrpcPath)
	var grpcStatus *int32
	if grpcPath != "" && model.IsValidGRPCStatus(ev.GrpcStatus) {
		status := ev.GrpcStatus
		grpcStatus = &status
	}
	ws := WsEvent{
		Type:               "event",
		TimestampNs:        ev.TimestampNs,
		PID:                ev.Pid,
		FD:                 ev.Fd,
		MsgSize:            ev.MsgSize,
		Direction:          ev.Direction,
		Protocol:           ev.Protocol,
		MsgType:            ev.MsgType,
		Comm:               ev.Comm,
		Namespace:          ev.Namespace,
		PodName:            ev.PodName,
		NodeName:           ev.NodeName,
		RemoteIP:           ev.RemoteIp,
		RemoteAddr:         model.CanonicalRemoteAddress(ev.RemoteAddr, ev.RemoteIp),
		RemotePort:         ev.RemotePort,
		RemoteNs:           ev.RemoteNs,
		RemotePod:          ev.RemotePod,
		HttpMethod:         ev.HttpMethod,
		HttpPath:           model.FilterHTTPPath(ev.HttpPath),
		HttpStatus:         ev.HttpStatus,
		AdditionalResults:  ev.AdditionalResults,
		UnmatchedHTTP:      ev.UnmatchedHttp,
		HttpContentType:    ev.HttpContentType,
		GrpcPath:           grpcPath,
		GrpcStatus:         grpcStatus,
		GrpcStreamID:       ev.GrpcStreamId,
		SemanticProtocol:   ev.SemanticProtocol,
		SemanticOperation:  model.FilterSemanticFieldValue(ev.SemanticOperation),
		SemanticResource:   model.FilterSemanticFieldValue(ev.SemanticResource),
		SemanticStatusCode: ev.SemanticStatusCode,
		SemanticStatus:     model.FilterSemanticFieldValue(ev.SemanticStatus),
		SemanticResult:     ev.SemanticResult,
		SemanticAttributes: model.FilterSemanticProtocolAttributes(ev.SemanticProtocol, ev.SemanticAttributes),
		SemanticTruncated:  ev.SemanticTruncated,
	}
	return json.Marshal(ws)
}
