// Package agentstate tracks currently connected nefi-agent streams.
package agentstate

import (
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"

	nefiv1 "github.com/gihongjo/nefi/gen/go/nefi/v1"
	"github.com/gihongjo/nefi/internal/model"
)

const defaultMaxEntries = 128

// Status is a snapshot of one agent stream.
type Status struct {
	ID             string
	NodeName       string
	PeerAddr       string
	Connected      bool
	ConnectedAt    time.Time
	LastSeen       time.Time
	DisconnectedAt time.Time
	Received       uint64
	ConnHints      uint64
	TelemetryCount uint64
	Telemetry      Telemetry
}

type Telemetry struct {
	EventsRead                  uint64
	EventsFiltered              uint64
	EventsEnqueued              uint64
	EventsDropped               uint64
	EventsSent                  uint64
	ConnHintsEnqueued           uint64
	ConnHintsDropped            uint64
	ConnHintsSent               uint64
	TelemetryEnqueued           uint64
	TelemetryDropped            uint64
	TelemetrySent               uint64
	ResolverLastSuccessUnix     int64
	ResolverLastError           string
	CreatedAtUnix               int64
	BPFMainEventsSubmitted      uint64
	BPFMainRingbufReserveFailed uint64
	SocketIO                    []SocketIO
	SocketSendCalls             uint64
	SocketSendBytes             uint64
	SocketRecvCalls             uint64
	SocketRecvBytes             uint64
	HTTPBodyRingMiB             uint32
	HTTPBodyOmitted             uint64
	HTTPBodySubmitted           uint64
	HTTPBodyDropped             uint64
	HTTPBodyRead                uint64
	BPFGRPCEventsSubmitted      uint64
	BPFGRPCRingbufReserveFailed uint64
	BPFSSLEventsSubmitted       uint64
	BPFSSLRingbufReserveFailed  uint64
	BPFStatsLastError           string
	GRPCUprobeAttached          uint64
	GRPCUprobeFailed            uint64
	GRPCUprobeRetryPending      uint64
	GRPCUprobeFailureReasons    map[string]uint64
	GRPCUprobeTargets           []GRPCUprobeTargetStatus
	GRPCUprobeTargetsTruncated  bool
	UnavailableCaptureGroups    []string
}

type SocketIO struct {
	Protocol    string `json:"protocol"`
	Direction   string `json:"direction"`
	Submitted   uint64 `json:"submitted"`
	Failed      uint64 `json:"failed"`
	Bytes       uint64 `json:"bytes"`
	FailedBytes uint64 `json:"failed_bytes"`
}

// Accept at most one entry for each known protocol and direction. Do not
// publish a partial table as a complete measurement.
func socketIO(rows []*nefiv1.SocketIOStats) []SocketIO {
	var seen [model.ProtoTLS + 1][2]bool
	if len(rows) == 0 || len(rows) > int(model.ProtoTLS)*2 {
		return nil
	}
	out := make([]SocketIO, 0, len(rows))
	for _, r := range rows {
		if r == nil || r.Protocol == 0 || r.Protocol > uint32(model.ProtoTLS) ||
			r.Direction > 1 || seen[r.Protocol][r.Direction] || r.FailedBytes > r.Bytes {
			return nil
		}
		seen[r.Protocol][r.Direction] = true
		out = append(out, SocketIO{
			Protocol: model.Protocol(r.Protocol).String(), Direction: [2]string{"send", "recv"}[r.Direction],
			Submitted: r.Submitted, Failed: r.Failed, Bytes: r.Bytes, FailedBytes: r.FailedBytes,
		})
	}
	return out
}

type GRPCUprobeTargetStatus struct {
	Target        string
	Status        string
	Reason        string
	Attempts      uint64
	NextRetryUnix int64
}

// Registry stores active agent streams and a bounded recent disconnect history.
type Registry struct {
	mu         sync.RWMutex
	nextID     uint64
	maxEntries int
	agents     map[string]*Status
}

// New returns an agent stream registry.
func New() *Registry {
	return NewWithMaxEntries(defaultMaxEntries)
}

// NewWithMaxEntries returns a registry with a custom bounded history size.
func NewWithMaxEntries(maxEntries int) *Registry {
	if maxEntries <= 0 {
		maxEntries = defaultMaxEntries
	}
	return &Registry{
		maxEntries: maxEntries,
		agents:     make(map[string]*Status),
	}
}

// Connect records a newly opened collector stream and returns its stream ID.
func (r *Registry) Connect(peerAddr string) string {
	now := time.Now()

	r.mu.Lock()
	defer r.mu.Unlock()

	r.nextID++
	id := fmt.Sprintf("stream-%d", r.nextID)
	r.agents[id] = &Status{
		ID:          id,
		PeerAddr:    peerAddr,
		Connected:   true,
		ConnectedAt: now,
		LastSeen:    now,
	}
	r.pruneLocked()
	return id
}

// RecordEvent updates stream metadata from a received trace event.
func (r *Registry) RecordEvent(id string, ev *nefiv1.TraceEvent) {
	if id == "" || ev == nil {
		return
	}

	now := time.Now()

	r.mu.Lock()
	defer r.mu.Unlock()

	agent, ok := r.agents[id]
	if !ok {
		return
	}
	if ev.NodeName != "" {
		r.recordNodeLocked(id, agent, ev.NodeName)
	}
	agent.LastSeen = now
	agent.Received++
	if ev.IsConnHint {
		agent.ConnHints++
	}
}

func (r *Registry) RecordTelemetry(id, nodeName string, telemetry *nefiv1.AgentTelemetry) {
	if id == "" || telemetry == nil {
		return
	}

	now := time.Now()

	r.mu.Lock()
	defer r.mu.Unlock()

	agent, ok := r.agents[id]
	if !ok {
		return
	}
	if nodeName != "" {
		r.recordNodeLocked(id, agent, nodeName)
	}
	agent.LastSeen = now
	agent.TelemetryCount++
	agent.Telemetry = Telemetry{
		EventsRead:                  telemetry.EventsRead,
		EventsFiltered:              telemetry.EventsFiltered,
		EventsEnqueued:              telemetry.EventsEnqueued,
		EventsDropped:               telemetry.EventsDropped,
		EventsSent:                  telemetry.EventsSent,
		ConnHintsEnqueued:           telemetry.ConnHintsEnqueued,
		ConnHintsDropped:            telemetry.ConnHintsDropped,
		ConnHintsSent:               telemetry.ConnHintsSent,
		TelemetryEnqueued:           telemetry.TelemetryEnqueued,
		TelemetryDropped:            telemetry.TelemetryDropped,
		TelemetrySent:               telemetry.TelemetrySent,
		ResolverLastSuccessUnix:     telemetry.ResolverLastSuccessUnix,
		ResolverLastError:           telemetry.ResolverLastError,
		CreatedAtUnix:               telemetry.CreatedAtUnix,
		BPFMainEventsSubmitted:      telemetry.BpfMainEventsSubmitted,
		BPFMainRingbufReserveFailed: telemetry.BpfMainRingbufReserveFailed,
		SocketIO:                    socketIO(telemetry.SocketIo),
		SocketSendCalls:             telemetry.SocketSendCalls,
		SocketSendBytes:             telemetry.SocketSendBytes,
		SocketRecvCalls:             telemetry.SocketRecvCalls,
		SocketRecvBytes:             telemetry.SocketRecvBytes,
		HTTPBodyRingMiB:             telemetry.HttpBodyRingMib,
		HTTPBodyOmitted:             telemetry.HttpBodyOmitted,
		HTTPBodySubmitted:           telemetry.HttpBodySubmitted,
		HTTPBodyDropped:             telemetry.HttpBodyDropped,
		HTTPBodyRead:                telemetry.HttpBodyRead,
		BPFGRPCEventsSubmitted:      telemetry.BpfGrpcEventsSubmitted,
		BPFGRPCRingbufReserveFailed: telemetry.BpfGrpcRingbufReserveFailed,
		BPFSSLEventsSubmitted:       telemetry.BpfSslEventsSubmitted,
		BPFSSLRingbufReserveFailed:  telemetry.BpfSslRingbufReserveFailed,
		BPFStatsLastError:           telemetry.BpfStatsLastError,
		GRPCUprobeAttached:          telemetry.GrpcUprobeAttached,
		GRPCUprobeFailed:            telemetry.GrpcUprobeFailed,
		GRPCUprobeRetryPending:      telemetry.GrpcUprobeRetryPending,
		GRPCUprobeFailureReasons:    copyStringUint64Map(telemetry.GrpcUprobeFailureReasons),
		GRPCUprobeTargets:           grpcUprobeTargetStatuses(telemetry.GrpcUprobeTargets),
		GRPCUprobeTargetsTruncated:  telemetry.GrpcUprobeTargetsTruncated,
		UnavailableCaptureGroups:    append([]string(nil), telemetry.UnavailableCaptureGroups...),
	}
}

func copyStringUint64Map(in map[string]uint64) map[string]uint64 {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]uint64, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

func grpcUprobeTargetStatuses(in []*nefiv1.GRPCUprobeTargetStatus) []GRPCUprobeTargetStatus {
	if len(in) == 0 {
		return nil
	}
	out := make([]GRPCUprobeTargetStatus, 0, len(in))
	for _, status := range in {
		if status == nil {
			continue
		}
		out = append(out, GRPCUprobeTargetStatus{
			Target:        status.Target,
			Status:        status.Status,
			Reason:        status.Reason,
			Attempts:      status.Attempts,
			NextRetryUnix: status.NextRetryUnix,
		})
	}
	return out
}

// Disconnect marks a stream as closed.
func (r *Registry) Disconnect(id string) {
	if id == "" {
		return
	}

	now := time.Now()

	r.mu.Lock()
	defer r.mu.Unlock()

	agent, ok := r.agents[id]
	if !ok {
		return
	}
	agent.Connected = false
	agent.DisconnectedAt = now
	if agent.LastSeen.IsZero() {
		agent.LastSeen = now
	}
	r.pruneLocked()
}

// Snapshot returns a stable copy of known agent stream statuses.
func (r *Registry) Snapshot() []Status {
	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make([]Status, 0, len(r.agents))
	for _, agent := range r.agents {
		status := *agent
		status.Telemetry.SocketIO = slices.Clone(status.Telemetry.SocketIO)
		out = append(out, status)
	}
	sortStatuses(out)
	return out
}

func (r *Registry) pruneLocked() {
	if len(r.agents) <= r.maxEntries {
		return
	}

	var disconnected []Status
	for _, agent := range r.agents {
		if !agent.Connected {
			disconnected = append(disconnected, *agent)
		}
	}
	sort.Slice(disconnected, func(i, j int) bool {
		return disconnected[i].DisconnectedAt.Before(disconnected[j].DisconnectedAt)
	})

	for len(r.agents) > r.maxEntries && len(disconnected) > 0 {
		delete(r.agents, disconnected[0].ID)
		disconnected = disconnected[1:]
	}
}

func (r *Registry) recordNodeLocked(id string, agent *Status, nodeName string) {
	agent.NodeName = nodeName
	for otherID, other := range r.agents {
		if otherID != id && other.NodeName == nodeName {
			delete(r.agents, otherID)
		}
	}
}

func sortStatuses(statuses []Status) {
	sort.Slice(statuses, func(i, j int) bool {
		if statuses[i].Connected != statuses[j].Connected {
			return statuses[i].Connected
		}
		if statuses[i].NodeName != statuses[j].NodeName {
			return statuses[i].NodeName < statuses[j].NodeName
		}
		return statuses[i].ConnectedAt.Before(statuses[j].ConnectedAt)
	})
}
