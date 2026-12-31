// Package aggregator는 HTTP 이벤트를 1초 단위 bucket으로 집계하는 슬라이딩 윈도우다.
//
// 동작:
//   - Store를 구독해 이벤트를 수신한다.
//   - 현재 초의 bucket에 엔드포인트별 카운터(total/success/error)를 기록한다.
//   - 매 1초마다 window 범위의 bucket을 합산해 구독자에게 전파한다.
//
// 메모리: 최대 300 bucket (5분) × 엔드포인트 수. 트래픽 양과 무관하게 고정 크기.
package aggregator

import (
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	nefiv1 "github.com/gihongjo/nefi/gen/go/nefi/v1"
	"github.com/gihongjo/nefi/internal/model"
	"github.com/gihongjo/nefi/internal/server/store"
	"github.com/gihongjo/nefi/internal/workload"
)

// deploymentPattern은 Kubernetes Deployment pod 이름 패턴이다.
//
//	<deployment>-<replicaset-hash(8-10)>-<pod-hash(5)>
//
// ReplicaSet 해시와 pod 해시는 소문자 alphanumeric이다. 순수 단어로 끝나는
// 일반 Pod 이름 오탐을 줄이기 위해 두 해시 구간 중 하나는 숫자를 포함해야 한다.
var deploymentPattern = regexp.MustCompile(`^(.+)-([a-z0-9]{8,10})-([a-z0-9]{5})$`)

// statefulSetPattern은 StatefulSet pod 이름 패턴이다.
//
//	<statefulset>-<ordinal>
var statefulSetPattern = regexp.MustCompile(`^(.+)-\d+$`)

const serviceEndpointPrefix = "service"

// WorkloadName은 pod 이름에서 workload(Deployment/StatefulSet) 이름을 추출한다.
func WorkloadName(podName string) string {
	if m := deploymentPattern.FindStringSubmatch(podName); m != nil {
		if containsDigit(m[2]) || containsDigit(m[3]) {
			return m[1]
		}
	}
	if m := statefulSetPattern.FindStringSubmatch(podName); m != nil {
		return m[1]
	}
	return podName
}

func containsDigit(s string) bool {
	for _, r := range s {
		if r >= '0' && r <= '9' {
			return true
		}
	}
	return false
}

// EndpointName returns the display/aggregation name for an endpoint.
// Kubernetes workload pods are folded to workload names, while node endpoints
// keep the full node name because node names often end in "-0", "-1", etc.
func EndpointName(namespace, podName string) string {
	if namespace == model.NodeEndpointNamespace {
		return podName
	}
	return WorkloadName(podName)
}

func EndpointID(namespace, podName string) string {
	return EndpointIDForKind(model.EndpointKindWorkload, namespace, podName)
}

func EndpointIDForKind(kind, namespace, name string) string {
	if name == "" {
		return ""
	}
	switch canonicalEndpointKind(kind) {
	case model.EndpointKindService:
		if namespace == "" {
			return serviceEndpointPrefix + "/" + name
		}
		return serviceEndpointPrefix + "/" + namespace + "/" + name
	case model.EndpointKindNode:
		namespace = model.NodeEndpointNamespace
	}
	return endpointID(namespace, endpointNameForKind(kind, namespace, name))
}

func SplitEndpointID(id string) (namespace, name, kind string) {
	if rest, ok := strings.CutPrefix(id, serviceEndpointPrefix+"/"); ok {
		if ns, svcName, ok := strings.Cut(rest, "/"); ok {
			return ns, svcName, model.EndpointKindService
		}
		return "", rest, model.EndpointKindService
	}
	if namespace, name, ok := strings.Cut(id, "/"); ok {
		if namespace == model.NodeEndpointNamespace {
			return namespace, name, model.EndpointKindNode
		}
		return namespace, name, model.EndpointKindWorkload
	}
	return "", id, endpointKindFromIP(id)
}

func NamespaceFromEndpointID(id string) (string, bool) {
	namespace, _, _ := SplitEndpointID(id)
	return namespace, namespace != ""
}

func LocalEndpointID(ev *nefiv1.TraceEvent) (id, kind string) {
	return LocalEndpointIDWithResolver(ev, nil)
}

func LocalEndpointIDWithResolver(ev *nefiv1.TraceEvent, resolver workload.Resolver) (id, kind string) {
	if ev == nil {
		return "", ""
	}
	kind = model.EndpointKindWorkload
	return workloadEndpointID(ev.Namespace, ev.PodName, resolver), kind
}

func RemoteEndpointID(ev *nefiv1.TraceEvent) (id, kind string) {
	return RemoteEndpointIDWithResolver(ev, nil)
}

func RemoteEndpointIDWithResolver(ev *nefiv1.TraceEvent, resolver workload.Resolver) (id, kind string) {
	if ev == nil {
		return "", ""
	}
	kind = RemoteEndpointKind(ev)
	if ev.RemotePod != "" {
		if kind == model.EndpointKindWorkload {
			return workloadEndpointID(ev.RemoteNs, ev.RemotePod, resolver), kind
		}
		return EndpointIDForKind(kind, ev.RemoteNs, ev.RemotePod), kind
	}
	address := model.CanonicalRemoteAddress(ev.RemoteAddr, ev.RemoteIp)
	if address == "" {
		return "", ""
	}
	if kind == "" {
		kind = endpointKindFromIP(address)
	}
	return address, kind
}

func workloadEndpointID(namespace, podName string, resolver workload.Resolver) string {
	if podName == "" {
		return ""
	}
	namespace, name := resolvedWorkload(namespace, podName, resolver)
	return endpointID(namespace, name)
}

func resolvedWorkload(namespace, podName string, resolver workload.Resolver) (string, string) {
	if resolver != nil {
		if identity, ok := resolver.ResolveWorkload(namespace, podName); ok && identity.Name != "" {
			if identity.Namespace != "" {
				namespace = identity.Namespace
			}
			return namespace, identity.Name
		}
	}
	return namespace, WorkloadName(podName)
}

func RemoteEndpointKind(ev *nefiv1.TraceEvent) string {
	if ev == nil {
		return ""
	}
	if kind := canonicalEndpointKind(ev.RemoteKind); kind != "" {
		return kind
	}
	if ev.RemotePod != "" {
		if ev.RemoteNs == model.NodeEndpointNamespace {
			return model.EndpointKindNode
		}
		return model.EndpointKindWorkload
	}
	if address := model.CanonicalRemoteAddress(ev.RemoteAddr, ev.RemoteIp); address != "" {
		return endpointKindFromIP(address)
	}
	return ""
}

func canonicalEndpointKind(kind string) string {
	switch kind {
	case model.EndpointKindWorkload, model.EndpointKindService, model.EndpointKindNode,
		model.EndpointKindLoopback, model.EndpointKindExternalIP, model.EndpointKindExternal:
		return kind
	default:
		return ""
	}
}

func endpointKindFromIP(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return model.EndpointKindExternal
	}
	if parsed.IsLoopback() {
		return model.EndpointKindLoopback
	}
	return model.EndpointKindExternalIP
}

func endpointNameForKind(kind, namespace, name string) string {
	switch canonicalEndpointKind(kind) {
	case model.EndpointKindService, model.EndpointKindNode:
		return name
	default:
		return EndpointName(namespace, name)
	}
}

func endpointID(namespace, name string) string {
	if name == "" {
		return ""
	}
	if namespace == "" {
		return name
	}
	return namespace + "/" + name
}

const (
	maxWindowSec      = 300 // 최대 윈도우: 5분
	DefaultWindowSec  = 60  // Subscribe() 기본 윈도우: 60초
	subChanSize       = 4
	maxEdgeMethodKeys = model.SemanticOperationResourceKeyLimit
)

func EdgeMethodKeyLimit() int {
	return maxEdgeMethodKeys
}

// EndpointKey는 집계 단위 키다.
type EndpointKey struct {
	Namespace string
	PodName   string
	Protocol  string
	Method    string
	Path      string
}

// Counts는 한 bucket 내 한 엔드포인트의 요청 카운터다.
type Counts struct {
	Total         int32
	ObservedCount int32
	Success       int32 // 2xx
	Error         int32 // 4xx, 5xx
	LatencySum    int64 // 누적 latency (ns), latency가 있는 이벤트만 합산
	LatencyCount  int32 // latency가 측정된 이벤트 수
}

// EdgeKey는 workload 간 트래픽 방향을 나타낸다.
// Src→Dst = Src가 Dst를 호출하는 방향.
type EdgeKey struct {
	Src string // "ns/workload" 또는 "ip"
	Dst string
}

// EdgeCounts는 한 bucket 내 한 엣지의 트래픽 카운터다.
type EdgeCounts struct {
	Total                 int64
	ObservedCount         int64
	LastSeen              int64
	ObservationKeys       map[ObservationKey]int64
	ObservationsTruncated bool
	Success               int64
	Error                 int64
	LatencySum            int64 // ns 누적
	LatencyCount          int64
	SrcType               string
	DstType               string
	HTTPCount             int64
	GRPCCount             int64
	ProtocolCounts        map[string]int64
	ProtocolStats         map[string]EdgeProtocolCounts
	MethodKeys            map[string]struct{}
	MethodKeysTruncated   bool
}

// EdgeProtocolCounts는 edge bucket 안에서 protocol별 시계열을 만들기 위한 카운터다.
type EdgeProtocolCounts struct {
	Total         int64
	ObservedCount int64
	Success       int64
	Error         int64
	LatencySum    int64
	LatencyCount  int64
}

// EndpointStat는 윈도우 집계 결과 하나다.
type EndpointStat struct {
	Namespace     string  `json:"namespace"`
	WorkloadName  string  `json:"workload_name"` // Deployment/StatefulSet 이름 (pod 이름에서 파싱)
	PodName       string  `json:"pod_name"`
	Protocol      string  `json:"protocol,omitempty"`
	Method        string  `json:"method"`
	Path          string  `json:"path"`
	Total         int32   `json:"total"`
	ObservedCount int32   `json:"observed_count,omitempty"`
	Success       int32   `json:"success"`
	Error         int32   `json:"error"`
	SuccessRate   float64 `json:"success_rate"`   // 0.0~100.0
	AvgLatencyMs  float64 `json:"avg_latency_ms"` // 평균 레이턴시 (ms), 측정값 없으면 0
}

type bucket struct {
	sec   int64
	stats map[EndpointKey]Counts
}

type edgeBucket struct {
	sec   int64
	edges map[EdgeKey]EdgeCounts
}

// Aggregator는 슬라이딩 윈도우 bucket 집계기다.
type Aggregator struct {
	mu          sync.Mutex
	buckets     []bucket
	edgeBuckets []edgeBucket
	subs        map[chan []EndpointStat]struct{}
	store       store.Store
	storeSub    <-chan *nefiv1.TraceEvent
	done        chan struct{}
	resolver    workload.Resolver
}

// New는 store를 구독하고 백그라운드 집계를 시작하는 Aggregator를 반환한다.
func New(s store.Store) *Aggregator {
	return NewWithResolver(s, nil)
}

func NewWithResolver(s store.Store, resolver workload.Resolver) *Aggregator {
	a := &Aggregator{
		subs:     make(map[chan []EndpointStat]struct{}),
		store:    s,
		storeSub: s.Subscribe(),
		done:     make(chan struct{}),
		resolver: resolver,
	}
	go a.consume()
	go a.tick()
	return a
}

// Snapshot은 주어진 windowSec(1~300) 범위의 집계 결과를 반환한다.
func (a *Aggregator) Snapshot(windowSec int) []EndpointStat {
	if windowSec < 1 {
		windowSec = 1
	}
	if windowSec > maxWindowSec {
		windowSec = maxWindowSec
	}
	cutoff := time.Now().Unix() - int64(windowSec)

	a.mu.Lock()
	merged := make(map[EndpointKey]Counts)
	for _, b := range a.buckets {
		if b.sec <= cutoff {
			continue
		}
		for k, c := range b.stats {
			m := merged[k]
			m.Total += c.Total
			m.ObservedCount += c.ObservedCount
			m.Success += c.Success
			m.Error += c.Error
			m.LatencySum += c.LatencySum
			m.LatencyCount += c.LatencyCount
			merged[k] = m
		}
	}
	a.mu.Unlock()

	result := make([]EndpointStat, 0, len(merged))
	for k, c := range merged {
		namespace, workloadName := resolvedWorkload(k.Namespace, k.PodName, a.resolver)
		rate := 0.0
		if c.Total > 0 {
			rate = float64(c.Success) / float64(c.Total) * 100
		}
		avgLatencyMs := 0.0
		if c.LatencyCount > 0 {
			avgLatencyMs = float64(c.LatencySum) / float64(c.LatencyCount) / 1e6
		}
		result = append(result, EndpointStat{
			Namespace:     namespace,
			WorkloadName:  workloadName,
			PodName:       k.PodName,
			Protocol:      k.Protocol,
			Method:        k.Method,
			Path:          k.Path,
			Total:         c.Total,
			ObservedCount: c.ObservedCount,
			Success:       c.Success,
			Error:         c.Error,
			SuccessRate:   rate,
			AvgLatencyMs:  avgLatencyMs,
		})
	}
	return result
}

// Subscribe는 매 1초마다 defaultWindowSec 범위의 집계 결과를 받는 채널을 반환한다.
func (a *Aggregator) Subscribe() <-chan []EndpointStat {
	ch := make(chan []EndpointStat, subChanSize)
	a.mu.Lock()
	a.subs[ch] = struct{}{}
	a.mu.Unlock()
	return ch
}

// Unsubscribe는 구독 채널을 해제한다.
func (a *Aggregator) Unsubscribe(ch <-chan []EndpointStat) {
	a.mu.Lock()
	for k := range a.subs {
		if k == ch {
			delete(a.subs, k)
			close(k)
			break
		}
	}
	a.mu.Unlock()
}

// Close는 집계를 중단하고 store 구독을 해제한다.
func (a *Aggregator) Close() {
	close(a.done)
	a.store.Unsubscribe(a.storeSub)
}

// consume은 store 구독 채널에서 이벤트를 받아 bucket에 기록한다.
func (a *Aggregator) consume() {
	for {
		select {
		case <-a.done:
			return
		case ev, ok := <-a.storeSub:
			if !ok {
				return
			}
			a.record(ev)
		}
	}
}

// record keeps confirmed results and observations separate; pending requests
// remain excluded from both counters.
func (a *Aggregator) record(ev *nefiv1.TraceEvent) {
	EachResult(ev, a.recordResult)
	if ev == nil || ev.UnmatchedHttp {
		return
	}
	for _, o := range ev.AdditionalObservations {
		v := projection(ev)
		v.SemanticProtocol, v.SemanticOperation, v.SemanticResource = ev.SemanticProtocol, o.Operation, o.Resource
		v.SemanticResult = uint32(model.SemanticResultObserved)
		a.recordResult(v)
	}
}

func (a *Aggregator) recordResult(ev *nefiv1.TraceEvent) {
	protocol, method, path, isSuccess, isError, ok := semanticRecordFields(ev)
	if !ok {
		return
	}

	key := EndpointKey{
		Namespace: ev.Namespace,
		PodName:   ev.PodName,
		Protocol:  protocol,
		Method:    method,
		Path:      path,
	}
	observed := ev.SemanticResult == uint32(model.SemanticResultObserved)
	if observed {
		// Resource detail lives in the capped edge summaries. Endpoint stats use
		// one observation row per Pod/protocol, avoiding new cardinality growth.
		key.Method, key.Path = "OBSERVED", "(observations)"
	}
	sec := time.Now().Unix()

	a.mu.Lock()
	defer a.mu.Unlock()

	if len(a.buckets) == 0 || a.buckets[len(a.buckets)-1].sec != sec {
		a.buckets = append(a.buckets, bucket{
			sec:   sec,
			stats: make(map[EndpointKey]Counts),
		})
	}
	b := &a.buckets[len(a.buckets)-1]
	c := b.stats[key]
	if observed {
		c.ObservedCount++
	} else {
		c.Total++
	}
	if isSuccess {
		c.Success++
	} else if isError {
		c.Error++
	}
	if !observed && ev.LatencyNs > 0 {
		c.LatencySum += int64(ev.LatencyNs)
		c.LatencyCount++
	}
	b.stats[key] = c

	// 엣지 기록: 리모트 workload가 알려진 경우에만
	a.recordEdge(sec, ev, protocol, method, path, isSuccess, isError)
}

func semanticRecordFields(ev *nefiv1.TraceEvent) (protocol, method, path string, isSuccess, isError, ok bool) {
	if ev == nil {
		return "", "", "", false, false, false
	}
	if ev.SemanticResult == uint32(model.SemanticResultObserved) && !model.IsSemanticProtocolLabel(ev.SemanticProtocol) {
		return "", "", "", false, false, false
	}
	if ev.SemanticProtocol != "" && ev.SemanticResult != uint32(model.SemanticResultUnknown) {
		if !model.IsKnownSemanticResult(ev.SemanticResult) || !model.IsSemanticProtocolLabel(ev.SemanticProtocol) {
			return "", "", "", false, false, false
		}
		return ev.SemanticProtocol,
			semanticOperationOrDefault(ev.SemanticOperation),
			semanticResourceOrDefault(ev.SemanticResource),
			ev.SemanticResult == uint32(model.SemanticResultSuccess),
			ev.SemanticResult == uint32(model.SemanticResultError),
			true
	}

	switch {
	case ev.HttpStatus >= 200 && !ev.UnmatchedHttp:
		return model.SemanticProtocolHTTP, ev.HttpMethod, model.FilterHTTPPath(ev.HttpPath), ev.HttpStatus >= 200 && ev.HttpStatus < 400, ev.HttpStatus >= 400, true
	case model.IsValidGRPCStatus(ev.GrpcStatus) && ev.GrpcPath != "":
		path := model.FilterGRPCPath(ev.GrpcPath)
		if path == "" {
			return "", "", "", false, false, false
		}
		return model.SemanticProtocolGRPC, "gRPC", path, ev.GrpcStatus == 0, ev.GrpcStatus > 0, true
	default:
		return "", "", "", false, false, false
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

// recordEdge는 응답 이벤트에서 workload 간 엣지 카운터를 edgeBucket에 기록한다.
// 이미 a.mu.Lock() 상태에서 호출된다.
func (a *Aggregator) recordEdge(sec int64, ev *nefiv1.TraceEvent, protocol, method, path string, isSuccess, isError bool) {
	observed := ev.SemanticResult == uint32(model.SemanticResultObserved)
	if ev.PodName == "" || observed && ev.Direction > 1 {
		return
	}

	remoteID, remoteKind := RemoteEndpointIDWithResolver(ev, a.resolver)
	if remoteID == "" {
		return
	}

	localID, localKind := LocalEndpointIDWithResolver(ev, a.resolver)
	if localID == "" {
		return
	}

	// 요청 방향: Direction 0(SEND=응답 송신) → 로컬이 서버 → 리모트→로컬
	//            Direction 1(RECV=응답 수신) → 로컬이 클라이언트 → 로컬→리모트
	var src, dst, srcType, dstType string
	reverse := ev.Direction == 0
	if observed && observationIsClientCommand(protocol, method) {
		reverse = !reverse
	}
	if reverse {
		src, dst = remoteID, localID
		srcType, dstType = remoteKind, localKind
	} else {
		src, dst = localID, remoteID
		srcType, dstType = localKind, remoteKind
	}

	if len(a.edgeBuckets) == 0 || a.edgeBuckets[len(a.edgeBuckets)-1].sec != sec {
		a.edgeBuckets = append(a.edgeBuckets, edgeBucket{
			sec:   sec,
			edges: make(map[EdgeKey]EdgeCounts),
		})
	}
	eb := &a.edgeBuckets[len(a.edgeBuckets)-1]
	ek := EdgeKey{Src: src, Dst: dst}
	ec := eb.edges[ek]
	if ec.SrcType == "" {
		ec.SrcType = srcType
	}
	if ec.DstType == "" {
		ec.DstType = dstType
	}
	if observed {
		ec.LastSeen = sec
		ec.addObservation(protocol, method, path)
		eb.edges[ek] = ec
		return
	}
	ec.Total++
	if isSuccess {
		ec.Success++
	} else if isError {
		ec.Error++
	}
	if ev.LatencyNs > 0 {
		ec.LatencySum += int64(ev.LatencyNs)
		ec.LatencyCount++
	}
	switch protocol {
	case model.SemanticProtocolHTTP:
		ec.HTTPCount++
	case model.SemanticProtocolGRPC:
		ec.GRPCCount++
	}
	ec.addProtocol(protocol, isSuccess, isError, ev.LatencyNs)
	ec.addMethodKey(protocol, method, path)
	eb.edges[ek] = ec
}

func (ec *EdgeCounts) addProtocol(protocol string, isSuccess, isError bool, latencyNs uint64) {
	if protocol == "" {
		return
	}
	ec.countProtocol(protocol)
	if ec.ProtocolStats == nil {
		ec.ProtocolStats = make(map[string]EdgeProtocolCounts, 1)
	}
	pc := ec.ProtocolStats[protocol]
	pc.Total++
	if isSuccess {
		pc.Success++
	} else if isError {
		pc.Error++
	}
	if latencyNs > 0 {
		pc.LatencySum += int64(latencyNs)
		pc.LatencyCount++
	}
	ec.ProtocolStats[protocol] = pc
}

func (ec *EdgeCounts) addMethodKey(protocol, method, path string) {
	if protocol == "" && method == "" && path == "" {
		return
	}
	key := protocol + "\x00" + method + "\x00" + path
	if ec.MethodKeys == nil {
		ec.MethodKeys = make(map[string]struct{}, 1)
	}
	if _, ok := ec.MethodKeys[key]; ok {
		return
	}
	if len(ec.MethodKeys) >= maxEdgeMethodKeys {
		ec.MethodKeysTruncated = true
		return
	}
	ec.MethodKeys[key] = struct{}{}
}

func mergeEdgeMethodKeys(dst map[string]struct{}, src map[string]struct{}) (map[string]struct{}, bool) {
	if len(src) == 0 {
		return dst, false
	}
	if dst == nil {
		dst = make(map[string]struct{}, min(len(src), maxEdgeMethodKeys))
	}
	truncated := false
	for key := range src {
		if _, ok := dst[key]; ok {
			continue
		}
		if len(dst) >= maxEdgeMethodKeys {
			truncated = true
			break
		}
		dst[key] = struct{}{}
	}
	return dst, truncated
}

func mergeProtocolCounts(dst map[string]int64, src map[string]int64) map[string]int64 {
	if len(src) == 0 {
		return dst
	}
	if dst == nil {
		dst = make(map[string]int64, len(src))
	}
	for protocol, count := range src {
		dst[protocol] += count
	}
	return dst
}

func mergeProtocolStats(dst map[string]EdgeProtocolCounts, src map[string]EdgeProtocolCounts) map[string]EdgeProtocolCounts {
	if len(src) == 0 {
		return dst
	}
	if dst == nil {
		dst = make(map[string]EdgeProtocolCounts, len(src))
	}
	for protocol, counts := range src {
		merged := dst[protocol]
		merged.Total += counts.Total
		merged.ObservedCount += counts.ObservedCount
		merged.Success += counts.Success
		merged.Error += counts.Error
		merged.LatencySum += counts.LatencySum
		merged.LatencyCount += counts.LatencyCount
		dst[protocol] = merged
	}
	return dst
}

// tick은 매 1초마다 오래된 bucket을 제거하고 구독자에게 stats를 전파한다.
func (a *Aggregator) tick() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-a.done:
			return
		case <-ticker.C:
			a.prune()
			stats := a.Snapshot(DefaultWindowSec)
			a.mu.Lock()
			subs := make([]chan []EndpointStat, 0, len(a.subs))
			for ch := range a.subs {
				subs = append(subs, ch)
			}
			a.mu.Unlock()
			for _, ch := range subs {
				select {
				case ch <- stats:
				default:
				}
			}
		}
	}
}

// prune은 maxWindowSec보다 오래된 bucket을 제거한다.
func (a *Aggregator) prune() {
	cutoff := time.Now().Unix() - maxWindowSec
	a.mu.Lock()
	defer a.mu.Unlock()
	i := 0
	for i < len(a.buckets) && a.buckets[i].sec <= cutoff {
		i++
	}
	if i > 0 {
		for j := 0; j < i; j++ {
			a.buckets[j].stats = nil // GC 가능하도록 map 참조 해제
		}
		a.buckets = a.buckets[i:]
	}

	// edgeBuckets도 동일하게 prune
	j := 0
	for j < len(a.edgeBuckets) && a.edgeBuckets[j].sec <= cutoff {
		j++
	}
	if j > 0 {
		for k := 0; k < j; k++ {
			a.edgeBuckets[k].edges = nil
		}
		a.edgeBuckets = a.edgeBuckets[j:]
	}
}

// TimeseriesPoint는 특정 엣지의 1초 단위 레이턴시 데이터 포인트다.
type TimeseriesPoint struct {
	TimeSec      int64   `json:"t"` // Unix epoch seconds
	AvgLatencyMs float64 `json:"avg_ms"`
	Total        int64   `json:"total"`
	Success      int64   `json:"success"`
}

// SnapshotEdgeTimeseries는 src→dst 엣지의 windowSec 범위 1초 단위 시계열을 반환한다.
// 해당 초에 트래픽이 없으면 해당 포인트는 포함되지 않는다.
func (a *Aggregator) SnapshotEdgeTimeseries(src, dst string, windowSec int) []TimeseriesPoint {
	if windowSec < 1 {
		windowSec = 1
	}
	if windowSec > maxWindowSec {
		windowSec = maxWindowSec
	}
	cutoff := time.Now().Unix() - int64(windowSec)
	ek := EdgeKey{Src: src, Dst: dst}

	a.mu.Lock()
	defer a.mu.Unlock()

	result := make([]TimeseriesPoint, 0)
	for _, eb := range a.edgeBuckets {
		if eb.sec <= cutoff {
			continue
		}
		ec, ok := eb.edges[ek]
		if !ok || ec.Total == 0 {
			continue
		}
		avgMs := 0.0
		if ec.LatencyCount > 0 {
			avgMs = float64(ec.LatencySum) / float64(ec.LatencyCount) / 1e6
		}
		result = append(result, TimeseriesPoint{
			TimeSec:      eb.sec,
			AvgLatencyMs: avgMs,
			Total:        ec.Total,
			Success:      ec.Success,
		})
	}
	return result
}

// SnapshotEdgeTimeseriesForProtocols는 src→dst 엣지의 protocol-filtered 시계열을 반환한다.
// TCP-only처럼 semantic protocol이 없는 필터는 빈 결과를 반환한다.
func (a *Aggregator) SnapshotEdgeTimeseriesForProtocols(src, dst string, windowSec int, protocols map[string]struct{}) []TimeseriesPoint {
	if len(protocols) == 0 {
		return []TimeseriesPoint{}
	}
	if windowSec < 1 {
		windowSec = 1
	}
	if windowSec > maxWindowSec {
		windowSec = maxWindowSec
	}
	cutoff := time.Now().Unix() - int64(windowSec)
	ek := EdgeKey{Src: src, Dst: dst}

	a.mu.Lock()
	defer a.mu.Unlock()

	result := make([]TimeseriesPoint, 0)
	for _, eb := range a.edgeBuckets {
		if eb.sec <= cutoff {
			continue
		}
		ec, ok := eb.edges[ek]
		if !ok {
			continue
		}
		var counts EdgeProtocolCounts
		for protocol := range protocols {
			pc := ec.ProtocolStats[protocol]
			counts.Total += pc.Total
			counts.Success += pc.Success
			counts.Error += pc.Error
			counts.LatencySum += pc.LatencySum
			counts.LatencyCount += pc.LatencyCount
		}
		if counts.Total == 0 {
			continue
		}
		avgMs := 0.0
		if counts.LatencyCount > 0 {
			avgMs = float64(counts.LatencySum) / float64(counts.LatencyCount) / 1e6
		}
		result = append(result, TimeseriesPoint{
			TimeSec:      eb.sec,
			AvgLatencyMs: avgMs,
			Total:        counts.Total,
			Success:      counts.Success,
		})
	}
	return result
}

// SnapshotEdges는 windowSec 범위의 workload 간 엣지 집계 결과를 반환한다.
// 반환 map의 키는 EdgeKey{Src, Dst}, 값은 누적 EdgeCounts다.
func (a *Aggregator) SnapshotEdges(windowSec int) map[EdgeKey]EdgeCounts {
	if windowSec < 1 {
		windowSec = 1
	}
	if windowSec > maxWindowSec {
		windowSec = maxWindowSec
	}
	cutoff := time.Now().Unix() - int64(windowSec)

	a.mu.Lock()
	defer a.mu.Unlock()

	merged := make(map[EdgeKey]EdgeCounts)
	for _, eb := range a.edgeBuckets {
		if eb.sec <= cutoff {
			continue
		}
		for ek, ec := range eb.edges {
			m := merged[ek]
			if m.SrcType == "" {
				m.SrcType = ec.SrcType
			}
			if m.DstType == "" {
				m.DstType = ec.DstType
			}
			m.Total += ec.Total
			m.ObservedCount += ec.ObservedCount
			m.LastSeen = max(m.LastSeen, ec.LastSeen)
			var observationTruncated bool
			m.ObservationKeys, observationTruncated = mergeObservationKeys(m.ObservationKeys, ec.ObservationKeys)
			m.ObservationsTruncated = m.ObservationsTruncated || ec.ObservationsTruncated || observationTruncated
			m.Success += ec.Success
			m.Error += ec.Error
			m.LatencySum += ec.LatencySum
			m.LatencyCount += ec.LatencyCount
			m.HTTPCount += ec.HTTPCount
			m.GRPCCount += ec.GRPCCount
			m.ProtocolCounts = mergeProtocolCounts(m.ProtocolCounts, ec.ProtocolCounts)
			m.ProtocolStats = mergeProtocolStats(m.ProtocolStats, ec.ProtocolStats)
			var mergeTruncated bool
			m.MethodKeys, mergeTruncated = mergeEdgeMethodKeys(m.MethodKeys, ec.MethodKeys)
			m.MethodKeysTruncated = m.MethodKeysTruncated || ec.MethodKeysTruncated || mergeTruncated
			merged[ek] = m
		}
	}
	return merged
}
