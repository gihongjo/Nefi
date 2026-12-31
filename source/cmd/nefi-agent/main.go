//go:build linux

// main.go — nefi-agent 진입점
//
// 역할:
//
//	에이전트의 시작부터 종료까지 전체 생명주기를 관리하고,
//	BPF로부터 올라오는 이벤트를 읽어 nefi-server로 전송한다.
//
// 흐름:
//  1. Loader 초기화 — nefi_trace.c (syscall tracepoint)
//  2. SSLLoader + ProcScanner — ssl_trace.c (TLS uprobe)
//  3. GRPCLoader + GRPCScanner — grpc_trace.c (Go gRPC uprobe)
//     → 세 BPF 프로그램이 하나의 ring buffer 공유
//  4. 이벤트 루프
//     - ProtoHTTP  : HTTP/1.x 트래픽
//     - ProtoHTTP2 : HTTP/2(gRPC) 소켓 프레임 — remote IP 확보 후 stream 캐시 업데이트
//     - ProtoTLS   : TLS uprobe 평문
//     - ProtoGRPCHeader(14): Go gRPC uprobe 디코딩 헤더 — stream 캐시에서 remote IP 조회
//  5. 종료 — SIGINT/SIGTERM → loader.Close()
package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/ringbuf"

	nefiv1 "github.com/gihongjo/nefi/gen/go/nefi/v1"
	agentebpf "github.com/gihongjo/nefi/internal/agent/ebpf"
	agentgrpc "github.com/gihongjo/nefi/internal/agent/grpc"
	agentk8s "github.com/gihongjo/nefi/internal/agent/k8s"
	agentmetrics "github.com/gihongjo/nefi/internal/agent/metrics"
	agentpolicy "github.com/gihongjo/nefi/internal/agent/policy"
	"github.com/gihongjo/nefi/internal/model"
	"github.com/gihongjo/nefi/internal/semantic/http2parse"
	"github.com/gihongjo/nefi/internal/semantic/mysqlparse"
)

// grpcStreamKey는 (pid, stream_id) 쌍으로 HTTP/2 스트림을 식별한다.
// ProtoHTTP2 소켓 이벤트 → remote IP를 저장하고,
// ProtoGRPCHeader uprobe 이벤트에서 조회해 remote 정보를 채운다.
type grpcStreamKey struct {
	PID      uint32
	StreamID uint32
}

type grpcRemoteKey struct {
	remoteIP   uint32
	remoteAddr string
	remoteNs   string
	remotePod  string
	remoteKind string
}

type grpcStreamVal struct {
	remoteIP   uint32
	remoteAddr string
	remoteNs   string
	remotePod  string
	remoteKind string
	expiresAt  time.Time
}

const (
	connDirUnknown       = 0
	connDirLocalToRemote = 1
	connDirRemoteToLocal = 2
	ephemeralPortStart   = 32768
	grpcRemoteCacheTTL   = 30 * time.Second
	telemetryInterval    = 10 * time.Second
)

const (
	defaultAllowedPIDRefreshInterval = 10 * time.Second
	defaultGRPCUprobeScanInterval    = 5 * time.Second
	defaultConnScanInterval          = 30 * time.Second
	defaultSenderQueueSize           = 512
	defaultGoMemoryLimitPercent      = 70
	unsafeLogPayloadEnv              = "NEFI_UNSAFE_ALLOW_LOG_PAYLOAD"
	containerMemoryLimitEnv          = "NEFI_CONTAINER_MEMORY_LIMIT_BYTES"
)

var (
	grpcStreamMu       sync.Mutex
	grpcStreamCache    = make(map[grpcStreamKey]grpcStreamVal)
	grpcPIDRemoteCache = make(map[uint32]map[grpcRemoteKey]grpcStreamVal)
)

type agentConfig struct {
	serverAddr                   string
	traceScope                   string
	traceNamespaces              []string
	excludeNamespaces            []string
	denyProcesses                []string
	grpcUprobeTargets            []string
	tlsUprobeTargets             []string
	enableGRPCUprobe             bool
	enableSQLSemantic            bool
	enableKafkaSemantic          bool
	enableAMQPSemantic           bool
	enableNATSSemantic           bool
	enableMongoSemantic          bool
	enableCassandraSemantic      bool
	enableOpenSSLUprobe          bool
	dangerouslyEnableGoTLSUprobe bool
	enableSocketSeed             bool
	logEvents                    bool
	logPayload                   bool
	httpBody                     bool
	trackTCP                     bool
	trackTCPRingMiB              int
	httpBodyRingMiB              int
	allowedPIDRefreshInterval    time.Duration
	grpcUprobeScanInterval       time.Duration
	connScanInterval             time.Duration
	senderQueueSize              int
	goMemoryLimitPercent         int
	allowUnresolvedProcesses     bool
}

func parseConfig() agentConfig {
	var cfg agentConfig
	var traceNamespaces string
	var excludeNamespaces string
	var denyProcesses string
	var grpcUprobeTargets string
	var tlsUprobeTargets string

	flag.StringVar(&cfg.serverAddr, "server-addr", "", "nefi collector gRPC address (e.g. nefi-collector:9090); empty = stdout only")
	flag.StringVar(&cfg.traceScope, "trace-scope", agentpolicy.TraceScopeAllAppNamespaces, "trace scope: all-app-namespaces or namespaces")
	flag.StringVar(&traceNamespaces, "trace-namespaces", "", "comma-separated namespaces to trace when --trace-scope=namespaces")
	flag.StringVar(&excludeNamespaces, "exclude-namespaces", strings.Join(agentpolicy.DefaultExcludeNamespaces(), ","), "comma-separated namespaces excluded from tracing")
	flag.StringVar(&denyProcesses, "deny-processes", strings.Join(agentpolicy.DefaultDenyProcesses(), ","), "comma-separated process name/path patterns excluded from tracing")
	flag.BoolVar(&cfg.enableGRPCUprobe, "enable-grpc-uprobe", false, "enable Go gRPC semantic uprobes for opt-in application workloads")
	flag.StringVar(&grpcUprobeTargets, "grpc-uprobe-targets", "", "comma-separated namespace/workload targets for Go gRPC semantic uprobes; metadata opt-in key nefi.io/grpc-uprobe=true is also supported")
	flag.StringVar(&tlsUprobeTargets, "tls-uprobe-targets", "", "comma-separated namespace/workload targets for TLS uprobes; metadata opt-in key nefi.io/tls-uprobe=true is also supported")
	flag.BoolVar(&cfg.enableSQLSemantic, "enable-sql-semantic", false, "enable PostgreSQL/MySQL semantic parsing for allowed application workloads")
	flag.BoolVar(&cfg.enableKafkaSemantic, "enable-kafka-semantic", false, "enable Kafka semantic parsing for allowed application workloads")
	flag.BoolVar(&cfg.enableAMQPSemantic, "enable-amqp-semantic", false, "enable AMQP semantic parsing for allowed application workloads")
	flag.BoolVar(&cfg.enableNATSSemantic, "enable-nats-semantic", false, "enable NATS semantic parsing for allowed application workloads")
	flag.BoolVar(&cfg.enableMongoSemantic, "enable-mongo-semantic", false, "enable MongoDB semantic parsing for allowed application workloads")
	flag.BoolVar(&cfg.enableCassandraSemantic, "enable-cassandra-semantic", false, "enable Cassandra CQL semantic parsing for allowed application workloads")
	flag.BoolVar(&cfg.enableOpenSSLUprobe, "enable-openssl-uprobe", false, "enable OpenSSL uprobes for allowed application workloads")
	flag.BoolVar(&cfg.dangerouslyEnableGoTLSUprobe, "dangerously-enable-gotls-uprobe", false, "enable experimental Go crypto/tls uprobes with --track-tcp")
	flag.BoolVar(&cfg.enableSocketSeed, "enable-socket-seed", false, "seed existing sockets for allowed application workloads")
	flag.BoolVar(&cfg.logEvents, "log-events", false, "print captured event summaries to agent stdout")
	flag.BoolVar(&cfg.logPayload, "log-payload", false, "print captured payload to agent stdout; requires NEFI_UNSAFE_ALLOW_LOG_PAYLOAD=1")
	flag.BoolVar(&cfg.httpBody, "http-body", false, "capture large HTTP/1 continuations in a separate local ring (no export)")
	flag.BoolVar(&cfg.trackTCP, "track-tcp", false, "track supported streams by TCP position or bound OpenSSL plaintext call order")
	flag.IntVar(&cfg.trackTCPRingMiB, "track-tcp-ring-mib", 4, "main capture ring in MiB (4 or 8; 8 requires --track-tcp)")
	flag.IntVar(&cfg.httpBodyRingMiB, "http-body-ring-mib", 8, "optional HTTP body ring size in MiB (1, 2, 4, 8, 16, 32)")
	flag.DurationVar(&cfg.allowedPIDRefreshInterval, "allowed-pid-refresh-interval", defaultAllowedPIDRefreshInterval, "interval for reconciling the BPF allowed PID/cgroup allowlist")
	flag.DurationVar(&cfg.grpcUprobeScanInterval, "grpc-uprobe-scan-interval", defaultGRPCUprobeScanInterval, "interval for scanning opt-in processes for Go gRPC uprobes")
	flag.DurationVar(&cfg.connScanInterval, "conn-scan-interval", defaultConnScanInterval, "interval for scanning established TCP connections and sending topology hints")
	flag.IntVar(&cfg.senderQueueSize, "sender-queue-size", defaultSenderQueueSize, "gRPC channel capacity; overflow holds up to 4 MiB of serialized metadata before dropping new messages")
	flag.IntVar(&cfg.goMemoryLimitPercent, "go-memory-limit-percent", defaultGoMemoryLimitPercent, "Go runtime soft memory limit as a percentage of NEFI_CONTAINER_MEMORY_LIMIT_BYTES; 0 disables")
	flag.BoolVar(&cfg.allowUnresolvedProcesses, "allow-unresolved-processes", false, "allow tracing processes that cannot be resolved to a Kubernetes pod")
	flag.Parse()

	cfg.traceNamespaces = splitCSV(traceNamespaces)
	cfg.excludeNamespaces = splitCSV(excludeNamespaces)
	cfg.denyProcesses = splitCSV(denyProcesses)
	cfg.grpcUprobeTargets = splitCSV(grpcUprobeTargets)
	cfg.tlsUprobeTargets = splitCSV(tlsUprobeTargets)
	if err := validateAgentConfig(cfg); err != nil {
		log.Fatalf("Invalid configuration: %v", err)
	}
	return cfg
}

func validateAgentConfig(cfg agentConfig) error {
	if cfg.allowedPIDRefreshInterval <= 0 {
		return fmt.Errorf("--allowed-pid-refresh-interval must be > 0")
	}
	if cfg.grpcUprobeScanInterval <= 0 {
		return fmt.Errorf("--grpc-uprobe-scan-interval must be > 0")
	}
	if cfg.connScanInterval <= 0 {
		return fmt.Errorf("--conn-scan-interval must be > 0")
	}
	if cfg.senderQueueSize <= 0 {
		return fmt.Errorf("--sender-queue-size must be > 0")
	}
	if cfg.goMemoryLimitPercent < 0 || cfg.goMemoryLimitPercent > 90 {
		return fmt.Errorf("--go-memory-limit-percent must be between 0 and 90")
	}
	if cfg.logPayload && !unsafeBoolEnv(unsafeLogPayloadEnv) {
		return fmt.Errorf("--log-payload requires %s=1", unsafeLogPayloadEnv)
	}
	if cfg.httpBody && cfg.httpBodyRingMiB == 0 {
		return fmt.Errorf("--http-body-ring-mib must be positive")
	}
	if cfg.trackTCPRingMiB == 0 {
		return fmt.Errorf("--track-tcp-ring-mib must be 4 or 8")
	}
	return cfg.captureOptions().Validate()
}

func (cfg agentConfig) captureOptions() agentebpf.CaptureOptions {
	opts := agentebpf.CaptureOptions{ForceInline: cfg.logPayload, TrackTCP: cfg.trackTCP, TrackTCPRingMiB: cfg.trackTCPRingMiB}
	if cfg.httpBody {
		opts.BodyRingMiB = cfg.httpBodyRingMiB
	}
	return opts
}

func unsafeBoolEnv(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "true", "yes", "y", "on":
		return true
	default:
		return false
	}
}

func traceProtocolAllowed(protocol model.Protocol, cfg agentConfig) bool {
	switch protocol {
	case model.ProtoTLS:
		return cfg.enableOpenSSLUprobe || cfg.dangerouslyEnableGoTLSUprobe && cfg.trackTCP
	case model.ProtoGRPCHeader:
		return cfg.enableGRPCUprobe
	}
	return model.ProtocolAllowed(protocol, enabledProtocolGroups(cfg))
}

func enabledMainBPFProtocols(cfg agentConfig) []model.Protocol {
	return model.MainTracepointProtocols(enabledProtocolGroups(cfg))
}

func enabledProtocolGroups(cfg agentConfig) map[model.ProtocolEnableGroup]bool {
	return map[model.ProtocolEnableGroup]bool{
		model.ProtocolEnableGroupSQL:       cfg.enableSQLSemantic,
		model.ProtocolEnableGroupKafka:     cfg.enableKafkaSemantic,
		model.ProtocolEnableGroupAMQP:      cfg.enableAMQPSemantic,
		model.ProtocolEnableGroupNATS:      cfg.enableNATSSemantic,
		model.ProtocolEnableGroupMongo:     cfg.enableMongoSemantic,
		model.ProtocolEnableGroupCassandra: cfg.enableCassandraSemantic,
	}
}

func protocolNames(protocols []model.Protocol) string {
	names := make([]string, 0, len(protocols))
	for _, protocol := range protocols {
		names = append(names, protocol.String())
	}
	return strings.Join(names, ",")
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func setGRPCStream(pid, streamID uint32, remoteIP uint32, remoteAddr, remoteNs, remotePod, remoteKind string) {
	if streamID == 0 {
		return
	}
	remoteAddr = model.CanonicalRemoteAddress(remoteAddr, remoteIP)
	grpcStreamMu.Lock()
	grpcStreamCache[grpcStreamKey{pid, streamID}] = grpcStreamVal{
		remoteIP:   remoteIP,
		remoteAddr: remoteAddr,
		remoteNs:   remoteNs,
		remotePod:  remotePod,
		remoteKind: remoteKind,
		expiresAt:  time.Now().Add(grpcRemoteCacheTTL),
	}
	grpcStreamMu.Unlock()
}

func getGRPCStream(pid, streamID uint32) (remoteIP uint32, remoteAddr, remoteNs, remotePod, remoteKind string, ok bool) {
	grpcStreamMu.Lock()
	v, exists := grpcStreamCache[grpcStreamKey{pid, streamID}]
	grpcStreamMu.Unlock()
	if !exists {
		return 0, "", "", "", "", false
	}
	return v.remoteIP, v.remoteAddr, v.remoteNs, v.remotePod, v.remoteKind, true
}

func setGRPCPIDRemote(pid uint32, remoteIP uint32, remoteAddr, remoteNs, remotePod, remoteKind string) {
	remoteAddr = model.CanonicalRemoteAddress(remoteAddr, remoteIP)
	if pid == 0 || (remoteAddr == "" && remoteNs == "" && remotePod == "") {
		return
	}
	key := grpcRemoteKey{remoteIP: remoteIP, remoteAddr: remoteAddr, remoteNs: remoteNs, remotePod: remotePod, remoteKind: remoteKind}
	grpcStreamMu.Lock()
	peers := grpcPIDRemoteCache[pid]
	if peers == nil {
		peers = make(map[grpcRemoteKey]grpcStreamVal)
		grpcPIDRemoteCache[pid] = peers
	}
	peers[key] = grpcStreamVal{
		remoteIP:   remoteIP,
		remoteAddr: remoteAddr,
		remoteNs:   remoteNs,
		remotePod:  remotePod,
		remoteKind: remoteKind,
		expiresAt:  time.Now().Add(grpcRemoteCacheTTL),
	}
	grpcStreamMu.Unlock()
}

func getGRPCPIDRemote(pid uint32) (remoteIP uint32, remoteAddr, remoteNs, remotePod, remoteKind string, ok bool) {
	now := time.Now()
	grpcStreamMu.Lock()
	defer grpcStreamMu.Unlock()

	peers := grpcPIDRemoteCache[pid]
	if len(peers) == 0 {
		return 0, "", "", "", "", false
	}

	var selected grpcStreamVal
	active := 0
	for key, val := range peers {
		if now.After(val.expiresAt) {
			delete(peers, key)
			continue
		}
		selected = val
		active++
	}
	if len(peers) == 0 {
		delete(grpcPIDRemoteCache, pid)
	}
	if active != 1 {
		return 0, "", "", "", "", false
	}
	return selected.remoteIP, selected.remoteAddr, selected.remoteNs, selected.remotePod, selected.remoteKind, true
}

func pruneGRPCCaches(now time.Time) {
	grpcStreamMu.Lock()
	defer grpcStreamMu.Unlock()

	for k, v := range grpcStreamCache {
		if now.After(v.expiresAt) {
			delete(grpcStreamCache, k)
		}
	}
	for pid, peers := range grpcPIDRemoteCache {
		for key, val := range peers {
			if now.After(val.expiresAt) {
				delete(peers, key)
			}
		}
		if len(peers) == 0 {
			delete(grpcPIDRemoteCache, pid)
		}
	}
}

func main() {
	cfg := parseConfig()
	configureCaptureProcs(cfg.httpBody)
	goMemoryLimit, err := configureGoMemoryLimit(os.Getenv(containerMemoryLimitEnv), cfg.goMemoryLimitPercent)
	if err != nil {
		log.Fatalf("Invalid Go memory limit configuration: %v", err)
	}
	go runRuntimeMemoryLog(goMemoryLimit, runtimeMemoryLogInterval)
	metrics := &agentmetrics.Counters{}

	fmt.Println("============================================================")
	fmt.Println("  Nefi Agent — eBPF Socket Data Capture (libbpf/CO-RE)")
	fmt.Println("============================================================")

	targetPolicy := agentpolicy.New(agentpolicy.Config{
		TraceScope:               cfg.traceScope,
		TraceNamespaces:          cfg.traceNamespaces,
		ExcludeNamespaces:        cfg.excludeNamespaces,
		DenyProcesses:            cfg.denyProcesses,
		AllowUnresolvedProcesses: cfg.allowUnresolvedProcesses,
	})
	grpcUprobeTargets, err := newWorkloadTargetSet(cfg.grpcUprobeTargets)
	if err != nil {
		log.Fatalf("Invalid --grpc-uprobe-targets: %v", err)
	}
	tlsUprobeTargets, err := newWorkloadTargetSet(cfg.tlsUprobeTargets)
	if err != nil {
		log.Fatalf("Invalid --tls-uprobe-targets: %v", err)
	}

	// K8s pod resolver must be ready before any tracing target is selected.
	resolver, err := agentk8s.NewResolver()
	if err != nil {
		log.Fatalf("K8s resolver required for safe tracing: %v", err)
	}
	fmt.Println("[+] K8s pod resolver active")

	pidFilter := newPIDFilter(resolver, targetPolicy)

	// Establish the stream while loading BPF, before the first burst of data.
	var sender *agentgrpc.Sender
	if cfg.serverAddr != "" {
		sender = agentgrpc.New(cfg.serverAddr, os.Getenv("NODE_NAME"), agentgrpc.Options{
			Metrics:   metrics,
			QueueSize: cfg.senderQueueSize,
		})
		defer sender.Close()
		fmt.Printf("[+] gRPC sender active → %s\n", cfg.serverAddr)
	}

	loader, err := agentebpf.NewWithCapture(cfg.captureOptions())
	if err != nil {
		log.Fatalf("Failed to start BPF: %v", err)
	}
	defer loader.Close()

	if err := loader.ReplaceEnabledProtocols(enabledMainBPFProtocols(cfg)); err != nil {
		log.Fatalf("Failed to configure BPF protocol filter: %v", err)
	}

	fmt.Println("[+] BPF loaded and tracepoints attached!")
	fmt.Printf("[+] BPF protocol filter: %s\n", protocolNames(enabledMainBPFProtocols(cfg)))
	selfPID := uint32(os.Getpid())
	fmt.Printf("[*] PID=%d\n", selfPID)

	// Drain before enabling targets: socket seeding and optional loaders can
	// take longer than it takes the kernel to fill the shared ring.
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		readEvents(cfg, loader, sender, resolver, targetPolicy, metrics)
	}()

	mainTargets := targetBinding{name: "BPF", pids: loader, cgroups: loader, filter: pidFilter}
	mainTargets.initialize(selfPID)
	// Start refreshing immediately, even if seeding or uprobe setup is slow.
	addTargets := make(chan targetBinding, 2)
	go runAllowedTargetRefresh(mainTargets, addTargets, selfPID, cfg.allowedPIDRefreshInterval)

	if cfg.enableSocketSeed {
		n := loader.SeedExistingSockets(pidFilter)
		fmt.Printf("[+] Seeded %d existing socket FDs into BPF map\n", n)
	} else {
		fmt.Println("[+] Existing socket seed disabled")
	}

	unavailable := loader.UnavailableGroups()
	if traceProtocolAllowed(model.ProtoTLS, cfg) {
		tlsPIDFilter := newTLSUprobePIDFilter(resolver, targetPolicy, tlsUprobeTargets)
		sslLoader, err := agentebpf.NewSSLLoader(loader.EventsMap(), loader.EventStatsMap(), loader.ConnInfoMap())
		if err != nil {
			unavailable = append(unavailable, "tls-uprobe")
			log.Printf("[WARN] SSL/TLS tracing disabled: %v", err)
		} else {
			defer sslLoader.Close()
			tlsTargets := targetBinding{name: "TLS", pids: sslLoader, cgroups: sslLoader, filter: tlsPIDFilter}
			tlsTargets.initialize(selfPID)
			addTargets <- tlsTargets
			scanner := agentebpf.NewProcScanner(
				sslLoader,
				5*time.Second,
				tlsPIDFilter,
				cfg.enableOpenSSLUprobe,
				cfg.dangerouslyEnableGoTLSUprobe && cfg.trackTCP,
			)
			scanner.Start()
			defer scanner.Stop()
			fmt.Printf("[+] SSL/TLS uprobe scanner active for opt-in key %s=true|enabled", tlsUprobeOptInKey)
			if !tlsUprobeTargets.empty() {
				fmt.Printf(" and targets: %s", tlsUprobeTargets.String())
			}
			fmt.Println()
		}
	} else {
		fmt.Println("[+] SSL/TLS uprobes disabled")
	}

	var grpcLoader *agentebpf.GRPCLoader
	if cfg.enableGRPCUprobe {
		grpcPIDFilter := newGRPCUprobePIDFilter(resolver, targetPolicy, grpcUprobeTargets)
		grpcLoader, err = agentebpf.NewGRPCLoader(loader.EventsMap(), loader.EventStatsMap(), nil)
		if err != nil {
			unavailable = append(unavailable, "grpc-uprobe")
			log.Printf("[WARN] Go gRPC header tracing disabled: %v", err)
		} else {
			defer grpcLoader.Close()
			grpcTargets := targetBinding{name: "gRPC", pids: grpcLoader, filter: grpcPIDFilter}
			grpcTargets.initialize(selfPID)
			addTargets <- grpcTargets
			grpcScanner := agentebpf.NewGRPCScannerWithTargetResolver(
				grpcLoader,
				cfg.grpcUprobeScanInterval,
				grpcPIDFilter,
				grpcUprobeTargetResolver(resolver),
			)
			grpcScanner.Start()
			defer grpcScanner.Stop()
			fmt.Printf("[+] Go gRPC uprobe scanner active for opt-in key %s=true|enabled", grpcUprobeOptInKey)
			if !grpcUprobeTargets.empty() {
				fmt.Printf(" and targets: %s", grpcUprobeTargets.String())
			}
			fmt.Println()
		}
	} else {
		fmt.Println("[+] Go gRPC uprobes disabled")
	}

	// All CO-RE relocations are complete. Do not retain vmlinux for the
	// lifetime of the agent. A later load can repopulate the cache.
	btf.FlushKernelSpec()
	if sender != nil {
		go runTelemetry(sender, metrics, resolver, loader, grpcLoader, unavailable, telemetryInterval)
		go runConnScanner(sender, resolver, pidFilter, selfPID, cfg.connScanInterval)
		fmt.Printf("[+] TCP connection hints active (%s scan interval)\n", cfg.connScanInterval)
		fmt.Printf("[+] Agent telemetry active (%s interval)\n", telemetryInterval)
	}

	fmt.Println("[*] Tracing socket I/O... Press Ctrl+C to stop.")
	fmt.Println()

	// grpcStreamCache 만료 항목 정리 — 30초마다
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			pruneGRPCCaches(time.Now())
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	fmt.Println("\n[*] Shutting down...")
	loader.StopReading()
	<-readerDone
	fmt.Println("[*] Done.")
}

func readEvents(cfg agentConfig, loader *agentebpf.Loader, sender *agentgrpc.Sender,
	resolver *agentk8s.Resolver, targetPolicy *agentpolicy.Policy, metrics *agentmetrics.Counters) {
	selfPID := uint32(os.Getpid())
	var semanticParser *semanticEnricher
	filteredSemanticCandidates := make(map[model.Protocol]uint64)
	if sender != nil {
		semanticParser = newSemanticEnricher()
	}
	var record agentebpf.EventRecord
	event := &record.Event
	for {
		if err := loader.ReadInto(&record); err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				break
			}
			log.Printf("Error reading event: %v", err)
			continue
		}
		metrics.IncEventsRead()

		if event.PID == selfPID {
			metrics.IncEventsFiltered()
			continue
		}

		if !traceProtocolAllowed(event.Protocol, cfg) {
			metrics.IncEventsFiltered()
			continue
		}

		// local pod 해석 및 target policy 적용
		pod := resolver.Resolve(event.PID)
		if pod == nil {
			metrics.IncEventsFiltered()
			continue
		}
		comm := event.CommString()
		decision := targetPolicy.Evaluate(
			&agentpolicy.PodInfo{Namespace: pod.Namespace, PodName: pod.PodName},
			agentpolicy.ProcessInfo{Comm: comm},
		)
		if !decision.Allowed {
			metrics.IncEventsFiltered()
			continue
		}
		namespace, podName := pod.Namespace, pod.PodName

		// Only consult /proc for allowed events missing a socket endpoint.
		// gRPC header FDs are stream IDs.
		remoteAddr := event.RemoteAddressString()
		if event.Protocol != model.ProtoGRPCHeader && record.UDPCookie == 0 && remoteAddr == "" && event.FD != 0 {
			if endpoint, ok := agentebpf.FDRemoteEndpoint(event.PID, event.FD); ok {
				event.RemoteIP = endpoint.RemoteIP
				event.RemoteFamily = endpoint.RemoteFamily
				event.RemoteAddr = endpoint.RemoteAddr
				if event.RemotePort == 0 {
					event.RemotePort = endpoint.RemotePort
				}
				remoteAddr = event.RemoteAddressString()
			}
		}
		remoteNs, remotePodName, remoteKind := resolver.ResolvePeer(remoteAddr)

		// ProtoHTTP2: stream_id 목록을 추출해 (pid, stream_id) → remote 캐시 저장.
		// 이후 ProtoGRPCHeader 이벤트에서 remote IP를 조회하는 데 사용한다.
		if event.Protocol == model.ProtoHTTP2 && (remoteNs != "" || remoteAddr != "") {
			setGRPCPIDRemote(event.PID, event.RemoteIP, remoteAddr, remoteNs, remotePodName, remoteKind)
			for _, sid := range http2parse.ExtractStreamIDs(event.Payload()) {
				setGRPCStream(event.PID, sid, event.RemoteIP, remoteAddr, remoteNs, remotePodName, remoteKind)
			}
		}

		// ProtoGRPCHeader(14): fd 필드 = stream_id. 캐시에서 remote 정보 보완.
		if event.Protocol == model.ProtoGRPCHeader {
			applyGRPCRemote := func(rIP uint32, rAddr, rNs, rPod, rKind string) {
				event.RemoteIP = rIP
				event.SetRemoteAddress(rAddr)
				remoteNs = rNs
				remotePodName = rPod
				remoteKind = rKind
			}
			if rIP, rAddr, rNs, rPod, rKind, ok := getGRPCStream(event.PID, event.FD); ok {
				applyGRPCRemote(rIP, rAddr, rNs, rPod, rKind)
			} else if rIP, rAddr, rNs, rPod, rKind, ok := getGRPCPIDRemote(event.PID); ok {
				applyGRPCRemote(rIP, rAddr, rNs, rPod, rKind)
			}
		}

		// nefi-server로 전송
		if sender != nil {
			var semanticMetadata agentgrpc.EventMetadata
			if cfg.trackTCP && event.Protocol == model.ProtoTLS {
				semanticMetadata = streamMetadata(semanticParser.streams.FeedTLS(event, record.TLS))
			} else {
				semanticMetadata = semanticParser.enrichRecord(&record, podName)
			}
			if !shouldSendTraceEvent(event.Protocol, semanticMetadata) {
				recordFilteredSemanticCandidate(filteredSemanticCandidates, event)
				metrics.IncEventsFiltered()
				continue
			}
			sender.SendWithMetadata(event, namespace, podName, remoteNs, remotePodName, remoteKind, semanticMetadata)
		}

		// ProtoGRPCHeader는 stdout 출력 생략 (헤더 메타 이벤트)
		if event.Protocol == model.ProtoGRPCHeader || (!cfg.logEvents && !cfg.logPayload) {
			continue
		}

		podLabel := namespace + "/" + podName + " | " + comm
		remoteLabel := remoteAddr
		if remoteKind != "" {
			remoteLabel = remoteNs + "/" + remotePodName
		}
		if event.RemotePort != 0 && remoteLabel != "" {
			remoteLabel = fmt.Sprintf("%s:%d", remoteLabel, event.RemotePort)
		}
		dir := event.DirectionString()
		proto := event.Protocol.String()
		msgType := event.MsgType.String()

		if remoteLabel != "" {
			fmt.Printf("  %s | pid=%-6d fd=%-4d size=%-6d proto=%-7s type=%-3s [%s] ↔ %s\n",
				dir, event.PID, event.FD, event.MsgSize, proto, msgType, podLabel, remoteLabel)
		} else {
			fmt.Printf("  %s | pid=%-6d fd=%-4d size=%-6d proto=%-7s type=%-3s [%s]\n",
				dir, event.PID, event.FD, event.MsgSize, proto, msgType, podLabel)
		}
		payload := event.Payload()
		if cfg.logPayload && len(payload) > 0 {
			line := make([]byte, len(payload))
			for i, b := range payload {
				if b >= 32 && b < 127 {
					line[i] = b
				} else {
					line[i] = '.'
				}
			}
			fmt.Printf("           | %s\n", string(line))
		}
	}

}

func recordFilteredSemanticCandidate(counts map[model.Protocol]uint64, event *model.DataEvent) {
	if !requiresSemanticTraceMetadata(event.Protocol) {
		return
	}
	counts[event.Protocol]++
	count := counts[event.Protocol]
	if count > 5 && count%100 != 0 {
		return
	}
	if event.Protocol == model.ProtoMySQL || event.Protocol == model.ProtoTLS {
		payload := event.Payload()
		kind, command := "none", "none"
		if parsed := mysqlparse.Parse(payload); parsed != nil {
			if parsed.Request != nil {
				kind, command = "request", parsed.Request.Command
			} else if parsed.Response != nil {
				kind = "response"
			}
		}
		// Report framing and parser decisions, never bytes from the plaintext.
		headerOnly := len(payload) == 4 && (payload[0] != 0 || payload[1] != 0 || payload[2] != 0)
		log.Printf("[DEBUG] filtered semantic candidate: protocol=%s count=%d pid=%d fd=%d size=%d captured=%d direction=%d remote_port=%d mysql_header_only=%t mysql_kind=%s mysql_command=%s",
			event.Protocol.String(),
			count,
			event.PID,
			event.FD,
			event.MsgSize,
			len(payload),
			event.Direction,
			event.RemotePort,
			headerOnly,
			kind,
			command,
		)
		return
	}
	log.Printf("[DEBUG] filtered semantic candidate: protocol=%s count=%d pid=%d fd=%d size=%d direction=%d remote_port=%d",
		event.Protocol.String(), count, event.PID, event.FD, event.MsgSize, event.Direction, event.RemotePort)
}

type allowedPIDReplacer interface {
	ReplaceAllowedPIDs(pids []uint32) error
}

type allowedCgroupReplacer interface {
	ReplaceAllowedCgroups(cgroups []uint64) error
}

func newPIDFilter(resolver *agentk8s.Resolver, targetPolicy *agentpolicy.Policy) agentebpf.PIDFilter {
	return func(pid uint32, exePath, comm string) bool {
		pod := resolver.Resolve(pid)
		var policyPod *agentpolicy.PodInfo
		if pod != nil {
			policyPod = &agentpolicy.PodInfo{Namespace: pod.Namespace, PodName: pod.PodName}
		}
		return targetPolicy.Allow(policyPod, agentpolicy.ProcessInfo{Comm: comm, ExePath: exePath})
	}
}

func runTelemetry(sender *agentgrpc.Sender, counters *agentmetrics.Counters, resolver *agentk8s.Resolver, loader *agentebpf.Loader, grpcLoader *agentebpf.GRPCLoader, unavailable []string, interval time.Duration) {
	if sender == nil {
		return
	}
	if interval <= 0 {
		interval = telemetryInterval
	}

	var losses lossMonitor
	send := func() {
		status, argsFailures := buildAgentTelemetry(counters, resolver, loader, grpcLoader)
		if status.BpfStatsLastError == "" && loader != nil {
			losses.sampleArgs(argsFailures)
			losses.sample(status, loader.TakeRingPeak())
		}
		status.UnavailableCaptureGroups = unavailable
		sender.SendTelemetry(status)
	}
	send()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		send()
	}
}

func buildAgentTelemetry(counters *agentmetrics.Counters, resolver *agentk8s.Resolver, loader *agentebpf.Loader, grpcLoader *agentebpf.GRPCLoader) (*nefiv1.AgentTelemetry, agentebpf.IOArgsFailures) {
	s := counters.Snapshot()
	var lastSuccess int64
	var lastError string
	if resolver != nil {
		status := resolver.RefreshStatus()
		if !status.LastSuccess.IsZero() {
			lastSuccess = status.LastSuccess.Unix()
		}
		lastError = status.LastError
	}
	var bpfStats agentebpf.BPFStatsSnapshot
	var bpfStatsLastError string
	if loader != nil {
		var err error
		bpfStats, err = loader.BPFStats()
		if err != nil {
			bpfStatsLastError = err.Error()
		}
	}
	grpcAttachStats := grpcLoader.AttachStats()
	return &nefiv1.AgentTelemetry{
		EventsRead:                  s.EventsRead,
		EventsFiltered:              s.EventsFiltered,
		EventsEnqueued:              s.EventsEnqueued,
		EventsDropped:               s.EventsDropped,
		EventsSent:                  s.EventsSent,
		ConnHintsEnqueued:           s.ConnHintsEnqueued,
		ConnHintsDropped:            s.ConnHintsDropped,
		ConnHintsSent:               s.ConnHintsSent,
		TelemetryEnqueued:           s.TelemetryEnqueued,
		TelemetryDropped:            s.TelemetryDropped,
		TelemetrySent:               s.TelemetrySent,
		ResolverLastSuccessUnix:     lastSuccess,
		ResolverLastError:           lastError,
		CreatedAtUnix:               time.Now().Unix(),
		BpfMainEventsSubmitted:      bpfStats.MainEventsSubmitted,
		BpfMainRingbufReserveFailed: bpfStats.MainRingbufReserveFailed,
		SocketIo:                    socketIOTelemetry(&bpfStats),
		SocketSendCalls:             bpfStats.Traffic[0].Calls,
		SocketSendBytes:             bpfStats.Traffic[0].Bytes,
		SocketRecvCalls:             bpfStats.Traffic[1].Calls,
		SocketRecvBytes:             bpfStats.Traffic[1].Bytes,
		HttpBodyRingMib:             bpfStats.BodyRingMiB,
		HttpBodyOmitted:             bpfStats.BodyOmitted,
		HttpBodySubmitted:           bpfStats.BodySubmitted,
		HttpBodyDropped:             bpfStats.BodyDropped,
		HttpBodyRead:                bpfStats.BodyRead,
		BpfGrpcEventsSubmitted:      bpfStats.GRPCEventsSubmitted,
		BpfGrpcRingbufReserveFailed: bpfStats.GRPCRingbufReserveFailed,
		BpfSslEventsSubmitted:       bpfStats.SSLEventsSubmitted,
		BpfSslRingbufReserveFailed:  bpfStats.SSLRingbufReserveFailed,
		BpfStatsLastError:           bpfStatsLastError,
		GrpcUprobeAttached:          grpcAttachStats.Attached,
		GrpcUprobeFailed:            grpcAttachStats.Failed,
		GrpcUprobeRetryPending:      grpcAttachStats.RetryPending,
		GrpcUprobeFailureReasons:    grpcAttachStats.FailureReasons,
		GrpcUprobeTargets:           grpcUprobeTargetTelemetry(grpcAttachStats.Targets),
		GrpcUprobeTargetsTruncated:  grpcAttachStats.TargetsTruncated,
	}, bpfStats.ArgsFailures
}

func socketIOTelemetry(stats *agentebpf.BPFStatsSnapshot) []*nefiv1.SocketIOStats {
	var rows []*nefiv1.SocketIOStats
	for protocol := range stats.IO {
		for dir, v := range stats.IO[protocol] {
			if v.Submitted == 0 && v.Failed == 0 {
				continue
			}
			rows = append(rows, &nefiv1.SocketIOStats{
				Protocol: uint32(protocol), Direction: uint32(dir),
				Submitted: v.Submitted, Failed: v.Failed, Bytes: v.Bytes, FailedBytes: v.FailedBytes,
			})
		}
	}
	return rows
}

func grpcUprobeTargetResolver(resolver podResolver) func(pid uint32) string {
	return func(pid uint32) string {
		if resolver == nil {
			return ""
		}
		pod := resolver.Resolve(pid)
		if pod == nil || pod.Namespace == "" || pod.PodName == "" {
			return ""
		}
		return pod.Namespace + "/" + workloadNameForPod(pod.PodName)
	}
}

func grpcUprobeTargetTelemetry(targets []agentebpf.GRPCAttachTargetStatus) []*nefiv1.GRPCUprobeTargetStatus {
	if len(targets) == 0 {
		return nil
	}
	out := make([]*nefiv1.GRPCUprobeTargetStatus, 0, len(targets))
	for _, target := range targets {
		out = append(out, &nefiv1.GRPCUprobeTargetStatus{
			Target:        target.Target,
			Status:        target.Status,
			Reason:        target.Reason,
			Attempts:      target.Attempts,
			NextRetryUnix: target.NextRetryUnix,
		})
	}
	return out
}

func runConnScanner(sender *agentgrpc.Sender, resolver *agentk8s.Resolver, filter agentebpf.PIDFilter, selfPID uint32, interval time.Duration) {
	if interval <= 0 {
		interval = defaultConnScanInterval
	}
	scan := func() {
		for _, pid := range agentebpf.HostPIDs() {
			if pid == selfPID {
				continue
			}
			exePath, comm, ok := agentebpf.ProcessInfoForPID(pid)
			if !ok {
				continue
			}
			if filter != nil && !filter(pid, exePath, comm) {
				continue
			}

			pod := resolver.Resolve(pid)
			if pod == nil {
				continue
			}

			for _, c := range agentebpf.ScanEstablishedSocketsForPID(pid) {
				remoteAddr := c.RemoteAddressString()
				remoteNs, remotePod, remoteKind := resolver.ResolvePeer(remoteAddr)
				direction := inferConnDirection(c.LocalPort, c.RemotePort, remoteKind == model.EndpointKindService)
				if direction == connDirUnknown {
					continue
				}

				setGRPCPIDRemote(c.PID, c.RemoteIP, remoteAddr, remoteNs, remotePod, remoteKind)
				sender.SendConnHint(
					c.PID,
					c.FD,
					pod.Namespace,
					pod.PodName,
					c.RemoteIP,
					remoteAddr,
					c.RemotePort,
					remoteNs,
					remotePod,
					remoteKind,
					direction,
				)
			}
		}
	}

	scan()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		scan()
	}
}

func inferConnDirection(localPort, remotePort uint16, remoteIsService bool) uint32 {
	if remoteIsService {
		return connDirLocalToRemote
	}
	localEphemeral := localPort >= ephemeralPortStart
	remoteEphemeral := remotePort >= ephemeralPortStart
	switch {
	case localEphemeral && !remoteEphemeral:
		return connDirLocalToRemote
	case remoteEphemeral && !localEphemeral:
		return connDirRemoteToLocal
	default:
		return connDirUnknown
	}
}
