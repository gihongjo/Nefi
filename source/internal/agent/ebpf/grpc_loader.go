//go:build linux

// grpc_loader.go — Go gRPC HTTP/2 헤더 uprobe 관리 (Linux 전용)
//
// 역할:
//   ssl_loader.go와 동일한 패턴으로, Go gRPC 내부 함수에 uprobe를 걸어
//   HPACK 디코딩 없이 이미 디코딩된 HTTP/2 헤더를 캡처한다.
//
//   후킹 대상 (Pixie 방식):
//     - (*loopyWriter).writeHeader      → 헤더 전송 시 (요청/:path, 응답/grpc-status)
//     - (*http2Client).operateHeaders   → 클라이언트 응답 헤더 수신 시
//     - (*http2Server).operateHeaders   → 서버 요청 헤더 수신 시
//
// 아키텍처:
//
//   GRPCLoader
//     - grpc_trace.c BPF 프로그램을 로드하고 공유 ring buffer와 연결한다.
//     - AttachGRPC(path, ...offsets): 3개 uprobe를 Go 바이너리에 부착한다.
//     - Close(): uprobe 링크와 BPF 오브젝트를 해제한다.
//
//   GRPCScanner
//     - 5초마다 /proc 디렉토리를 순회해 Go gRPC 바이너리를 탐지한다.
//     - attach 성공/실패 상태를 분리하고 실패는 backoff 후 재시도한다.
//
//   findGRPCOffsets(path)
//     - Go 바이너리의 ELF 심볼 테이블에서 세 gRPC 함수의 가상 주소를 찾는다.
//     - 가상 주소를 파일 오프셋으로 변환한다.
//     - stripped 바이너리는 에러를 반환하고 attach 상태 로그에 이유가 남는다.

package ebpf

import (
	"debug/buildinfo"
	"debug/elf"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target arm64 -cc clang -cflags "-O2 -g -Wall" grpcTrace ../../../bpf/grpc_trace.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64 -cc clang -cflags "-O2 -g -Wall" grpcTrace ../../../bpf/grpc_trace.c

// gRPC 심볼 이름 (google.golang.org/grpc 패키지)
const (
	symLoopyWriterWriteHeader    = "google.golang.org/grpc/internal/transport.(*loopyWriter).writeHeader"
	symHttp2ClientOperateHeaders = "google.golang.org/grpc/internal/transport.(*http2Client).operateHeaders"
	symHttp2ServerOperateHeaders = "google.golang.org/grpc/internal/transport.(*http2Server).operateHeaders"
	grpcModulePath               = "google.golang.org/grpc"
)

// GRPCLoader는 grpc_trace.c BPF 프로그램을 로드하고 uprobe 링크를 관리한다.
type GRPCLoader struct {
	objs        grpcTraceObjects
	links       []link.Link
	linksByPath map[string][]link.Link
	mu          sync.Mutex
	attachments *attachTracker
}

// NewGRPCLoader는 grpc_trace.c BPF 프로그램을 로드한다.
// sharedEvents는 main tracepoint loader의 ring buffer로 교체한다.
// sharedStats가 nil이 아니면 main tracepoint loader의 event_stats map으로 교체한다.
// allowedPids가 nil이면 gRPC loader 전용 PID allowlist map을 사용한다.
func NewGRPCLoader(sharedEvents, sharedStats, allowedPids *ciliumebpf.Map) (*GRPCLoader, error) {
	replacements := map[string]*ciliumebpf.Map{
		"events": sharedEvents,
	}
	if sharedStats != nil {
		replacements["event_stats"] = sharedStats
	}
	if allowedPids != nil {
		replacements["allowed_pids"] = allowedPids
	}
	opts := &ciliumebpf.CollectionOptions{
		MapReplacements: replacements,
	}

	l := &GRPCLoader{
		linksByPath: make(map[string][]link.Link),
		attachments: newAttachTracker(defaultAttachBaseBackoff, defaultAttachMaxBackoff),
	}

	if err := loadGrpcTraceObjects(&l.objs, opts); err != nil {
		return nil, loadError("grpc", err)
	}

	return l, nil
}

// ReplaceAllowedPIDs atomically reconciles the gRPC uprobe PID allowlist.
func (g *GRPCLoader) ReplaceAllowedPIDs(pids []uint32) error {
	return replaceAllowedPIDs(g.objs.AllowedPids, pids)
}

// AttachGRPC는 세 gRPC 함수에 uprobe를 부착한다.
// 오프셋은 findGRPCOffsets()로 얻은 파일 오프셋이다.
func (g *GRPCLoader) AttachGRPC(exePath string, writeHeaderOff, clientOperateOff, serverOperateOff uint64) error {
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.attachments != nil && g.attachments.isAttached(exePath) {
		return nil
	}

	ex, err := link.OpenExecutable(exePath)
	if err != nil {
		return fmt.Errorf("open %s: %w", exePath, err)
	}

	var newLinks []link.Link
	rollback := func() {
		for _, l := range newLinks {
			l.Close()
		}
	}

	wh, err := ex.Uprobe("", g.objs.ProbeLoopyWriterWriteHeader,
		&link.UprobeOptions{Address: writeHeaderOff})
	if err != nil {
		return fmt.Errorf("uprobe loopyWriter.writeHeader (off=0x%x): %w", writeHeaderOff, err)
	}
	newLinks = append(newLinks, wh)

	co, err := ex.Uprobe("", g.objs.ProbeHttp2ClientOperateHeaders,
		&link.UprobeOptions{Address: clientOperateOff})
	if err != nil {
		rollback()
		return fmt.Errorf("uprobe http2Client.operateHeaders (off=0x%x): %w", clientOperateOff, err)
	}
	newLinks = append(newLinks, co)

	so, err := ex.Uprobe("", g.objs.ProbeHttp2ServerOperateHeaders,
		&link.UprobeOptions{Address: serverOperateOff})
	if err != nil {
		rollback()
		return fmt.Errorf("uprobe http2Server.operateHeaders (off=0x%x): %w", serverOperateOff, err)
	}
	newLinks = append(newLinks, so)

	g.links = append(g.links, newLinks...)
	g.linksByPath[exePath] = append(g.linksByPath[exePath], newLinks...)
	log.Printf("[GRPC] attached gRPC uprobe: %s (writeHeader=0x%x clientOp=0x%x serverOp=0x%x)",
		exePath, writeHeaderOff, clientOperateOff, serverOperateOff)
	return nil
}

func (g *GRPCLoader) shouldAttempt(exePath string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.attachments.shouldAttempt(exePath, now)
}

func (g *GRPCLoader) markAttached(exePath string, now time.Time) attachRecord {
	return g.markAttachedTarget(exePath, "", now)
}

func (g *GRPCLoader) markAttachedTarget(exePath, target string, now time.Time) attachRecord {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.attachments.markAttachedTarget(exePath, target, now)
}

func (g *GRPCLoader) markFailed(exePath string, reason attachReason, err error, now time.Time) attachRecord {
	return g.markFailedTarget(exePath, "", reason, err, now)
}

func (g *GRPCLoader) markFailedTarget(exePath, target string, reason attachReason, err error, now time.Time) attachRecord {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.attachments.markFailedTarget(exePath, target, reason, err, now)
}

func (g *GRPCLoader) attachSummary(now time.Time) attachSummary {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.attachments.summary(now)
}

// AttachStats returns a point-in-time gRPC uprobe attachment summary.
func (g *GRPCLoader) AttachStats() GRPCAttachStats {
	if g == nil {
		return GRPCAttachStats{}
	}
	summary := g.attachSummaryWithTargetLimit(time.Now(), grpcAttachTargetStatusLimit)
	return GRPCAttachStats{
		Attached:         uint64(summary.Attached),
		Failed:           uint64(summary.Failed),
		RetryPending:     uint64(summary.RetryPending),
		FailureReasons:   attachFailureReasons(summary.FailureReasons),
		Targets:          grpcAttachTargets(summary.Targets),
		TargetsTruncated: summary.TargetsTruncated,
	}
}

func (g *GRPCLoader) attachSummaryWithTargetLimit(now time.Time, targetLimit int) attachSummary {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.attachments.summaryWithTargetLimit(now, targetLimit)
}

func attachFailureReasons(in map[attachReason]int) map[string]uint64 {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]uint64, len(in))
	for reason, count := range in {
		if count > 0 {
			out[string(reason)] = uint64(count)
		}
	}
	return out
}

func grpcAttachTargets(in []attachTargetStatus) []GRPCAttachTargetStatus {
	if len(in) == 0 {
		return nil
	}
	out := make([]GRPCAttachTargetStatus, 0, len(in))
	for _, status := range in {
		out = append(out, GRPCAttachTargetStatus{
			Target:        status.Target,
			Status:        status.Status,
			Reason:        string(status.Reason),
			Attempts:      uint64(status.Attempts),
			NextRetryUnix: status.NextRetryUnix,
		})
	}
	return out
}

func (g *GRPCLoader) cleanupMissingAttachments() int {
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.attachments == nil {
		return 0
	}

	removed := g.attachments.removeAttachedWhere(isMissingProcRootPath)
	for _, path := range removed {
		for _, lnk := range g.linksByPath[path] {
			lnk.Close()
		}
		delete(g.linksByPath, path)
	}
	if len(removed) > 0 {
		g.rebuildLinksLocked()
	}
	removedFailed := g.attachments.removeFailedWhere(isMissingProcRootPath)
	return len(removed) + len(removedFailed)
}

func (g *GRPCLoader) rebuildLinksLocked() {
	g.links = g.links[:0]
	for _, links := range g.linksByPath {
		g.links = append(g.links, links...)
	}
}

func isMissingProcRootPath(path string) bool {
	if !strings.HasPrefix(path, "/proc/") {
		return false
	}
	_, err := os.Stat(path)
	return errors.Is(err, os.ErrNotExist)
}

// Close releases all uprobe links and BPF objects.
func (g *GRPCLoader) Close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, lnk := range g.links {
		lnk.Close()
	}
	g.objs.Close()
}

// ─── GRPCScanner ─────────────────────────────────────────────────

// GRPCScanner는 주기적으로 /proc를 순회해 Go gRPC 바이너리에 uprobe를 부착한다.
type GRPCScanner struct {
	loader         *GRPCLoader
	interval       time.Duration
	stopCh         chan struct{}
	filter         PIDFilter
	targetResolver func(pid uint32) string
}

// NewGRPCScanner는 interval 주기로 스캔하는 GRPCScanner를 반환한다.
func NewGRPCScanner(l *GRPCLoader, interval time.Duration, filter PIDFilter) *GRPCScanner {
	return NewGRPCScannerWithTargetResolver(l, interval, filter, nil)
}

func NewGRPCScannerWithTargetResolver(l *GRPCLoader, interval time.Duration, filter PIDFilter, targetResolver func(pid uint32) string) *GRPCScanner {
	return &GRPCScanner{
		loader:         l,
		interval:       interval,
		stopCh:         make(chan struct{}),
		filter:         filter,
		targetResolver: targetResolver,
	}
}

// Start launches the background scan goroutine (non-blocking).
func (s *GRPCScanner) Start() {
	go s.run()
}

// Stop signals the background goroutine to exit.
func (s *GRPCScanner) Stop() {
	close(s.stopCh)
}

func (s *GRPCScanner) run() {
	s.scan()
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	statusTicker := time.NewTicker(attachStatusLogInterval)
	defer statusTicker.Stop()
	for {
		select {
		case <-ticker.C:
			s.scan()
		case <-statusTicker.C:
			s.logStatus()
		case <-s.stopCh:
			return
		}
	}
}

func (s *GRPCScanner) scan() {
	if removed := s.loader.cleanupMissingAttachments(); removed > 0 {
		log.Printf("[GRPC] cleaned up %d stale gRPC uprobe state record(s)", removed)
	}

	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	selfPID := fmt.Sprintf("%d", os.Getpid())
	for _, e := range entries {
		if !isNumericDir(e.Name()) {
			continue
		}
		if e.Name() == selfPID {
			continue
		}
		s.scanExeForGRPC(e.Name())
	}
}

func (s *GRPCScanner) logStatus() {
	summary := s.loader.attachSummary(time.Now())
	if summary.Attached == 0 && summary.Failed == 0 {
		return
	}
	log.Printf("[GRPC] attach status: attached=%d failed=%d retry_pending=%d",
		summary.Attached, summary.Failed, summary.RetryPending)
}

// scanExeForGRPC reads /proc/<pid>/exe and attempts ELF symbol lookup for
// Go gRPC transport functions.
func (s *GRPCScanner) scanExeForGRPC(pid string) {
	exePath, err := os.Readlink("/proc/" + pid + "/exe")
	if err != nil {
		return
	}
	pidNum, ok := parseProcPID(pid)
	if !ok {
		return
	}
	comm := readProcComm(pid)
	if s.filter != nil && !s.filter(pidNum, exePath, comm) {
		return
	}
	target := ""
	if s.targetResolver != nil {
		target = s.targetResolver(pidNum)
	}
	attachPath := resolveProcRootPath(pid, exePath)
	if !hasGRPCDependency(attachPath) {
		return
	}

	now := time.Now()
	if !s.loader.shouldAttempt(attachPath, now) {
		return
	}

	writeHeaderOff, clientOperateOff, serverOperateOff, err := findGRPCOffsets(attachPath)
	if err != nil {
		rec := s.loader.markFailedTarget(attachPath, target, classifySymbolError(err), err, now)
		if shouldLogAttachFailure(rec) {
			log.Printf("[GRPC] attach skipped path=%s reason=%s attempts=%d next_retry=%s err=%v",
				attachPath, rec.Reason, rec.Attempts, rec.NextRetry.Format(time.RFC3339), err)
		}
		return
	}

	if err := s.loader.AttachGRPC(attachPath, writeHeaderOff, clientOperateOff, serverOperateOff); err != nil {
		rec := s.loader.markFailedTarget(attachPath, target, classifyAttachError(err), err, now)
		log.Printf("[GRPC] attach failed path=%s reason=%s attempts=%d next_retry=%s err=%v",
			attachPath, rec.Reason, rec.Attempts, rec.NextRetry.Format(time.RFC3339), err)
		return
	}
	s.loader.markAttachedTarget(attachPath, target, time.Now())
}

// ─── ELF symbol helpers ──────────────────────────────────────────

func hasGRPCDependency(path string) bool {
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return false
	}
	if info.Main.Path == grpcModulePath || info.Path == grpcModulePath {
		return true
	}
	for _, dep := range info.Deps {
		if dep.Path == grpcModulePath {
			return true
		}
	}
	return false
}

// findGRPCOffsets opens a Go ELF binary and returns file offsets for the
// three gRPC transport functions used by grpc_trace.c.
func findGRPCOffsets(path string) (writeHeaderOff, clientOperateOff, serverOperateOff uint64, err error) {
	f, err := elf.Open(path)
	if err != nil {
		return 0, 0, 0, err
	}
	defer f.Close()

	syms, err := f.Symbols()
	if err != nil {
		return 0, 0, 0, fmt.Errorf("no symbol table in %s: %w", path, err)
	}

	var writeHeaderVA, clientOperateVA, serverOperateVA uint64
	for _, sym := range syms {
		switch sym.Name {
		case symLoopyWriterWriteHeader:
			writeHeaderVA = sym.Value
		case symHttp2ClientOperateHeaders:
			clientOperateVA = sym.Value
		case symHttp2ServerOperateHeaders:
			serverOperateVA = sym.Value
		}
		if writeHeaderVA != 0 && clientOperateVA != 0 && serverOperateVA != 0 {
			break
		}
	}

	if writeHeaderVA == 0 || clientOperateVA == 0 || serverOperateVA == 0 {
		return 0, 0, 0, fmt.Errorf("gRPC transport symbols not found in %s", path)
	}

	writeHeaderOff, err = vaToFileOffset(f, writeHeaderVA)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("writeHeader VA 0x%x → file offset: %w", writeHeaderVA, err)
	}
	clientOperateOff, err = vaToFileOffset(f, clientOperateVA)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("clientOperate VA 0x%x → file offset: %w", clientOperateVA, err)
	}
	serverOperateOff, err = vaToFileOffset(f, serverOperateVA)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("serverOperate VA 0x%x → file offset: %w", serverOperateVA, err)
	}

	return writeHeaderOff, clientOperateOff, serverOperateOff, nil
}
