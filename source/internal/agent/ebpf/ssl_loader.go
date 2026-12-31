//go:build linux

// ssl_loader.go — SSL/TLS uprobe 관리 (Linux 전용)
//
// 역할:
//   OpenSSL(libssl.so)과 Go 표준 라이브러리(crypto/tls)의 암호화 함수에
//   uprobe를 걸어서 syscall 레벨에서는 볼 수 없는 평문 데이터를 캡처한다.
//
// 왜 필요한가:
//   HTTPS처럼 TLS로 암호화된 트래픽은 write() syscall에 도달할 때
//   이미 암호화된 상태다. nefi_trace.c의 tracepoint만으로는 평문을 볼 수 없어서
//   암호화가 일어나기 직전의 라이브러리 함수(SSL_write, crypto/tls Write)에
//   uprobe를 걸어 평문을 가로챈다.
//
// 구성 요소:
//
//   SSLLoader
//     - ssl_trace.c BPF 프로그램을 로드한다.
//     - loader.go의 ringbuf를 공유(MapReplacements)해서 uprobe 이벤트도
//       같은 Read() 루프에서 처리된다.
//     - AttachOpenSSL(path): libssl.so connection lifecycle, SSL_write/SSL_read uprobe와
//       custom BIO fd 복원용 socket syscall tracepoint 연결
//     - AttachGoTLS(path): Go 바이너리의 연결 수명과 검증된 반환 위치에 uprobe 연결
//
//   ProcScanner
//     - 5초마다 /proc 디렉토리를 순회하며 새로운 프로세스를 감지한다.
//     - /proc/<pid>/maps → "libssl" 포함 줄 → AttachOpenSSL()
//     - /proc/<pid>/exe  → Go 바이너리 감지 → AttachGoTLS()
//     - attach 성공/실패 상태를 분리하고 실패는 backoff 후 재시도한다.
//     - 에이전트 시작 후 새로 뜨는 프로세스도 커버하기 위해 주기적으로 실행한다.
//
//   findGoTLSOffsets(path)
//     - Go 바이너리의 ELF .symtab에서 crypto/tls.(*Conn).Write / .Read 심볼을 찾는다.
//     - ELF 가상 주소(VA)를 uprobe에 필요한 파일 오프셋으로 변환한다.
//     - stripped 바이너리(심볼 테이블 없음)이면 에러를 반환하고 attach 상태 로그에 이유가 남는다.
//
// 한계:
//   stripped Go 바이너리는 .symtab이 없어 crypto/tls 심볼을 찾지 못한다.
//   (해결 방향: pclntab 파싱으로 대체)

package ebpf

import (
	"bufio"
	"debug/elf"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target arm64 -cc clang -cflags "-O2 -g -Wall" sslTrace ../../../bpf/ssl_trace.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64 -cc clang -cflags "-O2 -g -Wall" sslTrace ../../../bpf/ssl_trace.c

// SSLLoader loads the SSL/TLS uprobe BPF programs and manages per-executable
// attachments. The shared events ring buffer is passed in from the main Loader
// so both uprobe and tracepoint events flow through the same reader loop.
type SSLLoader struct {
	objs                  sslTraceObjects
	links                 []link.Link
	mu                    sync.Mutex
	openssl               *attachTracker
	opensslAliases        map[string]openSSLObjectIdentity
	opensslIdentities     map[openSSLObjectIdentity]string
	goTLS                 *attachTracker
	opensslSyscallFDLinks bool
	allowedPIDs           map[uint32]struct{}
}

type openSSLObjectIdentity struct {
	device uint64
	inode  uint64
}

// NewSSLLoader initialises the SSL uprobe BPF programs. Events, counters, and
// connection endpoints are shared with the main loader; allowed_pids is private.
func NewSSLLoader(sharedEvents, sharedStats, sharedConnInfo *ciliumebpf.Map) (*SSLLoader, error) {
	if sharedConnInfo == nil {
		return nil, fmt.Errorf("shared conn_info map is required")
	}
	replacements := map[string]*ciliumebpf.Map{
		"events":    sharedEvents,
		"conn_info": sharedConnInfo,
	}
	if sharedStats != nil {
		replacements["event_stats"] = sharedStats
	}
	kernelTypes, err := forkKernelTypes()
	if err != nil {
		return nil, err
	}
	opts := &ciliumebpf.CollectionOptions{
		Programs:        ciliumebpf.ProgramOptions{KernelTypes: kernelTypes},
		MapReplacements: replacements,
	}

	l := &SSLLoader{
		openssl:           newAttachTracker(defaultAttachBaseBackoff, defaultAttachMaxBackoff),
		opensslAliases:    make(map[string]openSSLObjectIdentity),
		opensslIdentities: make(map[openSSLObjectIdentity]string),
		goTLS:             newAttachTracker(defaultAttachBaseBackoff, defaultAttachMaxBackoff),
		allowedPIDs:       make(map[uint32]struct{}),
	}

	if err := loadSslTraceObjects(&l.objs, opts); err != nil {
		return nil, loadError("ssl", err)
	}

	return l, nil
}

// ReplaceAllowedPIDs atomically reconciles the TLS uprobe PID allowlist. TLS
// uses a dedicated map so a shared libssl attachment cannot capture non-opt-in
// application processes that happen to map the same library inode.
func (s *SSLLoader) ReplaceAllowedPIDs(pids []uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	desired := make(map[uint32]struct{}, len(pids))
	for _, pid := range pids {
		desired[pid] = struct{}{}
	}

	changed := make(map[uint32]struct{})
	for pid := range s.allowedPIDs {
		if _, ok := desired[pid]; ok {
			continue
		}
		if err := s.objs.AllowedPids.Delete(pid); err != nil && !errors.Is(err, ciliumebpf.ErrKeyNotExist) {
			return fmt.Errorf("deleting stale TLS allowed pid %d: %w", pid, err)
		}
		changed[pid] = struct{}{}
	}
	for pid := range desired {
		if _, ok := s.allowedPIDs[pid]; !ok {
			changed[pid] = struct{}{}
		}
	}

	if err := purgeSSLConnFDs(s.objs.SslConnFds, changed); err != nil {
		return err
	}
	if err := purgeSSLEndpoints(s.objs.SslConnEndpoints, changed); err != nil {
		return err
	}

	value := uint8(1)
	for pid := range desired {
		if err := s.objs.AllowedPids.Put(pid, value); err != nil {
			return fmt.Errorf("allowing TLS pid %d: %w", pid, err)
		}
	}
	s.allowedPIDs = desired
	return nil
}

func purgeSSLEndpoints(m *ciliumebpf.Map, pids map[uint32]struct{}) error {
	if len(pids) == 0 {
		return nil
	}
	iter := m.Iterate()
	var key uint64
	var endpoint sslTraceConnInfoT
	for iter.Next(&key, &endpoint) {
		pid := uint32(key >> 32)
		if _, ok := pids[pid]; !ok {
			continue
		}
		if err := m.Delete(key); err != nil && !errors.Is(err, ciliumebpf.ErrKeyNotExist) {
			return fmt.Errorf("deleting stale TLS endpoint cache for pid %d: %w", pid, err)
		}
	}
	if err := iter.Err(); err != nil {
		return fmt.Errorf("iterating TLS endpoint cache: %w", err)
	}
	return nil
}

// ReplaceAllowedCgroups reconciles the TLS-private workload cgroup allowlist.
// It covers short-lived child processes without broadening capture beyond the
// same explicit workload opt-in used by the PID scanner.
func (s *SSLLoader) ReplaceAllowedCgroups(cgroups []uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return replaceAllowedCgroups(s.objs.AllowedCgroups, cgroups)
}

func purgeSSLConnFDs(m *ciliumebpf.Map, pids map[uint32]struct{}) error {
	if len(pids) == 0 {
		return nil
	}
	iter := m.Iterate()
	var key sslTraceSslConnKeyT
	var fd sslTraceSslBindingT
	for iter.Next(&key, &fd) {
		if _, ok := pids[key.Pid]; !ok {
			continue
		}
		if err := m.Delete(key); err != nil && !errors.Is(err, ciliumebpf.ErrKeyNotExist) {
			return fmt.Errorf("deleting stale TLS fd cache for pid %d: %w", key.Pid, err)
		}
	}
	if err := iter.Err(); err != nil {
		return fmt.Errorf("iterating TLS fd cache: %w", err)
	}
	return nil
}

// AttachOpenSSL attaches connection lifecycle and SSL_write/SSL_read probes to
// libssl at libsslPath. Paths that resolve to the same device/inode are
// deduplicated because /proc/<pid>/root aliases otherwise multiply identical
// perf uprobe attachments for fork-heavy servers such as PostgreSQL.
func (s *SSLLoader) AttachOpenSSL(libsslPath string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	identity, err := openSSLIdentity(libsslPath)
	if err != nil {
		return fmt.Errorf("stat %s: %w", libsslPath, err)
	}
	if previous, ok := s.opensslAliases[libsslPath]; ok && previous == identity {
		return nil
	}
	if _, ok := s.opensslIdentities[identity]; ok {
		s.opensslAliases[libsslPath] = identity
		return nil
	}

	ex, err := link.OpenExecutable(libsslPath)
	if err != nil {
		return fmt.Errorf("open %s: %w", libsslPath, err)
	}

	// Collect new links; on any error roll them back before returning.
	var newLinks []link.Link
	rollback := func() {
		for _, l := range newLinks {
			l.Close()
		}
	}

	setFDEntry, err := ex.Uprobe("SSL_set_fd", s.objs.UprobeSslSetFdEntry, nil)
	if err != nil {
		return fmt.Errorf("uprobe SSL_set_fd: %w", err)
	}
	newLinks = append(newLinks, setFDEntry)

	setFDRet, err := ex.Uretprobe("SSL_set_fd", s.objs.UretprobeSslSetFd, nil)
	if err != nil {
		rollback()
		return fmt.Errorf("uretprobe SSL_set_fd: %w", err)
	}
	newLinks = append(newLinks, setFDRet)

	freeEntry, err := ex.Uprobe("SSL_free", s.objs.UprobeSslFree, nil)
	if err != nil {
		rollback()
		return fmt.Errorf("uprobe SSL_free: %w", err)
	}
	newLinks = append(newLinks, freeEntry)

	setRBIOEntry, err := ex.Uprobe("SSL_set0_rbio", s.objs.UprobeSslSet0Rbio, nil)
	if err != nil {
		rollback()
		return fmt.Errorf("uprobe SSL_set0_rbio: %w", err)
	}
	newLinks = append(newLinks, setRBIOEntry)

	setWBIOEntry, err := ex.Uprobe("SSL_set0_wbio", s.objs.UprobeSslSet0Wbio, nil)
	if err != nil {
		rollback()
		return fmt.Errorf("uprobe SSL_set0_wbio: %w", err)
	}
	newLinks = append(newLinks, setWBIOEntry)

	for _, pair := range []struct {
		name       string
		entry, ret *ciliumebpf.Program
	}{
		{"SSL_write", s.objs.UprobeSslWriteEntry, s.objs.UretprobeSslWrite},
		{"SSL_read", s.objs.UprobeSslReadEntry, s.objs.UretprobeSslRead},
	} {
		for _, suffix := range []string{"", "_ex"} {
			name := pair.name + suffix
			// Install the return first so no in-flight entry can be stranded.
			ret, err := ex.Uretprobe(name, pair.ret, nil)
			if suffix != "" && errors.Is(err, link.ErrNoSymbol) {
				continue // OpenSSL before 1.1.1
			}
			if err != nil {
				rollback()
				return fmt.Errorf("uretprobe %s: %w", name, err)
			}
			newLinks = append(newLinks, ret)
			var opts link.UprobeOptions
			if suffix != "" {
				opts.Cookie = 1 // size_t *out in the fourth argument
			}
			entry, err := ex.Uprobe(name, pair.entry, &opts)
			if err != nil {
				rollback()
				return fmt.Errorf("uprobe %s: %w", name, err)
			}
			newLinks = append(newLinks, entry)
		}
	}

	attachedSyscallFDLinks := false
	if !s.opensslSyscallFDLinks {
		entries := []struct {
			category string
			name     string
			prog     *ciliumebpf.Program
		}{
			{"syscalls", "sys_enter_connect", s.objs.TpSysEnterSslConnect},
			{"syscalls", "sys_enter_sendto", s.objs.TpSysEnterSslSendto},
			{"syscalls", "sys_enter_sendmsg", s.objs.TpSysEnterSslSendmsg},
			{"syscalls", "sys_enter_recvfrom", s.objs.TpSysEnterSslRecvfrom},
			{"syscalls", "sys_enter_recvmsg", s.objs.TpSysEnterSslRecvmsg},
			{"sched", "sched_process_fork", s.objs.TpSchedProcessForkSsl},
			{"sched", "sched_process_exit", s.objs.TpSchedProcessExitSsl},
		}
		for _, entry := range entries {
			lnk, err := link.Tracepoint(entry.category, entry.name, entry.prog, nil)
			if err != nil {
				rollback()
				return fmt.Errorf("tracepoint %s/%s: %w", entry.category, entry.name, err)
			}
			newLinks = append(newLinks, lnk)
		}
		attachedSyscallFDLinks = true
	}

	s.links = append(s.links, newLinks...)
	if attachedSyscallFDLinks {
		s.opensslSyscallFDLinks = true
	}
	s.opensslAliases[libsslPath] = identity
	s.opensslIdentities[identity] = libsslPath
	identityKey := fmt.Sprintf("%d:%d", identity.device, identity.inode)
	s.openssl.markAttachedTarget(identityKey, libsslPath, time.Now())
	log.Printf("[SSL] attached OpenSSL uprobe: %s", libsslPath)
	return nil
}

func openSSLIdentity(path string) (openSSLObjectIdentity, error) {
	info, err := os.Stat(path)
	if err != nil {
		return openSSLObjectIdentity{}, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return openSSLObjectIdentity{}, fmt.Errorf("unsupported stat type %T", info.Sys())
	}
	return openSSLObjectIdentity{device: uint64(stat.Dev), inode: stat.Ino}, nil
}

func (s *SSLLoader) shouldAttemptOpenSSL(path string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if identity, err := openSSLIdentity(path); err == nil {
		if previous, ok := s.opensslAliases[path]; ok && previous == identity {
			return false
		}
		delete(s.opensslAliases, path)
		if _, ok := s.opensslIdentities[identity]; ok {
			s.opensslAliases[path] = identity
			return false
		}
	}
	return s.openssl.shouldAttempt(path, now)
}

func (s *SSLLoader) markOpenSSLFailed(path string, reason attachReason, err error, now time.Time) attachRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.openssl.markFailed(path, reason, err, now)
}

func (s *SSLLoader) openSSLSummary(now time.Time) attachSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.openssl.summary(now)
}

func (s *SSLLoader) shouldAttemptGoTLS(path string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.goTLS.shouldAttempt(path, now)
}

func (s *SSLLoader) markGoTLSFailed(path string, reason attachReason, err error, now time.Time) attachRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.goTLS.markFailed(path, reason, err, now)
}

func (s *SSLLoader) goTLSSummary(now time.Time) attachSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.goTLS.summary(now)
}

// Close releases all uprobe links and BPF objects.
func (s *SSLLoader) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, lnk := range s.links {
		lnk.Close()
	}
	s.objs.Close()
}

// ─── ProcScanner ────────────────────────────────────────────────

// ProcScanner periodically walks /proc to discover new libssl.so and Go
// binary instances, then attaches the corresponding uprobes via SSLLoader.
type ProcScanner struct {
	loader       *SSLLoader
	interval     time.Duration
	stopCh       chan struct{}
	filter       PIDFilter
	traceOpenSSL bool
	traceGoTLS   bool
}

// NewProcScanner creates a scanner that calls loader every interval.
func NewProcScanner(l *SSLLoader, interval time.Duration, filter PIDFilter, traceOpenSSL, traceGoTLS bool) *ProcScanner {
	return &ProcScanner{
		loader:       l,
		interval:     interval,
		stopCh:       make(chan struct{}),
		filter:       filter,
		traceOpenSSL: traceOpenSSL,
		traceGoTLS:   traceGoTLS,
	}
}

// Start launches the background scan goroutine (non-blocking).
func (p *ProcScanner) Start() {
	go p.run()
}

// Stop signals the background goroutine to exit.
func (p *ProcScanner) Stop() {
	close(p.stopCh)
}

func (p *ProcScanner) run() {
	// Run immediately on start, then on every tick.
	p.scan()
	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()
	statusTicker := time.NewTicker(attachStatusLogInterval)
	defer statusTicker.Stop()
	for {
		select {
		case <-ticker.C:
			p.scan()
		case <-statusTicker.C:
			p.logStatus()
		case <-p.stopCh:
			return
		}
	}
}

func (p *ProcScanner) scan() {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	selfPID := fmt.Sprintf("%d", os.Getpid())
	for _, e := range entries {
		if !isNumericDir(e.Name()) {
			continue
		}
		// Skip our own process to avoid attaching uprobes to nefi-agent itself.
		// Doing so would cause recursive ringbuf writes (k8s client TLS calls
		// trigger the uprobe which tries to emit events) and crash the process.
		if e.Name() == selfPID {
			continue
		}
		pid := e.Name()
		exePath, err := os.Readlink("/proc/" + pid + "/exe")
		if err != nil {
			continue
		}
		pidNum, ok := parseProcPID(pid)
		if !ok {
			continue
		}
		comm := readProcComm(pid)
		if p.filter != nil && !p.filter(pidNum, exePath, comm) {
			continue
		}
		if p.traceOpenSSL {
			p.scanMapsForSSL(pid)
		}
		if p.traceGoTLS {
			if err := p.loader.AttachGoTLS("/proc/" + pid + "/exe"); err != nil {
				log.Printf("[SSL] Go TLS attach skipped pid=%s: %v", pid, err)
			}
		}
	}
}

func (p *ProcScanner) logStatus() {
	now := time.Now()
	opensslSummary := p.loader.openSSLSummary(now)
	goTLSSummary := p.loader.goTLSSummary(now)
	if opensslSummary.Attached == 0 && opensslSummary.Failed == 0 &&
		goTLSSummary.Attached == 0 && goTLSSummary.Failed == 0 {
		return
	}
	log.Printf("[SSL] attach status: openssl_attached=%d openssl_failed=%d openssl_retry_pending=%d gotls_attached=%d gotls_failed=%d gotls_retry_pending=%d",
		opensslSummary.Attached, opensslSummary.Failed, opensslSummary.RetryPending,
		goTLSSummary.Attached, goTLSSummary.Failed, goTLSSummary.RetryPending)
}

// scanMapsForSSL reads /proc/<pid>/maps and attaches to any libssl.so path
// that has not yet been seen.
func (p *ProcScanner) scanMapsForSSL(pid string) {
	f, err := os.Open("/proc/" + pid + "/maps")
	if err != nil {
		return
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.Contains(line, "libssl") {
			continue
		}
		// /proc/pid/maps fields: addr perms offset dev inode pathname
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		path := fields[5]
		if !strings.HasPrefix(path, "/") {
			continue
		}
		attachPath := resolveProcRootPath(pid, path)

		now := time.Now()
		if !p.loader.shouldAttemptOpenSSL(attachPath, now) {
			continue
		}

		if _, err := os.Stat(attachPath); err != nil {
			rec := p.loader.markOpenSSLFailed(attachPath, classifySymbolError(err), err, now)
			if shouldLogAttachFailure(rec) {
				log.Printf("[SSL] OpenSSL attach skipped path=%s reason=%s attempts=%d next_retry=%s err=%v",
					attachPath, rec.Reason, rec.Attempts, rec.NextRetry.Format(time.RFC3339), err)
			}
			continue
		}

		if err := p.loader.AttachOpenSSL(attachPath); err != nil {
			rec := p.loader.markOpenSSLFailed(attachPath, classifyAttachError(err), err, now)
			log.Printf("[SSL] OpenSSL attach failed path=%s reason=%s attempts=%d next_retry=%s err=%v",
				attachPath, rec.Reason, rec.Attempts, rec.NextRetry.Format(time.RFC3339), err)
			continue
		}
	}
}

func isNumericDir(s string) bool {
	if len(s) == 0 {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// ─── ELF symbol helpers ──────────────────────────────────────────

// findRetOffsets reads the function body at startOff (file offset) of the
// given size and returns the file offsets of every RET instruction.
func findRetOffsets(path string, startOff, size uint64, arch elf.Machine) ([]uint64, error) {
	if size == 0 || size > 1<<20 {
		return nil, fmt.Errorf("invalid function size %d", size)
	}

	rawFile, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer rawFile.Close()

	buf := make([]byte, size)
	if _, err := rawFile.ReadAt(buf, int64(startOff)); err != nil {
		return nil, fmt.Errorf("reading function body: %w", err)
	}
	return returnOffsets(buf, startOff, arch)
}

// vaToFileOffset converts an ELF virtual address to a file offset by
// walking the PT_LOAD program headers.
func vaToFileOffset(f *elf.File, va uint64) (uint64, error) {
	for _, prog := range f.Progs {
		if prog.Type != elf.PT_LOAD {
			continue
		}
		if va >= prog.Vaddr && va < prog.Vaddr+prog.Filesz {
			return (va - prog.Vaddr) + prog.Off, nil
		}
	}
	return 0, fmt.Errorf("VA 0x%x not in any PT_LOAD segment", va)
}
