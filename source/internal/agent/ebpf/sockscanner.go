//go:build linux

package ebpf

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gihongjo/nefi/internal/model"
)

const inodeCacheTTL = 2 * time.Second

type inodeCacheEntry struct {
	m         map[uint64]tcpConnInfo
	expiresAt time.Time
}

type inodeCache struct {
	mu    sync.Mutex
	byPID map[uint32]inodeCacheEntry
}

var socketCache inodeCache

func (c *inodeCache) lookup(pid uint32) map[uint64]tcpConnInfo {
	c.mu.Lock()
	entry, ok := c.byPID[pid]
	c.mu.Unlock()
	if ok && time.Now().Before(entry.expiresAt) {
		return entry.m
	}

	// Keep the parsed snapshot itself. It is immutable after publication.
	m := buildTCPConnMap(pid)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byPID == nil {
		c.byPID = make(map[uint32]inodeCacheEntry)
		time.AfterFunc(inodeCacheTTL, c.expire)
	}
	c.byPID[pid] = inodeCacheEntry{m, time.Now().Add(inodeCacheTTL)}
	return m
}

// A short-lived process may never be looked up again. Use one sweep per
// cache, not one timer per PID, and stop scheduling when idle.
func (c *inodeCache) expire() {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for pid, entry := range c.byPID {
		if !now.Before(entry.expiresAt) {
			delete(c.byPID, pid)
		}
	}
	if len(c.byPID) == 0 {
		c.byPID = nil
		return
	}
	time.AfterFunc(inodeCacheTTL, c.expire)
}

// RemoteEndpoint is a dual-stack endpoint recovered from /proc socket state.
type RemoteEndpoint struct {
	RemoteIP     uint32
	RemotePort   uint16
	RemoteFamily uint8
	RemoteAddr   [16]byte
}

func (e RemoteEndpoint) AddressString() string {
	return model.AddressFromBytes(e.RemoteFamily, e.RemoteAddr, e.RemoteIP)
}

// FDRemoteEndpoint는 (pid, fd) 쌍에 대한 원격 endpoint를 반환한다.
// accept4(fd, NULL, ...) 처럼 sockaddr를 생략한 서버 측 연결에서
// BPF가 remote endpoint를 비워 둔 문제를 /proc를 통해 보완한다.
// /proc/<pid>/net/tcp 및 tcp6 파싱 결과는 pid별로 2초 캐시한다.
func FDRemoteEndpoint(pid, fd uint32) (RemoteEndpoint, bool) {
	return socketCache.remoteEndpoint(pid, fd)
}

func (c *inodeCache) remoteEndpoint(pid, fd uint32) (RemoteEndpoint, bool) {
	// fd → socket inode
	fdPath := fmt.Sprintf("/proc/%d/fd/%d", pid, fd)
	target, err := os.Readlink(fdPath)
	if err != nil || !strings.HasPrefix(target, "socket:[") {
		return RemoteEndpoint{}, false
	}
	inodeStr := target[len("socket:[") : len(target)-1]
	inode, err := strconv.ParseUint(inodeStr, 10, 64)
	if err != nil {
		return RemoteEndpoint{}, false
	}

	if ci, ok := c.lookup(pid)[inode]; ok {
		return RemoteEndpoint{
			RemoteIP:     ci.RemoteIP,
			RemotePort:   ci.RemotePort,
			RemoteFamily: ci.RemoteFamily,
			RemoteAddr:   ci.RemoteAddr,
		}, true
	}
	return RemoteEndpoint{}, false
}

// FDRemoteIP keeps the legacy IPv4 lookup API for compatibility.
func FDRemoteIP(pid, fd uint32) uint32 {
	endpoint, ok := FDRemoteEndpoint(pid, fd)
	if !ok {
		return 0
	}
	return endpoint.RemoteIP
}

// connInfoT는 BPF conn_info 맵의 값 타입 (struct conn_info_t 미러).
// remote_ip / remote_port 모두 host byte order (bpf_ntohl/ntohs 적용 완료).
type connInfoT struct {
	RemoteIP     uint32
	RemotePort   uint16
	RemoteFamily uint8
	RemoteAddr   [16]byte
	Pad          uint8
}

// ConnSnapshot is a userspace view of an established TCP socket.
type ConnSnapshot struct {
	PID          uint32
	FD           uint32
	LocalPort    uint16
	RemoteIP     uint32
	RemotePort   uint16
	RemoteFamily uint8
	RemoteAddr   [16]byte
}

func (c ConnSnapshot) RemoteAddressString() string {
	return model.AddressFromBytes(c.RemoteFamily, c.RemoteAddr, c.RemoteIP)
}

// SeedExistingSockets는 에이전트 시작 시 /proc/<pid>/fd/ 를 전수 스캔해
// 이미 열려 있는 소켓 fd를 socket_fds BPF 맵에 등록하고,
// /proc/<pid>/net/tcp에서 remote IP/port를 읽어 conn_info 맵도 복원한다.
//
// 목적:
//
//	에이전트가 재시작되면 BPF 맵이 초기화된다.
//	gRPC처럼 long-lived 연결을 유지하는 프로세스는 이후 connect/accept를
//	다시 호출하지 않으므로, 재시작 전에 맺어진 연결의 fd·remote_ip가 맵에 없어
//	write/read 트레이스포인트에서 캡처가 누락된다.
//	이 함수로 기존 소켓 fd를 일괄 등록하면 다음 write/read 시점부터 즉시 캡처된다.
//
// 반환값: 등록된 소켓 수
func (l *Loader) SeedExistingSockets(filter PIDFilter) int {
	procs, err := filepath.Glob("/proc/[0-9]*/fd")
	if err != nil {
		return 0
	}

	count := 0
	for _, fdDir := range procs {
		// fdDir = "/proc/<pid>/fd"
		parts := strings.Split(fdDir, "/")
		// ["", "proc", "<pid>", "fd"]
		if len(parts) < 4 {
			continue
		}
		pid64, err := strconv.ParseUint(parts[2], 10, 32)
		if err != nil {
			continue
		}
		pid := uint32(pid64)
		exePath, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
		if err != nil {
			continue
		}
		comm := readProcComm(parts[2])
		if filter != nil && !filter(pid, exePath, comm) {
			continue
		}

		entries, err := os.ReadDir(fdDir)
		if err != nil {
			// 프로세스가 이미 종료됐거나 권한 없음 — 무시
			continue
		}

		// 소켓을 처음 발견할 때만 TCP 테이블을 읽는다.
		var inodeMap map[uint64]tcpConnInfo
		inodeMapBuilt := false

		for _, entry := range entries {
			fdNum, err := strconv.ParseUint(entry.Name(), 10, 32)
			if err != nil {
				continue
			}
			fd := uint32(fdNum)

			// stdin/stdout/stderr 제외
			if fd <= 2 {
				continue
			}

			// fd → symlink 대상이 "socket:[inode]" 형식인지 확인
			fdPath := fdDir + "/" + entry.Name()
			target, err := os.Readlink(fdPath)
			if err != nil {
				continue
			}
			if !strings.HasPrefix(target, "socket:[") {
				continue
			}

			// socket_fds 맵에 등록: key = pid<<32 | fd
			key := (uint64(pid) << 32) | uint64(fd)
			val := uint8(1)
			if err := l.objs.SocketFds.Put(key, val); err != nil {
				continue
			}
			count++

			// inode 추출: "socket:[<inode>]"
			inodeStr := target[len("socket:[") : len(target)-1]
			inode, err := strconv.ParseUint(inodeStr, 10, 64)
			if err != nil {
				continue
			}

			// pid의 네트워크 네임스페이스에서 TCP 연결 정보 lazy 로드
			if !inodeMapBuilt {
				inodeMap = buildTCPConnMap(pid)
				inodeMapBuilt = true
			}

			// conn_info 맵에 remote endpoint 복원
			if ci, ok := inodeMap[inode]; ok {
				_ = l.objs.ConnInfo.Put(key, connInfoT{
					RemoteIP:     ci.RemoteIP,
					RemotePort:   ci.RemotePort,
					RemoteFamily: ci.RemoteFamily,
					RemoteAddr:   ci.RemoteAddr,
				}) // best-effort
			}
		}
	}
	return count
}

// HostPIDs returns numeric host process IDs from /proc.
func HostPIDs() []uint32 {
	procs, err := filepath.Glob("/proc/[0-9]*")
	if err != nil {
		return nil
	}

	pids := make([]uint32, 0, len(procs))
	for _, procDir := range procs {
		pid64, err := strconv.ParseUint(filepath.Base(procDir), 10, 32)
		if err != nil {
			continue
		}
		pids = append(pids, uint32(pid64))
	}
	return pids
}

// ScanEstablishedSocketsForPID returns established TCP sockets for one host PID.
func ScanEstablishedSocketsForPID(pid uint32) []ConnSnapshot {
	fdDir := "/proc/" + strconv.FormatUint(uint64(pid), 10) + "/fd"
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return nil
	}

	var out []ConnSnapshot
	var inodeMap map[uint64]tcpConnInfo
	inodeMapBuilt := false

	for _, entry := range entries {
		fdNum, err := strconv.ParseUint(entry.Name(), 10, 32)
		if err != nil {
			continue
		}
		fd := uint32(fdNum)
		if fd <= 2 {
			continue
		}

		target, err := os.Readlink(fdDir + "/" + entry.Name())
		if err != nil || !strings.HasPrefix(target, "socket:[") {
			continue
		}
		inodeStr := target[len("socket:[") : len(target)-1]
		inode, err := strconv.ParseUint(inodeStr, 10, 64)
		if err != nil {
			continue
		}

		if !inodeMapBuilt {
			inodeMap = buildTCPConnMap(pid)
			inodeMapBuilt = true
		}
		ci, ok := inodeMap[inode]
		if !ok {
			continue
		}
		out = append(out, ConnSnapshot{
			PID:          pid,
			FD:           fd,
			LocalPort:    ci.LocalPort,
			RemoteIP:     ci.RemoteIP,
			RemotePort:   ci.RemotePort,
			RemoteFamily: ci.RemoteFamily,
			RemoteAddr:   ci.RemoteAddr,
		})
	}
	return out
}

type tcpConnInfo struct {
	LocalPort    uint16
	RemoteIP     uint32
	RemotePort   uint16
	RemoteFamily uint8
	RemoteAddr   [16]byte
}

func (c tcpConnInfo) RemoteAddressString() string {
	return model.AddressFromBytes(c.RemoteFamily, c.RemoteAddr, c.RemoteIP)
}

// buildTCPConnMap은 /proc/<pid>/net/tcp{,6} 를 파싱해 inode → tcpConnInfo 매핑을 반환한다.
//
// /proc/net/tcp IP 바이트 오더 주의:
//
//	IP  — /proc의 각 32비트 word는 little-endian 순서로 출력된다.
//	Port — 커널이 ntohs() 후 출력 → 이미 host byte order, swap 불필요
func buildTCPConnMap(pid uint32) map[uint64]tcpConnInfo {
	m := make(map[uint64]tcpConnInfo)
	readTCPConnFile(m, fmt.Sprintf("/proc/%d/net/tcp", pid), false)
	readTCPConnFile(m, fmt.Sprintf("/proc/%d/net/tcp6", pid), true)
	return m
}

func readTCPConnFile(m map[uint64]tcpConnInfo, path string, isTCP6 bool) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Scan() // 헤더 줄 skip
	for scanner.Scan() {
		inodeVal, ci, ok := parseTCPConnRow(scanner.Bytes(), isTCP6)
		if !ok {
			continue
		}
		m[inodeVal] = ci
	}
}

func parseTCPConnRow(row []byte, isTCP6 bool) (uint64, tcpConnInfo, bool) {
	// Stop at state for non-established sockets, and at inode otherwise.
	// No reference to the scanner's buffer escapes this call.
	var fields [10][]byte
	i := 0
	for field := range bytes.FieldsSeq(row) {
		if i == 3 && string(field) != "01" {
			return 0, tcpConnInfo{}, false
		}
		fields[i] = field
		i++
		if i == len(fields) {
			break
		}
	}
	if i != len(fields) {
		return 0, tcpConnInfo{}, false
	}

	_, localPort, ok := bytes.Cut(fields[1], []byte(":"))
	if !ok {
		return 0, tcpConnInfo{}, false
	}
	localPortVal, err := strconv.ParseUint(string(localPort), 16, 16)
	if err != nil {
		return 0, tcpConnInfo{}, false
	}

	// rem_address = "XXXXXXXX:PPPP" or a 32-byte-hex tcp6 address.
	addr, port, ok := bytes.Cut(fields[2], []byte(":"))
	if !ok {
		return 0, tcpConnInfo{}, false
	}

	family, remoteAddr, ipHost, ok := parseProcNetAddress(addr, isTCP6)
	if !ok {
		return 0, tcpConnInfo{}, false
	}
	portVal, err := strconv.ParseUint(string(port), 16, 16)
	if err != nil || portVal == 0 {
		return 0, tcpConnInfo{}, false
	}

	inodeVal, err := strconv.ParseUint(string(fields[9]), 10, 64)
	if err != nil {
		return 0, tcpConnInfo{}, false
	}

	return inodeVal, tcpConnInfo{
		LocalPort:    uint16(localPortVal),
		RemoteIP:     ipHost,
		RemotePort:   uint16(portVal),
		RemoteFamily: family,
		RemoteAddr:   remoteAddr,
	}, true
}

func parseProcNetAddress(hexAddr []byte, isTCP6 bool) (family uint8, raw [16]byte, legacyIPv4 uint32, ok bool) {
	size := 4
	if isTCP6 {
		size = 16
	}
	if len(hexAddr) != 2*size {
		return 0, raw, 0, false
	}
	var decoded [16]byte
	if _, err := hex.Decode(decoded[:size], hexAddr); err != nil {
		return 0, raw, 0, false
	}
	for i := 0; i < size; i += 4 {
		decoded[i], decoded[i+3] = decoded[i+3], decoded[i]
		decoded[i+1], decoded[i+2] = decoded[i+2], decoded[i+1]
	}
	addr, _ := netip.AddrFromSlice(decoded[:size])
	return model.PackRemoteAddress(addr)
}
