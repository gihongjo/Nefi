package ebpf

import (
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"syscall"
	"testing"
	"time"
	"unsafe"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/gihongjo/nefi/internal/model"
	"golang.org/x/net/http2/hpack"
	"golang.org/x/sys/unix"
)

// Requires the host PID namespace, tracefs and permission to load/attach BPF.
// Only this test's own processes and loopback traffic are allowlisted.
func TestLiveCapture(t *testing.T) {
	if os.Getenv("NEFI_TEST_LIVE_BPF") != "1" {
		t.Skip("set NEFI_TEST_LIVE_BPF=1 on a test worker")
	}
	t.Run("full", func(t *testing.T) { liveCapture(t, false) })
	t.Run("partial", func(t *testing.T) { liveCapture(t, true) })
}

func liveCapture(t *testing.T, partial bool) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	spec, err := loadNefiTrace()
	must(err)
	for _, name := range []string{"active_send_args", "active_recv_args", "active_accept_args"} {
		m := spec.Maps[name]
		if m == nil || m.MaxEntries != 65536 || m.Flags&unix.BPF_F_NO_PREALLOC == 0 {
			t.Fatalf("unexpected in-flight map: %s", name)
		}
		if partial {
			// Force admission failure with one inert key in this private map.
			m.MaxEntries = 1
		}
	}
	var want []string
	if partial {
		// Force a load error in one optional program before any attachment.
		spec.Programs["tp_sys_enter_sendmsg"].Instructions = nil
		want = []string{"sendmsg/recvmsg"}
	}
	tracking := os.Getenv("NEFI_TEST_TCP") == "1" && !partial
	l, err := loadWithCapture(spec, CaptureOptions{TrackTCP: tracking})
	must(err)
	defer l.Close()
	links, header := 24, 64
	if tracking {
		links, header = 32, 104
	}
	if !slices.Equal(l.UnavailableGroups(), want) || len(l.links) != links-4*len(want) {
		t.Fatalf("unavailable=%v links=%d, expected unavailable=%v", l.UnavailableGroups(), len(l.links), want)
	}
	ssl, err := NewSSLLoader(l.EventsMap(), l.EventStatsMap(), l.ConnInfoMap())
	must(err)
	defer ssl.Close()
	grpc, err := NewGRPCLoader(l.EventsMap(), l.EventStatsMap(), nil)
	must(err)
	defer grpc.Close()
	testOpenSSL := tracking && os.Getenv("NEFI_TEST_OPENSSL") == "1"
	if testOpenSSL {
		// AttachOpenSSL already attaches both scheduler tracepoints.
		must(ssl.AttachOpenSSL("/tmp/calls"))
	} else {
		for name, prog := range map[string]*ciliumebpf.Program{
			"sched_process_fork": ssl.objs.TpSchedProcessForkSsl,
			"sched_process_exit": ssl.objs.TpSchedProcessExitSsl,
		} {
			lnk, err := link.Tracepoint("sched", name, prog, nil)
			must(err)
			defer lnk.Close()
		}
	}
	checkPID := func(pid uint32, allowed bool) {
		t.Helper()
		for name, m := range map[string]*ciliumebpf.Map{
			"main": l.objs.AllowedPids, "ssl": ssl.objs.AllowedPids, "inherited": ssl.objs.InheritedAllowedPids,
		} {
			var value uint8
			err := m.Lookup(pid, &value)
			if allowed && (err != nil || value != 1) || !allowed && !errors.Is(err, ciliumebpf.ErrKeyNotExist) {
				t.Fatalf("%s pid=%d: want allowed=%t, got value=%d err=%v", name, pid, allowed, value, err)
			}
		}
	}
	// sched_process_fork reports the calling thread's PID.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	pid := uint32(os.Getpid())
	checkPID(pid, false)
	for _, allowed := range []bool{false, true} {
		if allowed {
			ids := []uint32{pid, uint32(syscall.Gettid())}
			must(l.ReplaceAllowedPIDs(ids))
			must(ssl.ReplaceAllowedPIDs(ids))
		}
		child := exec.Command("sleep", "10")
		must(child.Start())
		defer child.Process.Kill()
		childPID := uint32(child.Process.Pid)
		checkPID(childPID, allowed)
		must(child.Process.Kill())
		_ = child.Wait()
		checkPID(childPID, false)
	}

	// A working read hook alone can mask a missing write hook.
	must(l.ReplaceEnabledProtocols([]model.Protocol{model.ProtoHTTP}))
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	must(err)
	defer listener.Close()
	if partial {
		m := l.objs.ActiveAcceptArgs
		must(m.Put(uint64(0), nefiTraceAcceptArgsT{}))
		liveAccept(t, l, listener.(*net.TCPListener), true)
		must(m.Delete(uint64(0)))
	}
	liveAccept(t, l, listener.(*net.TCPListener), false)
	client, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
	must(err)
	defer client.Close()
	server, err := listener.Accept()
	must(err)
	defer server.Close()
	must(server.SetReadDeadline(time.Now().Add(3 * time.Second)))
	request := []byte("GET /test HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
	in := make([]byte, len(request))
	tx, err := client.(*net.TCPConn).SyscallConn()
	must(err)
	rx, err := server.(*net.TCPConn).SyscallConn()
	must(err)
	run := func(poll func(func(uintptr) bool) error, call func(int) (int, error)) {
		t.Helper()
		var n int
		var callErr error
		must(poll(func(fd uintptr) bool {
			n, callErr = call(int(fd))
			return callErr != unix.EAGAIN
		}))
		must(callErr)
		if n != len(request) {
			t.Fatalf("short loopback I/O: %d", n)
		}
	}
	var record EventRecord
	var submitted uint64
	var cookies [2]uint64
	if tracking {
		for i, raw := range []syscall.RawConn{tx, rx} {
			must(raw.Control(func(fd uintptr) {
				cookies[i], err = unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_COOKIE)
			}))
			must(err)
		}
	}
	for _, method := range []string{"read/write", "sendmsg/recvmsg", "readv/writev", "split4", "split32", "sendto/recvfrom"} {
		captured := request
		switch method {
		case "read/write":
			_, err = client.Write(request)
			must(err)
			_, err = io.ReadFull(server, in)
			must(err)
		case "readv/writev":
			run(tx.Write, func(fd int) (int, error) { return unix.Writev(fd, [][]byte{request}) })
			run(rx.Read, func(fd int) (int, error) { return unix.Readv(fd, [][]byte{in}) })
		case "split4", "split32":
			// Do not let a contiguous source or stale receive buffer mask an overread.
			n := 4
			if method == "split32" {
				n = 32
				captured = request[:n]
			}
			first := slices.Clone(request[:n])
			dst := make([]byte, n)
			run(tx.Write, func(fd int) (int, error) { return unix.Writev(fd, [][]byte{first, request[n:]}) })
			run(rx.Read, func(fd int) (int, error) { return unix.Readv(fd, [][]byte{dst, in[n:]}) })
		case "sendmsg/recvmsg":
			run(tx.Write, func(fd int) (int, error) { return unix.SendmsgN(fd, request, nil, nil, 0) })
			run(rx.Read, func(fd int) (int, error) {
				n, _, _, _, err := unix.Recvmsg(fd, in, nil, 0)
				return n, err
			})
		case "sendto/recvfrom":
			run(tx.Write, func(fd int) (int, error) { return len(request), unix.Sendto(fd, request, 0, nil) })
			run(rx.Read, func(fd int) (int, error) {
				n, _, err := unix.Recvfrom(fd, in, 0)
				return n, err
			})
		}
		if !slices.Contains(want, method) {
			submitted += 2
		}
		stats, err := l.BPFStats()
		must(err)
		if stats.MainEventsSubmitted != submitted {
			t.Fatalf("%s: expected %d cumulative events, got %d", method, submitted, stats.MainEventsSubmitted)
		}
		for dir, v := range stats.IO[model.ProtoHTTP] {
			if v.Submitted != submitted/2 || v.Bytes != submitted/2*uint64(len(request)) || v.Failed != 0 {
				t.Fatalf("%s: direction %d counted capture length instead of syscall bytes: %+v", method, dir, v)
			}
		}
		if slices.Contains(want, method) {
			continue
		}
		l.reader.SetDeadline(time.Now().Add(3 * time.Second))
		for _, direction := range []uint8{0, 1} {
			must(l.ReadInto(&record))
			event := &record.Event
			if tracking {
				p := record.TCP
				if !p.Present || p.Cookie != cookies[direction] || p.Bytes != uint32(len(request)) ||
					p.Position[direction] != (submitted/2-1)*uint64(len(request)) || p.Position[1-direction] != 0 ||
					p.Ambiguous != (method == "split4" || method == "split32") {
					t.Fatalf("%s direction=%d cookie_match=%t position=%v bytes=%d ambiguous=%t", method, direction,
						p.Cookie == cookies[direction], p.Position, p.Bytes, p.Ambiguous)
				}
			}
			if len(record.raw.RawSample) != header+len(captured) || !slices.Equal(event.Payload(), captured) {
				t.Fatalf("%s: wrong capture length or content", method)
			}
			if event.PID != pid || event.Protocol != model.ProtoHTTP || event.Direction != direction {
				t.Fatalf("%s: want HTTP direction %d for self, got pid=%d protocol=%v direction=%d",
					method, direction, event.PID, event.Protocol, event.Direction)
			}
		}
	}
	if tracking {
		before, err := l.BPFStats()
		must(err)
		must(l.ReplaceEnabledProtocols(nil))
		_, err = client.Write(request)
		must(err)
		_, err = io.ReadFull(server, in)
		must(err)
		after, err := l.BPFStats()
		must(err)
		for dir, v := range after.Traffic {
			if v.Calls != before.Traffic[dir].Calls+1 || v.Bytes != before.Traffic[dir].Bytes+uint64(len(request)) ||
				after.MainEventsSubmitted != before.MainEventsSubmitted {
				t.Fatalf("disabled detail changed socket accounting in direction %d", dir)
			}
		}
		must(l.ReplaceEnabledProtocols([]model.Protocol{model.ProtoHTTP}))
		// An unknown first write must count without creating a detail event.
		unknown, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
		must(err)
		defer unknown.Close()
		peer, err := listener.Accept()
		must(err)
		defer peer.Close()
		must(peer.SetReadDeadline(time.Now().Add(3 * time.Second)))
		_, err = unknown.Write([]byte{1, 2, 3})
		must(err)
		_, err = io.ReadFull(peer, in[:3])
		must(err)
		unclassified, err := l.BPFStats()
		must(err)
		for dir, v := range unclassified.Traffic {
			if v.Calls != after.Traffic[dir].Calls+1 || v.Bytes != after.Traffic[dir].Bytes+3 || unclassified.IO != after.IO {
				t.Fatalf("unclassified socket traffic in direction %d was miscounted", dir)
			}
		}
	}
	if partial {
		before, err := l.BPFStats()
		must(err)
		for dir, m := range []*ciliumebpf.Map{l.objs.ActiveSendArgs, l.objs.ActiveRecvArgs} {
			must(m.Put(uint64(0), make([]byte, m.ValueSize())))
			_, err = client.Write(request)
			must(err)
			_, err = io.ReadFull(server, in)
			must(err)
			must(m.Delete(uint64(0)))
			l.reader.SetDeadline(time.Now().Add(3 * time.Second))
			must(l.ReadInto(&record))
			after, err := l.BPFStats()
			must(err)
			want := before.ArgsFailures
			want.Full++
			if after.ArgsFailures != want || after.MainEventsSubmitted != before.MainEventsSubmitted+1 ||
				after.MainRingbufReserveFailed != before.MainRingbufReserveFailed || int(record.Event.Direction) == dir {
				t.Fatalf("saturating direction %d affected peer or loss accounting: %+v", dir, after.ArgsFailures)
			}
			before = after
		}
	}
	if !partial && os.Getenv("NEFI_TEST_BURST") == "1" {
		t.Run("burst", func(t *testing.T) { liveBurst(t, l, client, server, request) })
		t.Run("retry-capacity", func(t *testing.T) { liveRetryCapacity(t, l, client, server, request) })
	}
	if !partial {
		before, err := l.BPFStats()
		must(err)
		liveUprobeRecords(t, l, ssl, grpc)
		after, err := l.BPFStats()
		must(err)
		if before.IO != after.IO || before.Traffic != after.Traffic || after.GRPCEventsSubmitted-before.GRPCEventsSubmitted != 2 ||
			after.SSLEventsSubmitted-before.SSLEventsSubmitted != 6 {
			t.Fatal("uprobe records lost or counted as socket I/O")
		}
		t.Run("body", func(t *testing.T) { liveBody(t, l, client, server) })
		if tracking {
			// Queue the FIN before reading; the EOF marker isn't a payload byte.
			must(server.SetReadDeadline(time.Now().Add(3 * time.Second)))
			_, err = client.Write(request)
			must(err)
			must(client.(*net.TCPConn).CloseWrite())
			_, err = io.ReadFull(server, in)
			must(err)
			l.reader.SetDeadline(time.Now().Add(3 * time.Second))
			for dir := range 2 {
				must(l.ReadInto(&record))
				if int(record.Event.Direction) != dir || record.TCP.Ambiguous || record.TCP.Bytes != uint32(len(request)) {
					t.Fatal("FIN changed payload length or continuity")
				}
			}
			t.Run("protocols", func(t *testing.T) { liveProtocols(t, l, listener) })
			t.Run("dns", func(t *testing.T) { liveDNS(t, l) })
			if testOpenSSL {
				t.Run("openssl", func(t *testing.T) { liveOpenSSL(t, l, ssl) })
				if path := os.Getenv("NEFI_TEST_OPENSSL_CLIENT"); path != "" {
					t.Run("openssl-client", func(t *testing.T) { liveOpenSSLClient(t, l, ssl, path) })
				}
			}
			if paths := os.Getenv("NEFI_TEST_GOTLS"); paths != "" {
				t.Run("gotls", func(t *testing.T) { liveGoTLS(t, l, ssl, paths) })
			}
		}
	}
}

// Go normally uses accept4. Issue both syscalls directly so that a missing
// legacy entry or exit cannot hide behind successful client-side capture.
func liveAccept(t *testing.T, l *Loader, listener *net.TCPListener, saturated bool) {
	t.Helper()
	raw, err := listener.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	before, err := l.BPFStats()
	if err != nil {
		t.Fatal(err)
	}
	for _, call := range []uintptr{unix.SYS_ACCEPT, unix.SYS_ACCEPT4} {
		client, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		var peer unix.RawSockaddrInet4
		length := uint32(unix.SizeofSockaddrInet4)
		var accepted uintptr
		var errno unix.Errno
		err = raw.Control(func(fd uintptr) {
			accepted, _, errno = unix.Syscall6(call, fd, uintptr(unsafe.Pointer(&peer)), uintptr(unsafe.Pointer(&length)), 0, 0, 0)
		})
		if err != nil || errno != 0 {
			t.Fatalf("accept syscall %d: %v, %v", call, err, errno)
		}
		defer unix.Close(int(accepted))
		key := uint64(os.Getpid())<<32 | uint64(accepted)
		var socket uint8
		if err := l.objs.SocketFds.Lookup(key, &socket); err != nil || socket != 1 {
			t.Fatalf("accept syscall %d: missing socket registration (%v)", call, err)
		}
		var info nefiTraceConnInfoT
		err = l.objs.ConnInfo.Lookup(key, &info)
		if saturated {
			if !errors.Is(err, ciliumebpf.ErrKeyNotExist) {
				t.Fatalf("accept syscall %d: unexpected peer on failed admission (%v)", call, err)
			}
			continue
		}
		if err != nil || info.RemoteIp != 0x7f000001 ||
			int(info.RemotePort) != client.LocalAddr().(*net.TCPAddr).Port {
			t.Fatalf("accept syscall %d: incorrect endpoint (%v)", call, err)
		}
	}
	after, err := l.BPFStats()
	want := before.ArgsFailures
	if saturated {
		want.Full += 2
	}
	if err != nil || after.ArgsFailures != want || after.IO != before.IO || after.Traffic != before.Traffic {
		t.Fatalf("accept accounting: %v, failures=%+v want=%+v", err, after.ArgsFailures, want)
	}
}

// Replay the footprint of header-only retries without shipping a retry path.
// A pinned HTTP continuation already produces the exact 64-byte sample.
// With the reader stopped there is no scheduling race between output calls.
func liveRetryCapacity(t *testing.T, l *Loader, client, server net.Conn, request []byte) {
	large := make([]byte, model.MaxMsgSize)
	copy(large, "GET /long HTTP/1.1\r\nX: ")
	copy(large[len(large)-4:], "\r\n\r\n")
	continuation := make([]byte, len(large))
	dst := make([]byte, len(large))
	sendPair := func(data []byte) {
		t.Helper()
		if n, err := client.Write(data); err != nil || n != len(data) {
			t.Fatalf("write: %d %v", n, err)
		}
		if n, err := server.Read(dst); err != nil || n != len(data) {
			t.Fatalf("read: %d %v", n, err)
		}
	}
	const attempts = 20
	usable := l.reader.BufferSize() - 1
	stride := ringRecordBytes(64 + len(large))
	full := usable / stride
	if full%2 != 0 {
		t.Skip("fixture needs an even number of full-size records")
	}
	for _, retry := range []bool{false, true} {
		l.reader.SetDeadline(time.Now().Add(5 * time.Second))
		for range full / 2 {
			sendPair(large)
		}
		for range attempts / 2 {
			sendPair(large)
			if retry {
				sendPair(continuation)
			}
		}
		for range attempts / 2 {
			sendPair(request)
		}
		if err := l.reader.Flush(); err != nil {
			t.Fatal(err)
		}
		var rec EventRecord
		var headers, metadata, small int
		for {
			err := l.ReadInto(&rec)
			if errors.Is(err, ringbuf.ErrFlushed) {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			switch len(rec.Event.Payload()) {
			case len(large):
				headers++
			case 0:
				metadata++
			case len(request):
				small++
			default:
				t.Fatal("unexpected replay record")
			}
		}
		remaining := usable - full*stride
		wantMeta := 0
		if retry {
			wantMeta = min(attempts, remaining/ringRecordBytes(64))
			remaining -= wantMeta * ringRecordBytes(64)
		}
		t.Logf("retry=%t full=%d metadata=%d small=%d", retry, headers, metadata, small)
		if headers != full || metadata != wantMeta || small != min(attempts, remaining/ringRecordBytes(64+len(request))) {
			t.Fatal("unexpected contention between record sizes")
		}
	}
}

// Match the Go register ABI at the two write entry points without probing
// any application. The noinline calls keep actual uprobe targets in the ELF.
//
//go:noinline
func fixtureTLSWrite(_ uintptr, data []byte) { runtime.KeepAlive(data) }

//go:noinline
func fixtureTLSReturn(n int) { runtime.KeepAlive(n) }

//go:noinline
func fixtureWriteHeader(_ uintptr, stream uint32, end bool, fields []hpack.HeaderField) {
	runtime.KeepAlive(fields)
}

func liveUprobeRecords(t *testing.T, l *Loader, ssl *SSLLoader, grpc *GRPCLoader) {
	pid := os.Getpid()
	if err := grpc.ReplaceAllowedPIDs([]uint32{uint32(pid)}); err != nil {
		t.Fatal(err)
	}
	exe, err := link.OpenExecutable("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	for symbol, prog := range map[string]*ciliumebpf.Program{
		"fixtureTLSWrite":    ssl.objs.UprobeGoTlsWriteEntry,
		"fixtureTLSReturn":   ssl.objs.UprobeGoTlsWriteRet,
		"fixtureWriteHeader": grpc.objs.ProbeLoopyWriterWriteHeader,
	} {
		probe, err := exe.Uprobe("github.com/gihongjo/nefi/internal/agent/ebpf."+symbol, prog, &link.UprobeOptions{PID: pid})
		if err != nil {
			t.Fatal(err)
		}
		defer probe.Close()
	}
	var rec EventRecord
	check := func(proto model.Protocol, fd uint32, want []byte) {
		t.Helper()
		l.reader.SetDeadline(time.Now().Add(2 * time.Second))
		if err := l.ReadInto(&rec); err != nil {
			t.Fatal(err)
		}
		e := &rec.Event
		if e.PID != uint32(pid) || e.Protocol != proto || e.FD != fd || int(e.MsgSize) != len(want) ||
			!slices.Equal(e.Payload(), want[:min(len(want), model.MaxMsgSize)]) {
			t.Fatalf("unexpected %s uprobe record: protocol=%v size=%d", proto, e.Protocol, e.MsgSize)
		}
	}
	page := os.Getpagesize()
	area, err := unix.Mmap(-1, 0, 3*page, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Munmap(area)
	if err := unix.Mprotect(area[2*page:], unix.PROT_NONE); err != nil {
		t.Fatal(err)
	}
	for i := range area[:2*page] {
		area[i] = byte(i*17 + 1)
	}
	key := sslTraceSslConnKeyT{Pid: uint32(pid), Go: 1, Ssl: 1}
	if err := ssl.objs.SslConnFds.Put(key, sslTraceSslBindingT{Generation: 1, Fd: 9}); err != nil {
		t.Fatal(err)
	}
	defer ssl.objs.SslConnFds.Delete(key)
	fixtureTLSWrite(1, area[:100])
	fixtureTLSReturn(0)
	fixtureTLSWrite(1, area[:100])
	fixtureTLSReturn(37)
	check(model.ProtoTLS, 9, area[:37])
	if rec.TLS.Ordinal != 1 {
		t.Fatal("failed write consumed ordinal")
	}
	for _, size := range []int{4097, 4096, 4095, 100, 1} {
		data := area[2*page-size : 2*page]
		fixtureTLSWrite(1, data)
		fixtureTLSReturn(size)
		check(model.ProtoTLS, 9, data)
	}
	fixtureWriteHeader(1, 7, true, []hpack.HeaderField{
		{Name: ":path", Value: "/fixture/Call"}, {Name: "grpc-status", Value: "0"},
	})
	check(model.ProtoGRPCHeader, 7, []byte(":path\x00/fixture/Call\x00"))
	check(model.ProtoGRPCHeader, 7, []byte("grpc-status\x000\x00"))
}

// Isolate kernel submission and packed decoding from enrichment and gRPC.
// Pause once to verify the loss counter, then resume with an active reader.
func liveBurst(t *testing.T, l *Loader, client, server net.Conn, request []byte) {
	type result struct {
		read uint64
		err  error
	}
	in := make([]byte, len(request))
	var pausedCapacity uint64
	stride := ringRecordBytes(64 + len(request))
	capacity := (l.reader.BufferSize() - 1) / stride
	for _, tc := range []struct {
		name   string
		pairs  int
		paused bool
	}{
		{"paused", capacity/2 + 512, true},
		{"active", max(capacity, 10000), false},
	} {
		before, err := l.BPFStats()
		if err != nil {
			t.Fatal(err)
		}
		l.TakeRingPeak()
		deadline := time.Now().Add(10 * time.Second)
		l.reader.SetDeadline(deadline)
		if err := client.SetWriteDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		if err := server.SetReadDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		done := make(chan result, 1)
		drain := func() {
			var record EventRecord
			var read uint64
			for {
				if err := l.ReadInto(&record); err != nil {
					done <- result{read, err}
					return
				}
				read++
			}
		}
		start := time.Now()
		if !tc.paused {
			go drain()
		}
		for range tc.pairs {
			if _, err := client.Write(request); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(server, in); err != nil {
				t.Fatal(err)
			}
		}
		if err := l.reader.Flush(); err != nil {
			t.Fatal(err)
		}
		if tc.paused {
			drain()
		}
		got := <-done
		elapsed := time.Since(start)
		if !errors.Is(got.err, ringbuf.ErrFlushed) {
			t.Fatal(got.err)
		}
		after, err := l.BPFStats()
		if err != nil {
			t.Fatal(err)
		}
		submitted := after.MainEventsSubmitted - before.MainEventsSubmitted
		failed := after.MainRingbufReserveFailed - before.MainRingbufReserveFailed
		t.Logf("burst=%s ring_bytes=%d attempts=%d read=%d reserve_failed=%d elapsed=%s",
			tc.name, l.reader.BufferSize(), tc.pairs*2, got.read, failed, elapsed)
		if got.read != submitted || submitted+failed != uint64(tc.pairs*2) {
			t.Fatalf("unaccounted events: submitted=%d", submitted)
		}
		for dir, v := range after.IO[model.ProtoHTTP] {
			prev := before.IO[model.ProtoHTTP][dir]
			if after.Traffic[dir].Calls-before.Traffic[dir].Calls != uint64(tc.pairs) ||
				after.Traffic[dir].Bytes-before.Traffic[dir].Bytes != uint64(tc.pairs*len(request)) {
				t.Fatalf("direction %d: ring pressure affected socket totals", dir)
			}
			if v.Submitted-prev.Submitted+v.Failed-prev.Failed != uint64(tc.pairs) ||
				v.Bytes-prev.Bytes != uint64(tc.pairs*len(request)) ||
				v.FailedBytes-prev.FailedBytes != (v.Failed-prev.Failed)*uint64(len(request)) {
				t.Fatalf("direction %d: invalid I/O accounting", dir)
			}
		}
		if tc.paused {
			if submitted == 0 || failed == 0 {
				t.Fatal("expected a full ring with both submitted and failed events")
			}
			peak := l.TakeRingPeak()
			if submitted != uint64(capacity) || peak.Bytes != uint32(submitted)*uint32(stride) || peak.HeadProtocol != model.ProtoHTTP || int(peak.HeadCaptureBytes) != len(request) {
				t.Fatalf("unexpected full-ring peak: %+v", peak)
			}
			pausedCapacity = submitted
		} else if submitted <= pausedCapacity {
			t.Fatal("active reader did not drain more than one ring")
		}
	}
}
