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
	var want []string
	if partial {
		// Force a load error in one optional program before any attachment.
		spec.Programs["tp_sys_exit_sendmsg"].Instructions = nil
		want = []string{"sendmsg/recvmsg"}
	}
	l, err := loadWithCapture(spec, CaptureOptions{})
	must(err)
	defer l.Close()
	if !slices.Equal(l.UnavailableGroups(), want) || len(l.links) != 24-4*len(want) {
		t.Fatalf("unavailable=%v links=%d, expected unavailable=%v", l.UnavailableGroups(), len(l.links), want)
	}
	ssl, err := NewSSLLoader(l.EventsMap(), l.EventStatsMap(), l.ConnInfoMap())
	must(err)
	defer ssl.Close()
	grpc, err := NewGRPCLoader(l.EventsMap(), l.EventStatsMap(), nil)
	must(err)
	defer grpc.Close()
	for name, prog := range map[string]*ciliumebpf.Program{
		"sched_process_fork": ssl.objs.TpSchedProcessForkSsl,
		"sched_process_exit": ssl.objs.TpSchedProcessExitSsl,
	} {
		lnk, err := link.Tracepoint("sched", name, prog, nil)
		must(err)
		defer lnk.Close()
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
		if slices.Contains(want, method) {
			continue
		}
		l.reader.SetDeadline(time.Now().Add(3 * time.Second))
		for _, direction := range []uint8{0, 1} {
			must(l.ReadInto(&record))
			event := &record.Event
			if len(record.raw.RawSample) != 64+len(captured) || !slices.Equal(event.Payload(), captured) {
				t.Fatalf("%s: wrong capture length or content", method)
			}
			if event.PID != pid || event.Protocol != model.ProtoHTTP || event.Direction != direction {
				t.Fatalf("%s: want HTTP direction %d for self, got pid=%d protocol=%v direction=%d",
					method, direction, event.PID, event.Protocol, event.Direction)
			}
		}
	}
	if !partial && os.Getenv("NEFI_TEST_BURST") == "1" {
		t.Run("burst", func(t *testing.T) { liveBurst(t, l, client, server, request) })
	}
	if !partial {
		liveUprobeRecords(t, l, ssl, grpc)
		t.Run("body", func(t *testing.T) { liveBody(t, l, client, server) })
	}
}

// Match the Go register ABI at the two write entry points without probing
// any application. The noinline calls keep actual uprobe targets in the ELF.
//
//go:noinline
func fixtureTLSWrite(_ uintptr, data []byte) { runtime.KeepAlive(data) }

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
	for _, size := range []int{4097, 4096, 4095, 100, 1} {
		data := area[2*page-size : 2*page]
		fixtureTLSWrite(1, data)
		check(model.ProtoTLS, 0, data)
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
