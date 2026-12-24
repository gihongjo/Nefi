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
	"github.com/gihongjo/nefi/internal/model"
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
	l, err := newLoader(spec)
	must(err)
	defer l.Close()
	if !slices.Equal(l.UnavailableGroups(), want) || len(l.links) != 24-4*len(want) {
		t.Fatalf("unavailable=%v links=%d, expected unavailable=%v", l.UnavailableGroups(), len(l.links), want)
	}
	ssl, err := NewSSLLoader(l.EventsMap(), l.EventStatsMap(), l.ConnInfoMap())
	must(err)
	defer ssl.Close()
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
	for _, method := range []string{"read/write", "sendmsg/recvmsg", "readv/writev", "sendto/recvfrom"} {
		switch method {
		case "read/write":
			_, err = client.Write(request)
			must(err)
			_, err = io.ReadFull(server, in)
			must(err)
		case "readv/writev":
			run(tx.Write, func(fd int) (int, error) { return unix.Writev(fd, [][]byte{request}) })
			run(rx.Read, func(fd int) (int, error) { return unix.Readv(fd, [][]byte{in}) })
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
			if event.PID != pid || event.Protocol != model.ProtoHTTP || event.Direction != direction {
				t.Fatalf("%s: want HTTP direction %d for self, got pid=%d protocol=%v direction=%d",
					method, direction, event.PID, event.Protocol, event.Direction)
			}
		}
	}
}
