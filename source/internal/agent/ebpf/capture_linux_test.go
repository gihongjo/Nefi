package ebpf

import (
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"testing"
	"time"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/gihongjo/nefi/internal/model"
)

// Requires the host PID namespace, tracefs and permission to load/attach BPF.
// Only this test's own processes and loopback traffic are allowlisted.
func TestLiveCapture(t *testing.T) {
	if os.Getenv("NEFI_TEST_LIVE_BPF") != "1" {
		t.Skip("set NEFI_TEST_LIVE_BPF=1 on a test worker")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	l, err := New()
	must(err)
	defer l.Close()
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
	_, err = client.Write(request)
	must(err)
	_, err = io.ReadFull(server, make([]byte, len(request)))
	must(err)
	l.reader.SetDeadline(time.Now().Add(3 * time.Second))
	var record EventRecord
	for _, direction := range []uint8{0, 1} {
		must(l.ReadInto(&record))
		event := &record.Event
		if event.PID != pid || event.Protocol != model.ProtoHTTP || event.Direction != direction {
			t.Fatalf("want HTTP direction %d for self, got pid=%d protocol=%v direction=%d",
				direction, event.PID, event.Protocol, event.Direction)
		}
	}
	stats, err := l.BPFStats()
	must(err)
	if stats.MainEventsSubmitted != 2 {
		t.Fatalf("want exactly one write and one read, got %d events", stats.MainEventsSubmitted)
	}
}
