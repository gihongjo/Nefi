//go:build nefi_diagnostic

package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	nefiv1 "github.com/gihongjo/nefi/gen/go/nefi/v1"
	"github.com/gihongjo/nefi/internal/model"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
)

const (
	controlAddress = "127.0.0.1:18081"
	sinkAddress    = "127.0.0.1:18082"
	receiptAddress = "127.0.0.1:18083"
)

type lossCase struct {
	Stage                              string
	Events, Millis, Size               int
	Reconnect, Missing, Light, Offline bool
	Boundary                           bool
	Children                           int
	PauseMS                            int
	Split                              bool
	Body                               bool
	Mixed                              bool
	DNS                                bool
	Transactions                       bool
	Protocols                          bool
}

// Replace every tenth HTTP pair with a loopback UDP query. Its transaction
// ID encodes the pair index, so ordering can be checked across protocols.
const dnsQuery = "\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07fixture\x04test\x00\x00\x01\x00\x01"
const dnsStride = 10

type trafficTiming struct {
	ElapsedUS, SourceCPUUS int64
}

// Socket tracepoints run in the source's context, outside the agent cgroup.
// RUSAGE_SELF excludes the separate collector process sharing this cgroup.
func sourceCPU(t *testing.T, who int) int64 {
	var usage unix.Rusage
	requireOK(t, unix.Getrusage(who, &usage))
	return (usage.Utime.Nano() + usage.Stime.Nano()) / 1000
}

func requireOK(t *testing.T, err error) {
	if err != nil {
		t.Helper()
		t.Fatal(err)
	}
}

// The generator and sink run as distinct processes in a different CPU cgroup
// from the agent. Only the generator is allowlisted. No external listeners.
func TestLossSource(t *testing.T) {
	if os.Getenv("NEFI_LOSS_ROLE") != "fixture" {
		t.Skip()
	}
	listener, err := net.Listen("tcp4", controlAddress)
	requireOK(t, err)
	defer listener.Close()
	control, err := listener.Accept()
	requireOK(t, err)
	defer control.Close()
	out, in := json.NewEncoder(control), json.NewDecoder(control)
	requireOK(t, out.Encode(os.Getpid()))
	for {
		var c lossCase
		if err := in.Decode(&c); err == io.EOF {
			return
		} else {
			requireOK(t, err)
		}
		var timing trafficTiming
		if c.Children > 0 {
			before := sourceCPU(t, unix.RUSAGE_CHILDREN)
			timing.ElapsedUS = childTraffic(t, c, out, in)
			timing.SourceCPUUS = sourceCPU(t, unix.RUSAGE_CHILDREN) - before
		} else {
			before := sourceCPU(t, unix.RUSAGE_SELF)
			if c.Protocols {
				timing.ElapsedUS = generateProtocols(t, c)
			} else {
				timing.ElapsedUS = generateTraffic(t, c, 0)
			}
			timing.SourceCPUUS = sourceCPU(t, unix.RUSAGE_SELF) - before
		}
		requireOK(t, out.Encode(timing))
	}
}

// Each child has a separate PID, TCP connection and disjoint sequence range.
// Start the clock only when the agent has registered every child PID.
func childTraffic(t *testing.T, c lossCase, out *json.Encoder, in *json.Decoder) int64 {
	if c.Children > 16 || c.Events%(2*c.Children) != 0 {
		t.Fatal("invalid child count")
	}
	count := c.Children
	c.Events /= count
	c.Children = 0
	b, err := json.Marshal(c)
	requireOK(t, err)
	var cmds []*exec.Cmd
	var pids []uint32
	var gates []io.WriteCloser
	for i := range count {
		cmd := exec.Command(os.Args[0], "-test.run=^TestLossChild$", "-test.timeout=20s")
		cmd.Env = append(os.Environ(), "NEFI_CHILD_CASE="+string(b), "NEFI_CHILD_INDEX="+strconv.Itoa(i))
		gate, err := cmd.StdinPipe()
		requireOK(t, err)
		requireOK(t, cmd.Start())
		defer cmd.Process.Kill()
		cmds = append(cmds, cmd)
		pids = append(pids, uint32(cmd.Process.Pid))
		gates = append(gates, gate)
	}
	requireOK(t, out.Encode(pids))
	var ready bool
	requireOK(t, in.Decode(&ready))
	if !ready {
		t.Fatal("children not registered")
	}
	start := time.Now()
	for _, gate := range gates {
		_, err := gate.Write([]byte{1})
		requireOK(t, err)
		gate.Close()
	}
	for _, cmd := range cmds {
		requireOK(t, cmd.Wait())
	}
	return time.Since(start).Microseconds()
}

func TestLossChild(t *testing.T) {
	if os.Getenv("NEFI_LOSS_ROLE") != "fixture" || os.Getenv("NEFI_CHILD_CASE") == "" {
		t.Skip()
	}
	var c lossCase
	requireOK(t, json.Unmarshal([]byte(os.Getenv("NEFI_CHILD_CASE")), &c))
	index, err := strconv.Atoi(os.Getenv("NEFI_CHILD_INDEX"))
	requireOK(t, err)
	var gate [1]byte
	_, err = io.ReadFull(os.Stdin, gate[:])
	requireOK(t, err)
	generateTraffic(t, c, index*c.Events/2)
}

func generateTraffic(t *testing.T, c lossCase, offset int) int64 {
	if c.Size < 50 || c.Size > 4096 || c.Events < 2 || c.Events%2 != 0 || c.Events > 3000000 || c.Millis < 1 || c.Millis > 60000 {
		t.Fatal("invalid load profile")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	requireOK(t, err)
	defer listener.Close()
	open := func() (net.Conn, net.Conn) {
		tx, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
		requireOK(t, err)
		rx, err := listener.Accept()
		requireOK(t, err)
		return tx, rx
	}
	tx, rx := open()
	defer func() { tx.Close(); rx.Close() }()
	// Keep the byte after the I/O resident for the throughput control. A
	// separate boundary test checks whether capture depends on this byte.
	var buf, dst []byte
	if c.Boundary {
		// The last byte of the synthetic I/O is the last readable byte.
		// Neither the generator nor the client reads beyond the slice.
		page := os.Getpagesize()
		area, err := unix.Mmap(-1, 0, 4*page, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
		requireOK(t, err)
		defer unix.Munmap(area)
		requireOK(t, unix.Mprotect(area[page:2*page], unix.PROT_NONE))
		requireOK(t, unix.Mprotect(area[3*page:], unix.PROT_NONE))
		buf, dst = area[page-c.Size:page:page], area[3*page-c.Size:3*page:3*page]
	} else {
		buf, dst = make([]byte, c.Size+1), make([]byte, c.Size+1)
		buf[c.Size], dst[c.Size] = 1, 1
		buf, dst = buf[:c.Size], dst[:c.Size]
	}
	for i := range buf {
		buf[i] = 'x'
	}
	copy(buf, "GET /00000000 HTTP/1.1\r\nHost: fixture\r\nX: ")
	copy(buf[len(buf)-4:], "\r\n\r\n")
	var reply []byte
	if c.Transactions {
		if c.Events%4 != 0 || c.Size < 64 || c.Body || c.Mixed || c.DNS || c.Children > 0 || c.Reconnect {
			t.Fatal("invalid transaction case")
		}
		reply = make([]byte, len(buf))
		copy(reply, buf)
		copy(reply, "HTTP/1.1 204 00000000\r\nX: ")
	}
	if c.Mixed {
		if c.Size != 4096 || c.Body {
			t.Fatal("invalid mixed fixture")
		}
		copy(buf, "PUT /00000000 HTTP/1.1\r\nHost: fixture\r\nContent-Length: 3968\r\nContent-Type: text/plain\r\nX: ")
		copy(buf[124:], "\r\n\r\n")
	}
	// Each PUT occupies 50 contiguous 4 KiB I/Os: a padded header followed
	// by exactly 49 body segments. Reuse the connection for the next PUT.
	const header = "PUT /00000000 HTTP/1.1\r\nHost: fixture\r\nContent-Length: 200704\r\nX: "
	if c.Body && (c.Size != 4096 || c.Events%100 != 0 || c.Children != 0 || c.Reconnect) {
		t.Fatal("invalid body fixture")
	}
	pairs := c.Events / 2
	var dnsTx, dnsRx *net.UDPConn
	var query []byte
	if c.DNS {
		if pairs%dnsStride != 0 || pairs > 65535 || c.Size != 4096 || c.Children != 0 || c.Body || c.Mixed {
			t.Fatal("invalid DNS fixture")
		}
		dnsRx, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		requireOK(t, err)
		defer dnsRx.Close()
		requireOK(t, dnsRx.SetReadDeadline(time.Now().Add(10*time.Second)))
		dnsTx, err = net.DialUDP("udp4", nil, dnsRx.LocalAddr().(*net.UDPAddr))
		requireOK(t, err)
		defer dnsTx.Close()
		query = []byte(dnsQuery)
	}
	window := time.Duration(c.Millis) * time.Millisecond
	start := time.Now()
	for i := range pairs {
		// Absolute deadlines avoid accumulating a timer tick per request.
		if delay := time.Until(start.Add(window * time.Duration(i) / time.Duration(pairs))); delay > 0 {
			time.Sleep(delay)
		}
		if c.Reconnect && i > 0 {
			tx.Close()
			rx.Close()
			tx, rx = open()
		}
		if c.DNS && (i+1)%dnsStride == 0 {
			binary.BigEndian.PutUint16(query, uint16(i))
			if n, err := dnsTx.Write(query); err != nil || n != len(query) {
				t.Fatalf("UDP write n=%d err=%v", n, err)
			}
			// An unconnected socket has no connect/accept entry. Use
			// recvfrom so the receiver is observed as a socket too.
			if n, _, err := dnsRx.ReadFromUDPAddrPort(dst); err != nil || n != len(query) {
				t.Fatalf("UDP read n=%d err=%v", n, err)
			}
			continue
		}
		if c.Body {
			if i%50 == 0 {
				copy(buf, header)
			} else {
				copy(buf, "body:")
			}
		}
		from, to, data, seq := tx, rx, buf, 5
		if c.Transactions && i%2 != 0 {
			from, to, data, seq = rx, tx, reply, 13
		}
		n := strconv.AppendInt(data[seq:seq], int64(10000000+offset+i), 10)
		if len(n) != 8 {
			t.Fatal("sequence out of range")
		}
		if n, err := from.Write(data); err != nil || n != len(buf) {
			t.Fatalf("short write n=%d err=%v", n, err)
		}
		// A split read would invalidate the two-syscall denominator.
		if n, err := to.Read(dst); err != nil || n != len(buf) {
			t.Fatalf("short read n=%d err=%v", n, err)
		}
	}
	return time.Since(start).Microseconds()
}

// Compare ordered event identifiers, not just message counts. Never log payloads.
type receipt struct{ Count, Order, Bytes, Headers uint64 }

func (r *receipt) add(timestamp uint64, direction, size uint32, method string, protocol uint32, latency uint64) {
	r.Count++
	r.Bytes += uint64(size)
	if method != "" {
		r.Headers++
	}
	r.Order = (r.Order ^ timestamp ^ (uint64(direction) << 63) ^ (uint64(protocol) << 48) ^ latency) * 1099511628211
}

type diagnosticSink struct {
	nefiv1.UnimplementedNefiCollectorServer
	done chan receipt
}

func (s *diagnosticSink) SendEvents(stream nefiv1.NefiCollector_SendEventsServer) error {
	var got receipt
	for {
		ev, err := stream.Recv()
		if err == io.EOF {
			s.done <- got
			return stream.SendAndClose(&nefiv1.CollectSummary{})
		}
		if err != nil {
			return err
		}
		if ev.Namespace != "fixture" || ev.PodName != "generator" ||
			(ev.HttpMethod != "GET" && ev.HttpMethod != "PUT" && ev.HttpMethod != "") || len(ev.Payload) != 0 {
			return fmt.Errorf("unexpected synthetic event metadata")
		}
		if ev.Protocol == uint32(model.ProtoDNS) && (ev.MsgSize != uint32(len(dnsQuery)) ||
			ev.SemanticOperation != "A" || ev.SemanticResource != "fixture.test") {
			return fmt.Errorf("incorrect DNS metadata")
		}
		got.add(ev.TimestampNs, ev.Direction, ev.MsgSize, ev.HttpMethod, ev.Protocol, ev.LatencyNs)
	}
}

func TestLossSink(t *testing.T) {
	if os.Getenv("NEFI_LOSS_ROLE") != "fixture" {
		t.Skip()
	}
	receipts, err := net.Listen("tcp4", receiptAddress)
	requireOK(t, err)
	defer receipts.Close()
	sink := &diagnosticSink{done: make(chan receipt, 1)}
	for {
		control, err := receipts.Accept()
		requireOK(t, err)
		// Offline trials intentionally start the collector only after capture.
		listener, err := net.Listen("tcp4", sinkAddress)
		requireOK(t, err)
		server := grpc.NewServer()
		nefiv1.RegisterNefiCollectorServer(server, sink)
		go server.Serve(listener)
		requireOK(t, json.NewEncoder(control).Encode(true))
		got := <-sink.done
		server.GracefulStop()
		requireOK(t, json.NewEncoder(control).Encode(got))
		control.Close()
	}
}
