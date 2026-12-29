//go:build nefi_diagnostic

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	nefiv1 "github.com/gihongjo/nefi/gen/go/nefi/v1"
	agentebpf "github.com/gihongjo/nefi/internal/agent/ebpf"
	agentgrpc "github.com/gihongjo/nefi/internal/agent/grpc"
	agentmetrics "github.com/gihongjo/nefi/internal/agent/metrics"
	"github.com/gihongjo/nefi/internal/model"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
)

// One short, bounded run per Pod. Synthetic bytes stay local; retain only
// their digest, the actual return size and the monotonic call interval.
type validationOp struct {
	Side       string
	Inode      uint64
	FD         uint32
	N          int
	Start, End uint64
	Sum        string
}

type validationCase struct {
	Name string
	Ops  []validationOp
}

func validationClock(t *testing.T) uint64 {
	var ts unix.Timespec
	requireOK(t, unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts))
	return uint64(ts.Nano())
}

func validationWait(t *testing.T, file string) {
	t.Helper()
	deadline := time.Now().Add(80 * time.Second)
	for {
		if _, err := os.Stat(file); err == nil {
			return
		} else if !os.IsNotExist(err) || time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func validationIO(t *testing.T, tc *validationCase, conn *net.TCPConn, side string, write bool, chunks []string) {
	if conn == nil || len(chunks) == 0 {
		return
	}
	inode := oracleInode(t, conn)
	raw, err := conn.SyscallConn()
	requireOK(t, err)
	var fd uint32
	requireOK(t, raw.Control(func(f uintptr) { fd = uint32(f) }))
	if !write {
		chunks = []string{strings.Join(chunks, "")}
	}
	for _, chunk := range chunks {
		buf := make([]byte, len(chunk))
		if write {
			copy(buf, chunk)
		}
		for len(buf) > 0 {
			var n int
			start := validationClock(t)
			if write {
				n, err = conn.Write(buf)
			} else {
				n, err = conn.Read(buf)
			}
			end := validationClock(t)
			requireOK(t, err)
			if n <= 0 || !bytes.Equal(buf[:n], []byte(chunk[:n])) {
				t.Fatal("fixture stream mismatch")
			}
			op := validationOp{side, inode, fd, n, start, end, fmt.Sprintf("%x", sha256.Sum256(buf[:n]))}
			if !write {
				op.N = -n
			}
			tc.Ops = append(tc.Ops, op)
			buf, chunk = buf[n:], chunk[n:]
		}
	}
}

func validationExchange(t *testing.T, l *net.TCPListener, dest string, tc httpTruthCase) validationCase {
	var c, s *net.TCPConn
	var err error
	deadline := time.Now().Add(30 * time.Second)
	if dest != "" {
		conn, err := net.DialTimeout("tcp4", dest, 5*time.Second)
		requireOK(t, err)
		c = conn.(*net.TCPConn)
		defer c.Close()
		requireOK(t, c.SetDeadline(deadline))
	}
	if l != nil {
		requireOK(t, l.SetDeadline(deadline))
		s, err = l.AcceptTCP()
		requireOK(t, err)
		defer s.Close()
		requireOK(t, s.SetDeadline(deadline))
	}
	rec := validationCase{Name: tc.name}
	for _, turn := range tc.turns {
		validationIO(t, &rec, c, "C", true, turn.requests)
		validationIO(t, &rec, s, "S", false, turn.requests)
		validationIO(t, &rec, s, "S", true, turn.responses)
		validationIO(t, &rec, c, "C", false, turn.responses)
	}
	return rec
}

// The unprivileged fixture runs as strace's child. No control traffic on
// its sockets, and no Nefi output is used to construct its transcript.
func TestValidationPeer(t *testing.T) {
	role := os.Getenv("NEFI_PEER")
	if role == "" {
		t.Skip()
	}
	count, err := strconv.Atoi(os.Getenv("NEFI_ROUNDS"))
	requireOK(t, err)
	if count < 5 || count > 20 {
		t.Fatal("invalid rounds")
	}
	requireOK(t, os.WriteFile("/data/id", []byte(strconv.Itoa(os.Getpid())), 0600))
	requireOK(t, os.Rename("/data/id", "/data/pid"))
	validationWait(t, "/work/armed")
	var listener *net.TCPListener
	dest := os.Getenv("NEFI_DEST")
	if role != "client" {
		addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}
		if role == "server" {
			addr = &net.TCPAddr{Port: 18088}
		}
		listener, err = net.ListenTCP("tcp4", addr)
		requireOK(t, err)
		defer listener.Close()
		if role != "server" {
			dest = listener.Addr().String()
		}
		requireOK(t, os.WriteFile("/data/listening", nil, 0600))
	}
	cases := httpTruthCases()
	if role == "redis" {
		const get = "*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n"
		const ping = "*1\r\n$4\r\nPING\r\n"
		const bulk = "$5\r\na\r\nbc\r\n"
		const failure = "-ERR synthetic\r\n"
		cases = []httpTruthCase{
			{"split", []httpTruthTurn{{[]string{get[:2], get[2:12], get[12:]}, []string{bulk[:4], bulk[4:9], bulk[9:]}}}, false},
			{"merged", []httpTruthTurn{{[]string{get + ping + get}, []string{bulk + "+PONG\r\n" + failure}}}, false},
			{"array", []httpTruthTurn{{[]string{ping, get}, []string{"*2\r\n:1\r\n", "$-1\r\n" + failure}}}, false},
			{"incomplete", []httpTruthTurn{{[]string{get}, []string{bulk[:9]}}}, false},
		}
	}
	if role == "edge" {
		const old = "GET /old HTTP/1.1\r\nHost: fixture.test\r\n\r\n"
		const next = "GET /new HTTP/1.1\r\nHost: fixture.test\r\n\r\n"
		const ok = "HTTP/1.1 204 No Content\r\n\r\n"
		cases = append(cases,
			httpTruthCase{"abort", []httpTruthTurn{{[]string{old}, nil}}, false},
			httpTruthCase{"reuse", []httpTruthTurn{{[]string{next}, []string{ok}}}, false},
			httpTruthCase{"abort", []httpTruthTurn{{[]string{old}, nil}}, false},
			httpTruthCase{"gap", []httpTruthTurn{{[]string{next}, []string{ok}}}, false})
	}
	var transcript []validationCase
	for i := 0; i < count; i++ {
		for _, tc := range cases {
			transcript = append(transcript, validationExchange(t, listener, dest, tc))
		}
	}
	b, err := json.Marshal(transcript)
	requireOK(t, err)
	fmt.Printf("PEER %s\n", b)
}

type validationSink struct {
	nefiv1.UnimplementedNefiCollectorServer
	done chan []*nefiv1.TraceEvent
}

func (s *validationSink) SendEvents(stream nefiv1.NefiCollector_SendEventsServer) error {
	var events []*nefiv1.TraceEvent
	for {
		ev, err := stream.Recv()
		if err == io.EOF {
			s.done <- events
			return stream.SendAndClose(&nefiv1.CollectSummary{})
		}
		if err != nil {
			return err
		}
		events = append(events, ev)
	}
}

type validationEvent struct {
	FD           uint32
	N            int
	TS           uint64
	Sum          string
	Omitted      bool
	Method, Path string
	Status       int32
	Latency      uint64
	Unmatched    bool
	RedisStatus  string
	More         []*nefiv1.AdditionalResult
}

// Run the real loader, HTTP enricher and event sender with a private ring
// and a local gRPC collector. Traffic is bounded far below the 4 MiB ring.
func TestValidationProbe(t *testing.T) {
	mode := os.Getenv("NEFI_PROBE")
	if mode == "" {
		t.Skip()
	}
	loader, err := agentebpf.NewDiagnosticLoader(0, agentebpf.CaptureOptions{TrackTCP: true})
	requireOK(t, err)
	defer loader.Close()
	proto := model.ProtoHTTP
	if mode == "redis" {
		proto = model.ProtoRedis
	}
	requireOK(t, loader.ReplaceEnabledProtocols([]model.Protocol{proto}))
	validationWait(t, "/data/pid")
	b, err := os.ReadFile("/data/pid")
	requireOK(t, err)
	id, err := strconv.ParseUint(string(b), 10, 32)
	requireOK(t, err)
	pid := uint32(id)
	allowFixture(t, loader, []uint32{pid})
	// A different, non-allowlisted PID in the very same network namespace.
	_, err = httpGroundTruth(httpTruthCases()[0])
	requireOK(t, err)
	requireOK(t, os.WriteFile("/work/armed", nil, 0644))
	validationWait(t, "/data/done")
	requireOK(t, loader.ReplaceAllowedPIDs(nil))
	reader := loader.DiagnosticReader()
	requireOK(t, reader.Flush())
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	requireOK(t, err)
	sink := &validationSink{done: make(chan []*nefiv1.TraceEvent, 1)}
	server := grpc.NewServer()
	nefiv1.RegisterNefiCollectorServer(server, sink)
	go server.Serve(l)
	defer server.Stop()
	node := os.Getenv("NEFI_NODE")
	counters := new(agentmetrics.Counters)
	sender := agentgrpc.New(l.Addr().String(), node, agentgrpc.Options{Metrics: counters})
	parser := newSemanticEnricher()
	var rows []validationEvent
	var sent []int
	var bytesByDir [2]uint64
	var nextCount int
	var rec agentebpf.EventRecord
	for {
		err := loader.ReadInto(&rec)
		e := &rec.Event
		if errors.Is(err, ringbuf.ErrFlushed) {
			break
		}
		requireOK(t, err)
		if !rec.TCP.Present || rec.TCP.Cookie == 0 || rec.TCP.Bytes != e.MsgSize {
			t.Fatal("missing TCP binding")
		}
		if e.PID != pid || e.Protocol != proto || e.Direction > 1 || len(e.Payload()) != int(e.MsgSize) {
			t.Fatal("unexpected pid, protocol or truncation")
		}
		v := validationEvent{FD: e.FD, TS: e.TimestampNs, N: int(e.MsgSize), Sum: fmt.Sprintf("%x", sha256.Sum256(e.Payload()))}
		bytesByDir[e.Direction] += uint64(e.MsgSize)
		if e.Direction == 1 {
			v.N = -v.N
		}
		// Drop the second /new request of each round on both ends only at
		// the parser boundary, after recording both real kernel events.
		if mode == "edge" && bytes.HasPrefix(e.Payload(), []byte("GET /new ")) {
			v.Omitted = nextCount%4 >= 2
			nextCount++
		}
		if !v.Omitted {
			md := parser.enrichCapture(e, "fixture", rec.TCP)
			if !shouldSendTraceEvent(e.Protocol, md) {
				t.Fatal("HTTP unexpectedly filtered")
			}
			sender.SendWithMetadata(e, "fixture", "fixture", "", "", "", md)
			sent = append(sent, len(rows))
		}
		rows = append(rows, v)
	}
	stats, err := loader.BPFStats()
	requireOK(t, err)
	if stats.MainRingbufReserveFailed != 0 || stats.MainEventsSubmitted != uint64(len(rows)) {
		t.Fatal("ring accounting mismatch")
	}
	for dir, v := range stats.IO[proto] {
		if v.Bytes != bytesByDir[dir] || stats.Traffic[dir].Bytes != v.Bytes || stats.Traffic[dir].Calls != v.Submitted {
			t.Fatal("byte accounting mismatch")
		}
	}
	// Drain before closing the sender, so queued events cannot be discarded.
	deadline := time.Now().Add(10 * time.Second)
	for counters.Snapshot().EventsSent < uint64(len(sent)) {
		if time.Now().After(deadline) {
			t.Fatal("sender timeout")
		}
		time.Sleep(time.Millisecond)
	}
	sender.Close()
	select {
	case got := <-sink.done:
		if len(got) != len(sent) {
			t.Fatal("receipt count mismatch")
		}
		for i, ev := range got {
			v := &rows[sent[i]]
			n := int(ev.MsgSize)
			if ev.Direction == 1 {
				n = -n
			}
			if ev.Pid != pid || ev.Fd != v.FD || ev.TimestampNs != v.TS || n != v.N || ev.NodeName != node || len(ev.Payload) != 0 {
				t.Fatal("receipt mismatch")
			}
			v.Method, v.Path, v.Status, v.Latency = ev.HttpMethod, ev.HttpPath, ev.HttpStatus, ev.LatencyNs
			v.More, v.Unmatched = ev.AdditionalResults, ev.UnmatchedHttp
			if mode == "redis" && model.IsCompletedSemanticResult(ev.SemanticResult) {
				if ev.SemanticProtocol != model.SemanticProtocolRedis || ev.SemanticStatusCode != int32(ev.SemanticResult)-1 {
					t.Fatal("inconsistent RESP result")
				}
				v.Method, v.Path, v.Status, v.RedisStatus = ev.SemanticOperation, ev.SemanticResource, ev.SemanticStatusCode, ev.SemanticStatus
			}
		}
	case <-time.After(10 * time.Second):
		t.Fatal("receiver timeout")
	}
	// Keep diagnostic log lines below the container runtime's split limit.
	for i := range rows {
		b, err = json.Marshal(&rows[i])
		requireOK(t, err)
		fmt.Printf("ROW %d %s\n", i, b)
	}
	fmt.Printf("OBSERVED %d\n", len(rows))
}
