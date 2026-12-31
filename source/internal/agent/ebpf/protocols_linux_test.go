package ebpf

import (
	"encoding/binary"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gihongjo/nefi/internal/agent/stream"
	"github.com/gihongjo/nefi/internal/model"
)

func liveOpenSSL(t *testing.T, l *Loader, ssl *SSLLoader) {
	// A subtest runs in its own goroutine. sched_process_fork reports the
	// calling TID, which need not be the parent test's locked thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ssl.ReplaceAllowedPIDs([]uint32{uint32(os.Getpid()), uint32(syscall.Gettid())}); err != nil {
		t.Fatal(err)
	}
	const path = "/tmp/calls"
	if err := exec.Command(path).Run(); err != nil {
		t.Fatal(err)
	}
	l.reader.SetDeadline(time.Now().Add(3 * time.Second))
	var tr stream.Tracker
	var rec EventRecord
	var prev uint64
	for i, n := range []uint64{1, 1, 1, 2, 3} {
		if err := l.ReadInto(&rec); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
		if rec.TCP.Present || rec.Event.FD != 9 || rec.TLS.Binding == 0 || rec.TLS.Ordinal != n || (prev != rec.TLS.Binding) != (n == 1) {
			t.Fatalf("wrong binding or order at %d", i)
		}
		prev = rec.TLS.Binding
		_, got := tr.FeedTLS(&rec.Event, rec.TLS)
		if got.First.Complete != (i == 4) {
			t.Fatalf("unexpected TLS result at %d", i)
		}
	}
}

type exchange struct {
	proto model.Protocol
	steps []wireStep
}
type wireStep struct {
	server   bool
	wire     string
	complete string
}

func protocolCases() []exchange {
	pg := func(tag byte, s string) string {
		return string(binary.BigEndian.AppendUint32([]byte{tag}, uint32(4+len(s)))) + s
	}
	q := pg('Q', "SELECT id FROM accounts\x00")
	done := pg('C', "SELECT 1\x00")
	my := func(seq byte, s string) string { return string([]byte{byte(len(s)), 0, 0, seq}) + s }
	cmd := my(0, "\x03UPDATE accounts SET id=1")
	ok := my(1, "\x00\x00\x00\x02\x00\x00\x00")
	kafka := func(body string) string { return string(binary.BigEndian.AppendUint32(nil, uint32(len(body)))) + body }
	produce := kafka("\x00\x00\x00\x02\x00\x00\x00\x07\x00\x00\x00\x01\x00\x00\x00\x10\x00\x00\x00\x01\x00\x01t\x00\x00\x00\x00")
	reply := kafka("\x00\x00\x00\x07\x00\x00\x00\x01\x00\x01t\x00\x00\x00\x01" + string(make([]byte, 14)))
	method := func(body string) string { return "\x01\x00\x01" + kafka(body) + "\xce" }
	mongo := func(id, reply uint32, doc string) string {
		b := make([]byte, 21)
		binary.LittleEndian.PutUint32(b, uint32(len(b)+len(doc)))
		binary.LittleEndian.PutUint32(b[4:], id)
		binary.LittleEndian.PutUint32(b[8:], reply)
		binary.LittleEndian.PutUint32(b[12:], 2013)
		return string(b) + doc
	}
	ping := mongo(1, 0, "\x0f\x00\x00\x00\x10ping\x00\x01\x00\x00\x00\x00")
	pong := mongo(2, 1, "\x0d\x00\x00\x00\x10ok\x00\x01\x00\x00\x00\x00")
	cql := func(version, op byte, body string) string {
		return string([]byte{version, 0, 0, 1, op}) + kafka(body)
	}
	query := cql(4, 7, kafka("UPDATE demo.items SET n=2 WHERE id=1")+"\x00\x01\x00")
	return []exchange{
		{model.ProtoCQL, []wireStep{
			{false, cql(4, 5, ""), ""}, {true, cql(0x84, 6, "\x00\x00"), ""},
			{false, cql(4, 1, "\x00\x01\x00\x0bCQL_VERSION\x00\x053.0.0"), ""}, {true, cql(0x84, 2, ""), ""},
			{false, query[:5], ""}, {false, query[5:], ""},
			{true, cql(0x84, 8, "\x00\x00\x00\x01"), "UPDATE"},
		}},
		{model.ProtoMongo, []wireStep{
			{false, ping[:16], ""}, {false, ping[16:], ""},
			{true, pong[:3], ""}, {true, pong[3:], "PING"},
		}},
		{model.ProtoNATS, []wireStep{
			{true, "INFO {\"server_id\":\"local\",", ""},
			{true, "\"proto\":1}\r\n", ""},
			{false, "CONNECT {}\r\nSUB inbox 1\r\nPUB lookup inbox 3\r\na", ""},
			{false, "bc\r\n", ""},
			{true, "PING\r\nMSG inbox 1 1\r\nx\r", ""},
			{true, "\n", "REQUEST"},
			{false, "PUB first 1\r\na\r\nPUB second 1\r\nb\r\n", ""},
		}},
		{model.ProtoKafka, []wireStep{
			{false, produce[:12], ""}, {false, produce[12:], ""},
			{true, reply[:4], ""}, {true, reply[4:], "PRODUCE"},
		}},
		{model.ProtoAMQP, []wireStep{
			{false, "AMQP\x00\x00\x09\x01", ""},
			{false, method("\x00\x55\x00\x0a\x00"), ""},
			{true, method("\x00\x55\x00\x0b"), ""},
			{false, method("\x00\x3c\x00\x28\x00\x00\x01x\x01y\x00"), ""},
			{true, method("\x00\x3c\x00\x50\x00\x00\x00\x00\x00\x00\x00\x01\x00"), "PUBLISH"},
		}},
		{model.ProtoHTTP2, []wireStep{
			{false, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", ""},
			{false, "\x00\x00\x06\x01\x05\x00\x00\x00\x01\x04\x04/s/m", ""},
			{true, "\x00\x00\x0f\x01\x05", ""},
			{true, "\x00\x00\x00\x01\x00\x0bgrpc-status\x010", "gRPC"},
			{false, "\x00\x00\x02\x01\x05\x00\x00\x00\x03\x82\x84", ""},
			{true, "\x00\x00\x01\x01\x05\x00\x00\x00\x03\x88", "GET"},
			{false, "\x00\x00\x02\x01\x05\x00\x00\x00\x05\x82\x84", ""},
			{true, "\x00\x00\x01\x01\x04\x00\x00\x00\x05\x88", ""},
			{true, "\x00\x40\x00\x00\x01\x00\x00\x00\x05" + strings.Repeat("a", 8192), ""},
			{true, strings.Repeat("b", 8192), "GET"},
		}},
		{model.ProtoMySQL, []wireStep{
			{true, my(0, "\x0a8.0\x00"+string(make([]byte, 32))), ""},
			{false, my(1, string(make([]byte, 32))), ""},
			{true, my(2, ok[4:]), ""},
			{false, cmd[:4], ""}, {false, cmd[4:], ""}, {true, ok[:4], ""}, {true, ok[4:], "UPDATE"},
			{false, my(0, "\x03CALL report()"), ""},
			{true, my(1, "\x00\x00\x00\x0a\x00\x00\x00"), ""},
			{true, my(2, ok[4:]), "CALL"},
		}},
		{model.ProtoRedis, []wireStep{
			{false, "*2\r\n$5\r\nHELLO\r\n$1\r\n3\r\n", ""},
			{true, "%1\r\n+proto\r\n:3\r\n", "HELLO"},
			{false, "*1\r\n$4\r\nPING\r\n", ""},
			{true, ">2\r\n+invalidate\r\n_\r\n|1\r\n+ttl\r\n", ""},
			{true, ":20\r\n+PONG\r\n", "PING"},
		}},
		{model.ProtoPgSQL, []wireStep{
			{false, "\x00\x00\x00\x10\x00\x03\x00\x00user\x00a\x00\x00", ""},
			{true, pg('Z', "I"), ""},
			{false, q[:6], ""}, {false, q[6:], ""},
			{true, pg('D', "\x00\x01\x00\x00\x40\x00"+strings.Repeat("x", 16384)), ""},
			{true, done[:4], ""}, {true, done[4:] + pg('Z', "I"), "SELECT"},
			{false, pg('Q', "SELECT 1; UPDATE demo SET n=2\x00"), ""},
			{true, done + pg('C', "UPDATE 1\x00"), ""}, {true, pg('Z', "I"), "QUERY"},
		}},
	}
}

// Exercise both socket endpoints under a mixed mask, including every split
// syscall, without ever printing a payload or using a real service.
func liveProtocols(t *testing.T, l *Loader, ln net.Listener) {
	cases := protocolCases()
	protocols := []model.Protocol{model.ProtoHTTP, model.ProtoDNS}
	for _, tc := range cases {
		protocols = append(protocols, tc.proto)
	}
	if err := l.ReplaceEnabledProtocols(protocols); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(model.SemanticProtocolLabel(tc.proto), func(t *testing.T) {
			client, err := net.DialTimeout("tcp4", ln.Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			server, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			deadline := time.Now().Add(3 * time.Second)
			client.SetDeadline(deadline)
			server.SetDeadline(deadline)
			l.reader.SetDeadline(deadline)
			var tr stream.Tracker
			for i, s := range tc.steps {
				tx, rx := client, server
				if s.server {
					tx, rx = rx, tx
				}
				if n, err := tx.Write([]byte(s.wire)); err != nil || n != len(s.wire) {
					t.Fatalf("step %d write %d: %v", i, n, err)
				}
				if _, err := io.ReadFull(rx, make([]byte, len(s.wire))); err != nil {
					t.Fatal(err)
				}
				for d := range 2 {
					var rec EventRecord
					if err := l.ReadInto(&rec); err != nil {
						t.Fatalf("step %d dir %d: %v", i, d, err)
					}
					e := &rec.Event
					if int(e.Direction) != d || e.Protocol != tc.proto || !rec.TCP.Present || rec.TCP.Ambiguous || int(e.MsgSize) != len(s.wire) {
						t.Fatalf("step %d dir %d: protocol=%d bytes=%d", i, d, e.Protocol, e.MsgSize)
					}
					got := tr.Feed(e, rec.TCP)
					if tc.proto == model.ProtoNATS && i == len(tc.steps)-1 {
						if tr.Stats != (stream.Counters{}) || got.First.Resource != "subject:first" || got.First.Status != "OBSERVED" ||
							len(got.More) != 1 || got.More[0].Resource != "subject:second" || got.More[0].Status != "OBSERVED" {
							t.Fatal("coalesced publishes lost or misclassified")
						}
						continue
					}
					if tr.Stats != (stream.Counters{}) || got.First.Complete != (s.complete != "") || got.First.Complete && got.First.Operation != s.complete || len(got.More) > 0 {
						t.Fatalf("step %d dir %d: complete=%t counters=%+v", i, d, got.First.Complete, tr.Stats)
					}
				}
			}
		})
	}
}
