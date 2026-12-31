package stream

import (
	"strings"
	"testing"

	"github.com/gihongjo/nefi/internal/model"
)

const redisGet = "*2\r\n$3\r\nGET\r\n$7\r\nprivate\r\n"
const ping = "*1\r\n$4\r\nPING\r\n"

func TestRedisRESP3Pipeline(t *testing.T) {
	const hello = "*2\r\n$5\r\nHELLO\r\n$1\r\n3\r\n"
	const push = ">2\r\n+invalidate\r\n*1\r\n$3\r\nkey\r\n"
	const attr = "|1\r\n+ttl\r\n:30\r\n"
	const reply = "%2\r\n+proto\r\n:3\r\n+extra\r\n~4\r\n#t\r\n,1.5e2\r\n(123456789012345678901\r\n_\r\n"
	const wire = push + attr + reply + push + "!3\r\nERR\r\n+PONG\r\n"
	for i := 1; i < len(wire); i++ {
		r := replay{proto: model.ProtoRedis}
		r.io(0, hello+redisGet+ping)
		var got []Message
		for _, part := range []string{wire[:i], wire[i:]} {
			v := r.io(1, part)
			if v.First.Complete {
				got = append(got, v.First)
			}
			got = append(got, v.More...)
		}
		if len(got) != 3 || got[0].Operation != "HELLO" || got[0].Status != "MAP" ||
			got[1].Operation != "GET" || got[1].Code != 1 || got[1].Status != "ERR" ||
			got[2].Operation != "PING" || got[2].Status != "PONG" || r.Stats != (Counters{}) {
			t.Fatalf("RESP3 FIFO mismatch at %d", i)
		}
	}
	r := replay{proto: model.ProtoRedis}
	r.io(0, ping)
	if !r.io(1, "+PONG\r\n").First.Complete || r.io(1, push).First.Complete {
		t.Fatal("unsolicited push consumed a request")
	}
	r.io(0, redisGet)
	if r.io(1, "*1\r\n"+attr).First.Complete || !r.io(1, "=6\r\ntxt:hi\r\n").First.Complete {
		t.Fatal("nested attributes consumed the associated value")
	}
}

func TestRedisStream(t *testing.T) {
	for _, direction := range []uint8{0, 1} {
		for _, reply := range []string{"$5\r\na\r\nbc\r\n", "$0\r\n\r\n", "*2\r\n*2\r\n:1\r\n$-1\r\n+ok\r\n"} {
			for split := 1; split < len(reply); split++ {
				r := replay{proto: model.ProtoRedis}
				for i := range len(redisGet) {
					r.io(direction, redisGet[i:i+1])
				}
				r.io(direction, ping+redisGet)
				if r.io(1-direction, reply[:split]).First.Complete {
					t.Fatal("early completion")
				}
				got := r.io(1-direction, reply[split:]+"+PONG\r\n-ERR user input\r\n")
				if !got.First.Complete || got.First.Resource != "key:len<=8" || got.First.Latency != uint64(len(redisGet)+1) ||
					len(got.More) != 2 || got.More[0].Operation != "PING" || got.More[0].Status != "PONG" ||
					got.More[1].Operation != "GET" || got.More[1].Code != 1 || got.More[1].Status != "ERR" {
					t.Fatalf("split %d: %+v (%+v)", split, got, r.Stats)
				}
			}
		}
	}
}

func TestRedisRejectsAmbiguousFrames(t *testing.T) {
	for _, bad := range []string{"*1\r\n$9\r\nSUBSCRIBE\r\n", "*1\r\n$4\r\nAUTHxx", "*1\r\n$9999999999999999999\r\n", "*0\r\n", "*1\r\n$-1\r\n"} {
		r := replay{proto: model.ProtoRedis}
		r.io(0, bad)
		if r.io(1, "+OK\r\n").First.Complete || r.retained != 0 {
			t.Fatal("accepted unsafe command")
		}
	}
	for _, bad := range []string{"$-2\r\n", "$1\r\nabc\r\n", "*1025\r\n", ":x\r\n", "$\r\n", "+a\nb\r\n",
		"%513\r\n", ">0\r\n", "*1\r\n>1\r\n", "#y\r\n", "_x\r\n", "(-\r\n", ",0x3p1\r\n", "!-1\r\n", "~?\r\n"} {
		r := replay{proto: model.ProtoRedis}
		r.io(1, ping)
		if r.io(0, bad).First.Complete || r.retained != 0 {
			t.Fatal("accepted unsafe response")
		}
	}
}

func TestRedisBulkSkipsOnlyWithinLength(t *testing.T) {
	var r = replay{proto: model.ProtoRedis}
	r.io(0, redisGet)
	r.io(1, "$8192\r\n"+strings.Repeat("x", 8192))
	if r.retained > 256 || r.io(1, "\r").First.Complete || r.io(1, "\n").First.Status != "BULK" {
		t.Fatal("bulk framing")
	}
}
