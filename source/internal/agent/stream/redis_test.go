package stream

import (
	"strings"
	"testing"

	"github.com/gihongjo/nefi/internal/model"
)

const redisGet = "*2\r\n$3\r\nGET\r\n$7\r\nprivate\r\n"
const ping = "*1\r\n$4\r\nPING\r\n"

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
	for _, bad := range []string{"$-2\r\n", "$1\r\nabc\r\n", "*1025\r\n", ":x\r\n", "$\r\n", "+a\nb\r\n"} {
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
