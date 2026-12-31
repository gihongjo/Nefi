package natsparse

import (
	"bytes"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func streamPUB(subject, body string) []byte {
	return []byte(fmt.Sprintf("PUB %s %d\r\n%s\r\n", subject, len(body), body))
}

func TestStreamEverySplitPreservesBoundaryAndTimestamp(t *testing.T) {
	body := "PUB private.body 0\r\n\r\nsecret-payload"
	wire := streamPUB("visible.subject", body)
	for split := 0; split <= len(wire); split++ {
		var parser StreamParser
		first, okFirst := parser.Feed(wire[:split], 100, false)
		second, okSecond := parser.Feed(wire[split:], 200, false)
		out := append(first, second...)
		if !okFirst || !okSecond || len(out) != 1 {
			t.Fatalf("split=%d output=%+v ok=%v/%v", split, out, okFirst, okSecond)
		}
		wantTimestamp := uint64(100)
		if split == 0 {
			wantTimestamp = 200
		}
		if out[0].TimestampNs != wantTimestamp || out[0].Message.Subject != "visible.subject" {
			t.Fatalf("split=%d output=%+v", split, out)
		}
		if strings.Contains(fmt.Sprint(out), "private.body") || strings.Contains(fmt.Sprint(out), "secret-payload") {
			t.Fatalf("body interpreted as metadata at split=%d: %+v", split, out)
		}
		if parser.lineSize != 0 || !bytes.Equal(parser.line[:], make([]byte, MaxStreamControlLine)) {
			t.Fatalf("completed frame retained header bytes at split=%d", split)
		}
	}
}

func TestStreamCoalescedFramesAndControlPrivacy(t *testing.T) {
	wire := []byte("CONNECT {\"auth_token\":\"private-token\"}\r\nINFO {\"nonce\":\"private-nonce\"}\r\nPING\r\nPONG\r\n+OK\r\nSUB tenant.events workers sid-1\r\nUNSUB sid-1 10\r\n")
	wire = append(wire, streamPUB("svc.lookup _INBOX.reply", "secret-request")...)
	wire = append(wire, []byte("MSG _INBOX.reply sid-2 15\r\nsecret-response\r\n-ERR 'private-error-text'\r\n")...)
	var parser StreamParser
	out, ok := parser.Feed(wire, 50, false)
	if !ok || len(out) != 4 {
		t.Fatalf("output=%+v ok=%v", out, ok)
	}
	for i, want := range []string{operationSubscribe, operationRequest, operationMessage, "ERROR"} {
		if out[i].Message.Operation != want {
			t.Fatalf("message %d = %+v, want %s", i, out[i], want)
		}
	}
	for _, secret := range []string{"private-token", "private-nonce", "secret-request", "secret-response", "private-error-text"} {
		if strings.Contains(fmt.Sprint(out), secret) || bytes.Contains(parser.line[:], []byte(secret)) {
			t.Fatalf("stream retained or exposed %q", secret)
		}
	}
}

func TestStreamHeaderMessagesSkipAllHeadersAndBody(t *testing.T) {
	for _, command := range []string{"HPUB subject", "HPUB subject _INBOX.reply", "HMSG subject sid", "HMSG subject sid _INBOX.reply"} {
		headers := "NATS/1.0\r\nAuthorization: private-token\r\n\r\n"
		body := "PUB private-body 0\r\n\r\n"
		wire := []byte(fmt.Sprintf("%s %d %d\r\n%s%s\r\n", command, len(headers), len(headers)+len(body), headers, body))
		for split := 0; split <= len(wire); split++ {
			var parser StreamParser
			first, okFirst := parser.Feed(wire[:split], 10, false)
			second, okSecond := parser.Feed(wire[split:], 10, false)
			out := append(first, second...)
			if !okFirst || !okSecond || len(out) != 1 || out[0].Message.Subject != "subject" {
				t.Fatalf("%s split=%d output=%+v ok=%v/%v", command, split, out, okFirst, okSecond)
			}
			if strings.Contains(fmt.Sprint(out), "private-") {
				t.Fatalf("header/body exposed: %+v", out)
			}
		}
	}
}

func streamHeaderFrame(command, headers, body string) []byte {
	return []byte(fmt.Sprintf("%s %d %d\r\n%s%s\r\n", command, len(headers), len(headers)+len(body), headers, body))
}

func TestStreamHeaderStatusesAcrossEverySplit(t *testing.T) {
	for _, tc := range []struct {
		name, command, headers string
		code                   int32
		isError                bool
	}{
		{"no-responders", "HMSG subject sid", "NATS/1.0 503 private-description\r\nAuthorization: private-token\r\n\r\n", 503, true},
		{"status-field", "HMSG subject sid", "NATS/1.0\r\nStatus: 409\r\nDescription: private-description\r\n\r\n", 409, true},
		{"control", "HMSG subject sid", "NATS/1.0 100 Idle Heartbeat\r\n\r\n", 100, false},
		{"declared-200-not-RPC-success", "HMSG subject sid", "NATS/1.0 200\r\n\r\n", 200, false},
		{"unknown", "HMSG subject sid", "NATS/1.0 900\r\n\r\n", 900, false},
		{"case-preserved", "HMSG subject sid", "NATS/1.0\r\nstatus: 503\r\n\r\n", 0, false},
		{"publish-not-response", "HPUB subject", "NATS/1.0 503\r\n\r\n", 503, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := streamHeaderFrame(tc.command, tc.headers, "private-body")
			for split := 0; split <= len(wire); split++ {
				var parser StreamParser
				first, a := parser.Feed(wire[:split], 10, false)
				second, b := parser.Feed(wire[split:], 20, false)
				out := append(first, second...)
				if !a || !b || len(out) != 1 {
					t.Fatalf("split=%d out=%+v ok=%v/%v", split, out, a, b)
				}
				got := out[0]
				if got.HeaderStatusCode != tc.code || got.Message.Error != tc.isError {
					t.Fatalf("split=%d out=%+v", split, got)
				}
				if tc.isError {
					if got.Message.Status != statusError || got.Message.StatusCode != tc.code {
						t.Fatalf("error not preserved: %+v", got)
					}
				} else if got.Message.Status != statusObserved || got.Message.StatusCode != 0 {
					t.Fatalf("unconfirmed message promoted to RPC result: %+v", got)
				}
				if strings.Contains(fmt.Sprint(out, parser), "private-") {
					t.Fatal("header value, description or body retained")
				}
			}
		})
	}
}

func TestStreamMalformedHeaderSectionsFailClosed(t *testing.T) {
	for _, headers := range []string{
		"NOTS/1.0\r\n\r\n", "NATS/1.0 50\r\n\r\n", "NATS/1.0 5030\r\n\r\n",
		"NATS/1.0 000\r\n\r\n", "NATS/1.0 +503\r\n\r\n", "NATS/1.0 503private\r\n\r\n",
		"NATS/1.0 \r\n\r\n", "NATS/1.0\t\r\n\r\n",
		"NATS/1.0 503\r\nStatus: 200\r\n\r\n", "NATS/1.0\r\nStatus: 503\r\nStatus: 503\r\n\r\n",
		"NATS/1.0\r\nStatus: 50\r\n\r\n", "NATS/1.0\r\nStatus:\r\n\r\n",
		"NATS/1.0\r\nStatus: 503 private\r\n\r\n", "NATS/1.0\r\nStatus : 503\r\n\r\n",
		"NATS/1.0\r\nNo-Colon\r\n\r\n", "NATS/1.0\r\n\r\nExtra: private\r\n",
		"NATS/1.0\r\nX: private\r\n", "NATS/1.0\r\nX: private\n\r\n",
	} {
		wire := streamHeaderFrame("HMSG s id", headers, "")
		for split := 0; split <= len(wire); split++ {
			var parser StreamParser
			first, a := parser.Feed(wire[:split], 1, false)
			second, b := parser.Feed(wire[split:], 1, false)
			if a && b || len(first)+len(second) != 0 {
				t.Fatalf("accepted invalid headers %q at %d", headers, split)
			}
			if out, ok := parser.Feed(streamPUB("fake.resync", ""), 1, false); ok || len(out) != 0 {
				t.Fatal("invalid header stream resynced")
			}
		}
	}
	var parser StreamParser
	if _, ok := parser.Feed([]byte(fmt.Sprintf("HMSG s id %d %d\r\n", MaxStreamHeaderBytes+1, MaxStreamHeaderBytes+1)), 1, false); ok {
		t.Fatal("accepted oversized header budget")
	}
}

func TestStreamHeaderValuesDoNotAllocateOrRetainPayload(t *testing.T) {
	var baseline StreamParser
	wire := fmt.Sprintf("HMSG s id %d %d\r\nNATS/1.0\r\nAuthorization: ", MaxStreamHeaderBytes, MaxStreamHeaderBytes)
	if _, ok := baseline.Feed([]byte(wire), 1, false); !ok {
		t.Fatal("header rejected")
	}
	chunk := bytes.Repeat([]byte("private-token"), 128)
	allocs := testing.AllocsPerRun(1000, func() {
		parser := baseline
		if out, ok := parser.Feed(chunk, 2, false); !ok || len(out) != 0 {
			t.Fatal("header value generated metadata")
		}
		if bytes.Contains(parser.line[:], []byte("private-token")) {
			t.Fatal("header value retained")
		}
	})
	if allocs != 0 {
		t.Fatalf("header value allocated: %v", allocs)
	}
}

func TestStreamHeaderBudgetAndStatusReset(t *testing.T) {
	prefix, suffix := "NATS/1.0 503\r\nX: ", "\r\n\r\n"
	headers := prefix + strings.Repeat("v", MaxStreamHeaderBytes-len(prefix)-len(suffix)) + suffix
	wire := streamHeaderFrame("HMSG s id", headers, "private-body")
	wire = append(wire, []byte("MSG s id 0\r\n\r\n")...)
	var parser StreamParser
	out, ok := parser.Feed(wire, 1, false)
	if !ok || len(out) != 2 || out[0].HeaderStatusCode != 503 || out[1].HeaderStatusCode != 0 || out[1].Message.Error {
		t.Fatalf("header cap or state reset failed: %+v ok=%v", out, ok)
	}
	parser = StreamParser{}
	if _, ok := parser.Feed([]byte("HMSG s id 23 23\r\nNATS/1.0 503\r\n"), 1, false); !ok {
		t.Fatal("partial header rejected")
	}
	if out, ok := parser.Feed([]byte("private-loss"), 2, true); ok || len(out) != 0 || parser.headers.hasStatus {
		t.Fatal("capture loss did not clear pending status")
	}
}

func TestStreamSetupObjectBoundaries(t *testing.T) {
	for _, input := range []string{
		"INFO\t {\"urls\":[\"a b\", \"c\"]}\t\r\n",
		"connect  {\"nested\":{\"name\":\"a b\"}}\r\n",
	} {
		wire := append([]byte(input), streamPUB("next", "")...)
		for i := 0; i <= len(input); i++ {
			var p StreamParser
			a, ok := p.Feed(wire[:i], 1, false)
			b, valid := p.Feed(wire[i:], 2, false)
			if !ok || !valid || len(a) != 0 || len(b) != 1 || b[0].Message.Subject != "next" || p.line != [MaxStreamControlLine]byte{} {
				t.Fatalf("invalid control framing or retained data at split %d", i)
			}
		}
	}
	for _, input := range []string{"INFO {} trailing", "CONNECT {\"x\":}", "INFO {} {}", "CONNECT {", "INFO null"} {
		var p StreamParser
		if out, ok := p.Feed([]byte(input+"\r\nPUB fake 0\r\n\r\n"), 1, false); ok || len(out) != 0 {
			t.Fatal("invalid control object accepted")
		}
	}
}

func BenchmarkStreamReuse(b *testing.B) {
	for _, tc := range []struct {
		name string
		wire []byte
		want int
	}{
		{"setup", []byte("INFO {\"urls\":[\"a\", \"b\"], \"proto\":1}\r\nCONNECT {\"verbose\":false}\r\n"), 0},
		{"publish", streamPUB("tenant.events", "body"), 1},
		{"headers", streamHeaderFrame("HMSG s id", "NATS/1.0\r\nX: value\r\n\r\n", ""), 1},
	} {
		b.Run(tc.name, func(b *testing.B) {
			var parser StreamParser
			b.ReportAllocs()
			for b.Loop() {
				if out, ok := parser.Feed(tc.wire, 1, false); !ok || len(out) != tc.want {
					b.Fatal("invalid framing")
				}
			}
		})
	}
}

func BenchmarkStreamHeaderFraming(b *testing.B) {
	for _, size := range []int{64, MaxStreamHeaderBytes} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			prefix, suffix := "NATS/1.0\r\nX: ", "\r\n\r\n"
			headers := prefix + strings.Repeat("v", size-len(prefix)-len(suffix)) + suffix
			wire := streamHeaderFrame("HMSG s id", headers, "")
			b.ReportAllocs()
			b.SetBytes(int64(len(wire)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				var parser StreamParser
				if out, ok := parser.Feed(wire, 1, false); !ok || len(out) != 1 {
					b.Fatal("header frame rejected")
				}
			}
		})
	}
}

func TestStreamCaptureLossAndMalformedInputCannotResync(t *testing.T) {
	cases := []string{
		"unknown-body-fragment\r\nPUB fake 0\r\n\r\n", "PUB s -1\r\n", "PUB s +1\r\n", "PUB s 18446744073709551616\r\n",
		"PUB s " + strconv.Itoa(MaxStreamBodyBytes+1) + "\r\n", "PUB s 0\n\r\n", "PUB s 0\rX", "PUB s 1\r\nx!!",
		"HPUB s 5 4\r\n", "HPUB s 0 0\r\n", "HMSG s id invalid 4\r\n", "HPUB s 0 18446744073709551616\r\n", "SUB s\r\n",
		"CONNECT not-json\r\n", "INFO []\r\n", "PING unexpected\r\n", "UNSUB id -1\r\n", "\r\n",
		strings.Repeat("x", MaxStreamControlLine+1),
	}
	for _, input := range cases {
		var parser StreamParser
		out, ok := parser.Feed([]byte(input), 1, false)
		if ok || len(out) != 0 {
			t.Fatalf("accepted malformed input %q: %+v", input, out)
		}
		out, ok = parser.Feed(streamPUB("fake.resync", ""), 2, false)
		if ok || len(out) != 0 || parser.lineSize != 0 || parser.pending != nil {
			t.Fatalf("resynced after malformed input %q", input)
		}
	}
	var parser StreamParser
	parser.Feed([]byte("PUB original 20\r\n"), 1, false)
	if out, ok := parser.Feed([]byte("private-body"), 2, true); ok || len(out) != 0 {
		t.Fatalf("accepted missing capture bytes: %+v", out)
	}
	if out, ok := parser.Feed(streamPUB("fake.resync", ""), 3, false); ok || len(out) != 0 {
		t.Fatal("resynced after capture loss")
	}
}

func TestStreamBoundsAndMetadataCaps(t *testing.T) {
	var parser StreamParser
	if out, ok := parser.Feed(streamPUB(strings.Repeat("s", 200), ""), 1, false); !ok || len(out) != 1 || !out[0].Message.Truncated || len(out[0].Message.Subject) > maxNATSSubjectLen+3 {
		t.Fatalf("metadata cap output=%+v ok=%v", out, ok)
	}
	parser = StreamParser{}
	if out, ok := parser.Feed(bytes.Repeat([]byte("SUB s id\r\n"), MaxStreamMessages), 1, false); !ok || len(out) != MaxStreamMessages {
		t.Fatalf("message limit output=%d ok=%v", len(out), ok)
	}
	parser = StreamParser{}
	if out, ok := parser.Feed(bytes.Repeat([]byte("SUB s id\r\n"), MaxStreamMessages+1), 1, false); ok || len(out) != 0 {
		t.Fatalf("accepted message overflow: %d", len(out))
	}
	parser = StreamParser{}
	if _, ok := parser.Feed(make([]byte, MaxStreamChunkBytes+1), 1, false); ok {
		t.Fatal("accepted oversized chunk")
	}
}

func TestStreamBodyChunksDoNotAllocateOrRetainPayload(t *testing.T) {
	var parser StreamParser
	if _, ok := parser.Feed([]byte(fmt.Sprintf("PUB s %d\r\n", MaxStreamBodyBytes)), 1, false); !ok {
		t.Fatal("body header rejected")
	}
	chunk := bytes.Repeat([]byte("secret-body"), 256)
	allocs := testing.AllocsPerRun(1000, func() {
		if out, ok := parser.Feed(chunk, 2, false); !ok || len(out) != 0 {
			t.Fatal("body chunk generated metadata")
		}
	})
	if allocs != 0 || parser.lineSize != 0 || bytes.Contains(parser.line[:], []byte("secret-body")) {
		t.Fatalf("body retention/allocation: allocs=%v line_size=%d", allocs, parser.lineSize)
	}
}

func FuzzStreamChunkBoundaries(f *testing.F) {
	f.Add(streamPUB("subject", "PUB hidden 0\r\n\r\n"), uint16(8))
	f.Add([]byte("INFO {}\r\nSUB subject id\r\n"), uint16(10))
	f.Add([]byte("unknown\r\nPUB fake 0\r\n\r\n"), uint16(2))
	f.Add(streamHeaderFrame("HMSG s id", "NATS/1.0 503 No Responders\r\n\r\n", ""), uint16(23))
	f.Add(streamHeaderFrame("HMSG s id", "NATS/1.0\r\nStatus: 100\r\n\r\n", ""), uint16(12))
	f.Fuzz(func(t *testing.T, wire []byte, position uint16) {
		if len(wire) > 4096 {
			return
		}
		var whole, split StreamParser
		want, wholeOK := whole.Feed(wire, 1, false)
		at := int(position) % (len(wire) + 1)
		first, firstOK := split.Feed(wire[:at], 1, false)
		second, secondOK := split.Feed(wire[at:], 1, false)
		if wholeOK != (firstOK && secondOK) {
			t.Fatalf("boundary changed validity: whole=%v split=%v/%v", wholeOK, firstOK, secondOK)
		}
		if wholeOK && !reflect.DeepEqual(want, append(first, second...)) {
			t.Fatal("boundary changed metadata")
		}
		if !wholeOK {
			if out, ok := whole.Feed(streamPUB("fake.resync", ""), 1, false); ok || len(out) != 0 {
				t.Fatal("invalid stream resumed")
			}
		}
	})
}
