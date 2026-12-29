package main

// Keep this fixture runnable as a standalone Go test. Neither the traffic
// generator nor its verdict may depend on Nefi events, parsers or counters.
import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

type httpTruthPair struct {
	method, path string
	status       int
}

type httpTruthTurn struct {
	requests, responses []string // planned replay boundaries, not TCP packets
}

type httpTruthCase struct {
	name  string
	turns []httpTruthTurn
	early bool
}

func httpTruthCases() []httpTruthCase {
	const (
		a     = "GET /one HTTP/1.1\r\nHost: fixture.test\r\n\r\n"
		b     = "GET /two HTTP/1.1\r\nHost: fixture.test\r\n\r\n"
		first = "HTTP/1.1 204 No Content\r\nX-Reply-To: /one\r\n\r\n"
		last  = "HTTP/1.1 404 Not Found\r\nX-Reply-To: /two\r\nContent-Length: 0\r\n\r\n"
		hint  = "HTTP/1.1 103 Early Hints\r\nX-Reply-To: /one\r\n\r\n"
	)
	one := httpTruthTurn{[]string{a}, []string{first}}
	two := httpTruthTurn{[]string{b}, []string{last}}
	return []httpTruthCase{
		{"sequential", []httpTruthTurn{one, two}, false},
		{"split-request", []httpTruthTurn{{[]string{a[:7], a[7:]}, one.responses}, two}, false},
		{"split-response", []httpTruthTurn{{one.requests, []string{first[:10], first[10:]}}, two}, false},
		{"pipeline", []httpTruthTurn{{[]string{a, b}, []string{first, last}}}, false},
		{"merged-requests", []httpTruthTurn{{[]string{a + b}, []string{first, last}}}, false},
		{"merged-responses", []httpTruthTurn{{[]string{a, b}, []string{first + last}}}, false},
		{"early-hints", []httpTruthTurn{{one.requests, []string{hint, first}}, two}, true},
	}
}

// Transfer one small, bounded turn on loopback. Compare the actual received
// stream with the script before reusing the script's boundaries for replay.
func httpTruthTransfer(from, to net.Conn, chunks []string) (*bufio.Reader, error) {
	wire := strings.Join(chunks, "")
	if len(wire) == 0 || len(wire) > 4096 {
		return nil, fmt.Errorf("invalid turn size %d", len(wire))
	}
	for _, chunk := range chunks {
		n, err := io.WriteString(from, chunk)
		if err != nil {
			return nil, err
		}
		if n != len(chunk) || n == 0 {
			return nil, io.ErrShortWrite
		}
	}
	got := make([]byte, len(wire))
	if _, err := io.ReadFull(to, got); err != nil {
		return nil, err
	}
	if string(got) != wire {
		return nil, fmt.Errorf("wire bytes differ")
	}
	return bufio.NewReader(bytes.NewReader(got)), nil
}

func httpGroundTruth(tc httpTruthCase) ([]httpTruthPair, error) {
	return runHTTPGroundTruth(tc, httpTruthTransfer)
}

func runHTTPGroundTruth(tc httpTruthCase, transfer func(net.Conn, net.Conn, []string) (*bufio.Reader, error)) ([]httpTruthPair, error) {
	// Independent of the byte script. The two paths are unique within a
	// connection; a status swap must fail even when the totals still agree.
	plan := []httpTruthPair{{"GET", "/one", 204}, {"GET", "/two", 404}}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	defer listener.Close()
	deadline := time.Now().Add(3 * time.Second)
	if err := listener.SetDeadline(deadline); err != nil {
		return nil, err
	}
	client, err := (&net.Dialer{Deadline: deadline}).Dial("tcp4", listener.Addr().String())
	if err != nil {
		return nil, err
	}
	defer client.Close()
	server, err := listener.AcceptTCP()
	if err != nil {
		return nil, err
	}
	defer server.Close()
	for _, conn := range []net.Conn{client, server} {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}

	var confirmed []httpTruthPair
	var sawHint bool
	for _, turn := range tc.turns {
		in, err := transfer(client, server, turn.requests)
		if err != nil {
			return nil, err
		}
		var pending []*http.Request
		for {
			if _, err := in.Peek(1); err == io.EOF {
				break
			}
			req, err := http.ReadRequest(in)
			if err != nil {
				return nil, err
			}
			req.Body.Close()
			i := len(confirmed) + len(pending)
			if i >= len(plan) || req.Method != plan[i].method || req.RequestURI != plan[i].path || req.ContentLength != 0 {
				return nil, fmt.Errorf("unexpected server request #%d", i+1)
			}
			pending = append(pending, req)
		}
		out, err := transfer(server, client, turn.responses)
		if err != nil {
			return nil, err
		}
		for _, req := range pending {
			for {
				resp, err := http.ReadResponse(out, req)
				if err != nil {
					return nil, err
				}
				resp.Body.Close()
				if resp.Header.Get("X-Reply-To") != req.RequestURI || resp.ContentLength != 0 {
					return nil, fmt.Errorf("unexpected client reply #%d", len(confirmed)+1)
				}
				if resp.StatusCode == 103 && !sawHint && len(confirmed) == 0 {
					sawHint = true
					continue
				}
				confirmed = append(confirmed, httpTruthPair{req.Method, req.RequestURI, resp.StatusCode})
				break
			}
		}
		if _, err := out.Peek(1); err != io.EOF {
			return nil, fmt.Errorf("extra response bytes")
		}
	}
	if !slices.Equal(confirmed, plan) || sawHint != tc.early {
		return nil, fmt.Errorf("endpoint records disagree with plan")
	}
	return confirmed, nil
}

func TestHTTPGroundTruth(t *testing.T) {
	for _, tc := range httpTruthCases() {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := httpGroundTruth(tc); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestHTTPGroundTruthRejectsBadEvidence(t *testing.T) {
	for _, fault := range []string{"wrong-request", "wrong-pair", "wrong-status", "missing-final", "duplicate-final"} {
		t.Run(fault, func(t *testing.T) {
			tc := httpTruthCases()[0]
			turn := &tc.turns[0]
			switch fault {
			case "wrong-request":
				turn.requests[0] = strings.Replace(turn.requests[0], "/one", "/two", 1)
			case "wrong-pair":
				turn.responses[0] = strings.Replace(turn.responses[0], "/one", "/two", 1)
			case "wrong-status":
				turn.responses[0] = strings.Replace(turn.responses[0], "204", "304", 1)
			case "missing-final":
				turn.responses = []string{"HTTP/1.1 103 Early Hints\r\nX-Reply-To: /one\r\n\r\n"}
				tc.early = true
			case "duplicate-final":
				turn.responses = append(turn.responses, turn.responses[0])
			}
			if _, err := httpGroundTruth(tc); err == nil {
				t.Fatal("accepted invalid evidence")
			}
		})
	}
}
