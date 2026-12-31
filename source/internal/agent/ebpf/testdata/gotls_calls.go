// Synthetic loopback traffic for the opt-in live test. No external services.
package main

import (
	"crypto/tls"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"time"
)

// Only the direct TCP client is eligible for the Go TLS binding.
type wrapped struct{ net.Conn }

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	// The harness admits just this child before letting it connect.
	_, err := io.ReadFull(os.Stdin, make([]byte, 1))
	check(err)
	ts := httptest.NewTLSServer(nil)
	config := ts.TLS.Clone()
	ts.Close()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	check(err)
	defer l.Close()
	const request = "GET /test HTTP/1.1\r\nHost: localhost\r\n\r\n"
	const response = "HTTP/1.1 204 No Content\r\n\r\n"
	for range 2 {
		raw, err := net.Dial("tcp4", l.Addr().String())
		check(err)
		peer, err := l.Accept()
		check(err)
		deadline := time.Now().Add(3 * time.Second)
		check(raw.SetDeadline(deadline))
		check(peer.SetDeadline(deadline))
		server := tls.Server(wrapped{peer}, config)
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, err := io.ReadFull(server, make([]byte, len(request)))
			check(err)
			_, err = server.Write([]byte(response))
			check(err)
			server.Close()
		}()
		client := tls.Client(raw, &tls.Config{InsecureSkipVerify: true}) // test-only self-signed loopback
		_, err = client.Write([]byte(request))
		check(err)
		_, err = io.ReadFull(client, make([]byte, len(response)))
		check(err)
		client.Close()
		if n, err := client.Write([]byte(request)); n != 0 || err == nil {
			panic("unexpected write after close")
		}
		<-done
	}
}
