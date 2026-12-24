package httpparse

import (
	"bytes"
	"testing"
)

func TestHTTP1MatchesStandardParserAcrossCaptureBoundaries(t *testing.T) {
	for _, msg := range []string{
		"GET /a-1/v2?id=private HTTP/1.1\r\nHost: fixture\r\ncOnTeNt-TyPe:\ttext/plain ; charset=utf8\r\n\r\nContent-Type: ignored",
		"POST /api HTTP/1.0\r\nContent-Length: 4\r\nContent-Type: application/json\r\n\r\ndata",
		"GET /a%20b?c=d HTTP/1.1\r\nHost: example.org\r\n\r\n",
		"GET /a HTTP/1.1\r\nHost: a\r\nHost: b\r\nContent-Type: text/plain\r\n\r\n",
		"GET /a HTTP/1.1\r\nContent-Type:\r\nContent-Type: text/plain\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: ; empty\r\nContent-Type: text/plain\r\n\r\n",
		"GET /a HTTP/1.1\r\nContent-Type: text/plain\r\n ; charset=utf-8\r\n\r\n",
		"HTTP/1.1 204 No Content\r\nContent-Type: text/plain\r\n\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
		"HTTP/1.0 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: 8\r\n\r\n",
	} {
		for i := 5; i <= len(msg); i++ {
			buf := []byte(msg[:i])
			parse := parseRequest
			if bytes.HasPrefix(buf, []byte("HTTP/")) {
				parse = parseResponse
			}
			want, got := parse(buf), Parse(buf)
			clear(buf)
			if (want == nil) != (got == nil) || (want != nil && *want != *got) {
				t.Fatalf("prefix %d: got %+v, want %+v", i, got, want)
			}
		}
	}
}
