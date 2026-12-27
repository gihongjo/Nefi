package httpparse

import (
	"bytes"
	"testing"
)

func TestFieldValueByteBoundaries(t *testing.T) {
	// Include high bytes (obs-text), a carry into '~', tabs, controls,
	// and both ends of each word and the scalar tail.
	for _, fill := range []byte{'x', 0xff, '~'} {
		data := bytes.Repeat([]byte{fill}, 23)
		for i := range data {
			for v := 0; v <= 255; v++ {
				data[i] = byte(v)
				want := v == '\t' || (v >= 32 && v != 127)
				if validFieldValue(data) != want {
					t.Fatalf("fill=%x offset=%d byte=%x", fill, i, v)
				}
			}
			data[i] = fill
		}
	}
}

func TestLongHeaderMetadata(t *testing.T) {
	for _, start := range []string{"GET /item?omit=yes HTTP/1.1", "HTTP/1.1 201 Created"} {
		for _, end := range []string{"", "\t", "\x00", "\x7f", "\xff", "\xff~", "\t\x1f"} {
			msg := append([]byte(start+"\r\nX-Test: "), bytes.Repeat([]byte{'a'}, 3801)...)
			msg = append(msg, end+"\r\nContent-Type: text/plain\r\n\r\n"...)
			ref := parseRequest
			if start[:4] == "HTTP" {
				ref = parseResponse
			}
			want, got := ref(msg), Parse(msg)
			clear(msg)
			if got == nil || want == nil || *want != *got || (got.Method == "GET" && got.Path != "/item") {
				t.Fatal("long field changed metadata or retained the reader buffer")
			}
		}
	}
}

func TestParseIntoReusesResultWithoutStaleFields(t *testing.T) {
	var dst Result
	if !ParseInto([]byte("GET /foo?omit HTTP/1.1\r\nContent-Type: text/plain\r\n\r\n"), &dst) ||
		dst != (Result{Method: "GET", Path: "/foo", ContentType: "text/plain"}) {
		t.Fatal("incorrect initial request")
	}
	if !ParseInto([]byte("HTTP/1.1 204 No Content\r\n\r\n"), &dst) || dst != (Result{StatusCode: 204}) {
		t.Fatal("retained stale request fields")
	}
	if ParseInto([]byte("body"), &dst) || dst != (Result{StatusCode: 204}) {
		t.Fatal("non-HTTP data overwrote the last result")
	}
}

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
