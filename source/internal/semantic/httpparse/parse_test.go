package httpparse_test

import (
	"strings"
	"testing"

	"github.com/gihongjo/nefi/internal/semantic/httpparse"
)

func BenchmarkCaptureRequest(b *testing.B) { benchmarkRequest(b, 100) }
func BenchmarkLongHeader(b *testing.B)     { benchmarkRequest(b, 4096) }

func benchmarkRequest(b *testing.B, size int) {
	const prefix = "GET /10000000 HTTP/1.1\r\nHost: fixture\r\nX: "
	payload := []byte(prefix + strings.Repeat("x", size-len(prefix)-4) + "\r\n\r\n")
	b.ReportAllocs()
	for b.Loop() {
		var r httpparse.Result
		if !httpparse.ParseInto(payload, &r) || r.Method != "GET" || r.Path != "/10000000" {
			b.Fatal("incorrect request")
		}
	}
}

func TestParseRequest(t *testing.T) {
	payload := []byte("GET /api/users?page=1 HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json; charset=utf-8\r\n\r\n")
	r := httpparse.Parse(payload)
	if r == nil {
		t.Fatal("expected non-nil result")
	}
	if r.Method != "GET" {
		t.Errorf("method: got %q, want GET", r.Method)
	}
	if r.Path != "/api/users" {
		t.Errorf("path: got %q, want /api/users", r.Path)
	}
	if strings.Contains(r.Path, "page=1") {
		t.Fatalf("path leaked query string: %q", r.Path)
	}
	if r.ContentType != "application/json" {
		t.Errorf("content-type: got %q, want application/json", r.ContentType)
	}
	if r.StatusCode != 0 {
		t.Errorf("status: got %d, want 0", r.StatusCode)
	}
}

func TestParseResponse(t *testing.T) {
	payload := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 42\r\n\r\n{}")
	r := httpparse.Parse(payload)
	if r == nil {
		t.Fatal("expected non-nil result")
	}
	if r.StatusCode != 200 {
		t.Errorf("status: got %d, want 200", r.StatusCode)
	}
	if r.ContentType != "application/json" {
		t.Errorf("content-type: got %q, want application/json", r.ContentType)
	}
	if r.Method != "" {
		t.Errorf("method: got %q, want empty", r.Method)
	}
}

func TestParseResponse500(t *testing.T) {
	payload := []byte("HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\n\r\nerror")
	r := httpparse.Parse(payload)
	if r == nil {
		t.Fatal("expected non-nil result")
	}
	if r.StatusCode != 500 {
		t.Errorf("status: got %d, want 500", r.StatusCode)
	}
}

func TestParseNonHTTP(t *testing.T) {
	payload := []byte("\x16\x03\x01\x00\x00") // TLS handshake
	r := httpparse.Parse(payload)
	if r != nil {
		t.Errorf("expected nil for non-HTTP payload, got %+v", r)
	}
}

func TestParseRequestLineFallbackStripsQuery(t *testing.T) {
	payload := []byte("GET /fallback?token=secret HTTP/1.1")
	r := httpparse.Parse(payload)
	if r == nil {
		t.Fatal("expected non-nil result")
	}
	if r.Path != "/fallback" {
		t.Fatalf("path = %q, want /fallback", r.Path)
	}
	if strings.Contains(r.Path, "secret") {
		t.Fatalf("path leaked query string: %q", r.Path)
	}
}

func TestParseAbsoluteFormRequestStripsQuery(t *testing.T) {
	payload := []byte("GET http://example.com/api/users?token=secret HTTP/1.1\r\nHost: example.com\r\n\r\n")
	r := httpparse.Parse(payload)
	if r == nil {
		t.Fatal("expected non-nil result")
	}
	if r.Path != "/api/users" {
		t.Fatalf("path = %q, want /api/users", r.Path)
	}
}

func TestParseCapsLongPath(t *testing.T) {
	payload := []byte("GET /" + strings.Repeat("tenant-", 80) + "?token=secret HTTP/1.1\r\nHost: example.com\r\n\r\n")
	r := httpparse.Parse(payload)
	if r == nil {
		t.Fatal("expected non-nil result")
	}
	if len(r.Path) <= 256 || !strings.HasSuffix(r.Path, "...") {
		t.Fatalf("path was not capped: len=%d path=%q", len(r.Path), r.Path)
	}
	if strings.Contains(r.Path, "secret") {
		t.Fatalf("path leaked query string: %q", r.Path)
	}
}

func TestParsePostRequest(t *testing.T) {
	payload := []byte("POST /api/login HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\n{\"username\":\"user\",\"password\":\"x\"}")
	r := httpparse.Parse(payload)
	if r == nil {
		t.Fatal("expected non-nil result")
	}
	if r.Method != "POST" {
		t.Errorf("method: got %q, want POST", r.Method)
	}
	if r.Path != "/api/login" {
		t.Errorf("path: got %q, want /api/login", r.Path)
	}
}

func TestParseRequestIgnoresSensitiveHeadersAndBody(t *testing.T) {
	payload := []byte(
		"POST /api/login?token=query-secret HTTP/1.1\r\n" +
			"Host: example.com\r\n" +
			"Content-Type: application/json\r\n" +
			"Authorization: Bearer secret-token\r\n" +
			"Cookie: session=secret-cookie\r\n" +
			"Content-Length: 40\r\n" +
			"\r\n" +
			"{\"password\":\"secret-body\",\"otp\":\"123456\"}",
	)
	r := httpparse.Parse(payload)
	if r == nil {
		t.Fatal("expected non-nil result")
	}
	if r.Path != "/api/login" || r.Method != "POST" || r.ContentType != "application/json" {
		t.Fatalf("result = %+v", r)
	}
	metadata := strings.ToLower(r.Method + " " + r.Path + " " + r.ContentType)
	for _, forbidden := range []string{"secret", "authorization", "cookie", "password", "123456"} {
		if strings.Contains(metadata, forbidden) {
			t.Fatalf("metadata leaked %q: %+v", forbidden, r)
		}
	}
}

func TestParseResponseIgnoresSensitiveHeadersAndBody(t *testing.T) {
	payload := []byte(
		"HTTP/1.1 401 Unauthorized\r\n" +
			"Content-Type: application/json; charset=utf-8\r\n" +
			"Set-Cookie: session=secret-cookie\r\n" +
			"Content-Length: 32\r\n" +
			"\r\n" +
			"{\"error\":\"secret-response-body\"}",
	)
	r := httpparse.Parse(payload)
	if r == nil {
		t.Fatal("expected non-nil result")
	}
	if r.StatusCode != 401 || r.ContentType != "application/json" {
		t.Fatalf("result = %+v", r)
	}
	metadata := strings.ToLower(r.ContentType)
	for _, forbidden := range []string{"secret", "cookie", "response-body"} {
		if strings.Contains(metadata, forbidden) {
			t.Fatalf("metadata leaked %q: %+v", forbidden, r)
		}
	}
}
