// Package httpparse는 raw HTTP payload에서 메타데이터를 추출한다.
//
// 파싱 대상:
//   - 요청: method, path, content-type
//   - 응답: status_code, content-type
//
// 보안: Authorization, Cookie, Set-Cookie 같은 민감 헤더와 body는 Result에 넣지 않는다.
package httpparse

import (
	"bufio"
	"bytes"
	"net/http"
	"strconv"
	"strings"

	"github.com/gihongjo/nefi/internal/model"
)

// Result는 HTTP payload에서 추출한 메타데이터다.
type Result struct {
	Method      string // 요청: GET, POST, ... / 응답: ""
	Path        string // 요청: /api/... / 응답: ""
	StatusCode  int32  // 응답: 200, 404, ... / 요청: 0
	ContentType string // Content-Type 헤더 값 (mime 타입만, charset 제외)
}

// Parse는 raw payload를 파싱해 HTTP 메타데이터를 반환한다.
// HTTP가 아닌 경우 nil을 반환한다.
func Parse(payload []byte) *Result {
	var r Result
	if !ParseInto(payload, &r) {
		return nil
	}
	return &r
}

// ParseInto lets the capture loop keep the result on its stack. It writes
// dst only on success. Retained strings never alias the ring reader buffer.
func ParseInto(payload []byte, dst *Result) bool {
	if len(payload) < 4 {
		return false
	}

	var fallback *Result
	if bytes.HasPrefix(payload, []byte("HTTP/")) {
		if fastHTTP1(payload, "", dst, nil) {
			return true
		}
		fallback = parseResponse(payload)
	} else {
		for _, prefix := range httpMethods {
			if bytes.HasPrefix(payload, []byte(prefix)) {
				if fastHTTP1(payload[len(prefix):], prefix[:len(prefix)-1], dst, nil) {
					return true
				}
				fallback = parseRequest(payload)
				break
			}
		}
	}
	if fallback == nil {
		return false
	}
	*dst = *fallback
	return true
}

func parseRequest(payload []byte) *Result {
	r, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(payload)))
	if err != nil {
		// 첫 줄만 파싱 시도
		return parseRequestLine(payload)
	}
	defer r.Body.Close()

	return &Result{
		Method:      r.Method,
		Path:        model.FilterHTTPPath(r.URL.RequestURI()),
		ContentType: mimeType(r.Header.Get("Content-Type")),
	}
}

func parseRequestLine(payload []byte) *Result {
	line := firstLine(payload)
	parts := strings.Fields(line)
	if len(parts) < 2 {
		return nil
	}
	return &Result{
		Method: parts[0],
		Path:   model.FilterHTTPPath(parts[1]),
	}
}

func parseResponse(payload []byte) *Result {
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(payload)), nil)
	if err != nil {
		return parseStatusLine(payload)
	}
	defer resp.Body.Close()

	return &Result{
		StatusCode:  int32(resp.StatusCode),
		ContentType: mimeType(resp.Header.Get("Content-Type")),
	}
}

func parseStatusLine(payload []byte) *Result {
	// "HTTP/1.1 200 OK"
	line := firstLine(payload)
	parts := strings.Fields(line)
	if len(parts) < 2 {
		return nil
	}
	code, err := strconv.Atoi(parts[1])
	if err != nil {
		return nil
	}
	return &Result{StatusCode: int32(code)}
}

// mimeType은 "application/json; charset=utf-8"에서 "application/json"을 반환한다.
func mimeType(ct string) string {
	if idx := strings.Index(ct, ";"); idx >= 0 {
		return strings.TrimSpace(ct[:idx])
	}
	return ct
}

func firstLine(payload []byte) string {
	idx := bytes.IndexByte(payload, '\n')
	if idx < 0 {
		return string(payload)
	}
	return strings.TrimRight(string(payload[:idx]), "\r")
}

var httpMethods = []string{
	"GET ", "POST ", "PUT ", "DELETE ", "PATCH ",
	"HEAD ", "OPTIONS ", "CONNECT ", "TRACE ",
}
