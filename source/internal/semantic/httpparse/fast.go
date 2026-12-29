package httpparse

import (
	"bytes"
	"encoding/binary"
	"strconv"

	"github.com/gihongjo/nefi/internal/model"
)

// Parse only complete, ordinary HTTP/1 headers. Leave special request targets,
// folded headers, transfer codings and partial captures to the existing parser.
// Copy only retained fields: payload belongs to the reusable ring reader.
func fastHTTP1(data []byte, method string, dst *Result, framing *Framing) bool {
	line, headers, ok := bytes.Cut(data, []byte("\r\n"))
	if !ok {
		return false
	}
	var path []byte
	var status int32
	if method != "" {
		target, version, ok := bytes.Cut(line, []byte(" "))
		if !ok || !http1(version) || len(target) == 0 || target[0] != '/' {
			return false
		}
		path, _, _ = bytes.Cut(target, []byte("?"))
		for _, b := range path {
			if !alphaNum(b) && b != '/' && b != '-' && b != '_' && b != '.' && b != '~' {
				return false
			}
		}
		for _, b := range target[len(path):] {
			if b <= 32 || b == 127 {
				return false
			}
		}
	} else {
		if len(line) < 12 || !http1(line[:8]) || line[8] != ' ' || (len(line) > 12 && line[12] != ' ') {
			return false
		}
		for _, b := range line[9:12] {
			if b < '0' || b > '9' {
				return false
			}
			status = status*10 + int32(b-'0')
		}
		if bytes.IndexAny(line[12:], "\r\n") >= 0 {
			return false
		}
	}
	var contentType []byte
	var length, host bool
	for {
		field, rest, ok := bytes.Cut(headers, []byte("\r\n"))
		if !ok {
			return false
		}
		if len(field) == 0 {
			break
		}
		headers = rest
		key, value, ok := bytes.Cut(field, []byte(":"))
		if !ok || len(key) == 0 {
			return false
		}
		for _, b := range key {
			if !alphaNum(b) && b != '-' {
				return false
			}
		}
		if !validFieldValue(value) {
			return false
		}
		switch {
		case bytes.EqualFold(key, []byte("Content-Type")):
			if contentType != nil {
				return false
			}
			media, _, params := bytes.Cut(value, []byte(";"))
			contentType = bytes.Trim(media, " \t")
			if params {
				contentType = bytes.TrimSpace(contentType)
			}
			if len(contentType) == 0 {
				// A subsequent field must not replace an empty first value.
				return false
			}
		case bytes.EqualFold(key, []byte("Host")):
			if host {
				return false
			}
			host = true
		case bytes.EqualFold(key, []byte("Content-Length")):
			if length {
				return false
			}
			n, err := strconv.ParseUint(string(bytes.Trim(value, " \t")), 10, 63)
			if err != nil {
				return false
			}
			if framing != nil {
				framing.Length, framing.Declared = n, true
			}
			length = true
		case bytes.EqualFold(key, []byte("Transfer-Encoding")):
			if framing == nil || framing.Chunked || !bytes.EqualFold(bytes.Trim(value, " \t"), []byte("chunked")) {
				return false
			}
			framing.Chunked = true
		case bytes.EqualFold(key, []byte("Trailer")):
			if framing == nil {
				return false
			}
		}
	}
	*dst = Result{Method: method, Path: model.FilterHTTPPath(string(path)), StatusCode: status, ContentType: string(contentType)}
	return true
}

// Framing describes a complete, strictly parsed head. Do not fall back to a
// single start line when deciding where the next message begins.
type Framing struct {
	Result
	Length   uint64
	Declared bool
	Chunked  bool
}

func ParseHead(head []byte) (f Framing, ok bool) {
	method := ""
	if !bytes.HasPrefix(head, []byte("HTTP/")) {
		for _, prefix := range httpMethods {
			if bytes.HasPrefix(head, []byte(prefix)) {
				method, head = prefix[:len(prefix)-1], head[len(prefix):]
				break
			}
		}
		if method == "" {
			return f, false
		}
	}
	ok = fastHTTP1(head, method, &f.Result, &f) && !(f.Chunked && f.Declared) &&
		(method != "" || f.StatusCode >= 100 && f.StatusCode <= 599)
	return f, ok
}

// Skip eight ordinary bytes at a time. For an ASCII byte, subtracting
// 0x20 sets its high bit on controls, adding 1 sets it on DEL. A borrow
// or carry from a neighbour can cause an extra scalar check, never a miss.
// The scalar path also handles HTAB (legal) and the trailing 0..7 bytes.
func validFieldValue(value []byte) bool {
	const ones = 0x0101010101010101
	for len(value) >= 8 {
		w := binary.LittleEndian.Uint64(value)
		if ((w-0x20*ones)|(w+ones))&^w&(0x80*ones) != 0 {
			break
		}
		value = value[8:]
	}
	for _, b := range value {
		if (b < 32 && b != '\t') || b == 127 {
			return false
		}
	}
	return true
}

func http1(v []byte) bool { return string(v) == "HTTP/1.1" || string(v) == "HTTP/1.0" }

func alphaNum(b byte) bool {
	return 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z' || '0' <= b && b <= '9'
}
