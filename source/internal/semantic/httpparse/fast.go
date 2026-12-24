package httpparse

import (
	"bytes"
	"strconv"

	"github.com/gihongjo/nefi/internal/model"
)

// Parse only complete, ordinary HTTP/1 headers. Leave special request targets,
// folded headers, transfer codings and partial captures to the existing parser.
// Copy only retained fields: payload belongs to the reusable ring reader.
func fastHTTP1(data []byte, method string) *Result {
	line, headers, ok := bytes.Cut(data, []byte("\r\n"))
	if !ok {
		return nil
	}
	var path []byte
	var status int32
	if method != "" {
		target, version, ok := bytes.Cut(line, []byte(" "))
		if !ok || !http1(version) || len(target) == 0 || target[0] != '/' {
			return nil
		}
		path, _, _ = bytes.Cut(target, []byte("?"))
		for _, b := range path {
			if !alphaNum(b) && b != '/' && b != '-' && b != '_' && b != '.' && b != '~' {
				return nil
			}
		}
		for _, b := range target[len(path):] {
			if b <= 32 || b == 127 {
				return nil
			}
		}
	} else {
		if len(line) < 12 || !http1(line[:8]) || line[8] != ' ' || (len(line) > 12 && line[12] != ' ') {
			return nil
		}
		for _, b := range line[9:12] {
			if b < '0' || b > '9' {
				return nil
			}
			status = status*10 + int32(b-'0')
		}
		if bytes.IndexAny(line[12:], "\r\n") >= 0 {
			return nil
		}
	}
	var contentType []byte
	var length, host bool
	for {
		field, rest, ok := bytes.Cut(headers, []byte("\r\n"))
		if !ok {
			return nil
		}
		if len(field) == 0 {
			break
		}
		headers = rest
		key, value, ok := bytes.Cut(field, []byte(":"))
		if !ok || len(key) == 0 {
			return nil
		}
		for _, b := range key {
			if !alphaNum(b) && b != '-' {
				return nil
			}
		}
		for _, b := range value {
			if (b < 32 && b != '\t') || b == 127 {
				return nil
			}
		}
		switch {
		case bytes.EqualFold(key, []byte("Content-Type")):
			if contentType != nil {
				return nil
			}
			media, _, params := bytes.Cut(value, []byte(";"))
			contentType = bytes.Trim(media, " \t")
			if params {
				contentType = bytes.TrimSpace(contentType)
			}
			if len(contentType) == 0 {
				// A subsequent field must not replace an empty first value.
				return nil
			}
		case bytes.EqualFold(key, []byte("Host")):
			if host {
				return nil
			}
			host = true
		case bytes.EqualFold(key, []byte("Content-Length")):
			if length {
				return nil
			}
			if _, err := strconv.ParseUint(string(bytes.Trim(value, " \t")), 10, 63); err != nil {
				return nil
			}
			length = true
		case bytes.EqualFold(key, []byte("Transfer-Encoding")), bytes.EqualFold(key, []byte("Trailer")):
			return nil
		}
	}
	return &Result{Method: method, Path: model.FilterHTTPPath(string(path)), StatusCode: status, ContentType: string(contentType)}
}

func http1(v []byte) bool { return string(v) == "HTTP/1.1" || string(v) == "HTTP/1.0" }

func alphaNum(b byte) bool {
	return 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z' || '0' <= b && b <= '9'
}
