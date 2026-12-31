package stream

import (
	"encoding/binary"
	"strconv"
	"strings"

	"github.com/gihongjo/nefi/internal/semantic/grpcparse"
	"github.com/gihongjo/nefi/internal/semantic/http2parse"
	"golang.org/x/net/http2/hpack"
)

const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

type h2Call struct {
	path, method string
	start, reply uint64
	httpStatus   int32
	grpc         bool
}
type h2Session struct {
	client   byte
	prefaced bool
	last     uint32
	calls    table[uint32, h2Call]
	headers  [2]headerDecoder
}

// HPACK is shared by streams in one direction, never across directions.
type headerDecoder struct {
	decoder    *hpack.Decoder
	id         uint32
	start      uint64
	end        bool
	block      []byte
	path       string
	method     string
	httpStatus int32
	grpc       bool
	status     int32
	invalid    bool
}

func http2Session(uint8) session { return &packets{header: 9, packetCodec: &h2Session{}} }
func (h *h2Session) retained() int {
	n := 256 + cap(h.calls)*320
	for i := range h.headers {
		d := &h.headers[i]
		n += cap(d.block)
		// Reserve dynamic table, field descriptors and decoder scratch.
		if d.decoder != nil {
			n += 16 << 10
		}
	}
	return n
}
func (h *h2Session) expired(now uint64) bool {
	return len(h.calls) > 0 && stale(now, h.calls[0].value.start)
}
func (*h2Session) length(b []byte) int {
	if string(b) == preface[:9] {
		return len(preface)
	}
	return 9 + int(b[0])<<16 + int(b[1])<<8 + int(b[2])
}
func (h *h2Session) headerOnly(b []byte, dir uint8) bool {
	// DATA without padding. END_STREAM is evaluated at the actual frame end.
	return h.prefaced && b[3] == 0 && b[4]&8 == 0 && h.headers[dir].id == 0 &&
		h.calls.get(binary.BigEndian.Uint32(b[5:])&0x7fffffff) != nil
}
func (h *h2Session) frame(b []byte, dir uint8, at uint64, out *Result) bool {
	if string(b[:9]) == preface[:9] {
		if h.prefaced || string(b) != preface {
			return false
		}
		h.client, h.prefaced = dir, true
		return true
	}
	id := binary.BigEndian.Uint32(b[5:]) & 0x7fffffff
	d := &h.headers[dir]
	kind, flags := b[3], b[4]
	if d.id != 0 && kind != 9 {
		return false
	}
	switch kind {
	case 1: // HEADERS
		if !h.prefaced || id&1 == 0 {
			return false
		}
		part, ok := http2parse.HeaderFragment(flags, b[9:])
		if !ok {
			return false
		}
		d.id, d.start, d.end = id, at, flags&1 != 0
		if flags&4 != 0 {
			return h.decode(d, dir, part, out)
		}
		d.block = append(d.block, part...)
	case 9: // CONTINUATION
		if d.id == 0 || d.id != id || len(d.block)+len(b)-9 > maxFragment {
			return false
		}
		d.block = append(d.block, b[9:]...)
		if flags&4 != 0 {
			return h.decode(d, dir, d.block, out)
		}
	case 3: // RST_STREAM
		if id == 0 || len(b) != 13 {
			return false
		}
		h.calls.remove(id)
	case 0:
		if id == 0 {
			return false
		}
		if dir != h.client && flags&1 != 0 {
			return h.end(id, -1, at, out)
		}
	case 4:
		return id == 0 && (len(b)-9)%6 == 0 && (flags&1 == 0 || len(b) == 9)
	case 5: // PUSH_PROMISE changes HPACK state; cannot ignore it.
		return false
	}
	return true
}

func (d *headerDecoder) emit(f hpack.HeaderField) {
	switch f.Name {
	case ":method":
		switch f.Value {
		case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT":
			if d.method != "" {
				d.invalid = true
			}
			d.method = f.Value
		}
	case ":status":
		n, err := strconv.Atoi(f.Value)
		if err != nil || len(f.Value) != 3 || n < 100 || n > 599 || d.httpStatus != 0 {
			d.invalid = true
			return
		}
		d.httpStatus = int32(n)
	case "content-type":
		d.grpc = d.grpc || strings.HasPrefix(f.Value, "application/grpc")
	case ":path":
		if d.path != "" {
			d.invalid = true
		}
		d.path = grpcparse.SanitizePath(f.Value)
		if d.path == "" {
			d.invalid = true
		}
	case "grpc-status":
		if d.status >= 0 || len(f.Value) > 2 {
			d.invalid = true
		}
		d.status = grpcparse.ParseStatus(f.Value)
		if d.status < 0 {
			d.invalid = true
		}
	}
}
func (h *h2Session) decode(d *headerDecoder, dir uint8, block []byte, out *Result) bool {
	id := d.id
	d.id, d.block = 0, nil
	if d.decoder == nil {
		d.decoder = hpack.NewDecoder(4096, d.emit)
		d.decoder.SetMaxStringLength(maxFragment)
	}
	d.path, d.status = "", -1
	d.method, d.httpStatus, d.grpc = "", 0, false
	if _, err := d.decoder.Write(block); err != nil || d.decoder.Close() != nil || d.invalid {
		return false
	}
	if dir == h.client {
		if d.status >= 0 || d.httpStatus != 0 {
			return false
		}
		if d.path == "" {
			return h.calls.get(id) != nil
		}
		if id <= h.last {
			return false
		}
		h.last = id
		path := strings.Clone(d.path)
		if !h.calls.put(id, h2Call{path: path, method: d.method, start: d.start, grpc: d.grpc}) {
			return false
		}
		if out.First.StreamID == 0 {
			out.First = Message{Resource: path, StreamID: id, Code: -1}
		}
		return true
	}
	if d.path != "" || d.method != "" || d.status >= 0 && !d.end {
		return false
	}
	call := h.calls.get(id)
	if call == nil {
		return false
	}
	call.grpc = call.grpc || d.grpc
	if d.httpStatus >= 200 {
		if call.httpStatus != 0 {
			return false
		}
		call.httpStatus, call.reply = d.httpStatus, d.start
	}
	if !d.end {
		return true
	}
	return h.end(id, d.status, d.start, out)
}

// A gRPC response with missing trailers is not an HTTP success. For ordinary
// HTTP/2, wait for END_STREAM but measure to the first final status header.
func (h *h2Session) end(id uint32, status int32, at uint64, out *Result) bool {
	call := h.calls.get(id)
	if call == nil {
		return false
	}
	switch {
	case status >= 0:
		if !out.complete(Message{Operation: "gRPC", Resource: call.path, StreamID: id, Code: status}, call.start, at) {
			return false
		}
	case !call.grpc && call.method != "" && call.httpStatus >= 200:
		if !out.complete(Message{Operation: call.method, Resource: call.path, Code: call.httpStatus}, call.start, call.reply) {
			return false
		}
	}
	h.calls.remove(id)
	return true
}
