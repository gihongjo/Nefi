package stream

import (
	"bytes"
	"strconv"

	"github.com/gihongjo/nefi/internal/model"
	"github.com/gihongjo/nefi/internal/semantic/httpparse"
)

const (
	header = iota
	fixed
	chunkSize
	chunkData
	chunkEnd
	trailers
)

type half struct {
	fragment []byte
	start    uint64
	left     uint64
	stage    uint8
	reply    Message
}

// Only the first bytes in this direction can be a known response boundary
// after losing the request. Keep the direct status but never claim a match.
func observedStatus(data []byte) Result {
	if i := bytes.Index(data, []byte("\r\n\r\n")); i >= 0 {
		if f, ok := httpparse.ParseHead(data[:i+4]); ok && f.StatusCode >= 200 {
			return Result{First: Message{Code: f.StatusCode}}
		}
	}
	return Result{}
}

// Only retain an unfinished header/line. For a split delimiter, inspect
// at most len(delim)-1 old bytes rather than rescanning growing headers.
func (h *half) line(data *[]byte, delim string) ([]byte, bool) {
	b := *data
	n := -1
	for i := min(len(h.fragment), len(delim)-1); i > 0; i-- {
		if string(h.fragment[len(h.fragment)-i:]) == delim[:i] && bytes.HasPrefix(b, []byte(delim[i:])) {
			n = len(delim) - i
			break
		}
	}
	if n < 0 {
		if i := bytes.Index(b, []byte(delim)); i >= 0 {
			n = i + len(delim)
		}
	}
	if len(h.fragment)+n > maxFragment || (n < 0 && len(h.fragment)+len(b) > maxFragment) {
		return nil, false
	}
	if n < 0 {
		h.fragment = append(h.fragment, b...)
		*data = nil
		return nil, true
	}
	*data = b[n:]
	if len(h.fragment) == 0 {
		return b[:n], true
	}
	line := append(h.fragment, b[:n]...)
	h.fragment = nil
	return line, true
}

func (c *connection) head(h *half, b []byte, requestSide bool, out *Result) bool {
	f, ok := httpparse.ParseHead(b)
	if !ok || requestSide != (f.Method != "") {
		return false
	}
	if requestSide {
		if !c.push(request{f.Method, f.Path, h.start}) {
			return false
		}
		if out.First.Operation == "" {
			out.First = Message{Operation: f.Method, Resource: f.Path, ContentType: f.ContentType}
		}
	} else {
		if len(c.pending) == 0 || f.StatusCode == 101 {
			return false
		}
		if f.StatusCode < 200 {
			return !f.Chunked && !f.Declared
		}
		method := c.pending[0].operation
		if method == "CONNECT" && f.StatusCode < 300 {
			return false
		}
		h.reply = Message{Code: f.StatusCode, ContentType: f.ContentType}
		if f.StatusCode == 204 && (f.Chunked || f.Length != 0) {
			return false
		}
		if method == "HEAD" || f.StatusCode == 204 || f.StatusCode == 304 {
			return true
		}
		if !f.Declared && !f.Chunked {
			return false // close-delimited: no observed end
		}
	}
	if f.Chunked {
		h.stage = chunkSize
	} else if f.Length != 0 {
		h.stage, h.left = fixed, f.Length
	}
	return true
}

func (c *connection) http(ev *model.DataEvent, out *Result) bool {
	h := &c.half[ev.Direction]
	data := ev.Payload()
	missing := uint64(ev.MsgSize) - uint64(len(data))
	for work := 0; len(data) > 0 || missing != 0; work++ {
		if work >= maxFrames {
			return false
		}
		switch h.stage {
		case fixed, chunkData:
			n := min(h.left, uint64(len(data)))
			data = data[n:]
			h.left -= n
			if len(data) == 0 && missing != 0 {
				if missing > h.left {
					return false
				}
				h.left -= missing
				missing = 0
			}
			if h.left == 0 {
				if h.stage == fixed {
					h.stage = header
				} else {
					h.stage = chunkEnd
				}
			}
		default:
			if len(data) == 0 {
				return false
			}
			delim := "\r\n"
			if h.stage == header {
				delim = "\r\n\r\n"
				if len(h.fragment) == 0 {
					h.start = ev.TimestampNs
				}
			}
			line, ok := h.line(&data, delim)
			if !ok || line == nil {
				return ok && missing == 0
			}
			switch h.stage {
			case header:
				if !c.head(h, line, ev.Direction == c.request, out) {
					return false
				}
			case chunkSize:
				size, _, _ := bytes.Cut(line[:len(line)-2], []byte(";"))
				n, err := strconv.ParseUint(string(size), 16, 63)
				if err != nil {
					return false
				}
				h.left, h.stage = n, chunkData
				if n == 0 {
					h.stage = trailers
				}
			case chunkEnd:
				if len(line) != 2 {
					return false
				}
				h.stage = chunkSize
			case trailers:
				if len(line) == 2 {
					h.stage = header
				} else if !bytes.Contains(line, []byte(":")) {
					return false
				}
			}
		}
		if h.stage == header && h.reply.Code != 0 {
			if !c.finish(out, h.reply, h.start) {
				return false
			}
			h.reply = Message{}
		}
	}
	return true
}
