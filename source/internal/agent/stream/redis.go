package stream

import (
	"bytes"
	"strconv"

	"github.com/gihongjo/nefi/internal/model"
	"github.com/gihongjo/nefi/internal/semantic/redisparse"
)

const (
	respLine = iota
	respBulk
	respEnd
	maxElements = 1024
)

// RESP2/3 aggregates are prefix encoded. Counting outstanding elements also
// handles nested replies without recursion or retaining bulk data.
type respState struct {
	remaining, argc, firstArgBytes int
	command                        [32]byte
	commandLen                     int
	skip                           bool // top-level push or attribute, not a reply
}

func (c *ordered) redis(ev *model.DataEvent, out *Result) bool {
	h := &c.half[ev.Direction]
	s := &h.resp
	req := ev.Direction == c.request
	data := ev.Payload()
	missing := uint64(ev.MsgSize) - uint64(len(data))
	for work := 0; len(data) != 0 || missing != 0; work++ {
		if work >= maxFrames {
			return false
		}
		switch h.stage {
		case respBulk:
			n := min(h.left, uint64(len(data)))
			command := req && s.remaining == s.argc+1
			if command {
				s.commandLen += copy(s.command[s.commandLen:], data[:n])
			}
			data, h.left = data[n:], h.left-n
			if len(data) == 0 && missing != 0 {
				if command || missing > h.left {
					return false
				}
				h.left, missing = h.left-missing, 0
			}
			if h.left == 0 {
				h.stage = respEnd
			}
			continue
		case respLine, respEnd:
			if len(data) == 0 {
				return false
			}
			top := s.remaining == 0
			if top && len(h.fragment) == 0 {
				h.start = ev.TimestampNs
			}
			line, ok := h.line(&data, "\r\n")
			if !ok || line == nil {
				return ok && missing == 0
			}
			line = line[:len(line)-2]
			if h.stage == respEnd {
				if len(line) != 0 {
					return false
				}
				h.stage = respLine
			} else {
				if len(line) == 0 || bytes.IndexAny(line, "\r\n") >= 0 {
					return false
				}
				if top {
					s.remaining = 1
				}
				if !h.respHeader(line, req, top) {
					return false
				}
				if h.stage != respLine {
					continue
				}
			}
		}
		s.remaining--
		if s.remaining != 0 {
			continue
		}
		if req {
			r, ok := redisparse.StreamRequest(s.command[:s.commandLen], s.argc, s.firstArgBytes)
			if !ok || !c.push(request{operation: r.Command, resource: r.Resource, start: h.start, keyCount: r.KeyCount, truncated: r.Truncated}) {
				return false
			}
			if out.First.Operation == "" {
				out.First = Message{Operation: r.Command, Resource: r.Resource, KeyCount: r.KeyCount, Truncated: r.Truncated}
			}
		} else if !s.skip && !c.finish(out, h.reply, h.start) {
			return false
		}
		h.reply, *s = Message{}, respState{}
	}
	return true
}

func (h *half) respHeader(line []byte, req, top bool) bool {
	s := &h.resp
	kind, value := line[0], line[1:]
	if req && ((top && kind != '*') || (!top && kind != '$')) {
		return false
	}
	// Export fixed labels only: even a simple string can contain user data.
	status := "OK"
	switch kind {
	case '+':
		if string(value) == "PONG" {
			status = "PONG"
		}
	case '-':
		if len(value) == 0 {
			return false
		}
		status = "ERR"
		if top {
			h.reply.Code = 1
		}
	case ':':
		if _, err := strconv.ParseInt(string(value), 10, 64); err != nil {
			return false
		}
	case '_':
		if len(value) != 0 {
			return false
		}
		status = "NIL"
	case '#':
		if len(value) != 1 || value[0] != 't' && value[0] != 'f' {
			return false
		}
	case '(':
		digits := value
		if len(digits) > 0 && (digits[0] == '-' || digits[0] == '+') {
			digits = digits[1:]
		}
		if len(digits) == 0 {
			return false
		}
		for _, b := range digits {
			if b < '0' || b > '9' {
				return false
			}
		}
	case ',':
		switch string(value) {
		case "inf", "-inf", "nan":
		default:
			for _, b := range value {
				if (b < '0' || b > '9') && b != '+' && b != '-' && b != '.' && b != 'e' && b != 'E' {
					return false
				}
			}
			if _, err := strconv.ParseFloat(string(value), 64); err != nil {
				return false
			}
		}
	case '$', '*', '%', '~', '>', '|', '!', '=':
		n, err := strconv.ParseInt(string(value), 10, 32)
		if err != nil || value[0] == '+' {
			return false
		}
		switch {
		case value[0] == '-':
			if req || string(value) != "-1" || kind != '*' && kind != '$' {
				return false
			}
			status = "NIL"
		case kind != '$' && kind != '!' && kind != '=':
			status = "ARRAY"
			switch kind {
			case '%', '|':
				n *= 2
				status = "MAP"
				if kind == '|' {
					// A nested attribute prefixes a value still owed to its parent.
					if top {
						s.skip = true
					} else {
						n++
					}
				}
			case '>':
				if !top || n == 0 {
					return false
				}
				s.skip = true
			case '~':
				status = "SET"
			}
			if n > maxElements || s.remaining-1+int(n) > maxElements || (req && n == 0) {
				return false
			}
			s.remaining += int(n)
			if req {
				s.argc = int(n) - 1
			}
		default:
			if req && s.remaining == s.argc+1 && (n == 0 || n > int64(len(s.command))) {
				return false
			}
			if req && s.remaining == s.argc {
				s.firstArgBytes = int(n)
			}
			status = "BULK"
			if kind == '=' && n < 4 || kind == '!' && n == 0 {
				return false
			}
			if kind == '!' && top {
				status, h.reply.Code = "ERR", 1
			}
			h.left, h.stage = uint64(n), respBulk
		}
	default:
		return false
	}
	if top {
		h.reply.Status = status
	}
	return true
}
