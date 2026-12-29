package stream

import "bytes"

// Each direction has its own cursor. A protocol owns the stage transitions;
// only incomplete lines are copied from the borrowed ring buffer.
type half struct {
	fragment []byte
	start    uint64
	left     uint64
	stage    uint8
	reply    Message
	resp     respState
}

// For a split delimiter, inspect at most len(delim)-1 old bytes rather
// than rescanning growing headers. (nil, true) means more input is needed.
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
	if n < 0 {
		if len(h.fragment)+len(b) > maxFragment {
			return nil, false
		}
		h.fragment = append(h.fragment, b...)
		*data = nil
		return nil, true
	}
	if len(h.fragment)+n > maxFragment {
		return nil, false
	}
	*data = b[n:]
	if len(h.fragment) == 0 {
		return b[:n], true
	}
	line := append(h.fragment, b[:n]...)
	h.fragment = nil
	return line, true
}
