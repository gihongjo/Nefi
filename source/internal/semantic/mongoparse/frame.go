package mongoparse

import "encoding/binary"

// ParseFrame is for an exact wire frame. Partial captures may yield useful
// labels in Parse but cannot establish transaction boundaries here.
func ParseFrame(b []byte) *Message {
	if len(b) < mongoHeaderLen+4 || int(binary.LittleEndian.Uint32(b)) != len(b) {
		return nil
	}
	op := binary.LittleEndian.Uint32(b[12:])
	flags := binary.LittleEndian.Uint32(b[16:])
	m := Parse(b)
	if m == nil || m.Truncated {
		return nil
	}
	switch op {
	case opMsg:
		// moreToCome on a request means unacknowledged write. An exhaust
		// response chain changes responseTo and needs a different matcher.
		if flags&^2 != 0 || m.IsResponse && flags != 0 || !validSections(b[20:]) {
			return nil
		}
		m.NoReply = flags&2 != 0
	case opQuery:
		if flags&64 != 0 { // exhaust
			return nil
		}
		m.Legacy = true
	case opReply:
		m.Legacy = true
		if flags&7 != 0 {
			m.Status, m.StatusCode, m.Error = statusError, 1, true
		}
	default:
		return nil
	}
	return m
}

// Only interpret "ok" for a command, never for a user's query result row.
func LegacyCommandStatus(b []byte) (string, int32, bool) {
	const off = mongoHeaderLen + opReplyMinBodyLen
	if len(b) < off+5 || binary.LittleEndian.Uint32(b[off-4:]) != 1 ||
		int(binary.LittleEndian.Uint32(b[off:])) != len(b)-off || b[len(b)-1] != 0 {
		return "", 0, false
	}
	status, code, _, ok, truncated := bsonOKStatus(b[off:])
	return status, code, ok && !truncated
}

// Validate section boundaries, including sequences following the command.
func validSections(b []byte) bool {
	body := false
	for len(b) > 0 {
		if len(b) < 6 {
			return false
		}
		size := int(binary.LittleEndian.Uint32(b[1:]))
		if size < 5 || size >= len(b) || b[size] != 0 {
			return false
		}
		switch b[0] {
		case opMsgSectionBody:
			if body {
				return false
			}
			body = true
		case opMsgSectionSeq:
			if _, ok, _ := skipOPMsgDocumentSequence(b, 1, false); !ok {
				return false
			}
		default:
			return false
		}
		b = b[size+1:]
	}
	return body
}
