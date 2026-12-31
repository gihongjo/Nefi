package stream

import (
	"encoding/binary"

	"github.com/gihongjo/nefi/internal/semantic/mysqlparse"
)

type mysql struct {
	client, seq       byte
	seen, auth, noEOF bool
	prepared          table[uint32, statement]
	query             *mysqlQuery
}

type mysqlQuery struct {
	statement
	start, first    uint64
	id              uint32
	columns, params int
	rows            bool
}

func mysqlSession(first uint8) session {
	return &packets{header: 4, packetCodec: &mysql{client: first}}
}
func (m *mysql) retained() int           { return 128 + statementBudget*(1+cap(m.prepared)) }
func (m *mysql) expired(now uint64) bool { return m.query != nil && stale(now, m.query.start) }
func (*mysql) length(b []byte) int       { return 4 + int(b[0]) + int(b[1])<<8 + int(b[2])<<16 }

func (m *mysql) frame(b []byte, dir uint8, at uint64, out *Result) bool {
	if len(b) <= 4 || b[3] != m.seq {
		return false
	}
	body := b[4:]
	if !m.seen {
		m.seen = true
		if body[0] == 10 && len(body) >= 32 {
			m.client = dir ^ 1
			m.auth = true
			m.seq++
			return true
		}
	}
	if m.auth {
		if m.seq == 1 {
			if dir != m.client || len(body) < 32 {
				return false
			}
			flags := binary.LittleEndian.Uint32(body)
			// TLS and compression change subsequent framing.
			if flags&(0x800|0x20) != 0 {
				return false
			}
			m.noEOF = flags&(1<<24) != 0
		}
		m.seq++
		if dir != m.client && body[0] == 0 {
			m.auth = false
			m.seq = 0
		}
		return true
	}
	if dir == m.client {
		return m.command(b, at, out)
	}
	return m.response(body, at, out)
}

func (m *mysql) command(b []byte, at uint64, out *Result) bool {
	if m.query != nil {
		return false
	}
	msg := mysqlparse.Parse(b)
	if msg == nil || msg.Request == nil {
		return false
	}
	r := msg.Request
	if r.Control {
		m.prepared.remove(r.StatementID)
		return true
	}
	s := statement{r.Operation, r.Resource, r.Command, r.Table, r.Truncated}
	if r.HasStatementID {
		v := m.prepared.get(r.StatementID)
		if v == nil {
			return false
		}
		s = *v
		s.command = r.Command
	}
	m.query = &mysqlQuery{statement: s, start: at}
	m.seq = 1
	out.First = s.message("", 0)
	return true
}

func (m *mysql) response(body []byte, at uint64, out *Result) bool {
	q := m.query
	if q == nil {
		return false
	}
	if m.seq == 1 && q.first == 0 {
		q.first = at
	}
	m.seq++
	if body[0] == 0xff {
		if len(body) < 3 {
			return false
		}
		code := int32(binary.LittleEndian.Uint16(body[1:]))
		status := "ERROR"
		if len(body) > 3 && body[3] == '#' {
			if len(body) < 9 || !sqlState(string(body[4:9])) {
				return false
			}
			status = string(body[4:9])
		}
		return code != 0 && m.finish(out, status, code)
	}
	if q.params > 0 || q.columns > 0 {
		// Definitions are followed by EOF unless CLIENT_DEPRECATE_EOF.
		n := &q.columns
		if q.params > 0 {
			n = &q.params
		}
		expectEOF := *n == 1 && !m.noEOF
		if expectEOF != (body[0] == 0xfe) || expectEOF && !mysqlEOF(body) {
			return false
		}
		*n--
		if q.command == "COM_STMT_PREPARE" && q.params+q.columns == 0 {
			return m.finish(out, "OK", 0)
		}
		return true
	}
	if q.rows {
		// A row may start with 0x00. Only the final EOF/OK terminates it.
		if body[0] != 0xfe {
			return true
		}
		return m.resultEnd(body, !m.noEOF, out)
	}
	if q.command == "COM_STMT_PREPARE" {
		if len(body) < 12 || body[0] != 0 {
			return false
		}
		q.id = binary.LittleEndian.Uint32(body[1:])
		q.columns = m.definitions(int(binary.LittleEndian.Uint16(body[5:])))
		q.params = m.definitions(int(binary.LittleEndian.Uint16(body[7:])))
		if q.columns+q.params > 0 {
			return true
		}
	} else if body[0] != 0 {
		if len(body) != 1 || body[0] >= 0xfb {
			return false
		}
		q.columns = m.definitions(int(body[0]))
		q.rows = true
		return true
	} else {
		return m.resultEnd(body, false, out)
	}
	return m.finish(out, "OK", 0)
}

func (m *mysql) definitions(count int) int {
	if count > 0 && !m.noEOF {
		return count + 1
	}
	return count
}
func mysqlEOF(b []byte) bool {
	return len(b) == 5 && b[0] == 0xfe
}

// SERVER_MORE_RESULTS_EXISTS continues the same command and packet sequence.
// Only the final terminator (or a later ERR) resolves the transaction.
func (m *mysql) resultEnd(body []byte, eof bool, out *Result) bool {
	var flags byte
	if eof {
		if !mysqlEOF(body) {
			return false
		}
		flags = body[3]
	} else {
		var ok bool
		flags, ok = mysqlOKFlags(body)
		if !ok {
			return false
		}
	}
	if flags&8 != 0 {
		m.query.rows = false
		return true
	}
	return m.finish(out, "OK", 0)
}

func mysqlOKFlags(b []byte) (byte, bool) {
	// Skip affected rows and last insert id.
	b = b[1:]
	for range 2 {
		if len(b) == 0 {
			return 0, false
		}
		n := 1
		switch b[0] {
		case 0xfc:
			n = 3
		case 0xfd:
			n = 4
		case 0xfe:
			n = 9
		case 0xfb, 0xff:
			return 0, false
		}
		if len(b) < n {
			return 0, false
		}
		b = b[n:]
	}
	if len(b) < 4 {
		return 0, false
	}
	return b[0], true
}
func (m *mysql) finish(out *Result, status string, code int32) bool {
	q := m.query
	if code == 0 && q.command == "COM_STMT_PREPARE" && !m.prepared.put(q.id, q.statement) {
		return false
	}
	m.query = nil
	m.seq = 0
	return out.complete(q.message(status, code), q.start, q.first)
}
