package stream

import (
	"bytes"
	"encoding/binary"

	"github.com/gihongjo/nefi/internal/semantic/pgsqlparse"
)

type pgCommand struct {
	statement
	start, name, portal uint64
	kind                byte
	waitReady           bool
}

type postgres struct {
	client              uint8
	pending             []pgCommand
	statements, portals table[uint64, statement]
	negotiating         bool
	// Only the front simple query can be returning multiple results.
	firstReply uint64
	status     string
	code       int32
}

func postgresSession(first uint8) session {
	return &packets{header: 5, packetCodec: &postgres{client: first}}
}
func (p *postgres) retained() int {
	return 128 + statementBudget*(cap(p.pending)+cap(p.statements)+cap(p.portals))
}
func (p *postgres) expired(now uint64) bool {
	return len(p.pending) > 0 && stale(now, p.pending[0].start)
}
func (p *postgres) length(h []byte) int {
	if h[0] == 0 {
		return int(binary.BigEndian.Uint32(h))
	}
	return int(binary.BigEndian.Uint32(h[1:])) + 1
}

func (p *postgres) headerOnly(h []byte, dir uint8) bool {
	// DataRow has no transaction status. Never skip a request, error or
	// CommandComplete, and reject lengths outside PostgreSQL's message limit.
	return dir != p.client && len(p.pending) != 0 && h[0] == 'D' &&
		p.length(h) >= 7 && p.length(h) <= 1<<30
}

func (p *postgres) frame(b []byte, dir uint8, at uint64, out *Result) bool {
	if dir == p.client {
		return p.frontend(b, at, out)
	}
	switch b[0] {
	case 'Z':
		if len(b) != 6 || !bytes.ContainsRune([]byte("ITE"), rune(b[5])) {
			return false
		}
		p.negotiating = false
		if b[5] == 'I' {
			p.portals = nil
		}
		if p.status != "" {
			cmd := p.pending[0]
			p.pending = removeIndex(p.pending, 0)
			msg := cmd.message(p.status, p.code)
			p.status = ""
			return out.complete(msg, cmd.start, p.firstReply)
		}
		return true
	case 'R', 'S', 'K', 'N', 'A', 'T', 'D', 't', 'n', '3':
		return true // auth, parameters, notices, row data and control acknowledgements
	}
	if len(p.pending) == 0 {
		return false
	}
	cmd := p.pending[0]
	if cmd.kind == 'E' {
		s := p.portals.get(cmd.portal)
		if s == nil {
			return false
		}
		cmd.statement = *s
		cmd.command = "EXECUTE"
	}
	r := pgsqlparse.ParseResponse(b)
	if r == nil || r.Truncated || r.Error && !sqlState(r.Status) {
		return false
	}
	if cmd.waitReady {
		if b[0] != 'C' && !r.Error || p.status != "" && p.code != 0 {
			return false
		}
		if p.status == "" {
			p.firstReply = at
		} else {
			// More than one result: do not attribute the group to its first table.
			p.pending[0].op, p.pending[0].table = "QUERY", ""
		}
		p.status, p.code = r.Status, r.StatusCode
		return true
	}
	p.pending = removeIndex(p.pending, 0)
	if r.Error {
		// Extended-query failures skip commands until Sync. Do not reuse
		// speculative bindings or advance through the skipped requests.
		if cmd.kind != 'Q' {
			p.pending = nil
			p.statements = nil
			p.portals = nil
			p.negotiating = true
		}
		if cmd.kind == 'B' {
			return true
		}
	} else {
		switch cmd.kind {
		case 'P':
			if b[0] != '1' || !p.statements.put(cmd.name, cmd.statement) {
				return false
			}
		case 'B':
			s := p.statements.get(cmd.name)
			return b[0] == '2' && s != nil && p.portals.put(cmd.portal, *s)
		case 'Q', 'E':
			if b[0] != 'C' {
				return false
			}
		}
	}
	return out.complete(cmd.message(r.Status, r.StatusCode), cmd.start, at)
}

func (p *postgres) frontend(b []byte, at uint64, out *Result) bool {
	switch b[0] {
	case 0:
		if len(b) < 8 || binary.BigEndian.Uint32(b[4:]) != 196608 || len(p.pending) != 0 {
			return false
		}
		p.negotiating = true
		return true
	case 'p', 'H', 'S', 'D', 'X':
		return true
	case 'C':
		// Drop cached references rather than associate a re-used name.
		p.portals = nil
		if len(b) > 5 && b[5] == 'S' {
			p.statements = nil
		}
		return true
	case 'Q':
		if len(b) < 7 || b[len(b)-1] != 0 || bytes.IndexByte(b[5:len(b)-1], 0) >= 0 {
			return false
		}
	}
	if p.negotiating || len(p.pending) >= maxPending {
		return false
	}
	r := pgsqlparse.ParseRequest(b)
	if r == nil {
		return false
	}
	cmd := pgCommand{statement: statement{r.Operation, r.Resource, r.Command, r.Table, r.Truncated}, kind: b[0], start: at, name: r.StatementKey, portal: r.PortalKey}
	if cmd.kind == 'Q' {
		// A semicolon may also be quoted. Use the server's boundary rather
		// than guessing statement counts or splitting SQL in the agent.
		sql := bytes.TrimSuffix(bytes.TrimSpace(b[5:len(b)-1]), []byte(";"))
		cmd.waitReady = bytes.IndexByte(sql, ';') >= 0
	}
	p.pending = append(p.pending, cmd)
	if !r.Control && out.First.Operation == "" {
		out.First = cmd.message("", 0)
	}
	return true
}
