package stream

import (
	"bytes"

	"github.com/gihongjo/nefi/internal/model"
)

// FeedTLS never interprets ciphertext or invents TCP proof for a uprobe.
// A lost first call, missing binding, or rebind cannot resume an old parser.
func (t *Tracker) FeedTLS(ev *model.DataEvent, p model.TLSProof) (model.Protocol, Result) {
	k := key{cookie: p.Binding, epoch: ev.PID, fd: ev.FD}
	if ev.Protocol != model.ProtoTLS || ev.FD <= 2 || ev.Direction > 1 || p.Binding == 0 || p.Ordinal == 0 || ev.MsgSize == 0 {
		return 0, Result{}
	}
	var protocol model.Protocol
	if c := t.conns[k]; c != nil {
		protocol = c.protocol
	} else if p.Ordinal == 1 {
		protocol = plaintextProtocol(ev.Payload())
	}
	c := t.advance(k, ev, protocol, [2]uint64{p.Ordinal - 1}, [2]uint64{p.Ordinal})
	if c == nil {
		return 0, Result{}
	}
	return protocol, t.parse(k, c, ev)
}

func plaintextProtocol(b []byte) model.Protocol {
	if len(b) == 0 {
		return 0
	}
	switch {
	case bytes.HasPrefix(b, []byte("PRI ")) || len(b) >= 9 && b[3] == 4 && b[4] == 0:
		return model.ProtoHTTP2
	case b[0] == '*':
		return model.ProtoRedis
	case len(b) >= 5 && (b[0] == 'Q' || b[0] == 'P') && b[1] == 0 || len(b) >= 8 && string(b[4:8]) == "\x00\x03\x00\x00":
		return model.ProtoPgSQL
	case len(b) >= 5 && b[3] == 0 && (b[4] == 3 || b[4] == 22 || b[4] == 10):
		return model.ProtoMySQL
	case b[0] >= 'A' && b[0] <= 'Z':
		return model.ProtoHTTP
	}
	return 0
}
