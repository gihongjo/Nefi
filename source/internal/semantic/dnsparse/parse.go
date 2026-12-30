// Package dnsparse extracts metadata-only DNS request/response summaries.
package dnsparse

import (
	"encoding/binary"
	"fmt"
	"strings"
)

const (
	headerLen         = 12
	maxNameLabels     = 8
	maxResourceLength = 180
	maxPointerDepth   = 8
)

// Message is a metadata-only DNS summary. It intentionally contains no raw
// payload, answer body, or key/value data.
type Message struct {
	ID           uint16
	IsResponse   bool
	QueryName    string
	QType        uint16
	QClass       uint16
	QTypeName    string
	RCode        uint8
	RCodeName    string
	Truncated    bool
	ParsePartial bool
}

// Parse returns DNS header/question metadata. It accepts truncated captures as
// partial metadata as long as the question name is available.
func Parse(payload []byte) *Message {
	if len(payload) < headerLen {
		return nil
	}

	flags := binary.BigEndian.Uint16(payload[2:4])
	qdCount := binary.BigEndian.Uint16(payload[4:6])
	opcode := (flags >> 11) & 0x0f
	if qdCount != 1 || opcode != 0 {
		return nil
	}

	queryName, next, nameTruncated, ok := readName(payload, headerLen)
	if !ok {
		return nil
	}
	if next+4 > len(payload) {
		name, _ := normalizeQueryName(queryName)
		return &Message{
			ID:           binary.BigEndian.Uint16(payload[0:2]),
			IsResponse:   flags&0x8000 != 0,
			QueryName:    name,
			RCode:        uint8(flags & 0x000f),
			RCodeName:    RCodeName(uint8(flags & 0x000f)),
			Truncated:    true,
			ParsePartial: true,
		}
	}

	qtype := binary.BigEndian.Uint16(payload[next : next+2])
	name, normalizedTruncated := normalizeQueryName(queryName)
	return &Message{
		ID:         binary.BigEndian.Uint16(payload[0:2]),
		IsResponse: flags&0x8000 != 0,
		QueryName:  name,
		QType:      qtype,
		QClass:     binary.BigEndian.Uint16(payload[next+2 : next+4]),
		QTypeName:  QTypeName(qtype),
		RCode:      uint8(flags & 0x000f),
		RCodeName:  RCodeName(uint8(flags & 0x000f)),
		Truncated:  flags&0x0200 != 0 || nameTruncated || normalizedTruncated,
	}
}

func readName(payload []byte, offset int) (string, int, bool, bool) {
	labels := make([]string, 0, 4)
	next := offset
	jumped := false
	seen := make(map[int]struct{}, 2)
	truncated := false
	pointerDepth := 0

	for steps := 0; steps < 255; steps++ {
		if offset >= len(payload) {
			return strings.Join(labels, "."), next, true, len(labels) > 0
		}

		length := int(payload[offset])
		switch length & 0xc0 {
		case 0xc0:
			if offset+1 >= len(payload) {
				return strings.Join(labels, "."), next, true, len(labels) > 0
			}
			pointer := int(binary.BigEndian.Uint16(payload[offset:offset+2]) & 0x3fff)
			if pointer >= len(payload) {
				return "", next, true, false
			}
			if !jumped {
				next = offset + 2
			}
			pointerDepth++
			if pointerDepth > maxPointerDepth {
				return "", next, true, false
			}
			if _, ok := seen[pointer]; ok {
				return "", next, true, false
			}
			seen[pointer] = struct{}{}
			offset = pointer
			jumped = true
			continue
		case 0x00:
			offset++
			if length == 0 {
				if !jumped {
					next = offset
				}
				if len(labels) == 0 {
					return ".", next, truncated, true
				}
				return strings.Join(labels, "."), next, truncated, true
			}
			if length > 63 {
				return "", next, true, false
			}
			if offset+length > len(payload) {
				if offset < len(payload) {
					labels = append(labels, sanitizeLabel(payload[offset:]))
				}
				return strings.Join(labels, "."), next, true, len(labels) > 0
			}
			labels = append(labels, sanitizeLabel(payload[offset:offset+length]))
			offset += length
			if !jumped {
				next = offset
			}
		default:
			return "", next, true, false
		}
	}

	return "", next, true, false
}

func sanitizeLabel(label []byte) string {
	var b strings.Builder
	b.Grow(len(label))
	for _, c := range label {
		switch {
		case c >= 'A' && c <= 'Z':
			b.WriteByte(c + ('a' - 'A'))
		case c >= 'a' && c <= 'z':
			b.WriteByte(c)
		case c >= '0' && c <= '9':
			b.WriteByte(c)
		case c == '-' || c == '_':
			b.WriteByte(c)
		default:
			b.WriteByte('?')
		}
	}
	if b.Len() == 0 {
		return "?"
	}
	return b.String()
}

func normalizeQueryName(name string) (string, bool) {
	if name == "" || name == "." {
		return name, false
	}

	labels := strings.Split(strings.TrimSuffix(name, "."), ".")
	truncated := false
	if len(labels) > maxNameLabels {
		keep := maxNameLabels - 1
		labels = append([]string{"*"}, labels[len(labels)-keep:]...)
		truncated = true
	}

	out := strings.Join(labels, ".")
	if len(out) > maxResourceLength {
		suffix := out[len(out)-maxResourceLength+2:]
		out = "*." + suffix
		truncated = true
	}
	return out, truncated
}

// QTypeName returns a stable DNS query type label.
func QTypeName(qtype uint16) string {
	switch qtype {
	case 1:
		return "A"
	case 2:
		return "NS"
	case 5:
		return "CNAME"
	case 6:
		return "SOA"
	case 12:
		return "PTR"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 28:
		return "AAAA"
	case 33:
		return "SRV"
	case 64:
		return "SVCB"
	case 65:
		return "HTTPS"
	case 255:
		return "ANY"
	default:
		return fmt.Sprintf("TYPE%d", qtype)
	}
}

// RCodeName returns a stable DNS response code label.
func RCodeName(rcode uint8) string {
	switch rcode {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 4:
		return "NOTIMP"
	case 5:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE%d", rcode)
	}
}
