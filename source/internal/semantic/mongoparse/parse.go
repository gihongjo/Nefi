// Package mongoparse extracts metadata-only MongoDB wire protocol summaries.
package mongoparse

import (
	"bytes"
	"encoding/binary"
)

const (
	mongoHeaderLen     = 16
	opReplyMinBodyLen  = 20
	opReply            = 1
	opQuery            = 2004
	opMsg              = 2013
	opCompressed       = 2012
	opMsgSectionBody   = 0
	opMsgSectionSeq    = 1
	maxMongoNameLen    = 96
	statusObserved     = "OBSERVED"
	statusOK           = "OK"
	statusError        = "ERROR"
	resourceUnknown    = "(unknown)"
	bsonTypeDouble     = 0x01
	bsonTypeString     = 0x02
	bsonTypeDocument   = 0x03
	bsonTypeArray      = 0x04
	bsonTypeBinary     = 0x05
	bsonTypeObjectID   = 0x07
	bsonTypeBool       = 0x08
	bsonTypeDateTime   = 0x09
	bsonTypeNull       = 0x0a
	bsonTypeInt32      = 0x10
	bsonTypeTimestamp  = 0x11
	bsonTypeInt64      = 0x12
	bsonTypeDecimal128 = 0x13
)

type Message struct {
	Operation  string
	Resource   string
	Command    string
	Database   string
	Collection string
	Status     string
	StatusCode int32
	Error      bool
	Truncated  bool
	RequestID  int32
	ResponseTo int32
	IsResponse bool
	Legacy     bool
	NoReply    bool
}

// Parse returns command-level MongoDB metadata. It never exposes BSON documents,
// filters, update bodies, keys, or values.
func Parse(payload []byte) *Message {
	if len(payload) < mongoHeaderLen {
		return nil
	}
	messageLen := int(int32(binary.LittleEndian.Uint32(payload[0:4])))
	if messageLen < mongoHeaderLen {
		return nil
	}
	end := messageLen
	truncated := false
	if end > len(payload) {
		end = len(payload)
		truncated = true
	}
	requestID := int32(binary.LittleEndian.Uint32(payload[4:8]))
	responseTo := int32(binary.LittleEndian.Uint32(payload[8:12]))
	opcode := int32(binary.LittleEndian.Uint32(payload[12:16]))
	if responseTo != 0 {
		return parseResponseMessage(requestID, responseTo, opcode, payload[mongoHeaderLen:end], truncated)
	}

	var msg *Message
	switch opcode {
	case opMsg:
		msg = parseOPMsg(payload[mongoHeaderLen:end], truncated)
	case opQuery:
		msg = parseOPQuery(payload[mongoHeaderLen:end], truncated)
	case opCompressed:
		return nil
	default:
		return nil
	}
	if msg != nil {
		msg.RequestID = requestID
		msg.ResponseTo = responseTo
	}
	return msg
}

func parseOPMsg(body []byte, truncated bool) *Message {
	if len(body) < 5 {
		return nil
	}
	off := 4 // flagBits
	for off < len(body) {
		kind := body[off]
		off++
		switch kind {
		case opMsgSectionBody:
			cmd, db, coll, ok, t := firstBSONCommand(body[off:])
			if !ok {
				return nil
			}
			return newMessage(cmd, db, coll, truncated || t)
		case opMsgSectionSeq:
			next, ok, t := skipOPMsgDocumentSequence(body, off, truncated)
			truncated = truncated || t
			if !ok {
				return nil
			}
			off = next
		default:
			return nil
		}
	}
	return nil
}

func parseOPQuery(body []byte, truncated bool) *Message {
	if len(body) < 4 {
		return nil
	}
	off := 4 // flags
	fullName, next, ok, t := readCString(body, off, truncated)
	if !ok {
		return nil
	}
	db, collection := splitNamespace(fullName)
	off = next
	if off+8 > len(body) {
		return newMessage("QUERY", db, collection, true)
	}
	off += 8 // numberToSkip + numberToReturn
	// Sanitization turns '$' into '_'; only the original namespace may
	// select the command decoder, never a collection named "_cmd".
	if bytes.HasSuffix(body[4:next-1], []byte(".$cmd")) {
		cmd, cmdDB, coll, ok, bsonTruncated := firstBSONCommand(body[off:])
		if ok {
			if cmdDB != "" {
				db = cmdDB
			}
			return newMessage(cmd, db, coll, truncated || t || bsonTruncated)
		}
		return nil
	}
	return newMessage("QUERY", db, collection, truncated || t)
}

func firstBSONCommand(doc []byte) (command string, database string, collection string, ok bool, truncated bool) {
	if len(doc) < 5 {
		return "", "", "", false, true
	}
	declared := int(int32(binary.LittleEndian.Uint32(doc[:4])))
	if declared < 5 {
		return "", "", "", false, false
	}
	end := declared
	if end > len(doc) {
		end = len(doc)
		truncated = true
	}
	if end <= 5 {
		return "", "", "", false, truncated
	}
	for off := 4; off < end; {
		if doc[off] == 0 {
			break
		}
		elemType := doc[off]
		off++
		key, valueOff, keyOK, t := readRawCString(doc[:end], off)
		truncated = truncated || t
		if !keyOK {
			return command, database, collection, command != "", truncated
		}
		if command == "" {
			var capped bool
			command, capped = sanitizeMongoName([]byte(key))
			truncated = truncated || capped
			if elemType == bsonTypeString {
				value, valueOK, valueTruncated := readBSONStringName(doc, valueOff, end)
				truncated = truncated || valueTruncated
				if valueOK {
					collection = value
				}
			} else if !knownBSONType(elemType) {
				return command, database, collection, true, true
			}
		} else if key == "$db" && elemType == bsonTypeString {
			value, valueOK, valueTruncated := readBSONStringName(doc, valueOff, end)
			truncated = truncated || valueTruncated
			if valueOK {
				database = value
			}
		}
		next, skipOK, t := skipBSONValue(elemType, doc, valueOff, end)
		truncated = truncated || t
		if !skipOK {
			return command, database, collection, command != "", truncated
		}
		off = next
	}
	return command, database, collection, command != "", truncated
}

func parseResponseMessage(requestID int32, responseTo int32, opcode int32, body []byte, truncated bool) *Message {
	status, statusCode, isError, ok, statusTruncated := responseStatus(opcode, body)
	if !ok {
		return nil
	}
	return &Message{
		Operation:  "RESPONSE",
		Resource:   resourceUnknown,
		Command:    "RESPONSE",
		Status:     status,
		StatusCode: statusCode,
		Error:      isError,
		Truncated:  truncated || statusTruncated,
		RequestID:  requestID,
		ResponseTo: responseTo,
		IsResponse: true,
	}
}

func responseStatus(opcode int32, body []byte) (status string, statusCode int32, isError bool, ok bool, truncated bool) {
	switch opcode {
	case opMsg:
		return opMsgResponseStatus(body)
	case opReply:
		if len(body) < opReplyMinBodyLen {
			return "", 0, false, false, true
		}
		return statusOK, 0, false, true, false
	case opCompressed:
		return "", 0, false, false, true
	default:
		return "", 0, false, false, false
	}
}

func opMsgResponseStatus(body []byte) (status string, statusCode int32, isError bool, ok bool, truncated bool) {
	if len(body) < 5 {
		return "", 0, false, false, true
	}
	off := 4 // flagBits
	for off < len(body) {
		kind := body[off]
		off++
		switch kind {
		case opMsgSectionBody:
			return bsonOKStatus(body[off:])
		case opMsgSectionSeq:
			next, ok, t := skipOPMsgDocumentSequence(body, off, truncated)
			truncated = truncated || t
			if !ok {
				return "", 0, false, false, truncated
			}
			off = next
		default:
			return "", 0, false, false, true
		}
	}
	return "", 0, false, false, false
}

func skipOPMsgDocumentSequence(body []byte, off int, truncated bool) (int, bool, bool) {
	if off+4 > len(body) {
		return off, false, true
	}
	size := int(int32(binary.LittleEndian.Uint32(body[off : off+4])))
	if size < 5 {
		return off, false, true
	}
	next := off + size
	if next > len(body) {
		return len(body), false, true
	}
	identifierEnd := off + 4
	for identifierEnd < next && body[identifierEnd] != 0 {
		identifierEnd++
	}
	if identifierEnd >= next {
		return off, false, true
	}
	return next, true, truncated
}

func bsonOKStatus(doc []byte) (status string, statusCode int32, isError bool, ok bool, truncated bool) {
	if len(doc) < 5 {
		return "", 0, false, false, true
	}
	declared := int(int32(binary.LittleEndian.Uint32(doc[:4])))
	if declared < 5 {
		return "", 0, false, false, false
	}
	end := declared
	if end > len(doc) {
		end = len(doc)
		truncated = true
	}

	var okValue bool
	var okSeen bool
	var code int32
	for off := 4; off < end; {
		if doc[off] == 0 {
			break
		}
		elemType := doc[off]
		off++
		keyStart := off
		for off < end && doc[off] != 0 {
			off++
		}
		if off >= end {
			return "", 0, false, false, true
		}
		key := string(doc[keyStart:off])
		off++
		valueOff := off

		switch key {
		case "ok":
			value, valueOK, t := readBSONTruthy(elemType, doc, valueOff, end)
			truncated = truncated || t
			if valueOK {
				okValue = value
				okSeen = true
			}
		case "code":
			if value, valueOK, t := readBSONInt32(elemType, doc, valueOff, end); valueOK {
				code = value
			} else {
				truncated = truncated || t
			}
		}

		next, skipOK, t := skipBSONValue(elemType, doc, valueOff, end)
		truncated = truncated || t
		if !skipOK {
			return "", 0, false, false, truncated
		}
		off = next
	}

	if !okSeen {
		return "", 0, false, false, truncated
	}
	if okValue {
		return statusOK, 0, false, true, truncated
	}
	if code == 0 {
		code = 1
	}
	return statusError, code, true, true, truncated
}

func readBSONTruthy(elemType byte, doc []byte, off int, end int) (bool, bool, bool) {
	switch elemType {
	case bsonTypeDouble, bsonTypeInt64:
		if off+8 > end {
			return false, false, true
		}
		return binary.LittleEndian.Uint64(doc[off:off+8]) != 0, true, false
	case bsonTypeBool:
		if off >= end {
			return false, false, true
		}
		return doc[off] != 0, true, false
	case bsonTypeInt32:
		if off+4 > end {
			return false, false, true
		}
		return binary.LittleEndian.Uint32(doc[off:off+4]) != 0, true, false
	default:
		return false, false, false
	}
}

func readBSONInt32(elemType byte, doc []byte, off int, end int) (int32, bool, bool) {
	switch elemType {
	case bsonTypeInt32:
		if off+4 > end {
			return 0, false, true
		}
		return int32(binary.LittleEndian.Uint32(doc[off : off+4])), true, false
	case bsonTypeInt64:
		if off+8 > end {
			return 0, false, true
		}
		return int32(int64(binary.LittleEndian.Uint64(doc[off : off+8]))), true, false
	default:
		return 0, false, false
	}
}

func skipBSONValue(elemType byte, doc []byte, off int, end int) (int, bool, bool) {
	switch elemType {
	case bsonTypeDouble, bsonTypeDateTime, bsonTypeTimestamp, bsonTypeInt64:
		return skipFixedBSONValue(off, end, 8)
	case bsonTypeString:
		return skipBSONStringValue(doc, off, end)
	case bsonTypeDocument, bsonTypeArray:
		return skipBSONDocumentValue(doc, off, end)
	case bsonTypeBinary:
		return skipBSONBinaryValue(doc, off, end)
	case bsonTypeObjectID:
		return skipFixedBSONValue(off, end, 12)
	case bsonTypeBool:
		return skipFixedBSONValue(off, end, 1)
	case bsonTypeNull:
		return off, true, false
	case bsonTypeInt32:
		return skipFixedBSONValue(off, end, 4)
	case bsonTypeDecimal128:
		return skipFixedBSONValue(off, end, 16)
	default:
		return off, false, true
	}
}

func skipFixedBSONValue(off int, end int, size int) (int, bool, bool) {
	next := off + size
	if next > end {
		return end, false, true
	}
	return next, true, false
}

func skipBSONStringValue(doc []byte, off int, end int) (int, bool, bool) {
	if off+4 > end {
		return end, false, true
	}
	n := int(int32(binary.LittleEndian.Uint32(doc[off : off+4])))
	if n < 0 {
		return off, false, true
	}
	next := off + 4 + n
	if next > end {
		return end, false, true
	}
	return next, true, false
}

func skipBSONDocumentValue(doc []byte, off int, end int) (int, bool, bool) {
	if off+4 > end {
		return end, false, true
	}
	n := int(int32(binary.LittleEndian.Uint32(doc[off : off+4])))
	if n < 5 {
		return off, false, true
	}
	next := off + n
	if next > end {
		return end, false, true
	}
	return next, true, false
}

func skipBSONBinaryValue(doc []byte, off int, end int) (int, bool, bool) {
	if off+5 > end {
		return end, false, true
	}
	n := int(int32(binary.LittleEndian.Uint32(doc[off : off+4])))
	if n < 0 {
		return off, false, true
	}
	next := off + 5 + n
	if next > end {
		return end, false, true
	}
	return next, true, false
}

func readBSONStringName(doc []byte, off int, end int) (string, bool, bool) {
	if off+4 > end {
		return "", false, true
	}
	n := int(int32(binary.LittleEndian.Uint32(doc[off : off+4])))
	if n <= 0 {
		return "", false, true
	}
	valueStart := off + 4
	valueEnd := valueStart + n
	if valueEnd > end {
		return "", false, true
	}
	value, capped := sanitizeMongoName(doc[valueStart : valueEnd-1])
	return value, true, capped
}

func newMessage(command string, database string, collection string, truncated bool) *Message {
	if command == "" {
		command = "COMMAND"
	}
	operation := upperASCII(command)
	resource := resourceUnknown
	if collection != "" {
		resource = "collection:" + collection
	} else if database != "" {
		resource = "database:" + database
	} else if operation != "" {
		resource = "command:" + operation
	}
	return &Message{
		Operation:  operation,
		Resource:   resource,
		Command:    operation,
		Database:   database,
		Collection: collection,
		Status:     statusObserved,
		Truncated:  truncated,
	}
}

func Attributes(msg *Message) map[string]string {
	if msg == nil {
		return nil
	}
	attrs := make(map[string]string, 5)
	if msg.Command != "" {
		attrs["command"] = msg.Command
	}
	if msg.Database != "" {
		attrs["database"] = msg.Database
	}
	if msg.Collection != "" {
		attrs["collection"] = msg.Collection
	}
	if msg.Status != "" && msg.Status != statusObserved {
		attrs["status"] = msg.Status
	}
	if msg.Truncated {
		attrs["truncated"] = "true"
	}
	if len(attrs) == 0 {
		return nil
	}
	return attrs
}

func readCString(buf []byte, off int, truncated bool) (string, int, bool, bool) {
	if off >= len(buf) {
		return "", off, false, true
	}
	start := off
	for off < len(buf) && buf[off] != 0 {
		off++
	}
	if off >= len(buf) {
		return "", off, false, true
	}
	value, capped := sanitizeMongoName(buf[start:off])
	return value, off + 1, true, truncated || capped
}

func readRawCString(buf []byte, off int) (string, int, bool, bool) {
	if off >= len(buf) {
		return "", off, false, true
	}
	start := off
	for off < len(buf) && buf[off] != 0 {
		off++
	}
	if off >= len(buf) {
		return "", off, false, true
	}
	return string(buf[start:off]), off + 1, true, false
}

func splitNamespace(ns string) (string, string) {
	for i := 0; i < len(ns); i++ {
		if ns[i] == '.' {
			return ns[:i], ns[i+1:]
		}
	}
	return "", ns
}

func sanitizeMongoName(raw []byte) (string, bool) {
	truncated := false
	if len(raw) > maxMongoNameLen {
		raw = raw[:maxMongoNameLen]
		truncated = true
	}
	out := make([]byte, 0, len(raw)+3)
	for _, c := range raw {
		switch {
		case c >= 'a' && c <= 'z':
			out = append(out, c)
		case c >= 'A' && c <= 'Z':
			out = append(out, c)
		case c >= '0' && c <= '9':
			out = append(out, c)
		case c == '.' || c == '_' || c == '-':
			out = append(out, c)
		default:
			out = append(out, '_')
		}
	}
	if truncated {
		out = append(out, "..."...)
	}
	return string(out), truncated
}

func knownBSONType(t byte) bool {
	switch t {
	case bsonTypeDouble, bsonTypeString, bsonTypeDocument, bsonTypeArray, bsonTypeBinary,
		bsonTypeObjectID, bsonTypeBool, bsonTypeDateTime, bsonTypeNull, bsonTypeInt32,
		bsonTypeTimestamp, bsonTypeInt64, bsonTypeDecimal128:
		return true
	default:
		return false
	}
}

func upperASCII(in string) string {
	out := make([]byte, len(in))
	for i := range in {
		c := in[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		out[i] = c
	}
	return string(out)
}
