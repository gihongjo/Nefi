// Package redisparse extracts metadata-only Redis RESP summaries.
package redisparse

import (
	"bytes"
	"strconv"
	"strings"
	"unicode"
)

const (
	maxCommandLength = 32
	maxStatusLength  = 32
	maxArgsToParse   = 16
)

// Message is a metadata-only Redis summary. It deliberately does not expose raw
// key names, values, bulk payloads, or MONITOR output.
type Message struct {
	Request  *Request
	Response *Response
}

type Request struct {
	Command   string
	Resource  string
	KeyCount  int
	Truncated bool
}

type Response struct {
	Status    string
	Error     bool
	Truncated bool
}

// Parse returns request or response metadata for a single RESP capture.
func Parse(payload []byte) *Message {
	payload = bytes.TrimLeft(payload, "\r\n\t ")
	if len(payload) == 0 {
		return nil
	}

	switch payload[0] {
	case '*':
		return parseArray(payload)
	case '+', '-', ':', '$':
		resp := parseResponse(payload)
		if resp == nil {
			return nil
		}
		return &Message{Response: resp}
	default:
		req := parseInlineRequest(payload)
		if req == nil {
			return nil
		}
		return &Message{Request: req}
	}
}

func parseArray(payload []byte) *Message {
	line, off, ok := readLine(payload, 0)
	if !ok || len(line) < 2 {
		return nil
	}
	declared, err := strconv.Atoi(string(line[1:]))
	if err != nil || declared <= 0 {
		return nil
	}

	items := make([][]byte, 0, min(declared, maxArgsToParse))
	truncated := false
	for i := 0; i < declared && i < maxArgsToParse; i++ {
		if off >= len(payload) || payload[off] != '$' {
			truncated = true
			break
		}
		item, next, itemTruncated, itemOK := readBulkString(payload, off)
		if !itemOK {
			return nil
		}
		items = append(items, item)
		off = next
		if itemTruncated {
			truncated = true
			break
		}
	}
	if declared > maxArgsToParse {
		truncated = true
	}
	if len(items) == 0 {
		if off >= len(payload) {
			return nil
		}
		return &Message{Response: &Response{Status: "ARRAY", Truncated: true}}
	}

	command := normalizeCommand(items[0])
	if isDisallowedCommand(command) {
		return nil
	}
	if !isKnownCommand(command) {
		return nil
	}

	resource, keyCount, resourceTruncated, resourceOK := commandResource(command, items[1:], declared-1)
	if !resourceOK {
		return nil
	}
	return &Message{Request: &Request{
		Command:   command,
		Resource:  resource,
		KeyCount:  keyCount,
		Truncated: truncated || resourceTruncated,
	}}
}

func readBulkString(payload []byte, off int) ([]byte, int, bool, bool) {
	line, dataOff, ok := readLine(payload, off)
	if !ok || len(line) < 2 || line[0] != '$' {
		return nil, off, false, false
	}
	n, err := strconv.Atoi(string(line[1:]))
	if err != nil || n < -1 {
		return nil, off, false, false
	}
	if n == -1 {
		return nil, dataOff, false, true
	}
	if dataOff+n > len(payload) {
		return payload[dataOff:], len(payload), true, true
	}
	item := payload[dataOff : dataOff+n]
	next := dataOff + n
	if next+2 > len(payload) || payload[next] != '\r' || payload[next+1] != '\n' {
		return item, len(payload), true, true
	}
	return item, next + 2, false, true
}

func parseInlineRequest(payload []byte) *Request {
	line, _, ok := readLine(payload, 0)
	if !ok {
		line = bytes.TrimSpace(payload)
	}
	if len(line) == 0 || line[0] == '-' {
		return nil
	}
	fields := bytes.Fields(line)
	if len(fields) == 0 {
		return nil
	}
	command := normalizeCommand(fields[0])
	if isDisallowedCommand(command) || !isKnownCommand(command) {
		return nil
	}
	resource, keyCount, truncated, resourceOK := commandResource(command, fields[1:], len(fields)-1)
	if !resourceOK {
		return nil
	}
	return &Request{
		Command:   command,
		Resource:  resource,
		KeyCount:  keyCount,
		Truncated: truncated,
	}
}

func parseResponse(payload []byte) *Response {
	switch payload[0] {
	case '+':
		status := simpleStatus(payload[1:], "OK")
		return &Response{Status: status}
	case '-':
		status := simpleStatus(payload[1:], "ERR")
		return &Response{Status: status, Error: true}
	case ':':
		line, _, ok := readLine(payload, 0)
		if !ok {
			line = bytes.TrimSpace(payload)
		}
		if len(line) < 2 {
			return nil
		}
		if _, err := strconv.ParseInt(string(line[1:]), 10, 64); err != nil {
			return nil
		}
		return &Response{Status: "OK"}
	case '$':
		line, dataOff, ok := readLine(payload, 0)
		if !ok {
			return &Response{Status: "BULK", Truncated: true}
		}
		if len(line) < 2 {
			return nil
		}
		n, err := strconv.Atoi(string(line[1:]))
		if err != nil || n < -1 {
			return nil
		}
		if n == -1 {
			return &Response{Status: "NIL"}
		}
		if dataOff+n+2 > len(payload) || payload[dataOff+n] != '\r' || payload[dataOff+n+1] != '\n' {
			return &Response{Status: "BULK", Truncated: true}
		}
		return &Response{Status: "OK"}
	default:
		return nil
	}
}

func simpleStatus(payload []byte, fallback string) string {
	line, _, ok := readLine(payload, 0)
	if !ok {
		line = bytes.TrimSpace(payload)
	}
	fields := bytes.Fields(line)
	if len(fields) == 0 {
		return fallback
	}
	status := sanitizeToken(fields[0], fallback)
	if len(status) > maxStatusLength {
		status = status[:maxStatusLength]
	}
	return status
}

func commandResource(command string, args [][]byte, declaredArgCount int) (string, int, bool, bool) {
	if !commandHasKey(command) {
		return "(no-key)", 0, false, true
	}
	if declaredArgCount <= 0 || len(args) == 0 {
		return "", 0, false, false
	}

	switch command {
	case "DEL", "EXISTS", "MGET", "UNLINK", "TOUCH":
		count := declaredArgCount
		truncated := len(args) < declaredArgCount
		if count < 0 {
			count = len(args)
		}
		return "keys:" + strconv.Itoa(count), count, truncated, true
	case "EVAL", "EVALSHA":
		if len(args) < 2 {
			return "keys:unknown", 0, true, true
		}
		keyCount, err := strconv.Atoi(string(args[1]))
		if err != nil || keyCount < 0 {
			return "keys:unknown", 0, true, true
		}
		return "keys:" + strconv.Itoa(keyCount), keyCount, len(args) < keyCount+2, true
	default:
		return "key:" + keyShape(args[0]), 1, false, true
	}
}

func commandHasKey(command string) bool {
	switch command {
	case "APPEND", "BITCOUNT", "BITFIELD", "BITOP", "BITPOS", "DECR", "DECRBY",
		"DEL", "DUMP", "EXISTS", "EXPIRE", "EXPIREAT", "GET", "GETBIT", "GETDEL",
		"GETEX", "GETRANGE", "GETSET", "HDEL", "HEXISTS", "HGET", "HGETALL",
		"HINCRBY", "HINCRBYFLOAT", "HKEYS", "HLEN", "HMGET", "HMSET", "HRANDFIELD",
		"HSCAN", "HSET", "HSETNX", "HSTRLEN", "HVALS", "INCR", "INCRBY",
		"INCRBYFLOAT", "LINDEX", "LINSERT", "LLEN", "LMOVE", "LPOP", "LPOS",
		"LPUSH", "LPUSHX", "LRANGE", "LREM", "LSET", "LTRIM", "MGET", "MOVE",
		"PERSIST", "PEXPIRE", "PEXPIREAT", "PFADD", "PFCOUNT", "PFMERGE", "PTTL",
		"RENAME", "RENAMENX", "RESTORE", "RPOP", "RPOPLPUSH", "RPUSH", "RPUSHX",
		"SADD", "SCARD", "SDIFF", "SDIFFSTORE", "SET", "SETBIT", "SETEX", "SETNX",
		"SETRANGE", "SINTER", "SINTERSTORE", "SISMEMBER", "SMEMBERS", "SMISMEMBER",
		"SMOVE", "SORT", "SPOP", "SRANDMEMBER", "SREM", "SSCAN", "STRLEN",
		"SUNION", "SUNIONSTORE", "TOUCH", "TTL", "TYPE", "UNLINK", "WATCH",
		"XACK", "XADD", "XDEL", "XGROUP", "XINFO", "XLEN", "XPENDING", "XRANGE",
		"XREAD", "XREADGROUP", "XREVRANGE", "XTRIM", "ZADD", "ZCARD", "ZCOUNT",
		"ZDIFF", "ZDIFFSTORE", "ZINCRBY", "ZINTER", "ZINTERSTORE", "ZLEXCOUNT",
		"ZMPOP", "ZMSCORE", "ZPOPMAX", "ZPOPMIN", "ZRANDMEMBER", "ZRANGE",
		"ZRANGEBYLEX", "ZRANGEBYSCORE", "ZRANGESTORE", "ZRANK", "ZREM",
		"ZREMRANGEBYLEX", "ZREMRANGEBYRANK", "ZREMRANGEBYSCORE", "ZREVRANGE",
		"ZREVRANGEBYLEX", "ZREVRANGEBYSCORE", "ZREVRANK", "ZSCAN", "ZSCORE",
		"ZUNION", "ZUNIONSTORE", "EVAL", "EVALSHA":
		return true
	default:
		return false
	}
}

func keyShape(key []byte) string {
	return keyLengthShape(len(key))
}

func keyLengthShape(n int) string {
	if n == 0 {
		return "len=0"
	}
	return lengthBucket(n)
}

// StreamRequest summarizes a complete array using only its command and
// declared sizes. Mode-changing or unsolicited traffic cannot use FIFO.
func StreamRequest(raw []byte, argc, firstArgBytes int) (Request, bool) {
	if len(raw) == 0 || len(raw) > maxCommandLength || argc < 0 {
		return Request{}, false
	}
	cmd := strings.ToUpper(string(raw))
	if !isKnownCommand(cmd) {
		return Request{}, false
	}
	r := Request{Command: cmd, Resource: "(no-key)"}
	switch cmd {
	case "HELLO", "CLIENT", "MONITOR", "SUBSCRIBE", "PSUBSCRIBE", "UNSUBSCRIBE":
		return Request{}, false
	case "DEL", "EXISTS", "MGET", "UNLINK", "TOUCH":
		r.Resource, r.KeyCount = "keys:"+strconv.Itoa(argc), argc
	case "EVAL", "EVALSHA":
		r.Resource, r.Truncated = "keys:unknown", true
	default:
		if commandHasKey(cmd) {
			r.Resource, r.KeyCount = "key:"+keyLengthShape(firstArgBytes), 1
		}
	}
	return r, !commandHasKey(cmd) || argc > 0
}

func lengthBucket(n int) string {
	switch {
	case n <= 8:
		return "len<=8"
	case n <= 16:
		return "len<=16"
	case n <= 32:
		return "len<=32"
	case n <= 64:
		return "len<=64"
	default:
		return "len>64"
	}
}

func normalizeCommand(raw []byte) string {
	token := sanitizeToken(raw, "")
	if len(token) > maxCommandLength {
		token = token[:maxCommandLength]
	}
	return token
}

func sanitizeToken(raw []byte, fallback string) string {
	if len(raw) == 0 {
		return fallback
	}
	var b strings.Builder
	b.Grow(min(len(raw), maxCommandLength))
	for _, r := range string(raw) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-' {
			b.WriteRune(unicode.ToUpper(r))
			continue
		}
		break
	}
	if b.Len() == 0 {
		return fallback
	}
	return b.String()
}

func readLine(payload []byte, off int) ([]byte, int, bool) {
	if off >= len(payload) {
		return nil, off, false
	}
	idx := bytes.Index(payload[off:], []byte("\r\n"))
	if idx < 0 {
		return payload[off:], len(payload), false
	}
	end := off + idx
	return payload[off:end], end + 2, true
}

func isKnownCommand(command string) bool {
	if command == "" {
		return false
	}
	switch command {
	case "PING", "AUTH", "HELLO", "SELECT", "CLIENT", "INFO", "DBSIZE", "FLUSHDB",
		"FLUSHALL", "MONITOR", "QUIT", "SUBSCRIBE", "PSUBSCRIBE", "UNSUBSCRIBE",
		"PUBLISH", "COMMAND", "ACL", "CONFIG", "LATENCY", "MEMORY", "ROLE",
		"SLOWLOG", "TIME":
		return true
	default:
		return commandHasKey(command)
	}
}

func isDisallowedCommand(command string) bool {
	switch command {
	case "MONITOR":
		return true
	default:
		return false
	}
}
