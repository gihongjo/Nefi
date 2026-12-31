// Package sqlparse builds metadata-only SQL summaries shared by database parsers.
package sqlparse

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"unicode"
)

const (
	maxSQLFingerprintInput = 4096
	fingerprintHexLength   = 16
	maxSQLIdentifierLen    = 96
)

type Summary struct {
	Operation   string
	Fingerprint string
	Resource    string
	Table       string
	Truncated   bool
}

// Summarize returns a non-reversible SQL fingerprint summary. It never returns
// raw SQL or normalized SQL text.
func Summarize(query []byte, truncated bool) *Summary {
	query = trimSQLInput(query)
	if len(query) == 0 {
		return nil
	}
	if len(query) > maxSQLFingerprintInput {
		query = query[:maxSQLFingerprintInput]
		truncated = true
	}
	normalized := normalizeSQL(query)
	if len(normalized) == 0 {
		return nil
	}
	sum := sha256.Sum256(normalized)
	fingerprint := hex.EncodeToString(sum[:fingerprintHexLength/2])
	table, tableTruncated := inferSQLTable(query)
	return &Summary{
		Operation:   operationFromSQL(query),
		Fingerprint: fingerprint,
		Resource:    "query:" + fingerprint,
		Table:       table,
		Truncated:   truncated || tableTruncated,
	}
}

func trimSQLInput(query []byte) []byte {
	if idx := bytes.IndexByte(query, 0); idx >= 0 {
		query = query[:idx]
	}
	return bytes.TrimSpace(query)
}

func operationFromSQL(query []byte) string {
	query = skipSQLPrefix(query)
	if len(query) == 0 {
		return "QUERY"
	}
	start := 0
	for start < len(query) && !isIdentByte(query[start]) {
		start++
	}
	end := start
	for end < len(query) && isIdentByte(query[end]) {
		end++
	}
	if start == end {
		return "QUERY"
	}
	op := upperASCII(query[start:end])
	if isKnownOperation(op) {
		return op
	}
	return "QUERY"
}

func skipSQLPrefix(query []byte) []byte {
	for {
		query = bytes.TrimLeftFunc(query, unicode.IsSpace)
		switch {
		case bytes.HasPrefix(query, []byte("--")):
			if idx := bytes.IndexByte(query, '\n'); idx >= 0 {
				query = query[idx+1:]
				continue
			}
			return nil
		case bytes.HasPrefix(query, []byte("/*")):
			if idx := bytes.Index(query[2:], []byte("*/")); idx >= 0 {
				query = query[idx+4:]
				continue
			}
			return nil
		default:
			return query
		}
	}
}

func normalizeSQL(query []byte) []byte {
	out := make([]byte, 0, len(query))
	needSpace := false
	for i := 0; i < len(query); {
		c := query[i]
		switch {
		case isSpace(c):
			needSpace = len(out) > 0
			i++
		case c == '-' && i+1 < len(query) && query[i+1] == '-':
			i += 2
			for i < len(query) && query[i] != '\n' {
				i++
			}
			needSpace = len(out) > 0
		case c == '/' && i+1 < len(query) && query[i+1] == '*':
			i += 2
			for i+1 < len(query) && !(query[i] == '*' && query[i+1] == '/') {
				i++
			}
			if i+1 < len(query) {
				i += 2
			}
			needSpace = len(out) > 0
		case c == '\'':
			out = appendSpace(out, &needSpace)
			out = append(out, '?')
			i = skipSingleQuoted(query, i+1)
		case c == '"':
			out = appendSpace(out, &needSpace)
			out = append(out, '"')
			i = skipDoubleQuoted(query, i+1)
			out = append(out, '"')
		case isDigit(c):
			out = appendSpace(out, &needSpace)
			out = append(out, '?')
			i = skipNumeric(query, i)
		case isIdentByte(c):
			out = appendSpace(out, &needSpace)
			start := i
			for i < len(query) && isIdentByte(query[i]) {
				i++
			}
			out = append(out, upperASCII(query[start:i])...)
		default:
			out = appendSpace(out, &needSpace)
			out = append(out, c)
			i++
		}
	}
	return bytes.TrimSpace(out)
}

func skipSingleQuoted(query []byte, i int) int {
	for i < len(query) {
		if query[i] == '\'' {
			if i+1 < len(query) && query[i+1] == '\'' {
				i += 2
				continue
			}
			return i + 1
		}
		i++
	}
	return i
}

func skipDoubleQuoted(query []byte, i int) int {
	for i < len(query) {
		if query[i] == '"' {
			if i+1 < len(query) && query[i+1] == '"' {
				i += 2
				continue
			}
			return i + 1
		}
		i++
	}
	return i
}

func skipNumeric(query []byte, i int) int {
	for i < len(query) {
		c := query[i]
		if isDigit(c) || c == '.' || c == 'x' || c == 'X' || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			i++
			continue
		}
		return i
	}
	return i
}

func appendSpace(out []byte, needSpace *bool) []byte {
	if *needSpace && len(out) > 0 && out[len(out)-1] != ' ' {
		out = append(out, ' ')
	}
	*needSpace = false
	return out
}

func upperASCII(in []byte) string {
	out := make([]byte, len(in))
	for i, c := range in {
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		out[i] = c
	}
	return string(out)
}

func isKnownOperation(op string) bool {
	switch op {
	case "SELECT", "INSERT", "UPDATE", "DELETE", "UPSERT", "MERGE", "CALL", "BEGIN",
		"COMMIT", "ROLLBACK", "COPY", "CREATE", "ALTER", "DROP", "TRUNCATE",
		"EXPLAIN", "SHOW", "SET", "RESET", "WITH", "DECLARE", "FETCH", "LISTEN",
		"UNLISTEN", "NOTIFY":
		return true
	default:
		return false
	}
}

func isIdentByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}

func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func inferSQLTable(query []byte) (string, bool) {
	var buf [16]string
	tokens := sqlTokens(query, buf[:0], 96)
	if len(tokens) == 0 {
		return "", false
	}
	switch upperASCIIString(tokens[0]) {
	case "SELECT", "DELETE":
		if idx := indexSQLKeyword(tokens, "FROM", 1); idx >= 0 {
			return splitSQLQualifiedName(tokens, idx+1)
		}
	case "INSERT":
		if idx := indexSQLKeyword(tokens, "INTO", 1); idx >= 0 {
			return splitSQLQualifiedName(tokens, idx+1)
		}
	case "UPDATE":
		return splitSQLQualifiedName(tokens, 1)
	case "TRUNCATE":
		idx := 1
		if idx < len(tokens) && upperASCIIString(tokens[idx]) == "TABLE" {
			idx++
		}
		return splitSQLQualifiedName(tokens, idx)
	case "CREATE", "ALTER", "DROP":
		return inferSQLSchemaTarget(tokens)
	}
	return "", false
}

func inferSQLSchemaTarget(tokens []string) (string, bool) {
	for i := 1; i < len(tokens); i++ {
		switch upperASCIIString(tokens[i]) {
		case "TABLE", "VIEW":
			return splitSQLQualifiedName(tokens, skipOptionalIfNotExists(tokens, i+1))
		case "INDEX":
			if on := indexSQLKeyword(tokens, "ON", i+1); on >= 0 {
				return splitSQLQualifiedName(tokens, on+1)
			}
			return "", false
		}
	}
	return "", false
}

func skipOptionalIfNotExists(tokens []string, idx int) int {
	if idx+2 < len(tokens) &&
		upperASCIIString(tokens[idx]) == "IF" &&
		upperASCIIString(tokens[idx+1]) == "NOT" &&
		upperASCIIString(tokens[idx+2]) == "EXISTS" {
		return idx + 3
	}
	return idx
}

func indexSQLKeyword(tokens []string, keyword string, start int) int {
	for i := start; i < len(tokens); i++ {
		if upperASCIIString(tokens[i]) == keyword {
			return i
		}
	}
	return -1
}

func splitSQLQualifiedName(tokens []string, idx int) (string, bool) {
	if idx >= len(tokens) || isSQLStopKeyword(tokens[idx]) {
		return "", false
	}
	first, firstTruncated := sanitizeSQLIdentifier(tokens[idx])
	if first == "" {
		return "", firstTruncated
	}
	if idx+2 < len(tokens) && tokens[idx+1] == "." && !isSQLStopKeyword(tokens[idx+2]) {
		second, secondTruncated := sanitizeSQLIdentifier(tokens[idx+2])
		if second == "" {
			return first, firstTruncated || secondTruncated
		}
		return second, firstTruncated || secondTruncated
	}
	return first, firstTruncated
}

func isSQLStopKeyword(token string) bool {
	switch upperASCIIString(token) {
	case "SELECT", "WHERE", "USING", "VALUES", "SET", "WITH", "JOIN", "ON", "GROUP", "ORDER", "LIMIT", "OFFSET", "RETURNING":
		return true
	default:
		return false
	}
}

func sqlTokens(query []byte, tokens []string, maxTokens int) []string {
	for i := 0; i < len(query) && len(tokens) < maxTokens; {
		c := query[i]
		switch {
		case isSpace(c):
			i++
		case c == '-' && i+1 < len(query) && query[i+1] == '-':
			i += 2
			for i < len(query) && query[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(query) && query[i+1] == '*':
			i += 2
			for i+1 < len(query) && !(query[i] == '*' && query[i+1] == '/') {
				i++
			}
			if i+1 < len(query) {
				i += 2
			}
		case c == '\'':
			i = skipSingleQuoted(query, i+1)
		case c == '"':
			start := i + 1
			next := skipDoubleQuoted(query, start)
			end := next
			if end > start && query[end-1] == '"' {
				end--
			}
			if end >= start {
				tokens = append(tokens, string(query[start:end]))
			}
			i = next
		case c == '`':
			start := i + 1
			next := skipBacktickQuoted(query, start)
			end := next
			if end > start && query[end-1] == '`' {
				end--
			}
			if end >= start {
				tokens = append(tokens, string(query[start:end]))
			}
			i = next
		case c == '.':
			tokens = append(tokens, ".")
			i++
		case isIdentByte(c):
			start := i
			for i < len(query) && isIdentByte(query[i]) {
				i++
			}
			tokens = append(tokens, string(query[start:i]))
		default:
			i++
		}
	}
	return tokens
}

func skipBacktickQuoted(query []byte, i int) int {
	for i < len(query) {
		if query[i] == '`' {
			if i+1 < len(query) && query[i+1] == '`' {
				i += 2
				continue
			}
			return i + 1
		}
		i++
	}
	return i
}

func sanitizeSQLIdentifier(in string) (string, bool) {
	if in == "" {
		return "", false
	}
	out := make([]byte, 0, len(in))
	truncated := false
	for i := 0; i < len(in) && len(out) < maxSQLIdentifierLen; i++ {
		c := in[i]
		switch {
		case c >= 'a' && c <= 'z':
			out = append(out, c)
		case c >= 'A' && c <= 'Z':
			out = append(out, c)
		case c >= '0' && c <= '9':
			out = append(out, c)
		case c == '_' || c == '-' || c == '$':
			out = append(out, c)
		default:
			if len(out) == 0 || out[len(out)-1] != '_' {
				out = append(out, '_')
			}
			truncated = true
		}
	}
	if len(in) > maxSQLIdentifierLen {
		truncated = true
	}
	if len(out) == 0 {
		return "", truncated
	}
	if truncated && len(out) >= 3 {
		out = append(out, "..."...)
	}
	return string(out), truncated
}

func upperASCIIString(in string) string {
	out := make([]byte, len(in))
	for i := 0; i < len(in); i++ {
		c := in[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		out[i] = c
	}
	return string(out)
}
