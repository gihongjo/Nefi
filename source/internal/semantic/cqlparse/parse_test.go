package cqlparse

import (
	"encoding/binary"
	"strings"
	"testing"
)

func cqlFrame(response bool, streamID int16, opcode byte, body []byte) []byte {
	payload := make([]byte, cqlHeaderLen+len(body))
	version := byte(0x04)
	if response {
		version |= 0x80
	}
	payload[0] = version
	binary.BigEndian.PutUint16(payload[2:4], uint16(streamID))
	payload[4] = opcode
	binary.BigEndian.PutUint32(payload[5:9], uint32(len(body)))
	copy(payload[cqlHeaderLen:], body)
	return payload
}

func cqlLongString(s string) []byte {
	body := make([]byte, 4+len(s))
	binary.BigEndian.PutUint32(body[:4], uint32(len(s)))
	copy(body[4:], s)
	return body
}

func cqlShortBytes(s string) []byte {
	body := make([]byte, 2+len(s))
	binary.BigEndian.PutUint16(body[:2], uint16(len(s)))
	copy(body[2:], s)
	return body
}

func cqlPreparedResultBody(preparedID string) []byte {
	body := []byte{0, 0, 0, resultKindPrepared}
	body = append(body, cqlShortBytes(preparedID)...)
	return body
}

func TestParseQueryRequest(t *testing.T) {
	msg := Parse(cqlFrame(false, 7, opQuery, cqlLongString("SELECT * FROM nefi_demo.accounts WHERE token = 'secret' AND id = 123")))
	if msg == nil || msg.Request == nil {
		t.Fatalf("Parse() = %+v, want request", msg)
	}
	req := msg.Request
	if req.StreamID != 7 || req.Operation != "SELECT" || !strings.HasPrefix(req.Resource, "query:") {
		t.Fatalf("request = %+v", req)
	}
	if req.Keyspace != "nefi_demo" || req.Table != "accounts" {
		t.Fatalf("request target = keyspace:%q table:%q", req.Keyspace, req.Table)
	}
	for _, forbidden := range []string{"secret", "123"} {
		if strings.Contains(req.Resource, forbidden) {
			t.Fatalf("request resource leaked %q: %q", forbidden, req.Resource)
		}
	}
}

func TestParsePrepareRequest(t *testing.T) {
	msg := Parse(cqlFrame(false, 8, opPrepare, cqlLongString("INSERT INTO nefi_demo.accounts VALUES (1)")))
	if msg == nil || msg.Request == nil {
		t.Fatalf("Parse() = %+v, want request", msg)
	}
	if msg.Request.Operation != "PREPARE" || !strings.HasPrefix(msg.Request.Resource, "query:") {
		t.Fatalf("request = %+v", msg.Request)
	}
	if msg.Request.PreparedOperation != "INSERT" {
		t.Fatalf("prepared operation = %q, want INSERT", msg.Request.PreparedOperation)
	}
	if msg.Request.Keyspace != "nefi_demo" || msg.Request.Table != "accounts" {
		t.Fatalf("request target = keyspace:%q table:%q", msg.Request.Keyspace, msg.Request.Table)
	}
}

func TestParseExecuteDoesNotExposePreparedIDOrBindValues(t *testing.T) {
	body := []byte{
		0, 9,
		'p', 'r', 'e', 'p', 'a', 'r', 'e', 'd', '1',
		0, 1, // consistency ONE
		0x01, // values flag
		0, 1, // one value
		0, 0, 0, 12,
		's', 'e', 'c', 'r', 'e', 't', '-', 'b', 'i', 'n', 'd', '1',
	}
	msg := Parse(cqlFrame(false, 14, opExecute, body))
	if msg == nil || msg.Request == nil {
		t.Fatalf("Parse() = %+v, want request", msg)
	}
	req := msg.Request
	if req.Operation != "EXECUTE" || req.Resource != "prepared" || req.Keyspace != "" || req.Table != "" {
		t.Fatalf("request = %+v", req)
	}
	if !req.HasPreparedKey || req.PreparedKey == 0 {
		t.Fatalf("prepared key = %d/%v, want hashed key", req.PreparedKey, req.HasPreparedKey)
	}
	for _, forbidden := range []string{"prepared1", "secret", "bind"} {
		if strings.Contains(req.Operation, forbidden) ||
			strings.Contains(req.Resource, forbidden) ||
			strings.Contains(req.Keyspace, forbidden) ||
			strings.Contains(req.Table, forbidden) {
			t.Fatalf("execute metadata leaked %q: %+v", forbidden, req)
		}
	}
}

func TestParseExecuteRejectsMalformedPreparedID(t *testing.T) {
	cases := map[string][]byte{
		"empty":           nil,
		"missing id":      {0, 9},
		"missing id byte": {0, 9, 'p', 'r', 'e'},
	}
	for name, body := range cases {
		if msg := Parse(cqlFrame(false, 14, opExecute, body)); msg != nil {
			t.Fatalf("%s: Parse() = %+v, want nil", name, msg)
		}
	}
}

func TestParseTruncatedExecuteKeepsPreparedMetadata(t *testing.T) {
	body := []byte{
		0, 9,
		'p', 'r', 'e', 'p', 'a', 'r', 'e', 'd', '1',
		0, 1, // consistency ONE
	}
	payload := cqlFrame(false, 14, opExecute, body)
	payload = payload[:len(payload)-1]
	msg := Parse(payload)
	if msg == nil || msg.Request == nil {
		t.Fatalf("Parse() = %+v, want request", msg)
	}
	req := msg.Request
	if req.Operation != "EXECUTE" || req.Resource != "prepared" ||
		!req.HasPreparedKey || req.PreparedKey == 0 || !req.Truncated {
		t.Fatalf("request = %+v", req)
	}
}

func TestParseCreateTableTarget(t *testing.T) {
	msg := Parse(cqlFrame(false, 9, opQuery, cqlLongString("CREATE TABLE IF NOT EXISTS nefi_demo.demo_items (id int PRIMARY KEY, note text)")))
	if msg == nil || msg.Request == nil {
		t.Fatalf("Parse() = %+v, want request", msg)
	}
	if msg.Request.Operation != "CREATE" || msg.Request.Keyspace != "nefi_demo" ||
		msg.Request.Table != "demo_items" {
		t.Fatalf("request = %+v", msg.Request)
	}
}

func TestQueryTargetSkipsLiteralsAndComments(t *testing.T) {
	query := "SELECT 'it''s FROM secret' -- FROM secret\n FROM \"MySpace\".\"My\"\"Table\""
	msg := Parse(cqlFrame(false, 9, opQuery, cqlLongString(query)))
	if msg == nil || msg.Request == nil || msg.Request.Keyspace != "MySpace" || msg.Request.Table != "My__Table" {
		t.Fatal("incorrect quoted target after literal and comment")
	}
}

func TestParseCapsTargetIdentifiers(t *testing.T) {
	longTable := strings.Repeat("tenant_", 30)
	msg := Parse(cqlFrame(false, 10, opQuery, cqlLongString("SELECT * FROM "+longTable+" WHERE id = 1")))
	if msg == nil || msg.Request == nil {
		t.Fatalf("Parse() = %+v, want request", msg)
	}
	if !msg.Request.Truncated || !strings.HasSuffix(msg.Request.Table, "...") || len(msg.Request.Table) > maxCQLIdentifierLen+3 {
		t.Fatalf("table/truncated = %q/%v", msg.Request.Table, msg.Request.Truncated)
	}
	if strings.Contains(msg.Request.Resource, longTable) {
		t.Fatalf("request resource leaked table name: %q", msg.Request.Resource)
	}
}

func TestParseResultResponse(t *testing.T) {
	msg := Parse(cqlFrame(true, 7, opResult, []byte{0, 0, 0, 1}))
	if msg == nil || msg.Response == nil {
		t.Fatalf("Parse() = %+v, want response", msg)
	}
	if msg.Response.StreamID != 7 || msg.Response.Status != "OK" || msg.Response.Error {
		t.Fatalf("response = %+v", msg.Response)
	}
	if msg.Response.HasPreparedKey {
		t.Fatalf("response prepared key = %d/%v, want none", msg.Response.PreparedKey, msg.Response.HasPreparedKey)
	}
}

func TestParsePreparedResultResponse(t *testing.T) {
	msg := Parse(cqlFrame(true, 8, opResult, cqlPreparedResultBody("prepared-secret-id")))
	if msg == nil || msg.Response == nil {
		t.Fatalf("Parse() = %+v, want response", msg)
	}
	resp := msg.Response
	if resp.StreamID != 8 || resp.Status != "OK" || resp.Error {
		t.Fatalf("response = %+v", resp)
	}
	if !resp.HasPreparedKey || resp.PreparedKey == 0 {
		t.Fatalf("prepared key = %d/%v, want hashed key", resp.PreparedKey, resp.HasPreparedKey)
	}
}

func TestParseRejectsShortResultResponse(t *testing.T) {
	for name, body := range map[string][]byte{
		"empty": nil,
		"short": {0, 0, 0},
	} {
		msg := Parse(cqlFrame(true, 7, opResult, body))
		if msg != nil {
			t.Fatalf("%s: Parse() = %+v, want nil", name, msg)
		}
	}
}

func TestParseErrorResponse(t *testing.T) {
	msg := Parse(cqlFrame(true, 7, opError, []byte{0, 0, 0x10, 0x00}))
	if msg == nil || msg.Response == nil {
		t.Fatalf("Parse() = %+v, want response", msg)
	}
	if msg.Response.StreamID != 7 || msg.Response.Status != "ERROR_4096" ||
		msg.Response.StatusCode != 4096 || !msg.Response.Error {
		t.Fatalf("response = %+v", msg.Response)
	}
}

func TestParseRejectsShortErrorResponse(t *testing.T) {
	for name, body := range map[string][]byte{
		"empty": nil,
		"short": {0, 0, 0x10},
	} {
		msg := Parse(cqlFrame(true, 7, opError, body))
		if msg != nil {
			t.Fatalf("%s: Parse() = %+v, want nil", name, msg)
		}
	}
}

func TestParseSkipsHandshakeResponses(t *testing.T) {
	for _, opcode := range []byte{opReady, opSupported, opAuthenticate, opEvent, opAuthChallenge, opAuthSuccess} {
		if msg := Parse(cqlFrame(true, 7, opcode, nil)); msg != nil {
			t.Fatalf("opcode %d Parse() = %+v, want nil", opcode, msg)
		}
	}
}

func TestParseTruncatedQuery(t *testing.T) {
	payload := cqlFrame(false, 7, opQuery, cqlLongString("SELECT * FROM accounts"))
	payload = payload[:len(payload)-3]
	msg := Parse(payload)
	if msg == nil || msg.Request == nil {
		t.Fatalf("Parse() = %+v, want request", msg)
	}
	if !msg.Request.Truncated {
		t.Fatal("Truncated = false, want true")
	}
}

func TestParseUnterminatedQuotedIdentifierDoesNotPanic(t *testing.T) {
	msg := Parse(cqlFrame(false, 11, opQuery, cqlLongString(`SELECT * FROM "unterminated`)))
	if msg == nil || msg.Request == nil {
		t.Fatalf("Parse() = %+v, want request", msg)
	}
	if msg.Request.Table != "unterminated" {
		t.Fatalf("table = %q", msg.Request.Table)
	}
}

func TestParseRejectsMalformedHeaders(t *testing.T) {
	if msg := Parse([]byte{0x04, 0, 0, 1}); msg != nil {
		t.Fatalf("short header Parse() = %+v, want nil", msg)
	}

	payload := cqlFrame(false, 12, opQuery, cqlLongString("SELECT * FROM accounts"))
	payload[0] = 0x02
	if msg := Parse(payload); msg != nil {
		t.Fatalf("unsupported version Parse() = %+v, want nil", msg)
	}

	payload = cqlFrame(false, 12, opQuery, cqlLongString("SELECT * FROM accounts"))
	payload[1] = 0xf0
	if msg := Parse(payload); msg != nil {
		t.Fatalf("invalid flags Parse() = %+v, want nil", msg)
	}

	for name, flag := range map[string]byte{
		"compression":    0x01,
		"tracing":        0x02,
		"custom payload": 0x04,
		"warning":        0x08,
	} {
		payload = cqlFrame(false, 12, opQuery, cqlLongString("SELECT * FROM accounts"))
		payload[1] = flag
		if msg := Parse(payload); msg != nil {
			t.Fatalf("%s flag Parse() = %+v, want nil", name, msg)
		}
	}

	payload = cqlFrame(false, 12, opQuery, cqlLongString("SELECT * FROM accounts"))
	binary.BigEndian.PutUint32(payload[5:9], 0xffffffff)
	if msg := Parse(payload); msg != nil {
		t.Fatalf("negative body length Parse() = %+v, want nil", msg)
	}
}

func TestParseRejectsMalformedLongString(t *testing.T) {
	cases := map[string][]byte{
		"missing length": {0, 0, 0},
		"zero length":    {0, 0, 0, 0},
		"negative size":  {0xff, 0xff, 0xff, 0xff},
	}
	for name, body := range cases {
		msg := Parse(cqlFrame(false, 13, opQuery, body))
		if msg != nil {
			t.Fatalf("%s: Parse() = %+v, want nil", name, msg)
		}
	}
}
