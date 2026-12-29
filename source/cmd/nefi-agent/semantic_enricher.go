//go:build linux

package main

import (
	"bytes"
	"strconv"
	"time"

	agentgrpc "github.com/gihongjo/nefi/internal/agent/grpc"
	"github.com/gihongjo/nefi/internal/agent/stream"
	"github.com/gihongjo/nefi/internal/model"
	"github.com/gihongjo/nefi/internal/semantic/amqpparse"
	"github.com/gihongjo/nefi/internal/semantic/cqlparse"
	"github.com/gihongjo/nefi/internal/semantic/dnsparse"
	"github.com/gihongjo/nefi/internal/semantic/grpcparse"
	"github.com/gihongjo/nefi/internal/semantic/http2parse"
	"github.com/gihongjo/nefi/internal/semantic/httpparse"
	"github.com/gihongjo/nefi/internal/semantic/kafkaparse"
	"github.com/gihongjo/nefi/internal/semantic/mongoparse"
	"github.com/gihongjo/nefi/internal/semantic/mysqlparse"
	"github.com/gihongjo/nefi/internal/semantic/natsparse"
	"github.com/gihongjo/nefi/internal/semantic/pgsqlparse"
	"github.com/gihongjo/nefi/internal/semantic/redisparse"
)

const (
	semanticCacheTTL                     = 30 * time.Second
	semanticCleanupInterval              = 10 * time.Second
	semanticHTTPMaxEntries               = 1024
	semanticGRPCMaxEntries               = 2048
	semanticDNSMaxEntries                = 2048
	semanticRedisMaxConns                = 1024
	semanticRedisMaxPending              = 64
	semanticSQLMaxConns                  = 1024
	semanticSQLMaxPending                = 64
	semanticMySQLPreparedTTL             = 5 * time.Minute
	semanticMySQLPreparedMaxEntries      = 2048
	semanticPostgreSQLPreparedTTL        = 5 * time.Minute
	semanticPostgreSQLPreparedMaxEntries = 2048
	semanticKafkaMaxEntries              = 1024
	semanticAMQPMaxEntries               = 1024
	semanticNATSMaxEntries               = 1024
	semanticMongoMaxEntries              = 1024
	semanticCQLMaxEntries                = 1024
	semanticCQLPreparedTTL               = 5 * time.Minute
	semanticCQLPreparedMaxEntries        = 2048
	semanticHPACKMaxEntries              = 1024
)

var http2Preface = []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")

type semanticConnKey struct {
	podName string
	pid     uint32
	fd      uint32
}

type semanticHTTPEntry struct {
	method    string
	path      string
	timestamp uint64
	expiresAt time.Time
}

type semanticGRPCKey struct {
	podName  string
	pid      uint32
	fd       uint32
	streamID uint32
}

type semanticGRPCEntry struct {
	path      string
	timestamp uint64
	expiresAt time.Time
}

type semanticDNSKey struct {
	podName    string
	pid        uint32
	fd         uint32
	id         uint16
	remoteIP   uint32
	remoteAddr string
	remotePort uint16
}

type semanticDNSEntry struct {
	operation string
	resource  string
	timestamp uint64
	direction uint8
	expiresAt time.Time
}

type semanticRedisEntry struct {
	operation string
	resource  string
	keyCount  int
	truncated bool
	timestamp uint64
	direction uint8
	expiresAt time.Time
}

type semanticSQLKey struct {
	podName          string
	pid              uint32
	fd               uint32
	protocol         model.Protocol
	semanticProtocol string
}

type semanticSQLEntry struct {
	protocol        string
	operation       string
	resource        string
	command         string
	table           string
	statementKey    uint64
	hasStatementKey bool
	portalKey       uint64
	hasPortalKey    bool
	control         bool
	truncated       bool
	direction       uint8
	timestamp       uint64
	expiresAt       time.Time
}

type semanticPostgreSQLStatementKey struct {
	podName      string
	pid          uint32
	fd           uint32
	statementKey uint64
}

type semanticPostgreSQLPortalKey struct {
	podName   string
	pid       uint32
	fd        uint32
	portalKey uint64
}

type semanticMySQLPreparedKey struct {
	podName     string
	pid         uint32
	fd          uint32
	statementID uint32
}

type semanticKafkaKey struct {
	podName       string
	pid           uint32
	fd            uint32
	correlationID int32
}

type semanticKafkaEntry struct {
	apiKey     int16
	apiVersion int16
	operation  string
	resource   string
	topic      string
	truncated  bool
	direction  uint8
	timestamp  uint64
	expiresAt  time.Time
}

type semanticAMQPChannelKey struct {
	podName string
	pid     uint32
	fd      uint32
	channel uint16
}

type semanticAMQPChannelState struct {
	nextSeq   uint64
	expiresAt time.Time
}

type semanticAMQPPublishKey struct {
	podName string
	pid     uint32
	fd      uint32
	channel uint16
	seq     uint64
}

type semanticAMQPPublishEntry struct {
	operation  string
	resource   string
	exchange   string
	routingKey string
	truncated  bool
	direction  uint8
	timestamp  uint64
	expiresAt  time.Time
}

type semanticNATSKey struct {
	podName string
	pid     uint32
	fd      uint32
	replyTo string
}

type semanticNATSEntry struct {
	operation string
	resource  string
	subject   string
	replyTo   string
	truncated bool
	direction uint8
	timestamp uint64
	expiresAt time.Time
}

type semanticMongoKey struct {
	podName   string
	pid       uint32
	fd        uint32
	requestID int32
}

type semanticMongoEntry struct {
	operation  string
	resource   string
	command    string
	database   string
	collection string
	truncated  bool
	direction  uint8
	timestamp  uint64
	expiresAt  time.Time
}

type semanticCQLKey struct {
	podName  string
	pid      uint32
	fd       uint32
	streamID int16
}

type semanticCQLPreparedKey struct {
	podName     string
	pid         uint32
	fd          uint32
	preparedKey uint64
}

type semanticCQLEntry struct {
	operation         string
	resource          string
	keyspace          string
	table             string
	preparedOperation string
	preparedKey       uint64
	hasPreparedKey    bool
	truncated         bool
	direction         uint8
	timestamp         uint64
	expiresAt         time.Time
}

type semanticHpackEntry struct {
	parser    *http2parse.StreamParser
	expiresAt time.Time
}

type semanticHpackKey struct {
	podName   string
	pid       uint32
	fd        uint32
	direction uint8
}

type semanticEnricher struct {
	streams       stream.Tracker
	httpCache     map[semanticConnKey]semanticHTTPEntry
	grpcCache     map[semanticGRPCKey]semanticGRPCEntry
	dnsCache      map[semanticDNSKey]semanticDNSEntry
	redisCache    map[semanticConnKey][]semanticRedisEntry
	sqlCache      map[semanticSQLKey][]semanticSQLEntry
	pgStatements  map[semanticPostgreSQLStatementKey]semanticSQLEntry
	pgPortals     map[semanticPostgreSQLPortalKey]semanticSQLEntry
	mysqlPrepared map[semanticMySQLPreparedKey]semanticSQLEntry
	kafkaCache    map[semanticKafkaKey]semanticKafkaEntry
	amqpChannels  map[semanticAMQPChannelKey]semanticAMQPChannelState
	amqpCache     map[semanticAMQPPublishKey]semanticAMQPPublishEntry
	natsCache     map[semanticNATSKey]semanticNATSEntry
	mongoCache    map[semanticMongoKey]semanticMongoEntry
	cqlCache      map[semanticCQLKey]semanticCQLEntry
	cqlPrepared   map[semanticCQLPreparedKey]semanticCQLEntry
	hpackDecoders map[semanticHpackKey]semanticHpackEntry
	nextCleanup   time.Time
}

func newSemanticEnricher() *semanticEnricher {
	return &semanticEnricher{
		httpCache:     make(map[semanticConnKey]semanticHTTPEntry),
		grpcCache:     make(map[semanticGRPCKey]semanticGRPCEntry),
		dnsCache:      make(map[semanticDNSKey]semanticDNSEntry),
		redisCache:    make(map[semanticConnKey][]semanticRedisEntry),
		sqlCache:      make(map[semanticSQLKey][]semanticSQLEntry),
		pgStatements:  make(map[semanticPostgreSQLStatementKey]semanticSQLEntry),
		pgPortals:     make(map[semanticPostgreSQLPortalKey]semanticSQLEntry),
		mysqlPrepared: make(map[semanticMySQLPreparedKey]semanticSQLEntry),
		kafkaCache:    make(map[semanticKafkaKey]semanticKafkaEntry),
		amqpChannels:  make(map[semanticAMQPChannelKey]semanticAMQPChannelState),
		amqpCache:     make(map[semanticAMQPPublishKey]semanticAMQPPublishEntry),
		natsCache:     make(map[semanticNATSKey]semanticNATSEntry),
		mongoCache:    make(map[semanticMongoKey]semanticMongoEntry),
		cqlCache:      make(map[semanticCQLKey]semanticCQLEntry),
		cqlPrepared:   make(map[semanticCQLPreparedKey]semanticCQLEntry),
		hpackDecoders: make(map[semanticHpackKey]semanticHpackEntry),
		nextCleanup:   time.Now().Add(semanticCleanupInterval),
	}
}

func (e *semanticEnricher) enrich(ev *model.DataEvent, podName string) agentgrpc.EventMetadata {
	if e == nil || ev == nil {
		return agentgrpc.EventMetadata{}
	}
	e.cleanupIfNeeded(time.Now())

	switch ev.Protocol {
	case model.ProtoHTTP:
		return e.enrichHTTP(ev, podName)
	case model.ProtoHTTP2:
		return e.enrichHTTP2(ev, podName)
	case model.ProtoGRPCHeader:
		return e.enrichGRPCHeader(ev, podName)
	case model.ProtoDNS:
		return e.enrichDNS(ev, podName)
	case model.ProtoRedis:
		return e.enrichRedis(ev, podName)
	case model.ProtoPgSQL:
		return e.enrichPostgreSQL(ev, podName)
	case model.ProtoMySQL:
		return e.enrichMySQL(ev, podName)
	case model.ProtoKafka:
		return e.enrichKafka(ev, podName)
	case model.ProtoAMQP:
		return e.enrichAMQP(ev, podName)
	case model.ProtoNATS:
		return e.enrichNATS(ev, podName)
	case model.ProtoMongo:
		return e.enrichMongo(ev, podName)
	case model.ProtoCQL:
		return e.enrichCQL(ev, podName)
	case model.ProtoTLS:
		return e.enrichTLS(ev, podName)
	default:
		return agentgrpc.EventMetadata{}
	}
}

func shouldSendTraceEvent(protocol model.Protocol, metadata agentgrpc.EventMetadata) bool {
	if protocol == model.ProtoTLS {
		return hasCompletedTLSMetadata(metadata)
	}
	if requiresSemanticTraceMetadata(protocol) {
		return hasSemanticTraceMetadata(metadata)
	}
	return true
}

func requiresSemanticTraceMetadata(protocol model.Protocol) bool {
	switch protocol {
	case model.ProtoPgSQL, model.ProtoMySQL, model.ProtoKafka, model.ProtoAMQP,
		model.ProtoNATS, model.ProtoMongo, model.ProtoCQL:
		return true
	default:
		return false
	}
}

func hasSemanticTraceMetadata(metadata agentgrpc.EventMetadata) bool {
	if !model.IsSemanticProtocolLabel(metadata.SemanticProtocol) {
		return false
	}
	return model.FilterSemanticFieldValue(metadata.SemanticOperation) != "" ||
		model.FilterSemanticFieldValue(metadata.SemanticResource) != "" ||
		metadata.SemanticStatusCode != 0 ||
		model.FilterSemanticFieldValue(metadata.SemanticStatus) != "" ||
		metadata.SemanticResult != model.SemanticResultUnknown ||
		hasUsefulSemanticAttributes(metadata.SemanticProtocol, metadata.SemanticAttributes)
}

func hasUsefulSemanticAttributes(protocol string, attrs map[string]string) bool {
	filtered := model.FilterSemanticProtocolAttributes(protocol, attrs)
	for key := range filtered {
		if key != "truncated" {
			return true
		}
	}
	return false
}

func hasCompletedTLSMetadata(metadata agentgrpc.EventMetadata) bool {
	if metadata.SemanticResult == model.SemanticResultObserved {
		return false
	}
	if metadata.HTTPStatus > 0 && metadata.HTTPMethod != "" && model.FilterHTTPPath(metadata.HTTPPath) != "" {
		return true
	}
	if model.IsValidGRPCStatus(metadata.GRPCStatus) && model.FilterGRPCPath(metadata.GRPCPath) != "" {
		return true
	}
	return model.IsCompletedSemanticResult(uint32(metadata.SemanticResult)) && hasSemanticTraceMetadata(metadata)
}

func (e *semanticEnricher) enrichHTTP(ev *model.DataEvent, podName string) agentgrpc.EventMetadata {
	var parsed httpparse.Result
	if !httpparse.ParseInto(ev.Payload(), &parsed) {
		return agentgrpc.EventMetadata{}
	}

	key := semanticConnKey{podName: podName, pid: ev.PID, fd: ev.FD}
	md := agentgrpc.EventMetadata{
		HTTPMethod:      parsed.Method,
		HTTPPath:        parsed.Path,
		HTTPStatus:      parsed.StatusCode,
		HTTPContentType: parsed.ContentType,
	}

	if parsed.Method != "" {
		e.setHTTP(key, semanticHTTPEntry{
			method:    parsed.Method,
			path:      parsed.Path,
			timestamp: ev.TimestampNs,
			expiresAt: time.Now().Add(semanticCacheTTL),
		})
		return md
	}

	if parsed.StatusCode > 0 {
		if entry, ok := e.httpCache[key]; ok {
			delete(e.httpCache, key)
			md.HTTPMethod = entry.method
			md.HTTPPath = entry.path
			if entry.timestamp > 0 && ev.TimestampNs >= entry.timestamp {
				md.LatencyNs = ev.TimestampNs - entry.timestamp
			}
		}
	}
	return md
}

// enrichTLS handles plaintext emitted by TLS uprobes. OpenSSL events are only
// eligible when SSL_set_fd or unambiguous custom-BIO syscall correlation
// supplied a real socket descriptor. This permits endpoint lookup but does not
// prove connection lifetime or capture continuity across FD reuse.
// Established HTTP/2 connections are handled first. New payloads are then
// checked as HTTP/1.x, Redis, PostgreSQL, and MySQL in that order.
// Non-HTTP protocols reuse their plaintext parser and bounded connection-local
// request/response cache; only a completed response is eligible for transport.
func (e *semanticEnricher) enrichTLS(ev *model.DataEvent, podName string) agentgrpc.EventMetadata {
	if ev.FD == 0 {
		return agentgrpc.EventMetadata{}
	}
	payload := ev.Payload()
	hpackKey := semanticHpackKey{podName: podName, pid: ev.PID, fd: ev.FD, direction: ev.Direction}
	if e.hasHTTP2ConnectionState(hpackKey) || bytes.HasPrefix(http2Preface, payload) || bytes.HasPrefix(payload, http2Preface) {
		return e.enrichHTTP2(ev, podName)
	}
	if md := e.enrichHTTP(ev, podName); md.HTTPMethod != "" || md.HTTPStatus != 0 {
		return md
	}
	if parsed := redisparse.Parse(payload); parsed != nil {
		return e.enrichParsedRedis(ev, podName, parsed)
	}
	pgKey := semanticSQLKeyForEvent(ev, podName, model.SemanticProtocolPostgreSQL)
	if parsed := parsePostgreSQLEvent(ev, e.sqlHasPendingOppositeDirection(pgKey, ev.Direction)); parsed != nil {
		return e.enrichParsedPostgreSQL(ev, pgKey, parsed)
	}
	if parsed := mysqlparse.Parse(payload); parsed != nil {
		mysqlKey := semanticSQLKeyForEvent(ev, podName, model.SemanticProtocolMySQL)
		return e.enrichParsedMySQL(ev, mysqlKey, parsed)
	}
	return agentgrpc.EventMetadata{}
}

func (e *semanticEnricher) hasHTTP2ConnectionState(key semanticHpackKey) bool {
	if _, ok := e.hpackDecoders[key]; ok {
		return true
	}
	key.direction ^= 1
	_, ok := e.hpackDecoders[key]
	return ok
}

func (e *semanticEnricher) enrichHTTP2(ev *model.DataEvent, podName string) agentgrpc.EventMetadata {
	payload := ev.Payload()
	if len(payload) == 0 {
		return agentgrpc.EventMetadata{}
	}

	hpackKey := semanticHpackKey{podName: podName, pid: ev.PID, fd: ev.FD, direction: ev.Direction}
	parser := e.hpackParser(hpackKey)
	results, sawPreface := parser.Feed(payload, ev.MsgSize > uint32(len(payload)))
	if sawPreface {
		oppositeKey := hpackKey
		oppositeKey.direction ^= 1
		delete(e.hpackDecoders, oppositeKey)
	}
	if len(results) == 0 {
		return agentgrpc.EventMetadata{}
	}

	var md agentgrpc.EventMetadata
	for _, result := range results {
		key := semanticGRPCKey{podName: podName, pid: ev.PID, fd: ev.FD, streamID: result.StreamID}
		md.GRPCStreamID = result.StreamID

		if result.GRPCStatus >= 0 {
			md.GRPCStatus = result.GRPCStatus
			if entry, ok := e.popGRPC(key); ok {
				md.GRPCPath = entry.path
				if entry.timestamp > 0 && ev.TimestampNs >= entry.timestamp {
					md.LatencyNs = ev.TimestampNs - entry.timestamp
				}
			}
			continue
		}

		if result.Path != "" {
			e.setGRPC(key, result.Path, ev.TimestampNs)
			md.GRPCPath = result.Path
			md.GRPCStatus = grpcparse.StatusUnknown
		}
	}
	return md
}

func (e *semanticEnricher) enrichGRPCHeader(ev *model.DataEvent, podName string) agentgrpc.EventMetadata {
	name, value := grpcparse.ParseHeader(ev.Payload())
	if name == "" {
		return agentgrpc.EventMetadata{}
	}

	streamID := ev.FD
	key := semanticGRPCKey{podName: podName, pid: ev.PID, streamID: streamID}
	md := agentgrpc.EventMetadata{GRPCStreamID: streamID}

	switch name {
	case ":path":
		path := grpcparse.SanitizePath(value)
		if path == "" {
			return agentgrpc.EventMetadata{}
		}
		e.setGRPC(key, path, ev.TimestampNs)
		md.GRPCPath = path
		md.GRPCStatus = grpcparse.StatusUnknown
	case "grpc-status":
		status := grpcparse.ParseStatus(value)
		if status == grpcparse.StatusUnknown {
			return agentgrpc.EventMetadata{}
		}
		md.GRPCStatus = status
		if entry, ok := e.popGRPC(key); ok {
			md.GRPCPath = entry.path
			if entry.timestamp > 0 && ev.TimestampNs >= entry.timestamp {
				md.LatencyNs = ev.TimestampNs - entry.timestamp
			}
		}
	}
	return md
}

func (e *semanticEnricher) enrichDNS(ev *model.DataEvent, podName string) agentgrpc.EventMetadata {
	parsed := dnsparse.Parse(ev.Payload())
	if parsed == nil {
		return agentgrpc.EventMetadata{}
	}

	operation := parsed.QTypeName
	if operation == "" {
		operation = "QUERY"
	}
	resource := parsed.QueryName
	if resource == "" {
		resource = "(unknown)"
	}
	md := agentgrpc.EventMetadata{
		SemanticProtocol:   model.SemanticProtocolDNS,
		SemanticOperation:  operation,
		SemanticResource:   resource,
		SemanticStatusCode: int32(parsed.RCode),
		SemanticStatus:     parsed.RCodeName,
		SemanticAttributes: dnsSemanticAttributes(parsed),
		SemanticTruncated:  parsed.Truncated,
	}

	key := semanticDNSKey{
		podName:    podName,
		pid:        ev.PID,
		fd:         ev.FD,
		id:         parsed.ID,
		remoteIP:   ev.RemoteIP,
		remoteAddr: ev.RemoteAddressString(),
		remotePort: ev.RemotePort,
	}
	if !parsed.IsResponse {
		e.setDNS(key, semanticDNSEntry{
			operation: operation,
			resource:  resource,
			timestamp: ev.TimestampNs,
			direction: ev.Direction,
			expiresAt: time.Now().Add(semanticCacheTTL),
		})
		return md
	}

	md.SemanticResult = model.SemanticResultSuccess
	if parsed.RCode != 0 {
		md.SemanticResult = model.SemanticResultError
	}
	if entry, ok := e.popDNSResponse(key, ev.Direction); ok {
		if entry.operation != "" {
			md.SemanticOperation = entry.operation
		}
		if entry.resource != "" {
			md.SemanticResource = entry.resource
		}
		if entry.timestamp > 0 && ev.TimestampNs >= entry.timestamp {
			md.LatencyNs = ev.TimestampNs - entry.timestamp
		}
	}
	return md
}

func dnsSemanticAttributes(parsed *dnsparse.Message) map[string]string {
	attrs := make(map[string]string, 3)
	if parsed.QTypeName != "" {
		attrs["qtype"] = parsed.QTypeName
	}
	if parsed.RCodeName != "" {
		attrs["rcode"] = parsed.RCodeName
	}
	if parsed.Truncated {
		attrs["truncated"] = "true"
	}
	if len(attrs) == 0 {
		return nil
	}
	return attrs
}

func (e *semanticEnricher) enrichRedis(ev *model.DataEvent, podName string) agentgrpc.EventMetadata {
	parsed := redisparse.Parse(ev.Payload())
	if parsed == nil {
		return agentgrpc.EventMetadata{}
	}
	return e.enrichParsedRedis(ev, podName, parsed)
}

func (e *semanticEnricher) enrichParsedRedis(ev *model.DataEvent, podName string, parsed *redisparse.Message) agentgrpc.EventMetadata {
	key := semanticConnKey{podName: podName, pid: ev.PID, fd: ev.FD}
	if parsed.Request != nil {
		if e.redisHasPendingOppositeDirection(key, ev.Direction) {
			entry, ok := e.popRedis(key)
			if !ok {
				return agentgrpc.EventMetadata{}
			}
			return redisResponseMetadata(entry, &redisparse.Response{Status: "ARRAY", Truncated: true}, ev.TimestampNs)
		}
		e.pushRedis(key, semanticRedisEntry{
			operation: parsed.Request.Command,
			resource:  parsed.Request.Resource,
			keyCount:  parsed.Request.KeyCount,
			truncated: parsed.Request.Truncated,
			timestamp: ev.TimestampNs,
			direction: ev.Direction,
			expiresAt: time.Now().Add(semanticCacheTTL),
		})
		return agentgrpc.EventMetadata{
			SemanticProtocol:   model.SemanticProtocolRedis,
			SemanticOperation:  parsed.Request.Command,
			SemanticResource:   parsed.Request.Resource,
			SemanticAttributes: redisRequestAttributes(parsed.Request),
			SemanticTruncated:  parsed.Request.Truncated,
		}
	}

	if parsed.Response == nil {
		return agentgrpc.EventMetadata{}
	}
	if !e.redisHasPendingOppositeDirection(key, ev.Direction) {
		return agentgrpc.EventMetadata{}
	}
	entry, ok := e.popRedis(key)
	if !ok {
		return agentgrpc.EventMetadata{}
	}

	return redisResponseMetadata(entry, parsed.Response, ev.TimestampNs)
}

func redisResponseMetadata(entry semanticRedisEntry, resp *redisparse.Response, responseTs uint64) agentgrpc.EventMetadata {
	result := model.SemanticResultSuccess
	statusCode := int32(0)
	status := ""
	if resp != nil && resp.Error {
		result = model.SemanticResultError
		statusCode = 1
	}
	if resp != nil {
		status = resp.Status
	}
	md := agentgrpc.EventMetadata{
		SemanticProtocol:   model.SemanticProtocolRedis,
		SemanticOperation:  entry.operation,
		SemanticResource:   entry.resource,
		SemanticStatusCode: statusCode,
		SemanticStatus:     status,
		SemanticResult:     result,
		SemanticAttributes: redisResponseAttributes(entry, resp),
		SemanticTruncated:  entry.truncated || (resp != nil && resp.Truncated),
	}
	if entry.timestamp > 0 && responseTs >= entry.timestamp {
		md.LatencyNs = responseTs - entry.timestamp
	}
	return md
}

func redisRequestAttributes(req *redisparse.Request) map[string]string {
	if req == nil {
		return nil
	}
	attrs := make(map[string]string, 3)
	if req.Command != "" {
		attrs["command"] = req.Command
	}
	if req.Resource != "" {
		attrs["key_shape"] = req.Resource
	}
	if req.KeyCount > 0 {
		attrs["key_count"] = strconv.Itoa(req.KeyCount)
	}
	if req.Truncated {
		attrs["truncated"] = "true"
	}
	if len(attrs) == 0 {
		return nil
	}
	return attrs
}

func redisResponseAttributes(entry semanticRedisEntry, resp *redisparse.Response) map[string]string {
	attrs := make(map[string]string, 4)
	if entry.operation != "" {
		attrs["command"] = entry.operation
	}
	if entry.resource != "" {
		attrs["key_shape"] = entry.resource
	}
	if entry.keyCount > 0 {
		attrs["key_count"] = strconv.Itoa(entry.keyCount)
	}
	if resp != nil && resp.Status != "" {
		attrs["status"] = resp.Status
	}
	if entry.truncated || (resp != nil && resp.Truncated) {
		attrs["truncated"] = "true"
	}
	if len(attrs) == 0 {
		return nil
	}
	return attrs
}

func (e *semanticEnricher) pushRedis(key semanticConnKey, entry semanticRedisEntry) {
	pending := e.redisCache[key]
	if len(pending) >= semanticRedisMaxPending {
		pending = pending[len(pending)-semanticRedisMaxPending+1:]
	}
	evictOneIfFull(e.redisCache, key, semanticRedisMaxConns)
	e.redisCache[key] = append(pending, entry)
}

func (e *semanticEnricher) popRedis(key semanticConnKey) (semanticRedisEntry, bool) {
	pending := e.redisCache[key]
	if len(pending) == 0 {
		return semanticRedisEntry{}, false
	}
	entry := pending[0]
	pending = pending[1:]
	if len(pending) == 0 {
		delete(e.redisCache, key)
	} else {
		e.redisCache[key] = pending
	}
	return entry, true
}

func (e *semanticEnricher) redisHasPendingOppositeDirection(key semanticConnKey, direction uint8) bool {
	pending := e.redisCache[key]
	return len(pending) > 0 && pending[0].direction != direction
}

func (e *semanticEnricher) enrichPostgreSQL(ev *model.DataEvent, podName string) agentgrpc.EventMetadata {
	key := semanticSQLKeyForEvent(ev, podName, model.SemanticProtocolPostgreSQL)
	parsed := parsePostgreSQLEvent(ev, e.sqlHasPendingOppositeDirection(key, ev.Direction))
	if parsed == nil {
		return agentgrpc.EventMetadata{}
	}
	return e.enrichParsedPostgreSQL(ev, key, parsed)
}

func (e *semanticEnricher) enrichParsedPostgreSQL(ev *model.DataEvent, key semanticSQLKey, parsed *pgsqlparse.Message) agentgrpc.EventMetadata {
	if parsed.Request != nil {
		if parsed.Request.Control {
			if parsed.Request.Command == "BIND" && parsed.Request.HasStatementKey && parsed.Request.HasPortalKey {
				now := time.Now()
				if statement, ok := e.lookupPostgreSQLStatement(key, parsed.Request.StatementKey, now); ok {
					entry := statement
					entry.command = "BIND"
					entry.statementKey = parsed.Request.StatementKey
					entry.hasStatementKey = true
					entry.portalKey = parsed.Request.PortalKey
					entry.hasPortalKey = true
					entry.control = true
					entry.direction = ev.Direction
					entry.timestamp = 0
					entry.expiresAt = now.Add(semanticCacheTTL)
					e.pushSQL(key, entry)
				}
			}
			return agentgrpc.EventMetadata{}
		}
		now := time.Now()
		entry := semanticSQLEntry{
			protocol:        model.SemanticProtocolPostgreSQL,
			operation:       parsed.Request.Operation,
			resource:        parsed.Request.Resource,
			command:         parsed.Request.Command,
			table:           parsed.Request.Table,
			statementKey:    parsed.Request.StatementKey,
			hasStatementKey: parsed.Request.HasStatementKey,
			truncated:       parsed.Request.Truncated,
			direction:       ev.Direction,
			timestamp:       ev.TimestampNs,
			expiresAt:       now.Add(semanticCacheTTL),
		}
		if parsed.Request.Command == "EXECUTE" && parsed.Request.HasPortalKey {
			if prepared, ok := e.lookupPostgreSQLPortal(key, parsed.Request.PortalKey, now); ok {
				entry = postgreSQLPreparedExecuteEntry(prepared, parsed.Request, ev.TimestampNs, now.Add(semanticCacheTTL))
			}
		}
		e.pushSQL(key, entry)
		return sqlRequestMetadata(entry)
	}
	if parsed.Response == nil {
		return agentgrpc.EventMetadata{}
	}
	entry, ok := e.popSQLResponse(key, ev.Direction)
	if !ok {
		return agentgrpc.EventMetadata{}
	}
	if entry.command == "BIND" && entry.control {
		if !parsed.Response.Error && entry.hasPortalKey {
			e.rememberPostgreSQLPortal(key, entry.portalKey, entry)
		}
		return agentgrpc.EventMetadata{}
	}
	if entry.command == "PARSE" && !parsed.Response.Error && entry.hasStatementKey {
		e.rememberPostgreSQLStatement(key, entry.statementKey, entry)
	}
	return sqlResponseMetadata(entry, parsed.Response.Status, parsed.Response.StatusCode, parsed.Response.Error, parsed.Response.Truncated, ev.TimestampNs)
}

func semanticSQLKeyForEvent(ev *model.DataEvent, podName string, semanticProtocol string) semanticSQLKey {
	key := semanticSQLKey{podName: podName, pid: ev.PID, fd: ev.FD, protocol: ev.Protocol}
	if ev.Protocol == model.ProtoTLS {
		key.semanticProtocol = semanticProtocol
	}
	return key
}

func parsePostgreSQLEvent(ev *model.DataEvent, preferResponse bool) *pgsqlparse.Message {
	if ev.Protocol != model.ProtoTLS {
		switch ev.MsgType {
		case model.MsgRequest:
			if req := pgsqlparse.ParseRequest(ev.Payload()); req != nil {
				return &pgsqlparse.Message{Request: req}
			}
			return nil
		case model.MsgResponse:
			if resp := pgsqlparse.ParseResponse(ev.Payload()); resp != nil {
				return &pgsqlparse.Message{Response: resp}
			}
			return nil
		}
	}
	if preferResponse {
		if resp := pgsqlparse.ParseResponse(ev.Payload()); resp != nil {
			return &pgsqlparse.Message{Response: resp}
		}
		if postgreSQLResponseCandidate(ev.Payload()) {
			return nil
		}
	}
	return pgsqlparse.Parse(ev.Payload())
}

func postgreSQLResponseCandidate(payload []byte) bool {
	if len(payload) == 0 {
		return false
	}
	switch payload[0] {
	case '1', '2', 'C', 'E':
		return true
	default:
		return false
	}
}

func (e *semanticEnricher) enrichMySQL(ev *model.DataEvent, podName string) agentgrpc.EventMetadata {
	parsed := mysqlparse.Parse(ev.Payload())
	if parsed == nil {
		return agentgrpc.EventMetadata{}
	}

	key := semanticSQLKeyForEvent(ev, podName, model.SemanticProtocolMySQL)
	return e.enrichParsedMySQL(ev, key, parsed)
}

func (e *semanticEnricher) enrichParsedMySQL(ev *model.DataEvent, key semanticSQLKey, parsed *mysqlparse.Message) agentgrpc.EventMetadata {
	if parsed.Request != nil {
		if e.sqlHasPendingOppositeDirection(key, ev.Direction) && mysqlFullPacketHasNonZeroSequence(ev.Payload()) {
			return agentgrpc.EventMetadata{}
		}
		if parsed.Request.Control {
			if parsed.Request.HasStatementID {
				e.forgetMySQLPrepared(key, parsed.Request.StatementID)
			}
			return agentgrpc.EventMetadata{}
		}
		now := time.Now()
		entry := semanticSQLEntry{
			protocol:  model.SemanticProtocolMySQL,
			operation: parsed.Request.Operation,
			resource:  parsed.Request.Resource,
			command:   parsed.Request.Command,
			table:     parsed.Request.Table,
			truncated: parsed.Request.Truncated,
			direction: ev.Direction,
			timestamp: ev.TimestampNs,
			expiresAt: now.Add(semanticCacheTTL),
		}
		if parsed.Request.Command == "COM_STMT_EXECUTE" && parsed.Request.HasStatementID {
			if prepared, ok := e.lookupMySQLPrepared(key, parsed.Request.StatementID, now); ok {
				entry = mysqlPreparedExecuteEntry(prepared, parsed.Request, ev.TimestampNs, now.Add(semanticCacheTTL))
			}
		}
		e.pushSQL(key, entry)
		return sqlRequestMetadata(entry)
	}
	if parsed.Response == nil {
		return agentgrpc.EventMetadata{}
	}
	entry, ok := e.popSQLResponse(key, ev.Direction)
	if !ok {
		return agentgrpc.EventMetadata{}
	}
	if entry.command == "COM_STMT_PREPARE" && !parsed.Response.Error && parsed.Response.HasStatementID {
		e.rememberMySQLPrepared(key, parsed.Response.StatementID, entry)
	}
	return sqlResponseMetadata(entry, parsed.Response.Status, parsed.Response.StatusCode, parsed.Response.Error, parsed.Response.Truncated, ev.TimestampNs)
}

func mysqlFullPacketHasNonZeroSequence(payload []byte) bool {
	if len(payload) < 4 {
		return false
	}
	declared := int(payload[0]) | int(payload[1])<<8 | int(payload[2])<<16
	return declared > 0 && payload[3] != 0
}

func sqlRequestMetadata(entry semanticSQLEntry) agentgrpc.EventMetadata {
	return agentgrpc.EventMetadata{
		SemanticProtocol:   entry.protocol,
		SemanticOperation:  entry.operation,
		SemanticResource:   entry.resource,
		SemanticAttributes: sqlAttributes(entry, "", false),
		SemanticTruncated:  entry.truncated,
	}
}

func sqlResponseMetadata(entry semanticSQLEntry, status string, statusCode int32, isError bool, truncated bool, responseTs uint64) agentgrpc.EventMetadata {
	result := model.SemanticResultSuccess
	if isError {
		result = model.SemanticResultError
		if statusCode == 0 {
			statusCode = 1
		}
	}
	md := agentgrpc.EventMetadata{
		SemanticProtocol:   entry.protocol,
		SemanticOperation:  entry.operation,
		SemanticResource:   entry.resource,
		SemanticStatusCode: statusCode,
		SemanticStatus:     status,
		SemanticResult:     result,
		SemanticAttributes: sqlAttributes(entry, status, truncated),
		SemanticTruncated:  entry.truncated || truncated,
	}
	if entry.timestamp > 0 && responseTs >= entry.timestamp {
		md.LatencyNs = responseTs - entry.timestamp
	}
	return md
}

func sqlAttributes(entry semanticSQLEntry, status string, truncated bool) map[string]string {
	attrs := make(map[string]string, 4)
	if entry.operation != "" {
		attrs["operation"] = entry.operation
	}
	if entry.command != "" {
		attrs["command"] = entry.command
	}
	if entry.table != "" {
		attrs["table"] = entry.table
	}
	if status != "" {
		attrs["status"] = status
	}
	if entry.truncated || truncated {
		attrs["truncated"] = "true"
	}
	if len(attrs) == 0 {
		return nil
	}
	return attrs
}

func (e *semanticEnricher) pushSQL(key semanticSQLKey, entry semanticSQLEntry) {
	pending := e.sqlCache[key]
	if len(pending) >= semanticSQLMaxPending {
		pending = pending[len(pending)-semanticSQLMaxPending+1:]
	}
	evictOneIfFull(e.sqlCache, key, semanticSQLMaxConns)
	e.sqlCache[key] = append(pending, entry)
}

func (e *semanticEnricher) popSQLResponse(key semanticSQLKey, responseDirection uint8) (semanticSQLEntry, bool) {
	pending := e.sqlCache[key]
	if len(pending) == 0 {
		return semanticSQLEntry{}, false
	}
	entry := pending[0]
	if entry.direction == responseDirection {
		return semanticSQLEntry{}, false
	}
	pending = pending[1:]
	if len(pending) == 0 {
		delete(e.sqlCache, key)
	} else {
		e.sqlCache[key] = pending
	}
	return entry, true
}

func (e *semanticEnricher) sqlHasPendingOppositeDirection(key semanticSQLKey, direction uint8) bool {
	pending := e.sqlCache[key]
	return len(pending) > 0 && pending[0].direction != direction
}

func postgreSQLPreparedExecuteEntry(prepared semanticSQLEntry, req *pgsqlparse.Request, timestamp uint64, expiresAt time.Time) semanticSQLEntry {
	entry := prepared
	entry.command = req.Command
	entry.control = false
	entry.timestamp = timestamp
	entry.expiresAt = expiresAt
	entry.truncated = prepared.truncated || req.Truncated
	return entry
}

func (e *semanticEnricher) rememberPostgreSQLStatement(key semanticSQLKey, statementKey uint64, entry semanticSQLEntry) {
	preparedKey := semanticPostgreSQLStatementKey{podName: key.podName, pid: key.pid, fd: key.fd, statementKey: statementKey}
	prepared := entry
	prepared.timestamp = 0
	prepared.expiresAt = time.Now().Add(semanticPostgreSQLPreparedTTL)
	evictOneIfFull(e.pgStatements, preparedKey, semanticPostgreSQLPreparedMaxEntries)
	e.pgStatements[preparedKey] = prepared
}

func (e *semanticEnricher) lookupPostgreSQLStatement(key semanticSQLKey, statementKey uint64, now time.Time) (semanticSQLEntry, bool) {
	preparedKey := semanticPostgreSQLStatementKey{podName: key.podName, pid: key.pid, fd: key.fd, statementKey: statementKey}
	entry, ok := e.pgStatements[preparedKey]
	if !ok {
		return semanticSQLEntry{}, false
	}
	if now.After(entry.expiresAt) {
		delete(e.pgStatements, preparedKey)
		return semanticSQLEntry{}, false
	}
	return entry, true
}

func (e *semanticEnricher) rememberPostgreSQLPortal(key semanticSQLKey, portalKey uint64, entry semanticSQLEntry) {
	preparedKey := semanticPostgreSQLPortalKey{podName: key.podName, pid: key.pid, fd: key.fd, portalKey: portalKey}
	prepared := entry
	prepared.timestamp = 0
	prepared.expiresAt = time.Now().Add(semanticPostgreSQLPreparedTTL)
	evictOneIfFull(e.pgPortals, preparedKey, semanticPostgreSQLPreparedMaxEntries)
	e.pgPortals[preparedKey] = prepared
}

func (e *semanticEnricher) lookupPostgreSQLPortal(key semanticSQLKey, portalKey uint64, now time.Time) (semanticSQLEntry, bool) {
	preparedKey := semanticPostgreSQLPortalKey{podName: key.podName, pid: key.pid, fd: key.fd, portalKey: portalKey}
	entry, ok := e.pgPortals[preparedKey]
	if !ok {
		return semanticSQLEntry{}, false
	}
	if now.After(entry.expiresAt) {
		delete(e.pgPortals, preparedKey)
		return semanticSQLEntry{}, false
	}
	return entry, true
}

func mysqlPreparedExecuteEntry(prepared semanticSQLEntry, req *mysqlparse.Request, timestamp uint64, expiresAt time.Time) semanticSQLEntry {
	entry := prepared
	entry.command = req.Command
	entry.timestamp = timestamp
	entry.expiresAt = expiresAt
	entry.truncated = prepared.truncated || req.Truncated
	return entry
}

func (e *semanticEnricher) rememberMySQLPrepared(key semanticSQLKey, statementID uint32, entry semanticSQLEntry) {
	preparedKey := semanticMySQLPreparedKey{podName: key.podName, pid: key.pid, fd: key.fd, statementID: statementID}
	prepared := entry
	prepared.timestamp = 0
	prepared.expiresAt = time.Now().Add(semanticMySQLPreparedTTL)
	evictOneIfFull(e.mysqlPrepared, preparedKey, semanticMySQLPreparedMaxEntries)
	e.mysqlPrepared[preparedKey] = prepared
}

func (e *semanticEnricher) lookupMySQLPrepared(key semanticSQLKey, statementID uint32, now time.Time) (semanticSQLEntry, bool) {
	preparedKey := semanticMySQLPreparedKey{podName: key.podName, pid: key.pid, fd: key.fd, statementID: statementID}
	entry, ok := e.mysqlPrepared[preparedKey]
	if !ok {
		return semanticSQLEntry{}, false
	}
	if now.After(entry.expiresAt) {
		delete(e.mysqlPrepared, preparedKey)
		return semanticSQLEntry{}, false
	}
	return entry, true
}

func (e *semanticEnricher) forgetMySQLPrepared(key semanticSQLKey, statementID uint32) {
	delete(e.mysqlPrepared, semanticMySQLPreparedKey{podName: key.podName, pid: key.pid, fd: key.fd, statementID: statementID})
}

func (e *semanticEnricher) enrichKafka(ev *model.DataEvent, podName string) agentgrpc.EventMetadata {
	if ev.MsgType == model.MsgRequest {
		return e.enrichKafkaRequest(ev, podName)
	}
	if correlationID, ok := kafkaparse.ParseResponseCorrelationID(ev.Payload()); ok {
		key := semanticKafkaKey{podName: podName, pid: ev.PID, fd: ev.FD, correlationID: correlationID}
		if entry, found := e.kafkaCache[key]; found {
			resp := kafkaparse.ParseResponseWithVersion(ev.Payload(), entry.apiKey, entry.apiVersion)
			if resp != nil && kafkaResponseMatchesEntry(entry, resp, ev.Direction) {
				delete(e.kafkaCache, key)
				return kafkaResponseMetadata(entry, resp, ev.TimestampNs)
			}
			if entry.direction != ev.Direction {
				return agentgrpc.EventMetadata{}
			}
		}
	}
	return e.enrichKafkaRequest(ev, podName)
}

func (e *semanticEnricher) enrichKafkaRequest(ev *model.DataEvent, podName string) agentgrpc.EventMetadata {
	req := kafkaparse.ParseRequest(ev.Payload())
	if req == nil {
		return agentgrpc.EventMetadata{}
	}
	entry := semanticKafkaEntry{
		apiKey:     req.APIKey,
		apiVersion: req.APIVersion,
		operation:  req.Operation,
		resource:   req.Resource,
		topic:      req.Topic,
		truncated:  req.Truncated,
		direction:  ev.Direction,
		timestamp:  ev.TimestampNs,
		expiresAt:  time.Now().Add(semanticCacheTTL),
	}
	key := semanticKafkaKey{podName: podName, pid: ev.PID, fd: ev.FD, correlationID: req.CorrelationID}
	e.setKafka(key, entry)
	return agentgrpc.EventMetadata{
		SemanticProtocol:   model.SemanticProtocolKafka,
		SemanticOperation:  req.Operation,
		SemanticResource:   req.Resource,
		SemanticAttributes: kafkaAttributes(entry, "", false),
		SemanticTruncated:  req.Truncated,
	}
}

func kafkaResponseMetadata(entry semanticKafkaEntry, resp *kafkaparse.Response, responseTs uint64) agentgrpc.EventMetadata {
	result := model.SemanticResultSuccess
	if resp.Error {
		result = model.SemanticResultError
	}
	md := agentgrpc.EventMetadata{
		SemanticProtocol:   model.SemanticProtocolKafka,
		SemanticOperation:  entry.operation,
		SemanticResource:   entry.resource,
		SemanticStatusCode: resp.StatusCode,
		SemanticStatus:     resp.Status,
		SemanticResult:     result,
		SemanticAttributes: kafkaAttributes(entry, resp.Status, resp.Truncated),
		SemanticTruncated:  entry.truncated || resp.Truncated,
	}
	if entry.timestamp > 0 && responseTs >= entry.timestamp {
		md.LatencyNs = responseTs - entry.timestamp
	}
	return md
}

func kafkaResponseMatchesEntry(entry semanticKafkaEntry, resp *kafkaparse.Response, responseDirection uint8) bool {
	if resp == nil {
		return false
	}
	if entry.direction == responseDirection {
		return false
	}
	if entry.topic != "" && resp.Topic != "" {
		return entry.topic == resp.Topic
	}
	return true
}

func kafkaAttributes(entry semanticKafkaEntry, status string, truncated bool) map[string]string {
	attrs := make(map[string]string, 5)
	if entry.operation != "" {
		attrs["api"] = entry.operation
	}
	if direction := kafkaDirection(entry.operation); direction != "" {
		attrs["direction"] = direction
	}
	if entry.topic != "" {
		attrs["topic"] = entry.topic
	}
	if status != "" {
		attrs["status"] = status
	}
	if entry.truncated || truncated {
		attrs["truncated"] = "true"
	}
	if len(attrs) == 0 {
		return nil
	}
	return attrs
}

func kafkaDirection(operation string) string {
	switch operation {
	case "PRODUCE":
		return "producer"
	case "FETCH":
		return "consumer"
	default:
		return ""
	}
}

func (e *semanticEnricher) setKafka(key semanticKafkaKey, entry semanticKafkaEntry) {
	evictOneIfFull(e.kafkaCache, key, semanticKafkaMaxEntries)
	e.kafkaCache[key] = entry
}

func (e *semanticEnricher) enrichAMQP(ev *model.DataEvent, podName string) agentgrpc.EventMetadata {
	parsed := amqpparse.Parse(ev.Payload())
	if parsed == nil {
		return agentgrpc.EventMetadata{}
	}
	channelKey := semanticAMQPChannelKey{podName: podName, pid: ev.PID, fd: ev.FD, channel: parsed.Channel}
	switch parsed.Operation {
	case "CONFIRM_SELECT":
		e.setAMQPChannel(channelKey, semanticAMQPChannelState{
			nextSeq:   1,
			expiresAt: time.Now().Add(semanticCacheTTL),
		})
		return agentgrpc.EventMetadata{}
	case "CONFIRM_SELECT_OK":
		state, ok := e.amqpChannels[channelKey]
		if !ok || state.nextSeq == 0 {
			state.nextSeq = 1
		}
		state.expiresAt = time.Now().Add(semanticCacheTTL)
		e.setAMQPChannel(channelKey, state)
		return agentgrpc.EventMetadata{}
	case "PUBLISH":
		if state, ok := e.amqpChannels[channelKey]; ok {
			seq := state.nextSeq
			if seq == 0 {
				seq = 1
			}
			state.nextSeq = seq + 1
			state.expiresAt = time.Now().Add(semanticCacheTTL)
			e.setAMQPChannel(channelKey, state)

			entry := semanticAMQPPublishEntry{
				operation:  parsed.Operation,
				resource:   parsed.Resource,
				exchange:   parsed.Exchange,
				routingKey: parsed.RoutingKey,
				truncated:  parsed.Truncated,
				direction:  ev.Direction,
				timestamp:  ev.TimestampNs,
				expiresAt:  time.Now().Add(semanticCacheTTL),
			}
			e.setAMQPPublish(semanticAMQPPublishKey{podName: podName, pid: ev.PID, fd: ev.FD, channel: parsed.Channel, seq: seq}, entry)
			return amqpPublishRequestMetadata(entry)
		}
	case "ACK", "NACK":
		entry, ok := e.popAMQPPublish(channelKey, parsed.DeliveryTag, parsed.Multiple, ev.Direction)
		if !ok {
			return agentgrpc.EventMetadata{}
		}
		return amqpPublishConfirmMetadata(entry, parsed, ev.TimestampNs)
	case "CHANNEL_CLOSE", "CONNECTION_CLOSE":
		e.clearAMQPClosedState(channelKey, parsed.Operation == "CONNECTION_CLOSE")
		if !parsed.Error {
			return agentgrpc.EventMetadata{}
		}
	}
	return semanticStandaloneMetadata(
		model.SemanticProtocolAMQP,
		parsed.Operation,
		parsed.Resource,
		parsed.Status,
		parsed.StatusCode,
		parsed.Error,
		parsed.Truncated,
		amqpparse.Attributes(parsed),
	)
}

func (e *semanticEnricher) clearAMQPClosedState(key semanticAMQPChannelKey, connection bool) {
	// Reopened channels reuse delivery tags; old pending confirms cannot survive.
	for candidate := range e.amqpChannels {
		if candidate.podName == key.podName && candidate.pid == key.pid && candidate.fd == key.fd &&
			(connection || candidate.channel == key.channel) {
			delete(e.amqpChannels, candidate)
		}
	}
	for candidate := range e.amqpCache {
		if candidate.podName == key.podName && candidate.pid == key.pid && candidate.fd == key.fd &&
			(connection || candidate.channel == key.channel) {
			delete(e.amqpCache, candidate)
		}
	}
}

func amqpPublishRequestMetadata(entry semanticAMQPPublishEntry) agentgrpc.EventMetadata {
	return agentgrpc.EventMetadata{
		SemanticProtocol:   model.SemanticProtocolAMQP,
		SemanticOperation:  entry.operation,
		SemanticResource:   entry.resource,
		SemanticAttributes: amqpPublishAttributes(entry, "", false),
		SemanticTruncated:  entry.truncated,
	}
}

func amqpPublishConfirmMetadata(entry semanticAMQPPublishEntry, resp *amqpparse.Message, responseTs uint64) agentgrpc.EventMetadata {
	result := model.SemanticResultSuccess
	if resp.Error {
		result = model.SemanticResultError
	}
	md := agentgrpc.EventMetadata{
		SemanticProtocol:   model.SemanticProtocolAMQP,
		SemanticOperation:  entry.operation,
		SemanticResource:   entry.resource,
		SemanticStatusCode: resp.StatusCode,
		SemanticStatus:     resp.Status,
		SemanticResult:     result,
		SemanticAttributes: amqpPublishAttributes(entry, resp.Status, resp.Truncated),
		SemanticTruncated:  entry.truncated || resp.Truncated,
	}
	if entry.timestamp > 0 && responseTs >= entry.timestamp {
		md.LatencyNs = responseTs - entry.timestamp
	}
	return md
}

func amqpPublishAttributes(entry semanticAMQPPublishEntry, status string, truncated bool) map[string]string {
	attrs := make(map[string]string, 5)
	if entry.operation != "" {
		attrs["method"] = entry.operation
	}
	attrs["direction"] = "producer"
	if entry.exchange != "" {
		attrs["exchange"] = entry.exchange
	}
	if entry.routingKey != "" {
		attrs["routing_key"] = entry.routingKey
	}
	if status != "" {
		attrs["status"] = status
	}
	if entry.truncated || truncated {
		attrs["truncated"] = "true"
	}
	if len(attrs) == 0 {
		return nil
	}
	return attrs
}

func (e *semanticEnricher) setAMQPChannel(key semanticAMQPChannelKey, state semanticAMQPChannelState) {
	evictOneIfFull(e.amqpChannels, key, semanticAMQPMaxEntries)
	e.amqpChannels[key] = state
}

func (e *semanticEnricher) setAMQPPublish(key semanticAMQPPublishKey, entry semanticAMQPPublishEntry) {
	evictOneIfFull(e.amqpCache, key, semanticAMQPMaxEntries)
	e.amqpCache[key] = entry
}

func (e *semanticEnricher) popAMQPPublish(channelKey semanticAMQPChannelKey, deliveryTag uint64, multiple bool, responseDirection uint8) (semanticAMQPPublishEntry, bool) {
	if deliveryTag == 0 {
		return semanticAMQPPublishEntry{}, false
	}
	key := semanticAMQPPublishKey{
		podName: channelKey.podName,
		pid:     channelKey.pid,
		fd:      channelKey.fd,
		channel: channelKey.channel,
		seq:     deliveryTag,
	}
	entry, ok := e.amqpCache[key]
	if !ok {
		if multiple {
			e.deleteAMQPMultiplePublishes(channelKey, deliveryTag, responseDirection)
		}
		return semanticAMQPPublishEntry{}, false
	}
	if entry.direction == responseDirection {
		return semanticAMQPPublishEntry{}, false
	}
	if multiple {
		e.deleteAMQPMultiplePublishes(channelKey, deliveryTag, responseDirection)
		return entry, ok
	}
	delete(e.amqpCache, key)
	return entry, true
}

func (e *semanticEnricher) deleteAMQPMultiplePublishes(channelKey semanticAMQPChannelKey, deliveryTag uint64, responseDirection uint8) {
	for k, entry := range e.amqpCache {
		if k.podName == channelKey.podName && k.pid == channelKey.pid &&
			k.fd == channelKey.fd && k.channel == channelKey.channel &&
			k.seq <= deliveryTag && entry.direction != responseDirection {
			delete(e.amqpCache, k)
		}
	}
}

func (e *semanticEnricher) enrichNATS(ev *model.DataEvent, podName string) agentgrpc.EventMetadata {
	parsed := natsparse.Parse(ev.Payload())
	if parsed == nil {
		return agentgrpc.EventMetadata{}
	}
	key := semanticNATSKey{podName: podName, pid: ev.PID, fd: ev.FD, replyTo: parsed.ReplyTo}
	if parsed.Operation == "REQUEST" && parsed.ReplyTo != "" && !parsed.Truncated {
		entry := semanticNATSEntry{
			operation: parsed.Operation,
			resource:  parsed.Resource,
			subject:   parsed.Subject,
			replyTo:   parsed.ReplyTo,
			truncated: parsed.Truncated,
			direction: ev.Direction,
			timestamp: ev.TimestampNs,
			expiresAt: time.Now().Add(semanticCacheTTL),
		}
		e.setNATS(key, entry)
		return natsRequestMetadata(entry)
	}

	if parsed.Operation == "MESSAGE" && parsed.Subject != "" {
		responseKey := semanticNATSKey{podName: podName, pid: ev.PID, fd: ev.FD, replyTo: parsed.Subject}
		if entry, ok := e.popNATSResponse(responseKey, ev.Direction); ok {
			return natsResponseMetadata(entry, parsed, ev.TimestampNs)
		}
	}

	return semanticStandaloneMetadata(
		model.SemanticProtocolNATS,
		parsed.Operation,
		parsed.Resource,
		parsed.Status,
		parsed.StatusCode,
		parsed.Error,
		parsed.Truncated,
		natsparse.Attributes(parsed),
	)
}

func natsRequestMetadata(entry semanticNATSEntry) agentgrpc.EventMetadata {
	return agentgrpc.EventMetadata{
		SemanticProtocol:   model.SemanticProtocolNATS,
		SemanticOperation:  entry.operation,
		SemanticResource:   entry.resource,
		SemanticAttributes: natsAttributes(entry, "", false),
		SemanticTruncated:  entry.truncated,
	}
}

func natsResponseMetadata(entry semanticNATSEntry, resp *natsparse.Message, responseTs uint64) agentgrpc.EventMetadata {
	md := agentgrpc.EventMetadata{
		SemanticProtocol:   model.SemanticProtocolNATS,
		SemanticOperation:  entry.operation,
		SemanticResource:   entry.resource,
		SemanticStatus:     "OK",
		SemanticResult:     model.SemanticResultSuccess,
		SemanticAttributes: natsAttributes(entry, "OK", resp.Truncated),
		SemanticTruncated:  entry.truncated || resp.Truncated,
	}
	if entry.timestamp > 0 && responseTs >= entry.timestamp {
		md.LatencyNs = responseTs - entry.timestamp
	}
	return md
}

func natsAttributes(entry semanticNATSEntry, status string, truncated bool) map[string]string {
	attrs := make(map[string]string, 6)
	if entry.operation != "" {
		attrs["command"] = entry.operation
	}
	if direction := natsDirection(entry.operation); direction != "" {
		attrs["direction"] = direction
	}
	if entry.subject != "" {
		attrs["subject"] = entry.subject
	}
	if entry.replyTo != "" {
		attrs["reply_to"] = entry.replyTo
	}
	if status != "" {
		attrs["status"] = status
	}
	if entry.truncated || truncated {
		attrs["truncated"] = "true"
	}
	if len(attrs) == 0 {
		return nil
	}
	return attrs
}

func natsDirection(operation string) string {
	switch operation {
	case "PUBLISH", "REQUEST":
		return "producer"
	case "SUBSCRIBE", "MESSAGE":
		return "consumer"
	default:
		return ""
	}
}

func (e *semanticEnricher) setNATS(key semanticNATSKey, entry semanticNATSEntry) {
	evictOneIfFull(e.natsCache, key, semanticNATSMaxEntries)
	e.natsCache[key] = entry
}

func (e *semanticEnricher) popNATSResponse(key semanticNATSKey, responseDirection uint8) (semanticNATSEntry, bool) {
	entry, ok := e.natsCache[key]
	if !ok || entry.direction == responseDirection {
		return semanticNATSEntry{}, false
	}
	delete(e.natsCache, key)
	return entry, true
}

func semanticStandaloneMetadata(protocol string, operation string, resource string, status string, statusCode int32, isError bool, truncated bool, attrs map[string]string) agentgrpc.EventMetadata {
	result := model.SemanticResultObserved
	if isError {
		result = model.SemanticResultError
		if statusCode == 0 {
			statusCode = 1
		}
	} else {
		status, statusCode = "OBSERVED", 0
		delete(attrs, "status")
		delete(attrs, "status_code")
	}
	return agentgrpc.EventMetadata{
		SemanticProtocol:   protocol,
		SemanticOperation:  operation,
		SemanticResource:   resource,
		SemanticStatusCode: statusCode,
		SemanticStatus:     status,
		SemanticResult:     result,
		SemanticAttributes: withTruncatedAttribute(attrs, truncated),
		SemanticTruncated:  truncated,
	}
}

func withTruncatedAttribute(attrs map[string]string, truncated bool) map[string]string {
	if !truncated {
		return attrs
	}
	if attrs == nil {
		attrs = make(map[string]string, 1)
	}
	attrs["truncated"] = "true"
	return attrs
}

func (e *semanticEnricher) enrichMongo(ev *model.DataEvent, podName string) agentgrpc.EventMetadata {
	parsed := mongoparse.Parse(ev.Payload())
	if parsed == nil {
		return agentgrpc.EventMetadata{}
	}
	if parsed.IsResponse {
		key := semanticMongoKey{podName: podName, pid: ev.PID, fd: ev.FD, requestID: parsed.ResponseTo}
		entry, ok := e.popMongoResponse(key, ev.Direction)
		if !ok {
			return agentgrpc.EventMetadata{}
		}
		return mongoResponseMetadata(entry, parsed, ev.TimestampNs)
	}

	entry := semanticMongoEntry{
		operation:  parsed.Operation,
		resource:   parsed.Resource,
		command:    parsed.Command,
		database:   parsed.Database,
		collection: parsed.Collection,
		truncated:  parsed.Truncated,
		direction:  ev.Direction,
		timestamp:  ev.TimestampNs,
		expiresAt:  time.Now().Add(semanticCacheTTL),
	}
	if parsed.RequestID != 0 {
		key := semanticMongoKey{podName: podName, pid: ev.PID, fd: ev.FD, requestID: parsed.RequestID}
		e.setMongo(key, entry)
	}
	return mongoRequestMetadata(entry)
}

func mongoRequestMetadata(entry semanticMongoEntry) agentgrpc.EventMetadata {
	return agentgrpc.EventMetadata{
		SemanticProtocol:   model.SemanticProtocolMongoDB,
		SemanticOperation:  entry.operation,
		SemanticResource:   entry.resource,
		SemanticAttributes: mongoAttributes(entry, "", false),
		SemanticTruncated:  entry.truncated,
	}
}

func mongoResponseMetadata(entry semanticMongoEntry, resp *mongoparse.Message, responseTs uint64) agentgrpc.EventMetadata {
	result := model.SemanticResultSuccess
	statusCode := resp.StatusCode
	if resp.Error {
		result = model.SemanticResultError
		if statusCode == 0 {
			statusCode = 1
		}
	}
	md := agentgrpc.EventMetadata{
		SemanticProtocol:   model.SemanticProtocolMongoDB,
		SemanticOperation:  entry.operation,
		SemanticResource:   entry.resource,
		SemanticStatusCode: statusCode,
		SemanticStatus:     resp.Status,
		SemanticResult:     result,
		SemanticAttributes: mongoAttributes(entry, resp.Status, resp.Truncated),
		SemanticTruncated:  entry.truncated || resp.Truncated,
	}
	if entry.timestamp > 0 && responseTs >= entry.timestamp {
		md.LatencyNs = responseTs - entry.timestamp
	}
	return md
}

func mongoAttributes(entry semanticMongoEntry, status string, truncated bool) map[string]string {
	attrs := make(map[string]string, 5)
	if entry.command != "" {
		attrs["command"] = entry.command
	}
	if entry.database != "" {
		attrs["database"] = entry.database
	}
	if entry.collection != "" {
		attrs["collection"] = entry.collection
	}
	if status != "" {
		attrs["status"] = status
	}
	if entry.truncated || truncated {
		attrs["truncated"] = "true"
	}
	if len(attrs) == 0 {
		return nil
	}
	return attrs
}

func (e *semanticEnricher) setMongo(key semanticMongoKey, entry semanticMongoEntry) {
	evictOneIfFull(e.mongoCache, key, semanticMongoMaxEntries)
	e.mongoCache[key] = entry
}

func (e *semanticEnricher) popMongoResponse(key semanticMongoKey, responseDirection uint8) (semanticMongoEntry, bool) {
	entry, ok := e.mongoCache[key]
	if !ok || entry.direction == responseDirection {
		return semanticMongoEntry{}, false
	}
	delete(e.mongoCache, key)
	return entry, true
}

func (e *semanticEnricher) enrichCQL(ev *model.DataEvent, podName string) agentgrpc.EventMetadata {
	parsed := cqlparse.Parse(ev.Payload())
	if parsed == nil {
		return agentgrpc.EventMetadata{}
	}
	if parsed.Request != nil {
		now := time.Now()
		entry := semanticCQLEntry{
			operation:         parsed.Request.Operation,
			resource:          parsed.Request.Resource,
			keyspace:          parsed.Request.Keyspace,
			table:             parsed.Request.Table,
			preparedOperation: parsed.Request.PreparedOperation,
			preparedKey:       parsed.Request.PreparedKey,
			hasPreparedKey:    parsed.Request.HasPreparedKey,
			truncated:         parsed.Request.Truncated,
			direction:         ev.Direction,
			timestamp:         ev.TimestampNs,
			expiresAt:         now.Add(semanticCacheTTL),
		}
		key := semanticCQLKey{podName: podName, pid: ev.PID, fd: ev.FD, streamID: parsed.Request.StreamID}
		if parsed.Request.Operation == "EXECUTE" && parsed.Request.HasPreparedKey {
			if prepared, ok := e.lookupCQLPrepared(key, parsed.Request.PreparedKey, now); ok {
				entry = cqlPreparedExecuteEntry(prepared, parsed.Request, ev.Direction, ev.TimestampNs, now.Add(semanticCacheTTL))
			}
		}
		e.setCQL(key, entry)
		return agentgrpc.EventMetadata{
			SemanticProtocol:   model.SemanticProtocolCassandra,
			SemanticOperation:  entry.operation,
			SemanticResource:   entry.resource,
			SemanticAttributes: cqlAttributes(entry, "", false),
			SemanticTruncated:  entry.truncated,
		}
	}
	if parsed.Response == nil {
		return agentgrpc.EventMetadata{}
	}
	key := semanticCQLKey{podName: podName, pid: ev.PID, fd: ev.FD, streamID: parsed.Response.StreamID}
	entry, ok := e.popCQLResponse(key, ev.Direction)
	if !ok {
		return agentgrpc.EventMetadata{}
	}
	if entry.operation == "PREPARE" && !parsed.Response.Error && parsed.Response.HasPreparedKey {
		e.rememberCQLPrepared(key, parsed.Response.PreparedKey, entry)
	}
	result := model.SemanticResultSuccess
	if parsed.Response.Error {
		result = model.SemanticResultError
	}
	md := agentgrpc.EventMetadata{
		SemanticProtocol:   model.SemanticProtocolCassandra,
		SemanticOperation:  entry.operation,
		SemanticResource:   entry.resource,
		SemanticStatusCode: parsed.Response.StatusCode,
		SemanticStatus:     parsed.Response.Status,
		SemanticResult:     result,
		SemanticAttributes: cqlAttributes(entry, parsed.Response.Status, parsed.Response.Truncated),
		SemanticTruncated:  entry.truncated || parsed.Response.Truncated,
	}
	if entry.timestamp > 0 && ev.TimestampNs >= entry.timestamp {
		md.LatencyNs = ev.TimestampNs - entry.timestamp
	}
	return md
}

func cqlAttributes(entry semanticCQLEntry, status string, truncated bool) map[string]string {
	attrs := make(map[string]string, 5)
	if entry.operation != "" {
		attrs["operation"] = entry.operation
	}
	if entry.keyspace != "" {
		attrs["keyspace"] = entry.keyspace
	}
	if entry.table != "" {
		attrs["table"] = entry.table
	}
	if status != "" {
		attrs["status"] = status
	}
	if entry.truncated || truncated {
		attrs["truncated"] = "true"
	}
	if len(attrs) == 0 {
		return nil
	}
	return attrs
}

func (e *semanticEnricher) setCQL(key semanticCQLKey, entry semanticCQLEntry) {
	evictOneIfFull(e.cqlCache, key, semanticCQLMaxEntries)
	e.cqlCache[key] = entry
}

func (e *semanticEnricher) popCQLResponse(key semanticCQLKey, responseDirection uint8) (semanticCQLEntry, bool) {
	entry, ok := e.cqlCache[key]
	if !ok || entry.direction == responseDirection {
		return semanticCQLEntry{}, false
	}
	delete(e.cqlCache, key)
	return entry, true
}

func cqlPreparedExecuteEntry(prepared semanticCQLEntry, req *cqlparse.Request, direction uint8, timestamp uint64, expiresAt time.Time) semanticCQLEntry {
	entry := prepared
	entry.preparedKey = req.PreparedKey
	entry.hasPreparedKey = req.HasPreparedKey
	entry.direction = direction
	entry.timestamp = timestamp
	entry.expiresAt = expiresAt
	entry.truncated = prepared.truncated || req.Truncated
	return entry
}

func (e *semanticEnricher) rememberCQLPrepared(key semanticCQLKey, preparedKey uint64, entry semanticCQLEntry) {
	if entry.preparedOperation == "" {
		return
	}
	cacheKey := semanticCQLPreparedKey{podName: key.podName, pid: key.pid, fd: key.fd, preparedKey: preparedKey}
	prepared := entry
	prepared.operation = entry.preparedOperation
	prepared.timestamp = 0
	prepared.preparedKey = preparedKey
	prepared.hasPreparedKey = true
	prepared.expiresAt = time.Now().Add(semanticCQLPreparedTTL)
	evictOneIfFull(e.cqlPrepared, cacheKey, semanticCQLPreparedMaxEntries)
	e.cqlPrepared[cacheKey] = prepared
}

func (e *semanticEnricher) lookupCQLPrepared(key semanticCQLKey, preparedKey uint64, now time.Time) (semanticCQLEntry, bool) {
	cacheKey := semanticCQLPreparedKey{podName: key.podName, pid: key.pid, fd: key.fd, preparedKey: preparedKey}
	entry, ok := e.cqlPrepared[cacheKey]
	if !ok {
		return semanticCQLEntry{}, false
	}
	if now.After(entry.expiresAt) {
		delete(e.cqlPrepared, cacheKey)
		return semanticCQLEntry{}, false
	}
	return entry, true
}

func (e *semanticEnricher) setGRPC(key semanticGRPCKey, path string, ts uint64) {
	evictOneIfFull(e.grpcCache, key, semanticGRPCMaxEntries)
	e.grpcCache[key] = semanticGRPCEntry{
		path:      path,
		timestamp: ts,
		expiresAt: time.Now().Add(semanticCacheTTL),
	}
}

func (e *semanticEnricher) popGRPC(key semanticGRPCKey) (semanticGRPCEntry, bool) {
	entry, ok := e.grpcCache[key]
	if !ok {
		return semanticGRPCEntry{}, false
	}
	delete(e.grpcCache, key)
	return entry, true
}

func (e *semanticEnricher) hpackParser(key semanticHpackKey) *http2parse.StreamParser {
	entry, ok := e.hpackDecoders[key]
	if !ok {
		entry.parser = http2parse.NewStreamParser()
	}
	entry.expiresAt = time.Now().Add(semanticCacheTTL)
	evictOneIfFull(e.hpackDecoders, key, semanticHPACKMaxEntries)
	e.hpackDecoders[key] = entry
	return entry.parser
}

func (e *semanticEnricher) setHTTP(key semanticConnKey, entry semanticHTTPEntry) {
	evictOneIfFull(e.httpCache, key, semanticHTTPMaxEntries)
	e.httpCache[key] = entry
}

func (e *semanticEnricher) setDNS(key semanticDNSKey, entry semanticDNSEntry) {
	evictOneIfFull(e.dnsCache, key, semanticDNSMaxEntries)
	e.dnsCache[key] = entry
}

func (e *semanticEnricher) popDNSResponse(key semanticDNSKey, responseDirection uint8) (semanticDNSEntry, bool) {
	entry, ok := e.dnsCache[key]
	if !ok || entry.direction == responseDirection {
		return semanticDNSEntry{}, false
	}
	delete(e.dnsCache, key)
	return entry, true
}

func evictOneIfFull[K comparable, V any](cache map[K]V, key K, maxEntries int) {
	if maxEntries <= 0 || len(cache) < maxEntries {
		return
	}
	if _, ok := cache[key]; ok {
		return
	}
	for oldKey := range cache {
		delete(cache, oldKey)
		return
	}
}

func (e *semanticEnricher) cleanupIfNeeded(now time.Time) {
	if now.Before(e.nextCleanup) {
		return
	}
	for k, entry := range e.httpCache {
		if now.After(entry.expiresAt) {
			delete(e.httpCache, k)
		}
	}
	for k, entry := range e.grpcCache {
		if now.After(entry.expiresAt) {
			delete(e.grpcCache, k)
		}
	}
	for k, entry := range e.dnsCache {
		if now.After(entry.expiresAt) {
			delete(e.dnsCache, k)
		}
	}
	for k, pending := range e.redisCache {
		keep := pending[:0]
		for _, entry := range pending {
			if now.Before(entry.expiresAt) {
				keep = append(keep, entry)
			}
		}
		if len(keep) == 0 {
			delete(e.redisCache, k)
		} else {
			e.redisCache[k] = keep
		}
	}
	for k, pending := range e.sqlCache {
		keep := pending[:0]
		for _, entry := range pending {
			if now.Before(entry.expiresAt) {
				keep = append(keep, entry)
			}
		}
		if len(keep) == 0 {
			delete(e.sqlCache, k)
		} else {
			e.sqlCache[k] = keep
		}
	}
	for k, entry := range e.pgStatements {
		if now.After(entry.expiresAt) {
			delete(e.pgStatements, k)
		}
	}
	for k, entry := range e.pgPortals {
		if now.After(entry.expiresAt) {
			delete(e.pgPortals, k)
		}
	}
	for k, entry := range e.mysqlPrepared {
		if now.After(entry.expiresAt) {
			delete(e.mysqlPrepared, k)
		}
	}
	for k, entry := range e.kafkaCache {
		if now.After(entry.expiresAt) {
			delete(e.kafkaCache, k)
		}
	}
	for k, state := range e.amqpChannels {
		if now.After(state.expiresAt) {
			delete(e.amqpChannels, k)
		}
	}
	for k, entry := range e.amqpCache {
		if now.After(entry.expiresAt) {
			delete(e.amqpCache, k)
		}
	}
	for k, entry := range e.natsCache {
		if now.After(entry.expiresAt) {
			delete(e.natsCache, k)
		}
	}
	for k, entry := range e.mongoCache {
		if now.After(entry.expiresAt) {
			delete(e.mongoCache, k)
		}
	}
	for k, entry := range e.cqlCache {
		if now.After(entry.expiresAt) {
			delete(e.cqlCache, k)
		}
	}
	for k, entry := range e.cqlPrepared {
		if now.After(entry.expiresAt) {
			delete(e.cqlPrepared, k)
		}
	}
	for k, entry := range e.hpackDecoders {
		if now.After(entry.expiresAt) {
			delete(e.hpackDecoders, k)
		}
	}
	e.nextCleanup = now.Add(semanticCleanupInterval)
}
