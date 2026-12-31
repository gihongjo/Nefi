package model

import (
	"fmt"
	"net/url"
	"strings"
)

const (
	SemanticProtocolHTTP       = "http"
	SemanticProtocolGRPC       = "grpc"
	SemanticProtocolDNS        = "dns"
	SemanticProtocolRedis      = "redis"
	SemanticProtocolPostgreSQL = "postgresql"
	SemanticProtocolMySQL      = "mysql"
	SemanticProtocolKafka      = "kafka"
	SemanticProtocolAMQP       = "amqp"
	SemanticProtocolNATS       = "nats"
	SemanticProtocolMongoDB    = "mongodb"
	SemanticProtocolCassandra  = "cassandra"
	SemanticProtocolTCP        = "tcp"
)

const (
	SemanticAttributeValueLimit       = 96
	SemanticFieldValueLimit           = 256
	SemanticOperationResourceKeyLimit = 64
)

type ProtocolCategory string

const (
	ProtocolCategoryHTTP     ProtocolCategory = "http"
	ProtocolCategoryGRPC     ProtocolCategory = "grpc"
	ProtocolCategoryDNS      ProtocolCategory = "dns"
	ProtocolCategoryCache    ProtocolCategory = "cache"
	ProtocolCategoryDatabase ProtocolCategory = "database"
	ProtocolCategoryQueue    ProtocolCategory = "queue"
	ProtocolCategoryDocument ProtocolCategory = "document"
	ProtocolCategoryTLS      ProtocolCategory = "tls"
)

type ProtocolEnableGroup string

const (
	ProtocolEnableGroupSQL       ProtocolEnableGroup = "sql"
	ProtocolEnableGroupKafka     ProtocolEnableGroup = "kafka"
	ProtocolEnableGroupAMQP      ProtocolEnableGroup = "amqp"
	ProtocolEnableGroupNATS      ProtocolEnableGroup = "nats"
	ProtocolEnableGroupMongo     ProtocolEnableGroup = "mongo"
	ProtocolEnableGroupCassandra ProtocolEnableGroup = "cassandra"
)

type ProtocolRedactionPolicy string

const (
	ProtocolRedactionPathOnly     ProtocolRedactionPolicy = "path_only"
	ProtocolRedactionMetadataOnly ProtocolRedactionPolicy = "metadata_only"
)

type ProtocolSpec struct {
	Protocol                  Protocol
	SemanticLabel             string
	DisplayLabel              string
	FilterLabel               string
	Category                  ProtocolCategory
	MainTracepoint            bool
	DefaultEnabled            bool
	EnableGroup               ProtocolEnableGroup
	ParserPackage             string
	RedactionPolicy           ProtocolRedactionPolicy
	AttributeKeys             []string
	OperationResourceKeyLimit int
}

type SemanticResult uint32

const (
	SemanticResultUnknown  SemanticResult = 0
	SemanticResultSuccess  SemanticResult = 1
	SemanticResultError    SemanticResult = 2
	SemanticResultObserved SemanticResult = 3
)

// IsKnownSemanticResult reports whether result is a valid wire value for
// TraceEvent.semantic_result.
func IsKnownSemanticResult(result uint32) bool {
	switch SemanticResult(result) {
	case SemanticResultUnknown, SemanticResultSuccess, SemanticResultError, SemanticResultObserved:
		return true
	default:
		return false
	}
}

// IsCompletedSemanticResult excludes pending requests and protocol observations.
func IsCompletedSemanticResult(result uint32) bool {
	return result == uint32(SemanticResultSuccess) || result == uint32(SemanticResultError)
}

// Native CQL reserves error code 0x0000 for ServerError.
func CompletedResult(p Protocol, status string, code int32) SemanticResult {
	if code != 0 || p == ProtoCQL && status == "ERROR_0" {
		return SemanticResultError
	}
	return SemanticResultSuccess
}

var protocolRegistry = []ProtocolSpec{
	{Protocol: ProtoHTTP, SemanticLabel: SemanticProtocolHTTP, DisplayLabel: "HTTP", Category: ProtocolCategoryHTTP, MainTracepoint: true, DefaultEnabled: true, ParserPackage: "internal/semantic/httpparse", RedactionPolicy: ProtocolRedactionPathOnly, OperationResourceKeyLimit: SemanticOperationResourceKeyLimit},
	{Protocol: ProtoHTTP2, SemanticLabel: SemanticProtocolGRPC, DisplayLabel: "GRPC", Category: ProtocolCategoryGRPC, MainTracepoint: true, DefaultEnabled: true, ParserPackage: "internal/semantic/http2parse", RedactionPolicy: ProtocolRedactionPathOnly, OperationResourceKeyLimit: SemanticOperationResourceKeyLimit},
	{Protocol: ProtoDNS, SemanticLabel: SemanticProtocolDNS, DisplayLabel: "DNS", Category: ProtocolCategoryDNS, MainTracepoint: true, DefaultEnabled: true, ParserPackage: "internal/semantic/dnsparse", RedactionPolicy: ProtocolRedactionMetadataOnly, AttributeKeys: []string{"qtype", "rcode", "truncated"}, OperationResourceKeyLimit: SemanticOperationResourceKeyLimit},
	{Protocol: ProtoRedis, SemanticLabel: SemanticProtocolRedis, DisplayLabel: "REDIS", Category: ProtocolCategoryCache, MainTracepoint: true, DefaultEnabled: true, ParserPackage: "internal/semantic/redisparse", RedactionPolicy: ProtocolRedactionMetadataOnly, AttributeKeys: []string{"command", "key_shape", "key_count", "status", "truncated"}, OperationResourceKeyLimit: SemanticOperationResourceKeyLimit},
	{Protocol: ProtoPgSQL, SemanticLabel: SemanticProtocolPostgreSQL, DisplayLabel: "SQL", FilterLabel: "PostgreSQL", Category: ProtocolCategoryDatabase, MainTracepoint: true, EnableGroup: ProtocolEnableGroupSQL, ParserPackage: "internal/semantic/pgsqlparse", RedactionPolicy: ProtocolRedactionMetadataOnly, AttributeKeys: []string{"operation", "command", "table", "status", "truncated"}, OperationResourceKeyLimit: SemanticOperationResourceKeyLimit},
	{Protocol: ProtoMySQL, SemanticLabel: SemanticProtocolMySQL, DisplayLabel: "SQL", FilterLabel: "MySQL", Category: ProtocolCategoryDatabase, MainTracepoint: true, EnableGroup: ProtocolEnableGroupSQL, ParserPackage: "internal/semantic/mysqlparse", RedactionPolicy: ProtocolRedactionMetadataOnly, AttributeKeys: []string{"operation", "command", "table", "status", "truncated"}, OperationResourceKeyLimit: SemanticOperationResourceKeyLimit},
	{Protocol: ProtoKafka, SemanticLabel: SemanticProtocolKafka, DisplayLabel: "KAFKA", Category: ProtocolCategoryQueue, MainTracepoint: true, EnableGroup: ProtocolEnableGroupKafka, ParserPackage: "internal/semantic/kafkaparse", RedactionPolicy: ProtocolRedactionMetadataOnly, AttributeKeys: []string{"api", "direction", "topic", "status", "truncated"}, OperationResourceKeyLimit: SemanticOperationResourceKeyLimit},
	{Protocol: ProtoAMQP, SemanticLabel: SemanticProtocolAMQP, DisplayLabel: "AMQP", Category: ProtocolCategoryQueue, MainTracepoint: true, EnableGroup: ProtocolEnableGroupAMQP, ParserPackage: "internal/semantic/amqpparse", RedactionPolicy: ProtocolRedactionMetadataOnly, AttributeKeys: []string{"method", "direction", "exchange", "routing_key", "status", "status_code", "truncated"}, OperationResourceKeyLimit: SemanticOperationResourceKeyLimit},
	{Protocol: ProtoNATS, SemanticLabel: SemanticProtocolNATS, DisplayLabel: "NATS", Category: ProtocolCategoryQueue, MainTracepoint: true, EnableGroup: ProtocolEnableGroupNATS, ParserPackage: "internal/semantic/natsparse", RedactionPolicy: ProtocolRedactionMetadataOnly, AttributeKeys: []string{"command", "direction", "subject", "reply_to", "queue", "status", "truncated"}, OperationResourceKeyLimit: SemanticOperationResourceKeyLimit},
	{Protocol: ProtoMongo, SemanticLabel: SemanticProtocolMongoDB, DisplayLabel: "MONGO", Category: ProtocolCategoryDocument, MainTracepoint: true, EnableGroup: ProtocolEnableGroupMongo, ParserPackage: "internal/semantic/mongoparse", RedactionPolicy: ProtocolRedactionMetadataOnly, AttributeKeys: []string{"command", "database", "collection", "status", "truncated"}, OperationResourceKeyLimit: SemanticOperationResourceKeyLimit},
	{Protocol: ProtoCQL, SemanticLabel: SemanticProtocolCassandra, DisplayLabel: "CQL", Category: ProtocolCategoryDatabase, MainTracepoint: true, EnableGroup: ProtocolEnableGroupCassandra, ParserPackage: "internal/semantic/cqlparse", RedactionPolicy: ProtocolRedactionMetadataOnly, AttributeKeys: []string{"operation", "keyspace", "table", "status", "truncated"}, OperationResourceKeyLimit: SemanticOperationResourceKeyLimit},
	{Protocol: ProtoTLS, DisplayLabel: "TLS", Category: ProtocolCategoryTLS},
	{Protocol: ProtoGRPCHeader, SemanticLabel: SemanticProtocolGRPC, DisplayLabel: "GRPC_HDR", Category: ProtocolCategoryGRPC, ParserPackage: "internal/semantic/grpcparse", RedactionPolicy: ProtocolRedactionPathOnly, OperationResourceKeyLimit: SemanticOperationResourceKeyLimit},
}

var protocolSpecByBPF = func() map[Protocol]ProtocolSpec {
	out := make(map[Protocol]ProtocolSpec, len(protocolRegistry))
	for _, spec := range protocolRegistry {
		out[spec.Protocol] = spec
	}
	return out
}()

var protocolSpecBySemanticLabel = func() map[string]ProtocolSpec {
	out := make(map[string]ProtocolSpec, len(protocolRegistry))
	for _, spec := range protocolRegistry {
		if spec.SemanticLabel == "" {
			continue
		}
		if _, ok := out[spec.SemanticLabel]; ok {
			continue
		}
		out[spec.SemanticLabel] = spec
	}
	return out
}()

var semanticProtocolLabels, semanticProtocolLabelSet = buildSemanticProtocolLabels(protocolRegistry)

func buildSemanticProtocolLabels(registry []ProtocolSpec) ([]string, map[string]struct{}) {
	labels := make([]string, 0, len(registry))
	set := make(map[string]struct{}, len(registry))
	for _, spec := range registry {
		if spec.SemanticLabel == "" {
			continue
		}
		if _, ok := set[spec.SemanticLabel]; ok {
			continue
		}
		set[spec.SemanticLabel] = struct{}{}
		labels = append(labels, spec.SemanticLabel)
	}
	return labels, set
}

// ProtocolSpecs returns the product protocol registry in stable topology/API order.
func ProtocolSpecs() []ProtocolSpec {
	out := make([]ProtocolSpec, len(protocolRegistry))
	for i, spec := range protocolRegistry {
		out[i] = cloneProtocolSpec(spec)
	}
	return out
}

// ProtocolSpecByBPF returns registry metadata for a Pixie-compatible BPF protocol id.
func ProtocolSpecByBPF(protocol Protocol) (ProtocolSpec, bool) {
	spec, ok := protocolSpecByBPF[protocol]
	if !ok {
		return ProtocolSpec{}, false
	}
	return cloneProtocolSpec(spec), true
}

// SemanticProtocolLabels returns protocol labels in stable topology/API order.
func SemanticProtocolLabels() []string {
	out := make([]string, len(semanticProtocolLabels))
	copy(out, semanticProtocolLabels)
	return out
}

// SemanticProtocolLabel returns the product-level semantic label for a BPF protocol.
func SemanticProtocolLabel(protocol Protocol) string {
	spec, ok := protocolSpecByBPF[protocol]
	if !ok {
		return ""
	}
	return spec.SemanticLabel
}

// IsSemanticProtocolLabel reports whether label is a known semantic protocol.
func IsSemanticProtocolLabel(label string) bool {
	_, ok := semanticProtocolLabelSet[label]
	return ok
}

// SemanticProtocolAttributeKeys returns the allowed latency-detail attribute
// keys for a product semantic protocol label.
func SemanticProtocolAttributeKeys(label string) []string {
	spec, ok := protocolSpecBySemanticLabel[label]
	if !ok || len(spec.AttributeKeys) == 0 {
		return nil
	}
	return cloneStringSlice(spec.AttributeKeys)
}

// SemanticProtocolParserPackage returns the parser package associated with a
// product semantic protocol label.
func SemanticProtocolParserPackage(label string) string {
	spec, ok := protocolSpecBySemanticLabel[label]
	if !ok {
		return ""
	}
	return spec.ParserPackage
}

// SemanticProtocolRedactionPolicy returns the metadata exposure policy for a
// product semantic protocol label.
func SemanticProtocolRedactionPolicy(label string) ProtocolRedactionPolicy {
	spec, ok := protocolSpecBySemanticLabel[label]
	if !ok {
		return ""
	}
	return spec.RedactionPolicy
}

// SemanticProtocolOperationResourceKeyLimit returns the edge-level cap for
// protocol/operation/resource summary keys for a semantic protocol label.
func SemanticProtocolOperationResourceKeyLimit(label string) int {
	spec, ok := protocolSpecBySemanticLabel[label]
	if !ok {
		return 0
	}
	return spec.OperationResourceKeyLimit
}

// RangeSemanticProtocolAttributeKeys calls fn for each allowed latency-detail
// attribute key without exposing or copying the registry backing slice.
func RangeSemanticProtocolAttributeKeys(label string, fn func(string) bool) bool {
	spec, ok := protocolSpecBySemanticLabel[label]
	if !ok || len(spec.AttributeKeys) == 0 || fn == nil {
		return false
	}
	for _, key := range spec.AttributeKeys {
		if !fn(key) {
			return true
		}
	}
	return true
}

// FilterSemanticProtocolAttributes returns a capped defensive copy containing
// only the protocol-specific metadata keys allowed to leave the agent/server.
func FilterSemanticProtocolAttributes(label string, attrs map[string]string) map[string]string {
	if len(attrs) == 0 {
		return nil
	}
	var out map[string]string
	RangeSemanticProtocolAttributeKeys(label, func(key string) bool {
		value := strings.TrimSpace(attrs[key])
		if value == "" {
			return true
		}
		if len(value) > SemanticAttributeValueLimit {
			value = value[:SemanticAttributeValueLimit] + "..."
		}
		if out == nil {
			out = make(map[string]string)
		}
		out[key] = value
		return true
	})
	return out
}

// FilterSemanticFieldValue trims and caps operation/resource/status values
// before they cross process or API boundaries.
func FilterSemanticFieldValue(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > SemanticFieldValueLimit {
		value = value[:SemanticFieldValueLimit] + "..."
	}
	return value
}

// FilterHTTPPath returns path-only HTTP metadata suitable for API/UI exposure.
// Query strings and overlong values are removed before crossing process
// boundaries. Absolute-form request targets are reduced to their escaped path.
func FilterHTTPPath(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		if parsed, err := url.Parse(path); err == nil {
			path = parsed.EscapedPath()
			if path == "" {
				path = "/"
			}
		}
	}
	return filterPathOnly(path, true)
}

// FilterGRPCPath returns path-only gRPC method metadata suitable for API/UI
// exposure. Invalid non-absolute gRPC paths are dropped.
func FilterGRPCPath(path string) string {
	path = strings.TrimSpace(path)
	if path == "" || path[0] != '/' {
		return ""
	}
	return filterPathOnly(path, false)
}

// IsValidGRPCStatus reports whether status is a standard gRPC status code.
func IsValidGRPCStatus(status int32) bool {
	return status >= 0 && status <= 16
}

func filterPathOnly(path string, allowRootDefault bool) string {
	if idx := strings.IndexByte(path, '?'); idx >= 0 {
		path = path[:idx]
		if path == "" && allowRootDefault {
			path = "/"
		}
	}
	if len(path) > SemanticFieldValueLimit {
		path = path[:SemanticFieldValueLimit] + "..."
	}
	return path
}

// ProtocolAllowed reports whether a protocol should be accepted by the agent
// under the given opt-in groups.
func ProtocolAllowed(protocol Protocol, enabledGroups map[ProtocolEnableGroup]bool) bool {
	spec, ok := protocolSpecByBPF[protocol]
	if !ok {
		return false
	}
	if spec.DefaultEnabled {
		return true
	}
	return spec.EnableGroup != "" && enabledGroups[spec.EnableGroup]
}

// MainTracepointProtocols returns BPF protocols enabled in the main syscall
// tracepoint program for the given opt-in groups.
func MainTracepointProtocols(enabledGroups map[ProtocolEnableGroup]bool) []Protocol {
	out := make([]Protocol, 0, len(protocolRegistry))
	for _, spec := range protocolRegistry {
		if !spec.MainTracepoint {
			continue
		}
		if ProtocolAllowed(spec.Protocol, enabledGroups) {
			out = append(out, spec.Protocol)
		}
	}
	return out
}

// ProtocolEnableMask returns the bit mask consumed by the main tracepoint BPF
// protocol gate. ProtoUnknown is ignored so callers can pass raw protocol
// slices without accidentally enabling bit zero.
func ProtocolEnableMask(protocols []Protocol) (uint64, error) {
	var mask uint64
	for _, protocol := range protocols {
		if protocol >= 64 {
			return 0, fmt.Errorf("protocol %d cannot fit in BPF enable mask", protocol)
		}
		if protocol == ProtoUnknown {
			continue
		}
		mask |= uint64(1) << uint(protocol)
	}
	return mask, nil
}

func cloneProtocolSpec(spec ProtocolSpec) ProtocolSpec {
	spec.AttributeKeys = cloneStringSlice(spec.AttributeKeys)
	return spec
}

func cloneStringSlice(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	out := make([]string, len(values))
	copy(out, values)
	return out
}
