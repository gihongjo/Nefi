#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$ROOT_DIR"

tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/nefi-protocol-semantics.XXXXXX")"
trap 'rm -rf "$tmp_dir"' EXIT
mkdir -p "$tmp_dir/gotmp" "$tmp_dir/gocache"
export GOTMPDIR="${GOTMPDIR:-$tmp_dir/gotmp}"
export GOCACHE="${GOCACHE:-$tmp_dir/gocache}"
GO_TEST_PARALLELISM="${GO_TEST_PARALLELISM:-2}"

require_text() {
  local file="$1"
  local expected="$2"

  if ! grep -Fq "$expected" "$file"; then
    echo "[ci] expected ${file} to contain: ${expected}" >&2
    exit 1
  fi
}

echo "[ci] protocol registry drift"
support/scripts/ci/test-protocol-registry-drift.sh

echo "[ci] BPF protocol inference invariants"
python3 - <<'PY'
from pathlib import Path
import re

# A newly supported method must never disappear on a pinned HTTP/1 socket.
parser = Path("source/internal/semantic/httpparse/parse.go").read_text()
methods = re.search(r'var httpMethods = \[\]string\{([^}]+)\}', parser)
if not methods:
    raise SystemExit("unable to check HTTP/1 capture prefixes")
prefixes = set(re.findall(r'"([^"]+)"', methods[1])) | {"HTTP/"}
body = Path("source/bpf/include/nefi_http_body.h").read_text()
missing = prefixes - set(re.findall(r'START\("([^"]+)"\)', body))
if missing:
    raise SystemExit(f"HTTP/1 header candidates missing from BPF: {sorted(missing)}")

src = Path("source/bpf/nefi_trace.c").read_text(encoding="utf-8")
required = [
    "static __always_inline int protocol_pins_connection",
    "protocol != PROTO_UNKNOWN && protocol != PROTO_TLS",
    "protocol_pins_connection(r.protocol)",
    "cs && protocol_pins_connection(proto)",
    "bpf_map_delete_elem(&conn_state, &conn_key);",
    "static __always_inline int should_fallback_to_mysql_port",
    "protocol != PROTO_UNKNOWN && protocol != PROTO_TLS",
    "ci->remote_port == MYSQL_DEFAULT_PORT",
    "if (should_fallback_to_mysql_port(proto_mask, ci, proto))",
    "static __always_inline u32 conn_state_split_body_capture_len",
    "state_split_body_len = (proto_mask & TCP_TRACK) ? 0 :",
    "conn_state_split_body_capture_len(cs, proto, (u32)bytes)",
    "if (!(proto_mask & TCP_TRACK) && probe_len == 4",
    "event->msg[0] = state_prefix[0];",
    "after a connection is pinned",
    "proto == PROTO_MYSQL || proto == PROTO_KAFKA",
    "static __always_inline void capture_iov_args",
    "a->body = body;",
    "bpf_probe_read_user(probe, 4, (void *)a->buf);",
    "__builtin_memcpy(event->msg, probe, PROBE_BUF_SIZE);",
    "saved_split_header = 1;",
    "Header-only MySQL/Kafka split events only prime conn_state.",
]
missing = [text for text in required if text not in src]
if missing:
    raise SystemExit(
        "source/bpf/nefi_trace.c must not pin TLS handshakes in conn_state; missing "
        + ", ".join(repr(text) for text in missing)
    )
PY

echo "[ci] dual-stack endpoint ABI guards"
python3 - <<'PY'
from pathlib import Path

bpf_sources = (
    Path("source/bpf/nefi_trace.c"),
    Path("source/bpf/grpc_trace.c"),
    Path("source/bpf/ssl_trace.c"),
)
common_markers = (
    "u8   remote_family",
    "u8   remote_addr[16]",
    "sizeof(struct data_event_t) == 4160",
    "__builtin_offsetof(struct data_event_t, remote_family) == 47",
    "__builtin_offsetof(struct data_event_t, remote_addr) == 48",
    "__builtin_offsetof(struct data_event_t, msg) == 64",
)
missing = []
for source in bpf_sources:
    text = source.read_text(encoding="utf-8")
    for marker in common_markers:
        if marker not in text:
            missing.append(f"{source}: {marker!r}")

for source in (Path("source/bpf/nefi_trace.c"), Path("source/bpf/ssl_trace.c")):
    text = source.read_text(encoding="utf-8")
    for marker in (
        "#define AF_INET6 10",
        "static __always_inline int read_conn_info",
        "ci->remote_family = AF_INET6",
        "__builtin_memcpy(ci->remote_addr, sa6.sin6_addr",
    ):
        if marker not in text:
            missing.append(f"{source}: {marker!r}")

go_markers = {
    Path("source/internal/model/events_layout_test.go"): (
        "const dataEventBinarySize = 4160",
        '{"RemoteFamily", reflect.Uint8, 1}',
        '{"RemoteAddr", reflect.Array, 16}',
    ),
    Path("source/internal/agent/ebpf/ssl_loader_linux_test.go"): (
        "got != 24",
    ),
    Path("source/internal/agent/ebpf/sockscanner_linux_test.go"): (
        "TestParseTCPConnFieldsIPv4MappedTCP6",
        "TestParseTCPConnFieldsNativeIPv6",
        'ci.RemoteAddressString(); got != "2001:db8::17"',
    ),
}
for source, markers in go_markers.items():
    text = source.read_text(encoding="utf-8")
    for marker in markers:
        if marker not in text:
            missing.append(f"{source}: {marker!r}")

if missing:
    raise SystemExit(
        "dual-stack BPF/Go ABI or parser coverage drifted:\n" + "\n".join(missing)
    )
PY

echo "[ci] protocol semantic coverage guards"
require_text source/internal/server/aggregator/aggregator_test.go "TestAggregator_EndpointStatsIncludeProtocolInKey"
require_text source/internal/server/aggregator/aggregator_test.go "TestAggregator_EdgeMethodKeysIncludeProtocol"
require_text source/internal/server/aggregator/aggregator_test.go "TestSemanticRecordFieldsTreatsTLSHTTPMetadataAsHTTP"
require_text support/docs/topology-edge-matrix.ko.md "TM-HTTP-OPENSSL"
require_text source/internal/server/api/handler_test.go "TestGetStats_EndpointStatsIncludeProtocol"
require_text source/internal/server/api/handler_test.go "TestGetEdgeLatencyIncludesExpandedGenericProtocols"
require_text source/internal/server/api/handler_test.go "TestGetEdgeLatencyFiltersByProtocol"
require_text source/internal/server/hub/hub_test.go "TestMarshalStatsPreservesProtocolSeparatedEndpointStats"
require_text source/internal/server/aggregator/observations_test.go "TestObservationCountersRemainSeparateAndBounded"
require_text source/internal/server/api/observations_test.go "TestObservationMergedWithConfirmedAndTCP"
require_text source/internal/server/hub/observations_test.go "TestMarshalObservationStatsAndEvent"

echo "[ci] OpenSSL HTTP-over-TLS semantic guards"
require_text source/bpf/ssl_trace.c "ssl_conn_fds"
require_text source/bpf/ssl_trace.c "active_ssl_syscall_fds"
require_text source/bpf/ssl_trace.c "allowed_cgroups"
require_text source/bpf/ssl_trace.c "ssl_conn_endpoints"
require_text source/bpf/ssl_trace.c "ssl_cgroup_child_sockets"
require_text source/bpf/ssl_trace.c "inherited_allowed_pids"
require_text source/bpf/ssl_trace.c "record_ssl_syscall_fd"
require_text source/bpf/ssl_trace.c "state->mismatched"
require_text source/bpf/ssl_trace.c "state->ambiguous = 1"
require_text source/bpf/ssl_trace.c "!is_allowed_pid(pid) && is_allowed_cgroup()"
require_text source/bpf/ssl_trace.c "is_inherited_allowed_pid(pid)"
require_text source/bpf/ssl_trace.c "bpf_map_lookup_elem(&conn_info, &conn_key)"
require_text source/bpf/ssl_trace.c "uprobe_ssl_set_fd_entry"
require_text source/bpf/ssl_trace.c "uprobe_ssl_set0_rbio"
require_text source/bpf/ssl_trace.c "uprobe_ssl_set0_wbio"
require_text source/bpf/ssl_trace.c "uprobe_ssl_free"
require_text source/internal/agent/ebpf/ssl_loader.go "UprobeSslSetFdEntry"
require_text source/internal/agent/ebpf/ssl_loader.go "UprobeSslSet0Rbio"
require_text source/internal/agent/ebpf/ssl_loader.go "UprobeSslSet0Wbio"
require_text source/internal/agent/ebpf/ssl_loader.go "TpSysEnterSslSendto"
require_text source/internal/agent/ebpf/ssl_loader.go "TpSysEnterSslConnect"
require_text source/internal/agent/ebpf/ssl_loader.go "TpSysEnterSslRecvfrom"
require_text source/internal/agent/ebpf/ssl_loader.go "TpSchedProcessExitSsl"
require_text source/internal/agent/ebpf/ssl_loader.go "TpSchedProcessForkSsl"
require_text source/internal/agent/ebpf/ssl_loader.go "purgeSSLConnFDs"
require_text source/internal/agent/ebpf/ssl_loader.go "purgeSSLEndpoints"
require_text source/internal/agent/ebpf/ssl_loader.go "ReplaceAllowedCgroups"
require_text source/cmd/nefi-agent/main.go "pids: sslLoader, cgroups: sslLoader, filter: tlsPIDFilter"
require_text source/cmd/nefi-agent/main.go "tlsTargets.initialize(selfPID)"
require_text source/cmd/nefi-agent/main.go "addTargets <- tlsTargets"
require_text source/internal/server/api/handler.go 'RemotePort      uint32  `json:"remote_port,omitempty"`'
require_text source/internal/server/api/handler.go "RemotePort:         ev.RemotePort"
require_text source/internal/server/api/handler_test.go "ev.RemoteIp != 0x0a000001 || ev.RemotePort != 8443"
require_text source/internal/agent/ebpf/ssl_loader.go '"conn_info": sharedConnInfo'
require_text source/internal/agent/ebpf/ssl_loader.go "shared conn_info map is required"
require_text source/internal/agent/ebpf/ssl_loader.go "UretprobeSslSetFd"
require_text source/internal/agent/ebpf/ssl_loader.go "UprobeSslFree"
require_text source/internal/agent/ebpf/ssl_loader.go "ReplaceAllowedPIDs"
require_text source/cmd/nefi-agent/grpc_targets.go "newTLSUprobePIDFilter"
require_text source/cmd/nefi-agent/grpc_targets_test.go "TestTLSUprobePIDFilterEmptyTargetsFailClosed"
require_text source/cmd/nefi-agent/semantic_enricher_test.go "TestSemanticEnricherTLSHTTPResponseLatency"
require_text source/cmd/nefi-agent/semantic_enricher_test.go "TestSemanticEnricherTLSRequiresConnectionFD"
require_text source/cmd/nefi-agent/semantic_enricher_test.go "TestSemanticEnricherTLSFiltersUnsupportedPlaintext"
require_text source/cmd/nefi-agent/semantic_enricher_test.go "TestSemanticEnricherTLSRedisResponseLatency"
require_text source/cmd/nefi-agent/semantic_enricher_test.go "TestSemanticEnricherTLSRedisResponseRequiresOppositeDirection"
require_text source/cmd/nefi-agent/semantic_enricher_test.go "TestSemanticEnricherTLSPostgreSQLResponseLatency"
require_text source/cmd/nefi-agent/semantic_enricher_test.go "TestSemanticEnricherTLSPostgreSQLResponseRequiresOppositeDirection"
require_text source/internal/server/aggregator/aggregator_test.go "TestSemanticRecordFieldsTreatsTLSRedisMetadataAsRedis"
require_text source/cmd/nefi-agent/semantic_enricher_test.go "TestSemanticEnricherHTTP2GRPCSeparatesConnections"
require_text source/cmd/nefi-agent/semantic_enricher_test.go "TestSemanticEnricherHTTP2HPACKSeparatesDirections"
require_text source/cmd/nefi-agent/semantic_enricher_test.go "TestSemanticEnricherTLSHTTP2GRPCResponseLatency"
require_text source/cmd/nefi-agent/semantic_enricher.go "type semanticHpackKey struct"
require_text source/cmd/nefi-agent/semantic_enricher.go "direction uint8"
require_text source/cmd/nefi-agent/semantic_enricher.go "fd: ev.FD, streamID: result.StreamID"

echo "[ci] agent semantic attribute coverage guards"
python3 - <<'PY'
from pathlib import Path

text = Path("source/cmd/nefi-agent/semantic_enricher_test.go").read_text(encoding="utf-8")
required = {
    "postgresql": (
        "TestSemanticEnricherPostgreSQLResponseLatency",
        'respMD.SemanticAttributes["operation"] != "SELECT"',
        'respMD.SemanticAttributes["command"] != "QUERY"',
        'respMD.SemanticAttributes["table"] != "accounts"',
        'respMD.SemanticAttributes["status"] != "OK"',
    ),
    "mysql": (
        "TestSemanticEnricherMySQLResponseLatency",
        'respMD.SemanticAttributes["operation"] != "SELECT"',
        'respMD.SemanticAttributes["command"] != "COM_QUERY"',
        'respMD.SemanticAttributes["table"] != "accounts"',
        'respMD.SemanticAttributes["status"] != "OK"',
    ),
    "kafka-produce": (
        "TestSemanticEnricherKafkaResponseLatency",
        'respMD.SemanticAttributes["api"] != "PRODUCE"',
        'respMD.SemanticAttributes["direction"] != "producer"',
        'respMD.SemanticAttributes["topic"] != "orders.secret-tenant"',
        'respMD.SemanticAttributes["status"] != "OK"',
    ),
    "kafka-fetch": (
        "TestSemanticEnricherKafkaFetchResponseLatency",
        'respMD.SemanticAttributes["api"] != "FETCH"',
        'respMD.SemanticAttributes["direction"] != "consumer"',
        'respMD.SemanticAttributes["topic"] != "orders.secret-tenant"',
        'respMD.SemanticAttributes["status"] != "OK"',
    ),
    "amqp": (
        "TestSemanticEnricherAMQPConfirmAckLatency",
        'respMD.SemanticAttributes["method"] != "PUBLISH"',
        'respMD.SemanticAttributes["direction"] != "producer"',
        'respMD.SemanticAttributes["exchange"] != "events"',
        'respMD.SemanticAttributes["routing_key"] != "tenant.order.created"',
        'respMD.SemanticAttributes["status"] != "ACK"',
    ),
    "nats": (
        "TestSemanticEnricherNATSRequestReplyLatency",
        'respMD.SemanticAttributes["command"] != "REQUEST"',
        'respMD.SemanticAttributes["direction"] != "producer"',
        'respMD.SemanticAttributes["subject"] != "svc.lookup"',
        'respMD.SemanticAttributes["reply_to"] != "_INBOX.reply.1"',
        'respMD.SemanticAttributes["status"] != "OK"',
    ),
    "mongodb": (
        "TestSemanticEnricherMongoOPMsgResponseLatency",
        'respMD.SemanticAttributes["command"] != "FIND"',
        'respMD.SemanticAttributes["database"] != "nefi"',
        'respMD.SemanticAttributes["collection"] != "orders"',
        'respMD.SemanticAttributes["status"] != "OK"',
    ),
    "cassandra": (
        "TestSemanticEnricherCQLResponseLatency",
        'respMD.SemanticAttributes["operation"] != "SELECT"',
        'respMD.SemanticAttributes["keyspace"] != "nefi_demo"',
        'respMD.SemanticAttributes["table"] != "accounts"',
        'respMD.SemanticAttributes["status"] != "OK"',
    ),
}

missing = []
for protocol, markers in required.items():
    for marker in markers:
        if marker not in text:
            missing.append(f"{protocol}: missing {marker!r}")

if missing:
    raise SystemExit(
        "source/cmd/nefi-agent semantic enricher tests must preserve current protocol-specific attribute evidence:\n"
        + "\n".join(missing)
    )
PY

echo "[ci] protocol parser unit coverage guards"
python3 - <<'PY'
from pathlib import Path

coverage = {
    "dnsparse": {
        "normal": ("TestParseDNSQuery",),
        "truncated": ("Truncated", "Caps"),
        "malformed": ("Malformed", "Rejects"),
        "redaction": ("Caps", "sanitize", "?"),
    },
    "redisparse": {
        "normal": ("TestParseRESPArrayRequest",),
        "truncated": ("Truncated",),
        "malformed": ("Malformed", "Rejects"),
        "redaction": ("Redacts", "secret", "leaked"),
        "inline-redaction": ("TestParseInlineRequestRedactsKeyAndValue",),
    },
    "pgsqlparse": {
        "normal": ("TestParseSimpleQueryRequest",),
        "truncated": ("Truncated", "Caps"),
        "malformed": ("Malformed", "Rejects"),
        "redaction": ("fingerprint", "Caps", "SQLState"),
    },
    "mysqlparse": {
        "normal": ("TestParseCOMQueryRequest",),
        "truncated": ("Truncated", "Caps"),
        "malformed": ("Malformed", "Rejects"),
        "redaction": ("fingerprint", "Caps", "DoesNotExpose"),
    },
    "kafkaparse": {
        "normal": ("TestParseProduceRequest",),
        "truncated": ("Truncated", "Caps"),
        "malformed": ("Malformed", "Rejects"),
        "redaction": ("secret", "record-payload", "Sanitizes"),
    },
    "amqpparse": {
        "normal": ("TestParseBasicPublish",),
        "truncated": ("Truncated", "Caps"),
        "malformed": ("Malformed", "Rejects", "Invalid"),
        "redaction": ("DoesNotReadBody", "Sanitizes", "secret"),
    },
    "natsparse": {
        "normal": ("TestParsePUB",),
        "truncated": ("Truncated", "Caps"),
        "malformed": ("Malformed", "Rejects"),
        "redaction": ("secret-payload", "DoesNotScanPastUnknownBodyFragment", "Sanitizes"),
    },
    "mongoparse": {
        "normal": ("TestParseOPMsgCommand",),
        "truncated": ("Truncated", "Caps"),
        "malformed": ("Malformed", "Rejects"),
        "redaction": ("secret-token", "document value", "Compressed"),
    },
    "cqlparse": {
        "normal": ("TestParseQueryRequest",),
        "truncated": ("Truncated", "Caps"),
        "malformed": ("Malformed", "Rejects"),
        "redaction": ("DoesNotExpose", "fingerprint", "bind values"),
    },
    "httpparse": {
        "normal": ("TestParseRequest",),
        "truncated": ("Caps",),
        "malformed": ("TestParseNonHTTP",),
        "redaction": ("StripsQuery", "query"),
        "request-sensitive-data": ("TestParseRequestIgnoresSensitiveHeadersAndBody",),
        "response-sensitive-data": ("TestParseResponseIgnoresSensitiveHeadersAndBody",),
    },
    "http2parse": {
        "normal": ("TestParse_GRPCRequest",),
        "truncated": ("Truncated",),
        "malformed": ("Invalid", "Ignored"),
        "redaction": ("InvalidGRPCPathIgnored",),
        "sensitive-headers": ("TestParse_GRPCRequestIgnoresSensitiveHeaders",),
    },
    "grpcparse": {
        "normal": ("TestParseHeader",),
        "truncated": ("WithoutValue",),
        "malformed": ("Malformed", "Invalid"),
        "redaction": ("SanitizePath",),
    },
    "sqlparse": {
        "normal": ("TestSummarizeFingerprintsWithoutRawSQL",),
        "truncated": ("Truncated", "Caps"),
        "malformed": ("Omit", "Uncertain"),
        "redaction": ("WithoutRawSQL", "NormalizesLiterals"),
    },
}

missing = []
for package, groups in coverage.items():
    test_path = Path("source/internal/semantic") / package / "parse_test.go"
    text = test_path.read_text(encoding="utf-8")
    for group, terms in groups.items():
        if not any(term in text for term in terms):
            missing.append(f"{test_path}: missing {group} parser coverage marker; expected one of {terms!r}")

if missing:
    raise SystemExit("\n".join(missing))
PY

echo "[ci] protocol semantic Go regression tests"
go test -p="$GO_TEST_PARALLELISM" \
  ./source/internal/model \
  ./source/internal/agent/grpc \
  ./source/internal/server/aggregator \
  ./source/internal/server/api \
  ./source/internal/server/hub \
  ./source/internal/semantic/...

echo "[ci] host-safe semantic tests complete; run make ci-linux-agent for Linux agent semantic enricher tests"
echo "[ci] protocol semantics PASS"
