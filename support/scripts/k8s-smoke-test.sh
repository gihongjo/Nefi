#!/usr/bin/env bash
set -euo pipefail

KUBECTL="${KUBECTL:-kubectl}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NEFI_NAMESPACE="${NEFI_NAMESPACE:-nefi}"
DEMO_NAMESPACE="${DEMO_NAMESPACE:-nefi-demo}"
LOCAL_PORT="${NEFI_SMOKE_LOCAL_PORT:-18080}"
WAIT_SECONDS="${NEFI_SMOKE_WAIT_SECONDS:-120}"
OUTPUT="${NEFI_SMOKE_OUTPUT:-full}"
TOPOLOGY_WINDOW_SECONDS="${NEFI_SMOKE_TOPOLOGY_WINDOW_SECONDS:-300}"
EDGE_LATENCY_WINDOW_SECONDS="${NEFI_SMOKE_EDGE_LATENCY_WINDOW_SECONDS:-$TOPOLOGY_WINDOW_SECONDS}"
EXPECT_SQL="${NEFI_SMOKE_EXPECT_SQL:-0}"
EXPECT_KAFKA="${NEFI_SMOKE_EXPECT_KAFKA:-0}"
EXPECT_AMQP="${NEFI_SMOKE_EXPECT_AMQP:-0}"
EXPECT_NATS="${NEFI_SMOKE_EXPECT_NATS:-0}"
EXPECT_MONGO="${NEFI_SMOKE_EXPECT_MONGO:-0}"
EXPECT_CASSANDRA="${NEFI_SMOKE_EXPECT_CASSANDRA:-0}"
EXPECT_POSTGRES="${NEFI_SMOKE_EXPECT_POSTGRES:-}"
EXPECT_MYSQL="${NEFI_SMOKE_EXPECT_MYSQL:-}"

normalize_optional_bool() {
  local name="$1"
  local value="$2"

  if [ -z "$value" ]; then
    printf ''
    return 0
  fi

  case "$value" in
    1|true|TRUE|yes|YES|on|ON)
      printf '1'
      ;;
    0|false|FALSE|no|NO|off|OFF)
      printf '0'
      ;;
    *)
      echo "[smoke] ${name} must be 0/1 or true/false, got: ${value}" >&2
      exit 2
      ;;
  esac
}

validate_window_seconds() {
  local name="$1"
  local value="$2"
  local min="$3"
  local max="$4"

  if [[ ! "$value" =~ ^[0-9]+$ ]] || (( value < min || value > max )); then
    echo "[smoke] ${name} must be an integer between ${min} and ${max}, got: ${value}" >&2
    exit 2
  fi
}

case "$OUTPUT" in
  full|summary)
    ;;
  *)
    echo "[smoke] NEFI_SMOKE_OUTPUT must be full or summary, got: ${OUTPUT}" >&2
    exit 2
    ;;
esac

case "$EXPECT_SQL" in
  1|true|TRUE|yes|YES)
    EXPECT_SQL=1
    ;;
  0|false|FALSE|no|NO)
    EXPECT_SQL=0
    ;;
  *)
    echo "[smoke] NEFI_SMOKE_EXPECT_SQL must be 0/1 or true/false, got: ${EXPECT_SQL}" >&2
    exit 2
    ;;
esac

case "$EXPECT_KAFKA" in
  1|true|TRUE|yes|YES)
    EXPECT_KAFKA=1
    ;;
  0|false|FALSE|no|NO)
    EXPECT_KAFKA=0
    ;;
  *)
    echo "[smoke] NEFI_SMOKE_EXPECT_KAFKA must be 0/1 or true/false, got: ${EXPECT_KAFKA}" >&2
    exit 2
    ;;
esac

case "$EXPECT_AMQP" in
  1|true|TRUE|yes|YES)
    EXPECT_AMQP=1
    ;;
  0|false|FALSE|no|NO)
    EXPECT_AMQP=0
    ;;
  *)
    echo "[smoke] NEFI_SMOKE_EXPECT_AMQP must be 0/1 or true/false, got: ${EXPECT_AMQP}" >&2
    exit 2
    ;;
esac

case "$EXPECT_NATS" in
  1|true|TRUE|yes|YES)
    EXPECT_NATS=1
    ;;
  0|false|FALSE|no|NO)
    EXPECT_NATS=0
    ;;
  *)
    echo "[smoke] NEFI_SMOKE_EXPECT_NATS must be 0/1 or true/false, got: ${EXPECT_NATS}" >&2
    exit 2
    ;;
esac

case "$EXPECT_MONGO" in
  1|true|TRUE|yes|YES)
    EXPECT_MONGO=1
    ;;
  0|false|FALSE|no|NO)
    EXPECT_MONGO=0
    ;;
  *)
    echo "[smoke] NEFI_SMOKE_EXPECT_MONGO must be 0/1 or true/false, got: ${EXPECT_MONGO}" >&2
    exit 2
    ;;
esac

case "$EXPECT_CASSANDRA" in
  1|true|TRUE|yes|YES)
    EXPECT_CASSANDRA=1
    ;;
  0|false|FALSE|no|NO)
    EXPECT_CASSANDRA=0
    ;;
  *)
    echo "[smoke] NEFI_SMOKE_EXPECT_CASSANDRA must be 0/1 or true/false, got: ${EXPECT_CASSANDRA}" >&2
    exit 2
    ;;
esac

EXPECT_POSTGRES="$(normalize_optional_bool NEFI_SMOKE_EXPECT_POSTGRES "$EXPECT_POSTGRES")"
EXPECT_MYSQL="$(normalize_optional_bool NEFI_SMOKE_EXPECT_MYSQL "$EXPECT_MYSQL")"
validate_window_seconds NEFI_SMOKE_TOPOLOGY_WINDOW_SECONDS "$TOPOLOGY_WINDOW_SECONDS" 1 300
validate_window_seconds NEFI_SMOKE_EDGE_LATENCY_WINDOW_SECONDS "$EDGE_LATENCY_WINDOW_SECONDS" 1 300

pf_log="${TMPDIR:-/tmp}/nefi-port-forward.$$"
pf_pid=""

cleanup() {
  if [ -n "$pf_pid" ] && kill -0 "$pf_pid" >/dev/null 2>&1; then
    kill "$pf_pid" >/dev/null 2>&1 || true
    wait "$pf_pid" >/dev/null 2>&1 || true
  fi
  rm -f "$pf_log"
}
trap cleanup EXIT INT TERM

echo "[smoke] checking nefi-server service in namespace ${NEFI_NAMESPACE}"
"$KUBECTL" -n "$NEFI_NAMESPACE" get svc nefi-server >/dev/null

echo "[smoke] starting port-forward localhost:${LOCAL_PORT} -> svc/nefi-server:8080"
"$KUBECTL" -n "$NEFI_NAMESPACE" port-forward svc/nefi-server "${LOCAL_PORT}:8080" >"$pf_log" 2>&1 &
pf_pid="$!"

for _ in $(seq 1 30); do
  if curl -fsS "http://127.0.0.1:${LOCAL_PORT}/healthz" >/dev/null 2>&1; then
    break
  fi
  if ! kill -0 "$pf_pid" >/dev/null 2>&1; then
    echo "[smoke] port-forward exited early" >&2
    cat "$pf_log" >&2 || true
    exit 1
  fi
  sleep 1
done

curl -fsS "http://127.0.0.1:${LOCAL_PORT}/healthz" >/dev/null

python3 - "$LOCAL_PORT" "$DEMO_NAMESPACE" "$WAIT_SECONDS" "$OUTPUT" "$EXPECT_SQL" "$EXPECT_KAFKA" "$EXPECT_AMQP" "$EXPECT_NATS" "$EXPECT_MONGO" "$EXPECT_CASSANDRA" "$EXPECT_POSTGRES" "$EXPECT_MYSQL" "$TOPOLOGY_WINDOW_SECONDS" "$EDGE_LATENCY_WINDOW_SECONDS" "$SCRIPT_DIR" <<'PY'
import base64
import hashlib
import json
import os
import socket
import struct
import sys
import time
import urllib.parse
import urllib.request

sys.path.insert(0, sys.argv[15])
from observation_contract import VERSION as OBSERVATION_CONTRACT_VERSION
from observation_contract import edge_violations, event_violations, observation_counts

port = sys.argv[1]
demo_ns = sys.argv[2]
wait_seconds = int(sys.argv[3])
output = sys.argv[4]
expect_sql = sys.argv[5] == "1"
expect_kafka = sys.argv[6] == "1"
expect_amqp = sys.argv[7] == "1"
expect_nats = sys.argv[8] == "1"
expect_mongo = sys.argv[9] == "1"
expect_cassandra = sys.argv[10] == "1"
expect_postgres = (sys.argv[11] == "1") if sys.argv[11] else expect_sql
expect_mysql = (sys.argv[12] == "1") if sys.argv[12] else expect_sql
topology_window_seconds = int(sys.argv[13])
edge_latency_window_seconds = int(sys.argv[14])
mysql_src = os.environ.get("NEFI_SMOKE_MYSQL_SRC") or f"{demo_ns}/mysql-trafficgen"
mysql_dst_contains = os.environ.get("NEFI_SMOKE_MYSQL_DST_CONTAINS") or "mysql"
kafka_src = os.environ.get("NEFI_SMOKE_KAFKA_SRC") or f"{demo_ns}/kafka-trafficgen"
kafka_dst_contains = os.environ.get("NEFI_SMOKE_KAFKA_DST_CONTAINS") or "kafka"
kafka_topic = os.environ.get("NEFI_SMOKE_KAFKA_TOPIC") or "nefi-demo"
cassandra_src = os.environ.get("NEFI_SMOKE_CASSANDRA_SRC") or f"{demo_ns}/cassandra-trafficgen"
cassandra_dst_contains = os.environ.get("NEFI_SMOKE_CASSANDRA_DST_CONTAINS") or "cassandra-sink"
base = f"http://127.0.0.1:{port}"
deadline = time.time() + wait_seconds

if output not in ("full", "summary"):
    print(f"[smoke] FAIL: NEFI_SMOKE_OUTPUT must be full or summary, got {output!r}", file=sys.stderr)
    sys.exit(2)


def fetch(path, params):
    query = urllib.parse.urlencode(params)
    with urllib.request.urlopen(f"{base}{path}?{query}", timeout=5) as res:
        return json.loads(res.read().decode("utf-8"))


def protocols(edge):
    return set(edge.get("protocols") or [])


def sources(edge):
    return set(edge.get("observation_sources") or [])


def has_semantic_summary(edge, protocol):
    confirmed = edge.get("confirmed_protocols", list(protocols(edge)))
    return (
        protocol in protocols(edge)
        and "metrics" in sources(edge)
        and bool(edge.get("has_semantic_metrics"))
        and (edge.get("semantic_count") or 0) > 0
        and (edge.get("method_count") or 0) > 0
        and isinstance(confirmed, list)
        and protocol in confirmed
    )


def is_http_edge(edge):
    src = edge.get("source", "")
    dst = edge.get("target", "")
    total = edge.get("total") or 0
    return total > 0 and has_semantic_summary(edge, "http") and "http-trafficgen" in src and (
        "catalog" in dst or "payments" in dst
    )


def is_grpc_event(event):
    path = event.get("grpc_path") or ""
    stream_id = event.get("grpc_stream_id") or 0
    return stream_id > 0 and (
        path == "/grpcbin.GRPCBin/Empty" or "grpcbin.GRPCBin" in path
    )


def is_grpc_edge(edge):
    src = edge.get("source", "")
    dst = edge.get("target", "")
    total = edge.get("total") or 0
    return total > 0 and has_semantic_summary(edge, "grpc") and "grpc-trafficgen" in src and "grpcbin" in dst


def fetch_edge_latency(edge, protocol=""):
    params = {"src": edge.get("source", ""), "dst": edge.get("target", ""), "window": edge_latency_window_seconds}
    if protocol:
        params["protocol"] = protocol
    return fetch(
        "/api/v1/topology/edge/latency",
        params,
    )


def fetch_matching_edge_latency(edges, is_expected_detail, protocol=""):
    first_detail = None
    errors = []
    for edge in edges:
        try:
            detail = fetch_edge_latency(edge, protocol)
        except Exception as exc:
            errors.append(str(exc))
            continue
        if first_detail is None:
            first_detail = detail
        if is_expected_detail(detail):
            return detail, True, ""
    return first_detail, False, "; ".join(errors)


def latency_detail_attributes_clean(detail):
    if not isinstance(detail, dict):
        return True
    for method in detail.get("methods") or []:
        if not isinstance(method, dict):
            return False
        attrs = method.get("attributes") or {}
        if not attrs:
            continue
        if not semantic_attributes_clean({
            "semantic_protocol": method.get("protocol"),
            "semantic_attributes": attrs,
        }):
            return False
    return True


def is_grpc_latency_detail(detail):
    if (
        not detail
        or (detail.get("sample_count") or 0) <= 0
        or not has_latency_summary(detail)
        or not latency_detail_attributes_clean(detail)
    ):
        return False
    for method in detail.get("methods") or []:
        path = method.get("path") or ""
        if (
            method.get("protocol") == "grpc"
            and "grpcbin.GRPCBin" in path
            and (method.get("total") or 0) > 0
            and method_has_status_count(method, 0)
        ):
            return True
    return False


def method_has_status_count(method, status_code):
    if not isinstance(method, dict):
        return False
    for item in method.get("status_counts") or []:
        try:
            status = int(item.get("status"))
            count = int(item.get("count") or 0)
        except (TypeError, ValueError):
            continue
        if status == status_code and count > 0:
            return True
    return False


def has_latency_summary(detail):
    if not isinstance(detail, dict):
        return False
    for key in ("avg_latency_ms", "p50_ms", "p95_ms", "p99_ms"):
        try:
            if float(detail.get(key) or 0) <= 0:
                return False
        except (TypeError, ValueError):
            return False
    return True


def summarize_grpc_latency(detail):
    if not detail:
        return None
    return {
        "src": detail.get("src"),
        "dst": detail.get("dst"),
        "window_sec": detail.get("window_sec"),
        "sample_count": detail.get("sample_count"),
        "sample_limit": detail.get("sample_limit"),
        "total_latency_samples": detail.get("total_latency_samples"),
        "additional_result_count": detail.get("additional_result_count", 0),
        "samples_truncated": detail.get("samples_truncated"),
        "matched_events": detail.get("matched_events"),
        "scanned_events": detail.get("scanned_events"),
        "scan_limit": detail.get("scan_limit"),
        "scan_limited": detail.get("scan_limited"),
        "avg_latency_ms": detail.get("avg_latency_ms"),
        "p50_ms": detail.get("p50_ms"),
        "p95_ms": detail.get("p95_ms"),
        "p99_ms": detail.get("p99_ms"),
        "method_summary_count": detail.get("method_summary_count"),
        "method_summary_limit": detail.get("method_summary_limit"),
        "method_summaries_truncated": detail.get("method_summaries_truncated"),
        "methods": (detail.get("methods") or [])[:5],
    }


def summarize_edge(edge):
    if not edge:
        return None
    out = {}
    for key in (
        "source",
        "target",
        "source_type",
        "target_type",
        "kind",
        "protocols",
        "confirmed_protocols",
        "observation_sources",
        "observed_count",
        "observed_protocol_counts",
        "observation_summaries",
        "observation_summary_limit",
        "observation_summaries_truncated",
        "total",
        "semantic_count",
        "tcp_hint_count",
        "avg_latency_ms",
        "success_rate",
    ):
        value = edge.get(key)
        if value not in (None, "", [], {}):
            out[key] = value
    return out


def unique_limited(values, limit):
    out = []
    seen = set()
    for value in values:
        if not value or value in seen:
            continue
        seen.add(value)
        out.append(value)
        if len(out) >= limit:
            break
    return out


EVENT_PROTOCOL_LABELS = {
    1: "http",
    2: "http2",
    3: "mysql",
    4: "cassandra",
    5: "postgresql",
    6: "dns",
    7: "redis",
    8: "nats",
    9: "mongodb",
    10: "kafka",
    12: "amqp",
    13: "tls",
    14: "grpc_header",
}

OPTIONAL_PROTOCOL_SAMPLES = (
    ("postgresql", 5),
    ("mysql", 3),
    ("kafka", 10),
    ("amqp", 12),
    ("nats", 8),
    ("mongodb", 9),
    ("cassandra", 4),
)

MAX_KAFKA_STATUS_CODE = 200


def optional_protocol_expectations():
    return {
        "postgresql": expect_postgres,
        "mysql": expect_mysql,
        "kafka": expect_kafka,
        "amqp": expect_amqp,
        "nats": expect_nats,
        "mongodb": expect_mongo,
        "cassandra": expect_cassandra,
    }


def sorted_counts(counts):
    return {key: counts[key] for key in sorted(counts)}


def event_protocol_key(value):
    if value is None:
        return "(missing)"
    try:
        number = int(value)
    except (TypeError, ValueError):
        return str(value)
    label = EVENT_PROTOCOL_LABELS.get(number)
    if label:
        return f"{label}({number})"
    return str(number)


def event_protocol_counts(events):
    counts = {}
    for event in events:
        if not isinstance(event, dict):
            continue
        key = event_protocol_key(event.get("protocol"))
        counts[key] = counts.get(key, 0) + 1
    return sorted_counts(counts)


def event_semantic_protocol_counts(events):
    counts = {}
    for event in events:
        if not isinstance(event, dict):
            continue
        key = event.get("semantic_protocol") or "(none)"
        counts[key] = counts.get(key, 0) + 1
    return sorted_counts(counts)


def event_semantic_operation_counts(events):
    counts = {}
    for event in events:
        if not isinstance(event, dict):
            continue
        protocol = event.get("semantic_protocol")
        if not protocol:
            continue
        operation = event.get("semantic_operation") or "(none)"
        protocol_counts = counts.setdefault(protocol, {})
        protocol_counts[operation] = protocol_counts.get(operation, 0) + 1
    return {
        protocol: sorted_counts(protocol_counts)
        for protocol, protocol_counts in sorted(counts.items())
    }


def topology_protocol_counts(edges):
    counts = {}
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        for protocol in edge.get("protocols") or []:
            counts[protocol] = counts.get(protocol, 0) + 1
    return sorted_counts(counts)


def optional_protocol_window_state(edges, events):
    topology_counts = topology_protocol_counts(edges)
    semantic_counts = event_semantic_protocol_counts(events)
    expectations = optional_protocol_expectations()
    out = {}
    for protocol, expected in sorted(expectations.items()):
        topology_edge_count = topology_counts.get(protocol, 0)
        semantic_event_count = semantic_counts.get(protocol, 0)
        if semantic_event_count > 0:
            state = "expected_semantic_events" if expected else "unexpected_semantic_events_in_api_window"
        elif topology_edge_count > 0:
            state = "topology_only_expected_missing_events" if expected else "stale_topology_window"
        elif expected:
            state = "expected_missing"
        else:
            state = "inactive_clean"
        out[protocol] = {
            "expected": expected,
            "semantic_event_count": semantic_event_count,
            "topology_edge_count": topology_edge_count,
            "state": state,
        }
    return out


def filter_optional_protocol_window(window, *states):
    return {
        protocol: detail
        for protocol, detail in window.items()
        if detail.get("state") in states
    }


def summarize_event(event):
    if not isinstance(event, dict):
        return None
    out = {}
    for key in (
        "protocol",
        "namespace",
        "pod_name",
        "remote_ns",
        "remote_pod",
        "remote_kind",
        "semantic_protocol",
        "semantic_operation",
        "semantic_resource",
        "semantic_status",
        "semantic_status_code",
        "semantic_result",
        "semantic_attributes",
        "semantic_truncated",
        "latency_ms",
    ):
        value = event.get(key)
        if value not in (None, "", [], {}):
            out[key] = value
    return out


def semantic_event_samples(events, limit):
    out = []
    for event in events:
        if not isinstance(event, dict) or not event.get("semantic_protocol"):
            continue
        summary = summarize_event(event)
        if summary:
            out.append(summary)
        if len(out) >= limit:
            break
    return out


def protocol_event_samples(events, protocol_name, protocol_number, limit):
    out = []
    for event in events:
        if not isinstance(event, dict):
            continue
        if event.get("semantic_protocol") != protocol_name:
            try:
                if int(event.get("protocol")) != protocol_number:
                    continue
            except (TypeError, ValueError):
                continue
        summary = summarize_event(event)
        if summary:
            out.append(summary)
        if len(out) >= limit:
            break
    return out


def protocol_event_sample_map(events, limit):
    return {
        protocol_name: protocol_event_samples(events, protocol_name, protocol_number, limit)
        for protocol_name, protocol_number in OPTIONAL_PROTOCOL_SAMPLES
    }


def summarize_agent_telemetry(agents_resp):
    if not isinstance(agents_resp, dict):
        return {"error": "invalid agents response"}
    agents = agents_resp.get("agents") or []
    totals = {
        "events_read": 0,
        "events_filtered": 0,
        "events_sent": 0,
        "events_dropped": 0,
        "bpf_main_events_submitted": 0,
        "bpf_main_ringbuf_reserve_failed": 0,
    }
    samples = []
    for agent in agents:
        if not isinstance(agent, dict):
            continue
        telemetry = agent.get("telemetry") or {}
        for key in totals:
            totals[key] += int(telemetry.get(key) or 0)
        if len(samples) < 5:
            samples.append({
                "node_name": agent.get("node_name"),
                "connected": agent.get("connected"),
                "received": agent.get("received"),
                "telemetry_received": agent.get("telemetry_received"),
                "events_read": telemetry.get("events_read"),
                "events_filtered": telemetry.get("events_filtered"),
                "events_sent": telemetry.get("events_sent"),
                "events_dropped": telemetry.get("events_dropped"),
                "bpf_main_events_submitted": telemetry.get("bpf_main_events_submitted"),
                "bpf_main_ringbuf_reserve_failed": telemetry.get("bpf_main_ringbuf_reserve_failed"),
                "bpf_stats_last_error": telemetry.get("bpf_stats_last_error"),
            })
    return {
        "total": agents_resp.get("total", len(agents)),
        "connected": agents_resp.get("connected"),
        "totals": totals,
        "agents": samples,
    }


def summarize_smoke(last):
    return {
        "event_count": last.get("event_count", 0),
        "node_count": last.get("node_count", 0),
        "edge_count": last.get("edge_count", 0),
        "topology_window_sec": last.get("topology_window_sec"),
        "edge_latency_window_sec": last.get("edge_latency_window_sec"),
        "event_protocol_counts": last.get("event_protocol_counts", {}),
        "event_semantic_protocol_counts": last.get("event_semantic_protocol_counts", {}),
        "event_semantic_operation_counts": last.get("event_semantic_operation_counts", {}),
        "observation_contract_version": last.get("observation_contract_version"),
        "observation_contract_violations": last.get("observation_contract_violations"),
        "observation_event_protocol_counts": last.get("observation_event_protocol_counts", {}),
        "observation_topology_protocol_counts": last.get("observation_topology_protocol_counts", {}),
        "topology_protocol_counts": last.get("topology_protocol_counts", {}),
        "optional_protocol_expectations": last.get("optional_protocol_expectations", {}),
        "optional_protocol_window": last.get("optional_protocol_window", {}),
        "stale_optional_topology_edges": last.get("stale_optional_topology_edges", {}),
        "unexpected_optional_api_events": last.get("unexpected_optional_api_events", {}),
        "missing_expected_optional_protocols": last.get("missing_expected_optional_protocols", {}),
        "agent_telemetry": last.get("agent_telemetry"),
        "agent_telemetry_error": last.get("agent_telemetry_error"),
        "checks": {
            "http_edges": len(last.get("http_edges") or []),
            "grpc_events": len(last.get("grpc_events") or []),
            "grpc_edges": len(last.get("grpc_edges") or []),
            "grpc_latency_ok": bool(last.get("grpc_latency_ok")),
            "dns_edges": len(last.get("dns_edges") or []),
            "redis_edges": len(last.get("redis_edges") or []),
            "redis_detail_ok": bool(last.get("redis_detail_ok")),
            "postgres_edges": len(last.get("postgres_edges") or []),
            "postgres_latency_ok": bool(last.get("postgres_latency_ok")),
            "mysql_edges": len(last.get("mysql_edges") or []),
            "mysql_latency_ok": bool(last.get("mysql_latency_ok")),
            "kafka_edges": len(last.get("kafka_edges") or []),
            "kafka_latency_ok": bool(last.get("kafka_latency_ok")),
            "kafka_status_codes_sane": bool(last.get("kafka_status_codes_sane")),
            "amqp_edges": len(last.get("amqp_edges") or []),
            "amqp_detail_ok": bool(last.get("amqp_detail_ok")),
            "nats_edges": len(last.get("nats_edges") or []),
            "nats_detail_ok": bool(last.get("nats_detail_ok")),
            "mongo_edges": len(last.get("mongo_edges") or []),
            "mongo_detail_ok": bool(last.get("mongo_detail_ok")),
            "cassandra_edges": len(last.get("cassandra_edges") or []),
            "cassandra_latency_ok": bool(last.get("cassandra_latency_ok")),
            "external_ip_edges": len(last.get("external_ip_edges") or []),
            "node_edges": len(last.get("node_edges") or []),
            "service_edges": len(last.get("service_edges") or []),
            "service_backend_edges": len(last.get("service_backend_edges") or []),
            "events_payload_clean": bool(last.get("events_payload_clean")),
            "events_semantic_attributes_clean": bool(last.get("events_semantic_attributes_clean")),
            "events_semantic_fields_clean": bool(last.get("events_semantic_fields_clean")),
            "events_path_fields_clean": bool(last.get("events_path_fields_clean")),
            "semantic_status_codes_consistent": bool(last.get("semantic_status_codes_consistent")),
            "websocket_payload_clean": bool(last.get("websocket_payload_clean")),
            "unexpected_edges": len(last.get("unexpected_edges") or []),
            "unexpected_nodes": len(last.get("unexpected_nodes") or []),
        },
        "cassandra_expected": {
            "src": cassandra_src,
            "dst_contains": cassandra_dst_contains,
        },
        "mysql_expected": {
            "src": mysql_src,
            "dst_contains": mysql_dst_contains,
        },
        "sample_http_edge": summarize_edge((last.get("http_edges") or [None])[0]),
        "sample_grpc_edge": summarize_edge((last.get("grpc_edges") or [None])[0]),
        "sample_dns_edge": summarize_edge((last.get("dns_edges") or [None])[0]),
        "sample_redis_edge": summarize_edge((last.get("redis_edges") or [None])[0]),
        "redis_detail": last.get("redis_detail"),
        "sample_postgres_edge": summarize_edge((last.get("postgres_edges") or [None])[0]),
        "sample_mysql_edge": summarize_edge((last.get("mysql_edges") or [None])[0]),
        "sample_kafka_edge": summarize_edge((last.get("kafka_edges") or [None])[0]),
        "sample_amqp_edge": summarize_edge((last.get("amqp_edges") or [None])[0]),
        "sample_nats_edge": summarize_edge((last.get("nats_edges") or [None])[0]),
        "sample_mongo_edge": summarize_edge((last.get("mongo_edges") or [None])[0]),
        "sample_cassandra_edge": summarize_edge((last.get("cassandra_edges") or [None])[0]),
        "sample_external_ip_edge": summarize_edge((last.get("external_ip_edges") or [None])[0]),
        "sample_node_edge": summarize_edge((last.get("node_edges") or [None])[0]),
        "sample_service_edge": summarize_edge((last.get("service_edges") or [None])[0]),
        "sample_service_backend_edge": summarize_edge((last.get("service_backend_edges") or [None])[0]),
        "sample_grpc_paths": unique_limited(last.get("sample_grpc_paths") or [], 5),
        "sample_semantic_events": last.get("sample_semantic_events"),
        "sample_protocol_events": last.get("sample_protocol_events"),
        "sample_amqp_events": last.get("sample_amqp_events"),
        "semantic_status_code_violations": last.get("semantic_status_code_violations"),
        "kafka_status_code_violations": last.get("kafka_status_code_violations"),
        "grpc_latency": last.get("grpc_latency"),
        "grpc_latency_error": last.get("grpc_latency_error"),
        "postgres_latency": last.get("postgres_latency"),
        "postgres_latency_error": last.get("postgres_latency_error"),
        "mysql_latency": last.get("mysql_latency"),
        "mysql_latency_error": last.get("mysql_latency_error"),
        "kafka_latency": last.get("kafka_latency"),
        "kafka_latency_error": last.get("kafka_latency_error"),
        "amqp_detail": last.get("amqp_detail"),
        "amqp_detail_error": last.get("amqp_detail_error"),
        "nats_detail": last.get("nats_detail"),
        "nats_detail_error": last.get("nats_detail_error"),
        "mongo_detail": last.get("mongo_detail"),
        "mongo_detail_error": last.get("mongo_detail_error"),
        "cassandra_latency": last.get("cassandra_latency"),
        "cassandra_latency_error": last.get("cassandra_latency_error"),
        "websocket_payload_error": last.get("websocket_payload_error"),
    }


def print_success(last):
    if output == "summary":
        print(json.dumps(summarize_smoke(last), indent=2, sort_keys=True))
        return
    print(json.dumps(last, indent=2, sort_keys=True))


def dns_remote_endpoint_allowed(endpoint, endpoint_type):
    if endpoint_type == "workload":
        return endpoint.startswith("kube-system/coredns") or endpoint.startswith("kube-system/kube-dns")
    if endpoint_type == "service":
        return endpoint.startswith("service/kube-system/kube-dns") or endpoint.startswith("service/kube-system/coredns")
    if endpoint_type in ("external_ip", "external", "node", "loopback"):
        return True
    return False


def is_dns_edge(edge):
    src = edge.get("source", "")
    return (
        src == f"{demo_ns}/dns-trafficgen"
        and has_semantic_summary(edge, "dns")
        and dns_remote_endpoint_allowed(edge.get("target", ""), edge.get("target_type", ""))
    )


def is_redis_edge(edge):
    src = edge.get("source", "")
    dst = edge.get("target", "")
    total = edge.get("total") or 0
    redis_source = src == f"{demo_ns}/redis-trafficgen" and "redis" in dst
    return redis_source and total > 0 and has_semantic_summary(edge, "redis")


def is_redis_detail(detail):
    if (
        not detail
        or (detail.get("sample_count") or 0) <= 0
        or not has_latency_summary(detail)
        or not latency_detail_attributes_clean(detail)
    ):
        return False
    for method in detail.get("methods") or []:
        attrs = method.get("attributes") or {}
        if (
            method.get("protocol") == "redis"
            and (method.get("method") or "")
            and (method.get("path") or "").startswith(("key:", "keys:", "(no-key)"))
            and attrs.get("command")
            and attrs.get("key_shape")
            and (method.get("total") or 0) > 0
            and method_has_status_count(method, 0)
        ):
            return True
    return False


def is_postgres_edge(edge):
    src = edge.get("source", "")
    dst = edge.get("target", "")
    total = edge.get("total") or 0
    return (
        src == f"{demo_ns}/postgres-trafficgen"
        and "postgres" in dst
        and total > 0
        and has_semantic_summary(edge, "postgresql")
    )


def is_mysql_edge(edge):
    src = edge.get("source", "")
    dst = edge.get("target", "")
    total = edge.get("total") or 0
    return (
        src == mysql_src
        and mysql_dst_contains in dst
        and total > 0
        and has_semantic_summary(edge, "mysql")
    )


def is_sql_latency_detail(detail, protocol):
    if (
        not detail
        or (detail.get("sample_count") or 0) <= 0
        or not has_latency_summary(detail)
        or not latency_detail_attributes_clean(detail)
    ):
        return False
    allowed_commands = {
        "postgresql": {"QUERY", "PARSE", "EXECUTE"},
        "mysql": {"COM_QUERY", "COM_STMT_PREPARE", "COM_STMT_EXECUTE"},
    }.get(protocol, set())
    for method in detail.get("methods") or []:
        path = method.get("path") or ""
        attrs = method.get("attributes") or {}
        operation = method.get("method") or ""
        if (
            method.get("protocol") == protocol
            and path.startswith("query:")
            and "demo_items" not in path
            and attrs.get("operation") == operation
            and attrs.get("command") in allowed_commands
            and attrs.get("table") == "demo_items"
            and attrs.get("status") == "OK"
            and (method.get("total") or 0) > 0
            and operation
            and method_has_status_count(method, 0)
        ):
            return True
    return False


def is_kafka_edge(edge):
    src = edge.get("source", "")
    dst = edge.get("target", "")
    total = edge.get("total") or 0
    return (
        src == kafka_src
        and kafka_dst_contains in dst
        and total > 0
        and has_semantic_summary(edge, "kafka")
    )


def kafka_topic_matches(path, attrs):
    topic = attrs.get("topic") or ""
    return (
        topic == kafka_topic
        or topic.startswith("id:")
        or f"topic:{kafka_topic}" in path
        or "topic:id:" in path
    )


def is_kafka_latency_detail(detail):
    if (
        not detail
        or (detail.get("sample_count") or 0) <= 0
        or not has_latency_summary(detail)
        or not latency_detail_attributes_clean(detail)
    ):
        return False
    found_methods = set()
    for method in detail.get("methods") or []:
        path = method.get("path") or ""
        attrs = method.get("attributes") or {}
        operation = method.get("method")
        want_direction = "producer" if operation == "PRODUCE" else "consumer" if operation == "FETCH" else ""
        if (
            method.get("protocol") == "kafka"
            and operation in ("PRODUCE", "FETCH")
            and kafka_topic_matches(path, attrs)
            and attrs.get("api") == operation
            and attrs.get("direction") == want_direction
            and attrs.get("status") == "OK"
            and (method.get("total") or 0) > 0
            and method_has_status_count(method, 0)
        ):
            found_methods.add(operation)
    return {"PRODUCE", "FETCH"}.issubset(found_methods)


def is_amqp_edge(edge):
    src = edge.get("source", "")
    dst = edge.get("target", "")
    total = edge.get("total") or 0
    return (
        src == f"{demo_ns}/amqp-trafficgen"
        and "rabbitmq" in dst
        and total > 0
        and has_semantic_summary(edge, "amqp")
    )


def is_amqp_detail(detail):
    if (
        not detail
        or (detail.get("matched_events") or 0) <= 0
        or (detail.get("total_latency_samples") or 0) <= 0
        or not has_latency_summary(detail)
        or not latency_detail_attributes_clean(detail)
    ):
        return False
    for method in detail.get("methods") or []:
        path = method.get("path") or ""
        attrs = method.get("attributes") or {}
        if (
            method.get("protocol") == "amqp"
            and method.get("method") == "PUBLISH"
            and "nefi.demo" in path
            and attrs.get("method") == method.get("method")
            and attrs.get("direction") == "producer"
            and attrs.get("exchange") == "amq.topic"
            and attrs.get("routing_key") == "nefi.demo"
            and attrs.get("status") in ("ACK", "(multiple)")
            and (method.get("total") or 0) > 0
            and (method.get("avg_latency_ms") or 0) > 0
            and method_has_status_count(method, 0)
        ):
            return True
    return False


def is_nats_edge(edge):
    src = edge.get("source", "")
    dst = edge.get("target", "")
    total = edge.get("total") or 0
    return (
        src == f"{demo_ns}/nats-trafficgen"
        and "nats" in dst
        and total > 0
        and has_semantic_summary(edge, "nats")
    )


def is_nats_detail(detail):
    if (
        not detail
        or (detail.get("matched_events") or 0) <= 0
        or (detail.get("total_latency_samples") or 0) <= 0
        or not has_latency_summary(detail)
        or not latency_detail_attributes_clean(detail)
    ):
        return False
    for method in detail.get("methods") or []:
        path = method.get("path") or ""
        attrs = method.get("attributes") or {}
        if (
            method.get("protocol") == "nats"
            and method.get("method") == "REQUEST"
            and "svc.lookup" in path
            and attrs.get("command") == method.get("method")
            and attrs.get("direction") == "producer"
            and attrs.get("subject") == "svc.lookup"
            and attrs.get("reply_to")
            and attrs.get("status") == "OK"
            and (method.get("total") or 0) > 0
            and (method.get("avg_latency_ms") or 0) > 0
            and method_has_status_count(method, 0)
        ):
            return True
    return False


def is_mongo_edge(edge):
    src = edge.get("source", "")
    dst = edge.get("target", "")
    total = edge.get("total") or 0
    return (
        src == f"{demo_ns}/mongodb-trafficgen"
        and "mongodb" in dst
        and total > 0
        and has_semantic_summary(edge, "mongodb")
    )


def is_mongo_detail(detail):
    if (
        not detail
        or (detail.get("matched_events") or 0) <= 0
        or (detail.get("total_latency_samples") or 0) <= 0
        or not has_latency_summary(detail)
        or not latency_detail_attributes_clean(detail)
    ):
        return False
    for method in detail.get("methods") or []:
        path = method.get("path") or ""
        attrs = method.get("attributes") or {}
        if (
            method.get("protocol") == "mongodb"
            and method.get("method") in ("FIND", "UPDATE", "INSERT")
            and "demo_items" in path
            and attrs.get("database") == "nefi"
            and attrs.get("collection") == "demo_items"
            and attrs.get("command") == method.get("method")
            and attrs.get("status") == "OK"
            and (method.get("total") or 0) > 0
            and (method.get("avg_latency_ms") or 0) > 0
            and method_has_status_count(method, 0)
        ):
            return True
    return False


def is_cassandra_edge(edge):
    src = edge.get("source", "")
    dst = edge.get("target", "")
    total = edge.get("total") or 0
    return (
        src == cassandra_src
        and cassandra_dst_contains in dst
        and total > 0
        and has_semantic_summary(edge, "cassandra")
    )


def is_cassandra_latency_detail(detail):
    if (
        not detail
        or (detail.get("sample_count") or 0) <= 0
        or not has_latency_summary(detail)
        or not latency_detail_attributes_clean(detail)
    ):
        return False
    select_ok = False
    insert_ok = False
    for method in detail.get("methods") or []:
        path = method.get("path") or ""
        attrs = method.get("attributes") or {}
        if (
            method.get("protocol") == "cassandra"
            and path.startswith("query:")
            and "demo_items" not in path
            and attrs.get("operation") == method.get("method")
            and attrs.get("table") == "demo_items"
            and attrs.get("keyspace") == "nefi_demo"
            and attrs.get("status") == "OK"
            and (method.get("total") or 0) > 0
            and method_has_status_count(method, 0)
        ):
            if method.get("method") == "SELECT":
                select_ok = True
            if method.get("method") == "INSERT":
                insert_ok = True
    return select_ok and insert_ok


def summarize_latency_detail(detail):
    if not detail:
        return None
    return {
        "src": detail.get("src"),
        "dst": detail.get("dst"),
        "window_sec": detail.get("window_sec"),
        "sample_count": detail.get("sample_count"),
        "sample_limit": detail.get("sample_limit"),
        "total_latency_samples": detail.get("total_latency_samples"),
        "additional_result_count": detail.get("additional_result_count", 0),
        "samples_truncated": detail.get("samples_truncated"),
        "matched_events": detail.get("matched_events"),
        "scanned_events": detail.get("scanned_events"),
        "scan_limit": detail.get("scan_limit"),
        "scan_limited": detail.get("scan_limited"),
        "avg_latency_ms": detail.get("avg_latency_ms"),
        "p50_ms": detail.get("p50_ms"),
        "p95_ms": detail.get("p95_ms"),
        "p99_ms": detail.get("p99_ms"),
        "method_summary_count": detail.get("method_summary_count"),
        "method_summary_limit": detail.get("method_summary_limit"),
        "method_summaries_truncated": detail.get("method_summaries_truncated"),
        "methods": (detail.get("methods") or [])[:5],
    }


def is_external_ip_edge(edge):
    src = edge.get("source", "")
    total_hint_count = edge.get("tcp_hint_count") or 0
    return (
        src == f"{demo_ns}/external-trafficgen"
        and edge.get("source_type") == "workload"
        and edge.get("target_type") == "external_ip"
        and "tcp" in protocols(edge)
        and "conn_hint" in sources(edge)
        and total_hint_count > 0
    )


def is_node_edge(edge):
    src = edge.get("source", "")
    dst = edge.get("target", "")
    has_hint = (
        "tcp" in protocols(edge)
        and "conn_hint" in sources(edge)
        and (edge.get("tcp_hint_count") or 0) > 0
    )
    return (
        src == f"{demo_ns}/node-trafficgen"
        and edge.get("source_type") == "workload"
        and edge.get("target_type") == "node"
        and dst.startswith("node/")
        and (has_semantic_summary(edge, "http") or has_hint)
    )


def is_service_edge(edge):
    src = edge.get("source", "")
    dst = edge.get("target", "")
    return src.startswith(f"{demo_ns}/") and dst.startswith(f"service/{demo_ns}/")


def is_service_backend_edge(edge):
    src = edge.get("source", "")
    dst = edge.get("target", "")
    return (
        edge.get("kind") == "service_backend"
        and edge.get("observed_by") == "service_backend"
        and "service_backend" in sources(edge)
        and bool(edge.get("observed_only"))
        and src.startswith(f"service/{demo_ns}/")
        and dst.startswith(f"{demo_ns}/")
    )


FORBIDDEN_PAYLOAD_FRAGMENTS = (
    "Authorization:",
    "Cookie:",
    "Set-Cookie:",
    "bearer-token",
)
FORBIDDEN_SEMANTIC_FIELD_FRAGMENTS = FORBIDDEN_PAYLOAD_FRAGMENTS + (
    "secret-token",
    "secret-payload",
    "secret-response",
    "record-payload",
    "raw-value",
)
FORBIDDEN_SEMANTIC_ATTRIBUTE_KEYS = {
    "payload",
    "body",
    "document",
    "query",
    "headers",
    "filter",
    "key",
    "raw_packet",
    "record_payload",
    "value",
}
SEMANTIC_ATTRIBUTE_ALLOWLIST = {
    "dns": {"qtype", "rcode", "truncated"},
    "redis": {"command", "key_shape", "key_count", "status", "truncated"},
    "postgresql": {"operation", "command", "table", "status", "truncated"},
    "mysql": {"operation", "command", "table", "status", "truncated"},
    "kafka": {"api", "direction", "topic", "status", "truncated"},
    "amqp": {"method", "direction", "exchange", "routing_key", "status", "status_code", "truncated"},
    "nats": {"command", "direction", "subject", "reply_to", "queue", "status", "truncated"},
    "mongodb": {"command", "database", "collection", "status", "truncated"},
    "cassandra": {"operation", "keyspace", "table", "status", "truncated"},
}
MAX_SEMANTIC_FIELD_VALUE_LEN = 259


def contains_forbidden_fragment(text, fragments):
    haystack = str(text).lower()
    return any(str(fragment).lower() in haystack for fragment in fragments)


def semantic_attributes_clean(message):
    attrs = message.get("semantic_attributes") if isinstance(message, dict) else None
    if not attrs:
        return True
    if not isinstance(attrs, dict):
        return False
    protocol = str(message.get("semantic_protocol") or "").strip().lower()
    allowed_keys = SEMANTIC_ATTRIBUTE_ALLOWLIST.get(protocol)
    if not allowed_keys:
        return False
    for key, value in attrs.items():
        normalized_key = str(key).strip().lower()
        if normalized_key not in allowed_keys:
            return False
        if normalized_key in FORBIDDEN_SEMANTIC_ATTRIBUTE_KEYS:
            return False
        text = str(value)
        if contains_forbidden_fragment(text, FORBIDDEN_SEMANTIC_FIELD_FRAGMENTS):
            return False
        if len(text) > MAX_SEMANTIC_FIELD_VALUE_LEN:
            return False
    return True


def semantic_fields_clean(message):
    if not isinstance(message, dict):
        return True
    for key in ("semantic_operation", "semantic_resource", "semantic_status"):
        value = message.get(key)
        if value is None:
            continue
        text = str(value)
        if contains_forbidden_fragment(text, FORBIDDEN_SEMANTIC_FIELD_FRAGMENTS):
            return False
        if len(text) > MAX_SEMANTIC_FIELD_VALUE_LEN:
            return False
    return True


def observation_summary_fields_clean(edges):
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        summaries = edge.get("observation_summaries") or []
        if not isinstance(summaries, list):
            return False
        for summary in summaries:
            if not isinstance(summary, dict) or not semantic_fields_clean({
                "semantic_operation": summary.get("operation"),
                "semantic_resource": summary.get("resource"),
            }):
                return False
    return True


def path_fields_clean(message):
    if not isinstance(message, dict):
        return True
    for key in ("http_path", "grpc_path"):
        value = message.get(key)
        if value is None:
            continue
        text = str(value)
        if "?" in text:
            return False
        if contains_forbidden_fragment(text, FORBIDDEN_SEMANTIC_FIELD_FRAGMENTS):
            return False
        if len(text) > MAX_SEMANTIC_FIELD_VALUE_LEN:
            return False
    return True


def events_payload_clean(events_resp):
    events = events_resp.get("events") or []
    for event in events:
        if isinstance(event, dict) and "payload" in event:
            return False
    body = json.dumps(events_resp)
    return not contains_forbidden_fragment(body, FORBIDDEN_PAYLOAD_FRAGMENTS)


def events_semantic_attributes_clean(events_resp):
    events = events_resp.get("events") or []
    return all(semantic_attributes_clean(event) for event in events if isinstance(event, dict))


def events_semantic_fields_clean(events_resp):
    events = events_resp.get("events") or []
    return all(semantic_fields_clean(event) for event in events if isinstance(event, dict))


def events_path_fields_clean(events_resp):
    events = events_resp.get("events") or []
    return all(path_fields_clean(event) for event in events if isinstance(event, dict))


def semantic_status_code_violations(events_resp, limit=5):
    events = events_resp.get("events") or []
    violations = []
    for event in events:
        if not isinstance(event, dict) or not event.get("semantic_protocol"):
            continue

        raw_code = event.get("semantic_status_code")
        code = None
        if raw_code not in (None, ""):
            try:
                code = int(raw_code)
            except (TypeError, ValueError):
                violations.append({
                    "reason": "invalid semantic_status_code",
                    "semantic_status_code": raw_code,
                    "event": summarize_event(event),
                })
            else:
                if code < 0 and not is_kafka_event(event):
                    violations.append({
                        "reason": "negative semantic_status_code",
                        "semantic_status_code": raw_code,
                        "event": summarize_event(event),
                    })

        status = event.get("semantic_status")
        if isinstance(status, str) and status.startswith("ERROR_"):
            if code is None:
                violations.append({
                    "reason": "missing ERROR semantic_status_code",
                    "semantic_status": status,
                    "event": summarize_event(event),
                })
                if len(violations) >= limit:
                    break
            raw_status_code = status[len("ERROR_"):]
            try:
                status_code = int(raw_status_code)
            except ValueError:
                violations.append({
                    "reason": "invalid ERROR_ status",
                    "semantic_status": status,
                    "event": summarize_event(event),
                })
            else:
                if code is not None and status_code != code:
                    violations.append({
                        "reason": "semantic status/code mismatch",
                        "semantic_status": status,
                        "semantic_status_code": raw_code,
                        "event": summarize_event(event),
                    })

        if len(violations) >= limit:
            break
    return violations


def is_kafka_event(event):
    if not isinstance(event, dict):
        return False
    if event.get("semantic_protocol") == "kafka":
        return True
    try:
        return int(event.get("protocol")) == 10
    except (TypeError, ValueError):
        return False


def kafka_status_code_violations(events_resp, limit=5):
    events = events_resp.get("events") or []
    violations = []
    for event in events:
        if not is_kafka_event(event):
            continue
        raw_code = event.get("semantic_status_code")
        code = None
        if raw_code is not None:
            try:
                code = int(raw_code)
            except (TypeError, ValueError):
                violations.append({
                    "reason": "invalid semantic_status_code",
                    "semantic_status_code": raw_code,
                    "event": summarize_event(event),
                })
            else:
                if code < -1 or code > MAX_KAFKA_STATUS_CODE:
                    violations.append({
                        "reason": "semantic_status_code out of range",
                        "semantic_status_code": raw_code,
                        "event": summarize_event(event),
                    })

        status = event.get("semantic_status")
        if isinstance(status, str) and status.startswith("ERROR_"):
            if code is None:
                violations.append({
                    "reason": "missing ERROR semantic_status_code",
                    "semantic_status": status,
                    "event": summarize_event(event),
                })
                if len(violations) >= limit:
                    break
            raw_status_code = status[len("ERROR_"):]
            try:
                status_code = int(raw_status_code)
            except ValueError:
                violations.append({
                    "reason": "invalid ERROR_ status",
                    "semantic_status": status,
                    "event": summarize_event(event),
                })
            else:
                if status_code < -1 or status_code > MAX_KAFKA_STATUS_CODE:
                    violations.append({
                        "reason": "ERROR_ status out of range",
                        "semantic_status": status,
                        "event": summarize_event(event),
                    })
                if code is not None and status_code != code:
                    violations.append({
                        "reason": "semantic status/code mismatch",
                        "semantic_status": status,
                        "semantic_status_code": raw_code,
                        "event": summarize_event(event),
                    })

        if len(violations) >= limit:
            break
    return violations


def recv_exact(sock, size, buffered=b""):
    data = b""
    if buffered:
        data = buffered[:size]
        buffered = buffered[size:]
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise RuntimeError("websocket closed before full frame")
        data += chunk
    return data, buffered


def read_ws_frame(sock, buffered=b""):
    header, buffered = recv_exact(sock, 2, buffered)
    first, second = header[0], header[1]
    opcode = first & 0x0F
    length = second & 0x7F
    masked = bool(second & 0x80)
    if length == 126:
        raw, buffered = recv_exact(sock, 2, buffered)
        length = struct.unpack("!H", raw)[0]
    elif length == 127:
        raw, buffered = recv_exact(sock, 8, buffered)
        length = struct.unpack("!Q", raw)[0]
    mask = b""
    if masked:
        mask, buffered = recv_exact(sock, 4, buffered)
    payload = b""
    if length:
        payload, buffered = recv_exact(sock, length, buffered)
    if masked:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return opcode, payload, buffered


def websocket_payload_clean():
    try:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            "GET /ws HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "\r\n"
        )
        expected_accept = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")
        with socket.create_connection(("127.0.0.1", int(port)), timeout=3) as sock:
            sock.settimeout(3)
            sock.sendall(req.encode("ascii"))
            response = b""
            while b"\r\n\r\n" not in response:
                chunk = sock.recv(4096)
                if not chunk:
                    return False, "websocket closed before handshake"
                response += chunk
                if len(response) > 16384:
                    return False, "websocket handshake response too large"
            header_text = response.decode("iso-8859-1")
            if not header_text.startswith("HTTP/1.1 101"):
                return False, "websocket handshake did not return 101"
            if f"sec-websocket-accept: {expected_accept}".lower() not in header_text.lower():
                return False, "websocket handshake accept header mismatch"

            _, buffered = response.split(b"\r\n\r\n", 1)
            ws_deadline = time.time() + 10
            saw_event = False
            saw_semantic = False
            required_observations = {protocol for protocol, expected in (("amqp", expect_amqp), ("nats", expect_nats)) if expected}
            observed_protocols = set()
            while time.time() < ws_deadline:
                sock.settimeout(max(0.5, min(3, ws_deadline - time.time())))
                try:
                    opcode, payload, buffered = read_ws_frame(sock, buffered)
                except TimeoutError:
                    continue
                if opcode == 8:
                    return False, "websocket closed before event message"
                if opcode != 1:
                    continue
                text = payload.decode("utf-8", errors="replace")
                if contains_forbidden_fragment(text, FORBIDDEN_PAYLOAD_FRAGMENTS):
                    return False, "websocket message leaked forbidden payload fragment"
                try:
                    msg = json.loads(text)
                except json.JSONDecodeError:
                    continue
                if msg.get("type") != "event":
                    continue
                saw_event = True
                if "payload" in msg:
                    return False, "websocket event exposed payload field"
                if not semantic_attributes_clean(msg):
                    return False, "websocket event exposed unsafe semantic attributes"
                if not semantic_fields_clean(msg):
                    return False, "websocket event exposed unsafe semantic fields"
                if not path_fields_clean(msg):
                    return False, "websocket event exposed unfiltered HTTP/gRPC path"
                if semantic_status_code_violations({"events": [msg]}):
                    return False, "websocket event exposed inconsistent semantic status/code"
                if event_violations([msg]):
                    return False, "websocket event violated observation/result separation"
                if msg.get("semantic_protocol"):
                    saw_semantic = True
                if msg.get("semantic_result") == 3:
                    observed_protocols.add(msg.get("semantic_protocol"))
                if saw_semantic and required_observations <= observed_protocols:
                    return True, ""
            if saw_semantic and required_observations - observed_protocols:
                return False, "websocket messaging observation not observed"
            if saw_event:
                return False, "websocket semantic event message not observed"
        return False, "websocket event message not observed"
    except TimeoutError as exc:
        return False, f"websocket check timed out: {exc}"
    except OSError as exc:
        return False, f"websocket check failed: {exc}"
    except RuntimeError:
        return False, "websocket frame ended prematurely"


def endpoint_allowed(endpoint, endpoint_type):
    if endpoint_type == "service":
        return endpoint.startswith(f"service/{demo_ns}/")
    if endpoint_type == "workload":
        return endpoint.startswith(f"{demo_ns}/")
    if endpoint_type in ("node", "external_ip", "external", "loopback"):
        return True
    return endpoint == "" or endpoint.startswith(f"{demo_ns}/")


def is_unexpected_edge(edge):
    if is_dns_edge(edge):
        return False
    return not (
        endpoint_allowed(edge.get("source", ""), edge.get("source_type", ""))
        and endpoint_allowed(edge.get("target", ""), edge.get("target_type", ""))
    )


def is_unexpected_node(node):
    node_type = node.get("type", "")
    node_id = node.get("id", "")
    namespace = node.get("namespace", "")
    if node_type == "service":
        if node_id in allowed_dns_endpoint_ids:
            return False
        return not node_id.startswith(f"service/{demo_ns}/")
    if node_type == "workload":
        if node_id in allowed_dns_endpoint_ids:
            return False
        return namespace != demo_ns or not node_id.startswith(f"{demo_ns}/")
    if node_type in ("node", "external_ip", "external", "loopback"):
        return False
    return namespace not in ("", demo_ns)


last = {}
allowed_dns_endpoint_ids = set()
while time.time() < deadline:
    events_resp = fetch("/api/v1/events", {"limit": 10000, "namespace": demo_ns})
    topo_resp = fetch(
        "/api/v1/topology",
        {"limit": 50000, "namespace": demo_ns, "window": topology_window_seconds},
    )
    agents_error = ""
    try:
        agents_resp = fetch("/api/v1/agents", {})
    except Exception as exc:
        agents_resp = {}
        agents_error = str(exc)
    events = events_resp.get("events") or []
    edges = topo_resp.get("edges") or []
    nodes = topo_resp.get("nodes") or []
    payload_clean = events_payload_clean(events_resp)
    semantic_attrs_clean = events_semantic_attributes_clean(events_resp)
    semantic_fields_clean_result = events_semantic_fields_clean(events_resp)
    path_fields_clean_result = events_path_fields_clean(events_resp)
    status_code_violations = semantic_status_code_violations(events_resp)
    status_codes_consistent = not status_code_violations
    observation_violations = event_violations(events) + edge_violations(edges)
    if not observation_summary_fields_clean(edges):
        observation_violations.append({"scope": "edge", "reason": "observation summary violates metadata policy"})
    observed_events, observed_edges = observation_counts(events, edges)
    observation_coverage_ok = (
        (not expect_amqp or observed_events.get("amqp", 0) > 0 and observed_edges.get("amqp", 0) > 0)
        and (not expect_nats or observed_events.get("nats", 0) > 0 and observed_edges.get("nats", 0) > 0)
    )
    kafka_status_violations = kafka_status_code_violations(events_resp)
    kafka_status_codes_sane = not kafka_status_violations
    ws_payload_clean, ws_payload_error = websocket_payload_clean()

    http_edges = [edge for edge in edges if is_http_edge(edge)]
    grpc_events = [event for event in events if is_grpc_event(event)]
    grpc_edges = [edge for edge in edges if is_grpc_edge(edge)]
    dns_edges = [edge for edge in edges if is_dns_edge(edge)]
    redis_edges = [edge for edge in edges if is_redis_edge(edge)]
    postgres_edges = [edge for edge in edges if is_postgres_edge(edge)]
    mysql_edges = [edge for edge in edges if is_mysql_edge(edge)]
    kafka_edges = [edge for edge in edges if is_kafka_edge(edge)]
    amqp_edges = [edge for edge in edges if is_amqp_edge(edge)]
    nats_edges = [edge for edge in edges if is_nats_edge(edge)]
    mongo_edges = [edge for edge in edges if is_mongo_edge(edge)]
    cassandra_edges = [edge for edge in edges if is_cassandra_edge(edge)]
    allowed_dns_endpoint_ids = {
        edge.get("target", "")
        for edge in dns_edges
        if edge.get("target_type") in ("workload", "service")
    }
    external_ip_edges = [edge for edge in edges if is_external_ip_edge(edge)]
    node_edges = [edge for edge in edges if is_node_edge(edge)]
    service_edges = [edge for edge in edges if is_service_edge(edge)]
    service_backend_edges = [edge for edge in edges if is_service_backend_edge(edge)]
    unexpected_edges = [edge for edge in edges if is_unexpected_edge(edge)]
    unexpected_nodes = [node for node in nodes if is_unexpected_node(node)]
    optional_window = optional_protocol_window_state(edges, events)
    grpc_latency = None
    grpc_latency_ok = False
    grpc_latency_error = ""
    redis_detail = None
    redis_detail_ok = False
    redis_detail_error = ""
    postgres_latency = None
    postgres_latency_ok = False
    postgres_latency_error = ""
    mysql_latency = None
    mysql_latency_ok = False
    mysql_latency_error = ""
    kafka_latency = None
    kafka_latency_ok = False
    kafka_latency_error = ""
    amqp_detail = None
    amqp_detail_ok = False
    amqp_detail_error = ""
    nats_detail = None
    nats_detail_ok = False
    nats_detail_error = ""
    mongo_detail = None
    mongo_detail_ok = False
    mongo_detail_error = ""
    cassandra_latency = None
    cassandra_latency_ok = False
    cassandra_latency_error = ""
    if grpc_edges:
        try:
            grpc_latency = fetch_edge_latency(grpc_edges[0])
            grpc_latency_ok = is_grpc_latency_detail(grpc_latency)
        except Exception as exc:
            grpc_latency_error = str(exc)
    if redis_edges:
        try:
            redis_detail = fetch_edge_latency(redis_edges[0])
            redis_detail_ok = is_redis_detail(redis_detail)
        except Exception as exc:
            redis_detail_error = str(exc)
    if postgres_edges:
        try:
            postgres_latency, postgres_latency_ok, postgres_latency_error = fetch_matching_edge_latency(
                postgres_edges,
                lambda detail: is_sql_latency_detail(detail, "postgresql"),
                "postgresql",
            )
        except Exception as exc:
            postgres_latency_error = str(exc)
    if mysql_edges:
        try:
            mysql_latency, mysql_latency_ok, mysql_latency_error = fetch_matching_edge_latency(
                mysql_edges,
                lambda detail: is_sql_latency_detail(detail, "mysql"),
                "mysql",
            )
        except Exception as exc:
            mysql_latency_error = str(exc)
    if kafka_edges:
        try:
            kafka_latency, kafka_latency_ok, kafka_latency_error = fetch_matching_edge_latency(
                kafka_edges,
                is_kafka_latency_detail,
                "kafka",
            )
        except Exception as exc:
            kafka_latency_error = str(exc)
    if amqp_edges:
        try:
            amqp_detail, amqp_detail_ok, amqp_detail_error = fetch_matching_edge_latency(
                amqp_edges,
                is_amqp_detail,
                "amqp",
            )
        except Exception as exc:
            amqp_detail_error = str(exc)
    if nats_edges:
        try:
            nats_detail, nats_detail_ok, nats_detail_error = fetch_matching_edge_latency(
                nats_edges,
                is_nats_detail,
                "nats",
            )
        except Exception as exc:
            nats_detail_error = str(exc)
    if mongo_edges:
        try:
            mongo_detail, mongo_detail_ok, mongo_detail_error = fetch_matching_edge_latency(
                mongo_edges,
                is_mongo_detail,
                "mongodb",
            )
        except Exception as exc:
            mongo_detail_error = str(exc)
    if cassandra_edges:
        try:
            cassandra_latency, cassandra_latency_ok, cassandra_latency_error = fetch_matching_edge_latency(
                cassandra_edges,
                is_cassandra_latency_detail,
                "cassandra",
            )
        except Exception as exc:
            cassandra_latency_error = str(exc)

    last = {
        "event_count": len(events),
        "observation_contract_version": OBSERVATION_CONTRACT_VERSION,
        "observation_contract_violations": observation_violations,
        "observation_event_protocol_counts": observed_events,
        "observation_topology_protocol_counts": observed_edges,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "topology_window_sec": topology_window_seconds,
        "edge_latency_window_sec": edge_latency_window_seconds,
        "event_protocol_counts": event_protocol_counts(events),
        "event_semantic_protocol_counts": event_semantic_protocol_counts(events),
        "event_semantic_operation_counts": event_semantic_operation_counts(events),
        "topology_protocol_counts": topology_protocol_counts(edges),
        "optional_protocol_expectations": optional_protocol_expectations(),
        "optional_protocol_window": optional_window,
        "stale_optional_topology_edges": filter_optional_protocol_window(optional_window, "stale_topology_window"),
        "unexpected_optional_api_events": filter_optional_protocol_window(
            optional_window,
            "unexpected_semantic_events_in_api_window",
        ),
        "missing_expected_optional_protocols": filter_optional_protocol_window(
            optional_window,
            "expected_missing",
            "topology_only_expected_missing_events",
        ),
        "agent_telemetry": summarize_agent_telemetry(agents_resp),
        "agent_telemetry_error": agents_error,
        "http_edges": http_edges[:5],
        "grpc_events": grpc_events[:5],
        "grpc_edges": grpc_edges[:5],
        "grpc_latency_ok": grpc_latency_ok,
        "grpc_latency_error": grpc_latency_error,
        "grpc_latency": summarize_grpc_latency(grpc_latency),
        "dns_edges": dns_edges[:5],
        "redis_edges": redis_edges[:5],
        "redis_detail_ok": redis_detail_ok,
        "redis_detail_error": redis_detail_error,
        "redis_detail": summarize_latency_detail(redis_detail),
        "postgres_edges": postgres_edges[:5],
        "postgres_latency_ok": postgres_latency_ok,
        "postgres_latency_error": postgres_latency_error,
        "postgres_latency": summarize_latency_detail(postgres_latency),
        "mysql_edges": mysql_edges[:5],
        "mysql_latency_ok": mysql_latency_ok,
        "mysql_latency_error": mysql_latency_error,
        "mysql_latency": summarize_latency_detail(mysql_latency),
        "kafka_edges": kafka_edges[:5],
        "kafka_latency_ok": kafka_latency_ok,
        "kafka_latency_error": kafka_latency_error,
        "kafka_latency": summarize_latency_detail(kafka_latency),
        "amqp_edges": amqp_edges[:5],
        "amqp_detail_ok": amqp_detail_ok,
        "amqp_detail_error": amqp_detail_error,
        "amqp_detail": summarize_latency_detail(amqp_detail),
        "nats_edges": nats_edges[:5],
        "nats_detail_ok": nats_detail_ok,
        "nats_detail_error": nats_detail_error,
        "nats_detail": summarize_latency_detail(nats_detail),
        "mongo_edges": mongo_edges[:5],
        "mongo_detail_ok": mongo_detail_ok,
        "mongo_detail_error": mongo_detail_error,
        "mongo_detail": summarize_latency_detail(mongo_detail),
        "cassandra_edges": cassandra_edges[:5],
        "cassandra_latency_ok": cassandra_latency_ok,
        "cassandra_latency_error": cassandra_latency_error,
        "cassandra_latency": summarize_latency_detail(cassandra_latency),
        "external_ip_edges": external_ip_edges[:5],
        "node_edges": node_edges[:5],
        "service_edges": service_edges[:5],
        "service_backend_edges": service_backend_edges[:5],
        "events_payload_clean": payload_clean,
        "events_semantic_attributes_clean": semantic_attrs_clean,
        "events_semantic_fields_clean": semantic_fields_clean_result,
        "events_path_fields_clean": path_fields_clean_result,
        "semantic_status_codes_consistent": status_codes_consistent,
        "semantic_status_code_violations": status_code_violations,
        "kafka_status_codes_sane": kafka_status_codes_sane,
        "kafka_status_code_violations": kafka_status_violations,
        "websocket_payload_clean": ws_payload_clean,
        "websocket_payload_error": ws_payload_error,
        "unexpected_edges": unexpected_edges[:10],
        "unexpected_nodes": unexpected_nodes[:10],
        "sample_edges": edges[:10],
        "sample_grpc_paths": [
            event.get("grpc_path") for event in events if event.get("grpc_path")
        ][:10],
        "sample_semantic_events": semantic_event_samples(events, 10),
        "sample_protocol_events": protocol_event_sample_map(events, 10),
        "sample_amqp_events": protocol_event_samples(events, "amqp", 12, 10),
    }

    if (
        http_edges
        and grpc_events
        and grpc_edges
        and grpc_latency_ok
        and dns_edges
        and redis_edges
        and redis_detail_ok
        and (
            (not expect_postgres or (postgres_edges and postgres_latency_ok))
            and (not expect_mysql or (mysql_edges and mysql_latency_ok))
        )
        and (not expect_kafka or (kafka_edges and kafka_latency_ok))
        and (not expect_amqp or (amqp_edges and amqp_detail_ok))
        and (not expect_nats or (nats_edges and nats_detail_ok))
        and (not expect_mongo or (mongo_edges and mongo_detail_ok))
        and (not expect_cassandra or (cassandra_edges and cassandra_latency_ok))
        and external_ip_edges
        and node_edges
        and service_edges
        and service_backend_edges
        and payload_clean
        and semantic_attrs_clean
        and semantic_fields_clean_result
        and path_fields_clean_result
        and status_codes_consistent
        and not observation_violations
        and observation_coverage_ok
        and kafka_status_codes_sane
        and ws_payload_clean
        and not unexpected_edges
        and not unexpected_nodes
    ):
        print("[smoke] PASS")
        print_success(last)
        sys.exit(0)

    time.sleep(5)

sql_parts = []
if expect_postgres:
    sql_parts.append("PostgreSQL semantic edge and latency detail")
if expect_mysql:
    sql_parts.append("MySQL semantic edge and latency detail")
sql_expectation = ", " + " and ".join(sql_parts) if sql_parts else ""
kafka_expectation = ", Kafka Produce/FETCH semantic edge and latency detail" if expect_kafka else ""
amqp_expectation = ", AMQP semantic edge and latency detail" if expect_amqp else ""
nats_expectation = ", NATS semantic edge and latency detail" if expect_nats else ""
mongo_expectation = ", MongoDB semantic edge and latency detail" if expect_mongo else ""
cassandra_expectation = ", Cassandra semantic edge and latency detail" if expect_cassandra else ""
print(f"[smoke] FAIL: expected HTTP semantic edge, gRPC semantic event, gRPC semantic edge, gRPC latency detail, DNS semantic edge, Redis semantic edge{sql_expectation}{kafka_expectation}{amqp_expectation}{nats_expectation}{mongo_expectation}{cassandra_expectation}, external IP edge, node edge, service edge, service backend edge, payload-free, path-only, semantic status-code consistent, Kafka status-code sane, and allowlisted events/websocket messages, observation/result separation with AMQP/NATS observation coverage, and no unexpected namespace endpoints")
print(json.dumps(last, indent=2, sort_keys=True))
sys.exit(1)
PY
