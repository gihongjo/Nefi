#!/usr/bin/env python3
"""Validate optional protocol canary evidence from nefi demo logs.

The demo validation scripts print human-readable lines with embedded JSON
summaries. This checker extracts those summaries and verifies the promotion
gates documented in support/docs/protocol-expansion-roadmap.ko.md.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class ProtocolSpec:
    name: str
    semantic_labels: tuple[str, ...]
    latency_checks: tuple[str, ...]
    required_operations: tuple[tuple[str, tuple[str, ...]], ...]
    smoke_expectations: tuple[str, ...]
    soak_expectations: tuple[str, ...]
    overhead_protocol: str
    cleanup_protocol: str
    cleanup_config_key: str


PROTOCOLS: dict[str, ProtocolSpec] = {
    "sql": ProtocolSpec(
        name="sql",
        semantic_labels=("postgresql", "mysql"),
        latency_checks=("postgres_latency_ok", "mysql_latency_ok"),
        required_operations=(("postgresql", ("CREATE", "INSERT", "SELECT")), ("mysql", ("CREATE", "INSERT", "SELECT"))),
        smoke_expectations=("postgresql", "mysql"),
        soak_expectations=("sql",),
        overhead_protocol="sql",
        cleanup_protocol="sql",
        cleanup_config_key="enable_sql_semantic",
    ),
    "postgresql": ProtocolSpec(
        name="sql",
        semantic_labels=("postgresql", "mysql"),
        latency_checks=("postgres_latency_ok", "mysql_latency_ok"),
        required_operations=(("postgresql", ("CREATE", "INSERT", "SELECT")), ("mysql", ("CREATE", "INSERT", "SELECT"))),
        smoke_expectations=("postgresql", "mysql"),
        soak_expectations=("sql",),
        overhead_protocol="sql",
        cleanup_protocol="sql",
        cleanup_config_key="enable_sql_semantic",
    ),
    "mysql": ProtocolSpec(
        name="sql",
        semantic_labels=("postgresql", "mysql"),
        latency_checks=("postgres_latency_ok", "mysql_latency_ok"),
        required_operations=(("postgresql", ("CREATE", "INSERT", "SELECT")), ("mysql", ("CREATE", "INSERT", "SELECT"))),
        smoke_expectations=("postgresql", "mysql"),
        soak_expectations=("sql",),
        overhead_protocol="sql",
        cleanup_protocol="sql",
        cleanup_config_key="enable_sql_semantic",
    ),
    "mysql-live": ProtocolSpec(
        name="mysql-live",
        semantic_labels=("mysql",),
        latency_checks=("mysql_latency_ok",),
        required_operations=(("mysql", ("CREATE", "INSERT", "SELECT")),),
        smoke_expectations=("mysql",),
        soak_expectations=("mysql",),
        overhead_protocol="mysql-live",
        cleanup_protocol="sql",
        cleanup_config_key="enable_sql_semantic",
    ),
    "kafka": ProtocolSpec(
        name="kafka",
        semantic_labels=("kafka",),
        latency_checks=("kafka_latency_ok",),
        required_operations=(("kafka", ("FETCH", "PRODUCE")),),
        smoke_expectations=("kafka",),
        soak_expectations=("kafka",),
        overhead_protocol="kafka",
        cleanup_protocol="kafka",
        cleanup_config_key="enable_kafka_semantic",
    ),
    "kafka-live": ProtocolSpec(
        name="kafka-live",
        semantic_labels=("kafka",),
        latency_checks=("kafka_latency_ok",),
        required_operations=(("kafka", ("FETCH", "PRODUCE")),),
        smoke_expectations=("kafka",),
        soak_expectations=("kafka",),
        overhead_protocol="kafka-live",
        cleanup_protocol="kafka",
        cleanup_config_key="enable_kafka_semantic",
    ),
    "amqp": ProtocolSpec(
        name="amqp",
        semantic_labels=("amqp",),
        latency_checks=("amqp_detail_ok",),
        required_operations=(("amqp", ("PUBLISH",)),),
        smoke_expectations=("amqp",),
        soak_expectations=("amqp",),
        overhead_protocol="amqp",
        cleanup_protocol="amqp",
        cleanup_config_key="enable_amqp_semantic",
    ),
    "nats": ProtocolSpec(
        name="nats",
        semantic_labels=("nats",),
        latency_checks=("nats_detail_ok",),
        required_operations=(("nats", ("REQUEST",)),),
        smoke_expectations=("nats",),
        soak_expectations=("nats",),
        overhead_protocol="nats",
        cleanup_protocol="nats",
        cleanup_config_key="enable_nats_semantic",
    ),
    "mongo": ProtocolSpec(
        name="mongo",
        semantic_labels=("mongodb",),
        latency_checks=("mongo_detail_ok",),
        required_operations=(("mongodb", ("FIND",)),),
        smoke_expectations=("mongodb",),
        soak_expectations=("mongo",),
        overhead_protocol="mongo",
        cleanup_protocol="mongo",
        cleanup_config_key="enable_mongo_semantic",
    ),
    "mongodb": ProtocolSpec(
        name="mongo",
        semantic_labels=("mongodb",),
        latency_checks=("mongo_detail_ok",),
        required_operations=(("mongodb", ("FIND",)),),
        smoke_expectations=("mongodb",),
        soak_expectations=("mongo",),
        overhead_protocol="mongo",
        cleanup_protocol="mongo",
        cleanup_config_key="enable_mongo_semantic",
    ),
    "cassandra": ProtocolSpec(
        name="cassandra",
        semantic_labels=("cassandra",),
        latency_checks=("cassandra_latency_ok",),
        required_operations=(("cassandra", ("INSERT", "SELECT")),),
        smoke_expectations=("cassandra",),
        soak_expectations=("cassandra",),
        overhead_protocol="cassandra",
        cleanup_protocol="cassandra",
        cleanup_config_key="enable_cassandra_semantic",
    ),
    "cql": ProtocolSpec(
        name="cassandra",
        semantic_labels=("cassandra",),
        latency_checks=("cassandra_latency_ok",),
        required_operations=(("cassandra", ("INSERT", "SELECT")),),
        smoke_expectations=("cassandra",),
        soak_expectations=("cassandra",),
        overhead_protocol="cassandra",
        cleanup_protocol="cassandra",
        cleanup_config_key="enable_cassandra_semantic",
    ),
    "cassandra-live": ProtocolSpec(
        name="cassandra-live",
        semantic_labels=("cassandra",),
        latency_checks=("cassandra_latency_ok",),
        required_operations=(("cassandra", ("INSERT", "SELECT")),),
        smoke_expectations=("cassandra",),
        soak_expectations=("cassandra",),
        overhead_protocol="cassandra-live",
        cleanup_protocol="cassandra",
        cleanup_config_key="enable_cassandra_semantic",
    ),
    "cql-live": ProtocolSpec(
        name="cassandra-live",
        semantic_labels=("cassandra",),
        latency_checks=("cassandra_latency_ok",),
        required_operations=(("cassandra", ("INSERT", "SELECT")),),
        smoke_expectations=("cassandra",),
        soak_expectations=("cassandra",),
        overhead_protocol="cassandra-live",
        cleanup_protocol="cassandra",
        cleanup_config_key="enable_cassandra_semantic",
    ),
}

DEFAULT_BPF_PROTOCOL_FILTER = "HTTP,HTTP2,DNS,Redis"

CLEAN_CHECKS = (
    "events_payload_clean",
    "events_semantic_attributes_clean",
    "events_semantic_fields_clean",
    "events_path_fields_clean",
    "semantic_status_codes_consistent",
    "kafka_status_codes_sane",
    "websocket_payload_clean",
)

ZERO_CHECKS = (
    "unexpected_edges",
    "unexpected_nodes",
)

AGENT_DELTA_KEYS = (
    "events_read",
    "events_filtered",
    "events_enqueued",
    "events_sent",
    "conn_hints_sent",
    "telemetry_sent",
    "events_dropped",
    "conn_hints_dropped",
    "telemetry_dropped",
    "bpf_main_events_submitted",
    "bpf_main_ringbuf_reserve_failed",
    "bpf_grpc_events_submitted",
    "bpf_grpc_ringbuf_reserve_failed",
    "bpf_ssl_events_submitted",
    "bpf_ssl_ringbuf_reserve_failed",
)

AGENT_RATE_KEYS = (
    "events_read_per_sec",
    "events_filtered_per_sec",
    "events_enqueued_per_sec",
    "events_sent_per_sec",
    "conn_hints_sent_per_sec",
    "telemetry_sent_per_sec",
    "bpf_main_events_submitted_per_sec",
    "bpf_grpc_events_submitted_per_sec",
    "bpf_ssl_events_submitted_per_sec",
)

POSITIVE_OVERHEAD_DELTA_KEYS = (
    "events_read",
    "events_enqueued",
    "events_sent",
    "bpf_main_events_submitted",
)

POSITIVE_OVERHEAD_RATE_KEYS = (
    "events_read_per_sec",
    "events_enqueued_per_sec",
    "events_sent_per_sec",
    "bpf_main_events_submitted_per_sec",
)

DROP_DELTA_KEYS = (
    "events_dropped",
    "conn_hints_dropped",
    "telemetry_dropped",
    "bpf_main_ringbuf_reserve_failed",
    "bpf_grpc_ringbuf_reserve_failed",
    "bpf_ssl_ringbuf_reserve_failed",
)

SERVER_DROP_KEYS = ("hub_client_drops", "store_subscriber_drops")

SMOKE_WINDOW_KEYS = (
    "topology_window_sec",
    "edge_latency_window_sec",
)

LATENCY_DETAIL_BY_CHECK = {
    "postgres_latency_ok": ("postgres_latency", "postgresql"),
    "mysql_latency_ok": ("mysql_latency", "mysql"),
    "kafka_latency_ok": ("kafka_latency", "kafka"),
    "amqp_detail_ok": ("amqp_detail", "amqp"),
    "nats_detail_ok": ("nats_detail", "nats"),
    "mongo_detail_ok": ("mongo_detail", "mongodb"),
    "cassandra_latency_ok": ("cassandra_latency", "cassandra"),
}

REQUIRED_DETAIL_ATTRIBUTES_BY_PROTOCOL = {
    "postgresql": ("operation", "command", "table", "status"),
    "mysql": ("operation", "command", "table", "status"),
    "kafka": ("api", "direction", "topic", "status"),
    "amqp": ("method", "direction", "exchange", "routing_key", "status"),
    "nats": ("command", "direction", "subject", "reply_to", "status"),
    "mongodb": ("command", "database", "collection", "status"),
    "cassandra": ("operation", "keyspace", "table", "status"),
}

ALLOWED_DETAIL_ATTRIBUTES_BY_PROTOCOL = {
    "postgresql": ("operation", "command", "table", "status", "truncated"),
    "mysql": ("operation", "command", "table", "status", "truncated"),
    "kafka": ("api", "direction", "topic", "status", "truncated"),
    "amqp": ("method", "direction", "exchange", "routing_key", "status", "status_code", "truncated"),
    "nats": ("command", "direction", "subject", "reply_to", "queue", "status", "truncated"),
    "mongodb": ("command", "database", "collection", "status", "truncated"),
    "cassandra": ("operation", "keyspace", "table", "status", "truncated"),
}


def nonnegative_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"must be a non-negative integer, got {value!r}",
        ) from exc
    if parsed < 0:
        raise argparse.ArgumentTypeError(
            f"must be a non-negative integer, got {value!r}",
        )
    return parsed


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Validate protocol canary smoke/overhead/soak/cleanup JSON summaries.",
    )
    parser.add_argument(
        "--protocol",
        required=True,
        choices=sorted(PROTOCOLS),
        help="Protocol canary to validate. Matches demo-protocol-validate PROTOCOL values.",
    )
    parser.add_argument(
        "--log",
        help="Combined demo log. If omitted, stdin is read.",
    )
    parser.add_argument(
        "--require-soak",
        action="store_true",
        help="Fail when no soak summary is present.",
    )
    parser.add_argument(
        "--require-resource-thresholds",
        action="store_true",
        help="Fail when overhead/soak summaries do not include CPU/memory budgets and overhead resource samples.",
    )
    parser.add_argument(
        "--max-drop-delta",
        type=nonnegative_int,
        default=0,
        help="Maximum accepted drop/reserve-failure delta. Default: 0.",
    )
    parser.add_argument(
        "--allow-ssl-events",
        action="store_true",
        help="Allow bpf_ssl_events_submitted deltas for explicit TLS canaries.",
    )
    return parser.parse_args()


def read_log(path: str | None) -> str:
    if path:
        return Path(path).read_text(encoding="utf-8")
    return sys.stdin.read()


def extract_json_objects(text: str) -> list[dict[str, Any]]:
    decoder = json.JSONDecoder()
    objects: list[dict[str, Any]] = []
    pos = 0
    while True:
        start = text.find("{", pos)
        if start < 0:
            return objects
        try:
            obj, end = decoder.raw_decode(text[start:])
        except json.JSONDecodeError:
            pos = start + 1
            continue
        if isinstance(obj, dict):
            objects.append(obj)
        pos = start + end


def is_smoke_summary(obj: dict[str, Any]) -> bool:
    return (
        isinstance(obj.get("checks"), dict)
        and isinstance(obj.get("event_semantic_protocol_counts"), dict)
        and isinstance(obj.get("topology_protocol_counts"), dict)
    )


def is_overhead_summary(obj: dict[str, Any]) -> bool:
    return (
        isinstance(obj.get("agents"), dict)
        and isinstance(obj.get("server_delta"), dict)
        and isinstance(obj.get("protocol"), str)
    )


def is_soak_summary(obj: dict[str, Any]) -> bool:
    return (
        isinstance(obj.get("status"), str)
        and isinstance(obj.get("overhead"), dict)
    )


def is_cleanup_summary(obj: dict[str, Any]) -> bool:
    return obj.get("kind") == "protocol_cleanup"


def last_matching(objects: list[dict[str, Any]], predicate) -> dict[str, Any] | None:
    for obj in reversed(objects):
        if predicate(obj):
            return obj
    return None


def validate_empty_mapping(value: Any, key: str) -> list[str]:
    if value is None:
        return [f"smoke {key} is missing"]
    if not isinstance(value, dict):
        return [f"smoke {key} is not an object"]
    if value:
        return [f"smoke {key} is not empty"]
    return []


def validate_empty_list(value: Any, key: str) -> list[str]:
    if value is None:
        return [f"smoke {key} is missing"]
    if not isinstance(value, list):
        return [f"smoke {key} is not a list"]
    if value:
        return [f"smoke {key} is not empty"]
    return []


def has_resource_thresholds(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    required = {
        "agent_cpu_millicores",
        "agent_memory_mib",
        "server_cpu_millicores",
        "server_memory_mib",
    }
    if not required.issubset(set(value)):
        return False
    for key in required:
        raw = value.get(key)
        if isinstance(raw, bool):
            return False
        try:
            parsed = float(raw)
        except (TypeError, ValueError):
            return False
        if not math.isfinite(parsed) or parsed < 0:
            return False
    return True


def validate_resource_samples(
    value: Any,
    prefix: str,
    expected_agent_count: int | None = None,
    expected_agent_nodes: set[str] | None = None,
) -> list[str]:
    if not isinstance(value, dict):
        return [f"{prefix} resources is missing"]

    after = value.get("after")
    if not isinstance(after, dict) or after.get("available") is not True:
        return [f"{prefix} resources.after is unavailable"]

    pods = after.get("pods")
    if not isinstance(pods, dict) or not pods:
        return [f"{prefix} resources.after.pods is empty"]

    failures: list[str] = []
    seen_roles: set[str] = set()
    role_counts = {"agent": 0, "server": 0}
    agent_nodes: set[str] = set()
    for pod_name, pod in pods.items():
        if not isinstance(pod, dict):
            failures.append(f"{prefix} resources.after.pods.{pod_name} is not an object")
            continue
        role = pod.get("role")
        if role not in ("agent", "server"):
            continue
        seen_roles.add(role)
        role_counts[role] += 1
        if role == "agent":
            node_name = pod.get("node_name")
            if not isinstance(node_name, str) or not node_name:
                failures.append(f"{prefix} resources.after.pods.{pod_name}.node_name is missing")
            else:
                agent_nodes.add(node_name)
        for metric in ("cpu_millicores", "memory_mib"):
            value = required_numeric_value(pod.get(metric))
            if value is None:
                failures.append(f"{prefix} resources.after.pods.{pod_name}.{metric} is missing or not numeric")
            elif value < 0:
                failures.append(f"{prefix} resources.after.pods.{pod_name}.{metric}={pod.get(metric)}, want >= 0")

    for role in ("agent", "server"):
        if role not in seen_roles:
            failures.append(f"{prefix} resources.after.pods has no {role} sample")
    if (
        expected_agent_count is not None
        and expected_agent_count > 0
        and "agent" in seen_roles
        and role_counts["agent"] != expected_agent_count
    ):
        failures.append(
            f"{prefix} resources.after.pods agent sample count={role_counts['agent']}, "
            f"want after_total={expected_agent_count}",
        )
    if expected_agent_nodes is not None and agent_nodes and agent_nodes != expected_agent_nodes:
        failures.append(
            f"{prefix} resources.after.pods agent node set={sorted(agent_nodes)!r}, "
            f"want after_nodes={sorted(expected_agent_nodes)!r}",
        )
    return failures


def count_for(mapping: Any, key: str) -> int:
    if not isinstance(mapping, dict):
        return 0
    value = mapping.get(key) or 0
    if isinstance(value, bool):
        return 0
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def required_numeric_value(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return None
    return parsed if math.isfinite(parsed) else None


def required_int_value(value: Any) -> int | None:
    parsed = required_numeric_value(value)
    if parsed is None or not parsed.is_integer():
        return None
    return int(parsed)


def numeric_for(mapping: Any, key: str) -> float:
    if not isinstance(mapping, dict):
        return 0.0
    value = mapping.get(key) or 0
    parsed = required_numeric_value(value)
    if parsed is None:
        return 0.0
    return parsed


def required_numeric_for(mapping: Any, key: str) -> float | None:
    if not isinstance(mapping, dict) or key not in mapping:
        return None
    return required_numeric_value(mapping.get(key))


def required_int_for(mapping: Any, key: str) -> int | None:
    if not isinstance(mapping, dict) or key not in mapping:
        return None
    return required_int_value(mapping.get(key))


def required_string_list_for(mapping: Any, key: str) -> list[str] | None:
    if not isinstance(mapping, dict):
        return None
    value = mapping.get(key)
    if not isinstance(value, list) or not value:
        return None
    if any(not isinstance(item, str) or not item for item in value):
        return None
    return value


def positive_int_for(mapping: Any, key: str) -> int | None:
    value = required_int_for(mapping, key)
    if value is None or value <= 0:
        return None
    return value


def summed_agent_section_values(by_node: Any, section: str, keys: tuple[str, ...]) -> dict[str, float]:
    totals = {key: 0.0 for key in keys}
    if not isinstance(by_node, dict):
        return totals
    for detail in by_node.values():
        if not isinstance(detail, dict):
            continue
        values = detail.get(section)
        if not isinstance(values, dict):
            continue
        for key in keys:
            totals[key] += numeric_for(values, key)
    return totals


def positive_window_seconds(value: Any) -> bool:
    return window_seconds_value(value) is not None


def window_seconds_value(value: Any) -> int | None:
    parsed = required_int_value(value)
    if parsed is None:
        return None
    if not 1 <= parsed <= 300:
        return None
    return parsed


def validate_smoke_window_evidence(smoke: dict[str, Any]) -> list[str]:
    failures: list[str] = []
    for key in SMOKE_WINDOW_KEYS:
        if not positive_window_seconds(smoke.get(key)):
            failures.append(f"smoke {key} is missing or out of range")
    return failures


def method_has_status_count(method: Any, status_code: int) -> bool:
    if not isinstance(method, dict):
        return False
    for item in method.get("status_counts") or []:
        if not isinstance(item, dict):
            continue
        status = required_int_value(item.get("status"))
        count = required_int_value(item.get("count"))
        if status is None or count is None:
            continue
        if status == status_code and count > 0:
            return True
    return False


def latency_detail_summary_failures(detail: Any, detail_key: str) -> list[str]:
    prefix = f"smoke {detail_key}"
    failures: list[str] = []
    if not isinstance(detail, dict):
        return [f"{prefix} is missing or not an object"]
    counts: dict[str, int] = {}
    for key in (
        "sample_count",
        "sample_limit",
        "total_latency_samples",
        "matched_events",
        "scanned_events",
        "scan_limit",
        "window_sec",
        "method_summary_count",
        "method_summary_limit",
    ):
        parsed = required_int_for(detail, key)
        if parsed is None or parsed <= 0:
            failures.append(f"{prefix}.{key} is missing or not positive")
            continue
        counts[key] = parsed
    for key in ("samples_truncated", "scan_limited", "method_summaries_truncated"):
        if not isinstance(detail.get(key), bool):
            failures.append(f"{prefix}.{key} is missing or not bool")
    methods = detail.get("methods")
    if not isinstance(methods, list):
        failures.append(f"{prefix}.methods is missing or not an array")
        methods = []
    if len(counts) == 9:
        if counts["sample_count"] > counts["sample_limit"]:
            failures.append(
                f"{prefix}.sample_count={counts['sample_count']} exceeds sample_limit={counts['sample_limit']}",
            )
        if counts["total_latency_samples"] < counts["sample_count"]:
            failures.append(
                f"{prefix}.total_latency_samples={counts['total_latency_samples']} below sample_count={counts['sample_count']}",
            )
        if counts["total_latency_samples"] > counts["sample_count"] and detail.get("samples_truncated") is not True:
            failures.append(
                f"{prefix}.samples_truncated={detail.get('samples_truncated')!r} with total_latency_samples={counts['total_latency_samples']} above sample_count={counts['sample_count']}",
            )
        extra = detail.get("additional_result_count", 0)
        if type(extra) is not int or not 0 <= extra <= 63 * counts["matched_events"]:
            failures.append(f"{prefix}.additional_result_count is out of bounds")
            extra = 0
        if counts["total_latency_samples"] > counts["matched_events"] + extra:
            failures.append(
                f"{prefix}.total_latency_samples={counts['total_latency_samples']} exceeds matched_events={counts['matched_events']}",
            )
        if counts["matched_events"] > counts["scanned_events"]:
            failures.append(
                f"{prefix}.matched_events={counts['matched_events']} exceeds scanned_events={counts['scanned_events']}",
            )
        if counts["scanned_events"] > counts["scan_limit"]:
            failures.append(
                f"{prefix}.scanned_events={counts['scanned_events']} exceeds scan_limit={counts['scan_limit']}",
            )
        if len(methods) > counts["method_summary_count"]:
            failures.append(
                f"{prefix}.methods length={len(methods)} exceeds method_summary_count={counts['method_summary_count']}",
            )
        if len(methods) > counts["method_summary_limit"]:
            failures.append(
                f"{prefix}.methods length={len(methods)} exceeds method_summary_limit={counts['method_summary_limit']}",
            )
        if counts["method_summary_count"] > counts["method_summary_limit"] and detail.get("method_summaries_truncated") is not True:
            failures.append(
                f"{prefix}.method_summaries_truncated={detail.get('method_summaries_truncated')!r} with method_summary_count={counts['method_summary_count']} above method_summary_limit={counts['method_summary_limit']}",
            )
    latency_metrics: dict[str, float] = {}
    for key in ("avg_latency_ms", "p50_ms", "p95_ms", "p99_ms"):
        parsed = required_numeric_for(detail, key)
        if parsed is None or parsed <= 0:
            failures.append(f"{prefix}.{key} is missing or not positive")
            continue
        latency_metrics[key] = parsed
    if len(latency_metrics) == 4:
        if latency_metrics["p50_ms"] > latency_metrics["p95_ms"]:
            failures.append(
                f"{prefix}.p50_ms={format_latency_metric(latency_metrics['p50_ms'])} exceeds p95_ms={format_latency_metric(latency_metrics['p95_ms'])}",
            )
        if latency_metrics["p95_ms"] > latency_metrics["p99_ms"]:
            failures.append(
                f"{prefix}.p95_ms={format_latency_metric(latency_metrics['p95_ms'])} exceeds p99_ms={format_latency_metric(latency_metrics['p99_ms'])}",
            )
    return failures

def format_latency_metric(value: Any) -> str:
    try:
        return f"{float(value):g}"
    except (TypeError, ValueError):
        return "missing"


def latency_detail_summary(detail: Any) -> str:
    if not isinstance(detail, dict):
        return "avg:missing,p50:missing,p95:missing,p99:missing"
    return ",".join(
        (
            f"avg:{format_latency_metric(detail.get('avg_latency_ms'))}",
            f"p50:{format_latency_metric(detail.get('p50_ms'))}",
            f"p95:{format_latency_metric(detail.get('p95_ms'))}",
            f"p99:{format_latency_metric(detail.get('p99_ms'))}",
        ),
    )


def required_operations_for_protocol(spec: ProtocolSpec, protocol: str) -> tuple[str, ...]:
    for required_protocol, operations in spec.required_operations:
        if required_protocol == protocol:
            return operations
    return ()


def method_has_required_attributes(method: Any, protocol: str) -> bool:
    if not isinstance(method, dict):
        return False
    required_attributes = REQUIRED_DETAIL_ATTRIBUTES_BY_PROTOCOL.get(protocol)
    allowed_attributes = ALLOWED_DETAIL_ATTRIBUTES_BY_PROTOCOL.get(protocol)
    if not required_attributes or not allowed_attributes:
        return False
    attributes = method.get("attributes")
    if not isinstance(attributes, dict):
        return False
    allowed = set(allowed_attributes)
    if any(key not in allowed for key in attributes):
        return False
    for key in required_attributes:
        value = attributes.get(key)
        if value is None or str(value) == "":
            return False
    return True


def matching_latency_detail_method(detail: Any, protocol: str, operations: tuple[str, ...]) -> dict[str, Any] | None:
    if not isinstance(detail, dict):
        return None
    required_operations = set(operations)
    if not required_operations:
        return None
    methods = detail.get("methods")
    if not isinstance(methods, list):
        return None
    for method in methods:
        if not isinstance(method, dict):
            continue
        if method.get("protocol") != protocol:
            continue
        if method.get("method") not in required_operations:
            continue
        if positive_int_for(method, "total") is None:
            continue
        if not method_has_required_attributes(method, protocol):
            continue
        if method_has_status_count(method, 0):
            return method
    return None


def latency_detail_has_required_evidence(detail: Any, protocol: str, operations: tuple[str, ...]) -> bool:
    return matching_latency_detail_method(detail, protocol, operations) is not None


def validate_operation_counts(smoke: dict[str, Any], spec: ProtocolSpec) -> list[str]:
    failures: list[str] = []
    operation_counts = smoke.get("event_semantic_operation_counts")
    if not isinstance(operation_counts, dict):
        return ["smoke event_semantic_operation_counts is missing"]

    for protocol, operations in spec.required_operations:
        protocol_counts = operation_counts.get(protocol)
        if not isinstance(protocol_counts, dict):
            failures.append(f"smoke event_semantic_operation_counts.{protocol} is missing")
            continue
        for operation in operations:
            if positive_int_for(protocol_counts, operation) is None:
                failures.append(f"smoke event_semantic_operation_counts.{protocol}.{operation} is not positive")
    return failures


def operation_summary(smoke: dict[str, Any] | None, spec: ProtocolSpec) -> str:
    operation_counts = smoke.get("event_semantic_operation_counts") if smoke else {}
    parts: list[str] = []
    for protocol, operations in spec.required_operations:
        protocol_counts = operation_counts.get(protocol) if isinstance(operation_counts, dict) else {}
        values = ", ".join(f"{operation}:{count_for(protocol_counts, operation)}" for operation in operations)
        parts.append(f"{protocol}:{{{values}}}")
    return ", ".join(parts)


def detail_evidence_summary(smoke: dict[str, Any] | None, spec: ProtocolSpec) -> str:
    parts: list[str] = []
    for key in spec.latency_checks:
        detail_requirement = LATENCY_DETAIL_BY_CHECK.get(key)
        if not detail_requirement:
            continue
        detail_key, protocol = detail_requirement
        operations = required_operations_for_protocol(spec, protocol)
        detail = smoke.get(detail_key) if smoke else None
        method = matching_latency_detail_method(detail, protocol, operations)
        if not method:
            parts.append(f"{protocol}:missing")
            continue
        attributes = method.get("attributes") if isinstance(method, dict) else {}
        attr_keys = []
        if isinstance(attributes, dict):
            attr_keys = [
                key
                for key in REQUIRED_DETAIL_ATTRIBUTES_BY_PROTOCOL.get(protocol, ())
                if attributes.get(key) is not None and str(attributes.get(key)) != ""
            ]
        parts.append(
            f"{protocol}:{method.get('method', '')}[{','.join(attr_keys)}]"
            f" latency({latency_detail_summary(detail)})",
        )
    return ", ".join(parts)


def validate_smoke(smoke: dict[str, Any] | None, spec: ProtocolSpec) -> list[str]:
    failures: list[str] = []
    if smoke is None:
        return ["missing smoke summary"]

    checks = smoke.get("checks") or {}
    for key in CLEAN_CHECKS:
        if checks.get(key) is not True:
            failures.append(f"smoke check {key} is not true")
    for key in ZERO_CHECKS:
        if key not in checks:
            failures.append(f"smoke check {key} is missing")
            continue
        value = required_int_for(checks, key)
        if value is None or value != 0:
            failures.append(f"smoke check {key}={checks.get(key)!r}, want 0")
    for key in spec.latency_checks:
        if checks.get(key) is not True:
            failures.append(f"smoke check {key} is not true")
        detail_requirement = LATENCY_DETAIL_BY_CHECK.get(key)
        if not detail_requirement:
            failures.append(f"smoke check {key} has no latency detail mapping")
        else:
            detail_key, detail_protocol = detail_requirement
            detail = smoke.get(detail_key)
            required_operations = required_operations_for_protocol(spec, detail_protocol)
            detail_summary_failures = latency_detail_summary_failures(detail, detail_key)
            if detail_summary_failures:
                failures.extend(detail_summary_failures)
                failures.append(f"smoke {detail_key} lacks edge latency summary evidence")
            edge_window = window_seconds_value(smoke.get("edge_latency_window_sec"))
            detail_window = window_seconds_value(detail.get("window_sec") if isinstance(detail, dict) else None)
            if edge_window is not None and detail_window is not None and detail_window != edge_window:
                failures.append(
                    f"smoke {detail_key}.window_sec={detail_window}, want edge_latency_window_sec={edge_window}",
                )
            if not latency_detail_has_required_evidence(detail, detail_protocol, required_operations):
                failures.append(
                    f"smoke {detail_key}.methods[] lacks {detail_protocol} required operation/status/attributes evidence",
                )
    failures.extend(validate_smoke_window_evidence(smoke))
    failures.extend(validate_operation_counts(smoke, spec))

    topology_counts = smoke.get("topology_protocol_counts") or {}
    semantic_counts = smoke.get("event_semantic_protocol_counts") or {}
    optional_window = smoke.get("optional_protocol_window")
    optional_expectations = smoke.get("optional_protocol_expectations")

    for label in spec.semantic_labels:
        if positive_int_for(topology_counts, label) is None:
            failures.append(f"smoke topology_protocol_counts.{label} is not positive")
        if positive_int_for(semantic_counts, label) is None:
            failures.append(f"smoke event_semantic_protocol_counts.{label} is not positive")
        if optional_window is None:
            failures.append("smoke optional_protocol_window is missing")
            break
        if not isinstance(optional_window, dict):
            failures.append("smoke optional_protocol_window is not an object")
            break
        window = optional_window.get(label)
        if not isinstance(window, dict):
            failures.append(f"smoke optional_protocol_window.{label} is missing")
            continue
        if window.get("state") != "expected_semantic_events":
            failures.append(f"smoke optional_protocol_window.{label}.state={window.get('state')!r}")
        if positive_int_for(window, "semantic_event_count") is None:
            failures.append(f"smoke optional_protocol_window.{label}.semantic_event_count is not positive")
        if positive_int_for(window, "topology_edge_count") is None:
            failures.append(f"smoke optional_protocol_window.{label}.topology_edge_count is not positive")

    for label in spec.smoke_expectations:
        if optional_expectations is None:
            failures.append("smoke optional_protocol_expectations is missing")
            break
        if not isinstance(optional_expectations, dict):
            failures.append("smoke optional_protocol_expectations is not an object")
            break
        if label not in optional_expectations:
            failures.append(f"smoke optional_protocol_expectations.{label} is missing")
        elif optional_expectations.get(label) is not True:
            failures.append(f"smoke optional_protocol_expectations.{label} is not true")

    for key in (
        "missing_expected_optional_protocols",
        "unexpected_optional_api_events",
        "stale_optional_topology_edges",
    ):
        failures.extend(validate_empty_mapping(smoke.get(key), key))
    failures.extend(
        validate_empty_list(smoke.get("semantic_status_code_violations"), "semantic_status_code_violations"),
    )
    failures.extend(
        validate_empty_list(smoke.get("kafka_status_code_violations"), "kafka_status_code_violations"),
    )
    if type(smoke.get("observation_contract_version")) is not int or smoke["observation_contract_version"] != 1:
        failures.append("smoke observation_contract_version is missing or unsupported")
    failures.extend(validate_empty_list(smoke.get("observation_contract_violations"), "observation_contract_violations"))
    for label in spec.semantic_labels:
        if label not in ("amqp", "nats"):
            continue
        for field in ("observation_event_protocol_counts", "observation_topology_protocol_counts"):
            counts = smoke.get(field)
            if not isinstance(counts, dict) or positive_int_for(counts, label) is None:
                failures.append(f"smoke {field}.{label} is not positive")

    return failures


def validate_overhead(
    overhead: dict[str, Any] | None,
    spec: ProtocolSpec,
    max_drop_delta: int,
    allow_ssl_events: bool,
    require_resource_thresholds: bool,
) -> list[str]:
    failures: list[str] = []
    if overhead is None:
        return ["missing overhead summary"]

    if overhead.get("protocol") != spec.overhead_protocol:
        failures.append(
            f"overhead protocol={overhead.get('protocol')!r}, want {spec.overhead_protocol!r}",
        )
    if overhead.get("failures"):
        failures.append(f"overhead failures={overhead.get('failures')!r}")
    observed_max_drop_delta = required_numeric_for(overhead, "max_drop_delta")
    if observed_max_drop_delta is None:
        failures.append("overhead max_drop_delta is missing or not numeric")
    elif observed_max_drop_delta < 0:
        failures.append(f"overhead max_drop_delta={overhead.get('max_drop_delta')}, want >= 0")
    elif observed_max_drop_delta > max_drop_delta:
        failures.append(f"overhead max_drop_delta={overhead.get('max_drop_delta')}, want <= {max_drop_delta}")
    if numeric_for(overhead, "duration_seconds") <= 0:
        failures.append("overhead duration_seconds is not positive")
    verdict = overhead.get("verdict")
    if not isinstance(verdict, dict):
        failures.append("overhead verdict is missing")
    else:
        if verdict.get("status") != "pass":
            failures.append(f"overhead verdict.status={verdict.get('status')!r}, want 'pass'")
        for key in ("primary_cause", "reason", "action"):
            if not verdict.get(key):
                failures.append(f"overhead verdict.{key} is missing")

    agents = overhead.get("agents")
    if not isinstance(agents, dict):
        failures.append("overhead agents is missing")
        agents = {}

    agent_counts: dict[str, int | None] = {}
    for key in ("before_connected", "before_total", "after_connected", "after_total"):
        value = required_int_for(agents, key)
        agent_counts[key] = value
        if value is None or value < 0:
            failures.append(f"overhead agents.{key} is missing or not a non-negative integer")
    for key in ("before_total", "after_total"):
        value = agent_counts.get(key)
        if value is not None and value <= 0:
            failures.append(f"overhead agents.{key} is not positive")

    expected_connected_agents = None
    if overhead.get("expected_connected_agents") is not None:
        expected_connected_agents = required_int_for(overhead, "expected_connected_agents")
        if expected_connected_agents is None or expected_connected_agents <= 0:
            failures.append("overhead expected_connected_agents is not a positive integer")
            expected_connected_agents = None

    before_expected = expected_connected_agents or agent_counts.get("before_total")
    after_expected = expected_connected_agents or agent_counts.get("after_total")
    if (
        agent_counts.get("before_connected") is not None
        and before_expected is not None
        and agent_counts.get("before_connected") != before_expected
    ):
        expected_label = "expected_connected_agents" if expected_connected_agents is not None else "before_total"
        failures.append(f"overhead before_connected does not match {expected_label}")
    if (
        agent_counts.get("after_connected") is not None
        and after_expected is not None
        and agent_counts.get("after_connected") != after_expected
    ):
        expected_label = "expected_connected_agents" if expected_connected_agents is not None else "after_total"
        failures.append(f"overhead after_connected does not match {expected_label}")
    if expected_connected_agents is not None:
        for key in ("before_total", "after_total"):
            total = agent_counts.get(key)
            if total is not None and expected_connected_agents > total:
                failures.append(f"overhead expected_connected_agents exceeds agents.{key}")
    if (
        agent_counts.get("before_total") is not None
        and agent_counts.get("after_total") is not None
        and agent_counts.get("before_total") != agent_counts.get("after_total")
    ):
        failures.append("overhead before_total does not match after_total")
    before_nodes = required_string_list_for(agents, "before_nodes")
    after_nodes = required_string_list_for(agents, "after_nodes")
    if before_nodes is None:
        failures.append("overhead agents.before_nodes is missing or not a non-empty string list")
    if after_nodes is None:
        failures.append("overhead agents.after_nodes is missing or not a non-empty string list")
    if before_nodes is not None and len(set(before_nodes)) != len(before_nodes):
        failures.append("overhead agents.before_nodes contains duplicate nodes")
    if after_nodes is not None and len(set(after_nodes)) != len(after_nodes):
        failures.append("overhead agents.after_nodes contains duplicate nodes")
    if (
        before_nodes is not None
        and agent_counts.get("before_total") is not None
        and len(before_nodes) != agent_counts["before_total"]
    ):
        failures.append(f"overhead agents.before_nodes count={len(before_nodes)}, want before_total={agent_counts['before_total']}")
    if (
        after_nodes is not None
        and agent_counts.get("after_total") is not None
        and len(after_nodes) != agent_counts["after_total"]
    ):
        failures.append(f"overhead agents.after_nodes count={len(after_nodes)}, want after_total={agent_counts['after_total']}")
    if before_nodes is not None and after_nodes is not None and set(before_nodes) != set(after_nodes):
        failures.append(
            "overhead agent node set changed during overhead window: "
            f"before={sorted(before_nodes)!r}, after={sorted(after_nodes)!r}",
        )

    by_node = agents.get("by_node") or {}
    if not isinstance(by_node, dict) or not by_node:
        failures.append("overhead agents.by_node is empty")
    elif agent_counts.get("after_total") is not None and len(by_node) != agent_counts["after_total"]:
        failures.append(f"overhead agents.by_node count={len(by_node)}, want after_total={agent_counts['after_total']}")
    if isinstance(by_node, dict) and by_node and after_nodes is not None and set(by_node) != set(after_nodes):
        failures.append(
            "overhead agents.by_node nodes do not match after_nodes: "
            f"by_node={sorted(by_node)!r}, after_nodes={sorted(after_nodes)!r}",
        )
    connected_nodes: set[str] = set()
    for node, detail in by_node.items():
        if not isinstance(detail, dict):
            failures.append(f"overhead agent {node} detail is not an object")
            continue
        connected = detail.get("connected")
        if not isinstance(connected, bool):
            failures.append(f"overhead agent {node} connected is not boolean")
        elif connected:
            connected_nodes.add(node)
        elif expected_connected_agents is None:
            failures.append(f"overhead agent {node} is not connected")
        delta = detail.get("delta") or {}
        if not isinstance(delta, dict):
            failures.append(f"overhead agent {node} delta is not an object")
            delta = {}
        for key in AGENT_DELTA_KEYS:
            if key not in delta:
                failures.append(f"overhead agent {node} delta.{key} is missing")
                continue
            value = required_numeric_for(delta, key)
            if value is None:
                failures.append(f"overhead agent {node} delta.{key} is not numeric")
            elif value < 0:
                failures.append(f"overhead agent {node} delta.{key}={delta.get(key)}, want >= 0")
        for key in DROP_DELTA_KEYS:
            value = required_numeric_for(delta, key)
            if value is not None and value > max_drop_delta:
                failures.append(f"overhead agent {node} delta.{key}={delta.get(key)}, want <= {max_drop_delta}")
        ssl_events = required_numeric_for(delta, "bpf_ssl_events_submitted")
        if not allow_ssl_events and ssl_events is not None and ssl_events != 0:
            failures.append(f"overhead agent {node} delta.bpf_ssl_events_submitted={delta.get('bpf_ssl_events_submitted')}, want 0")
        rates = detail.get("rates") or {}
        if not isinstance(rates, dict):
            failures.append(f"overhead agent {node} rates is not an object")
            rates = {}
        for key in AGENT_RATE_KEYS:
            if key not in rates:
                failures.append(f"overhead agent {node} rates.{key} is missing")
                continue
            value = required_numeric_for(rates, key)
            if value is None:
                failures.append(f"overhead agent {node} rates.{key} is not numeric")
            elif value < 0:
                failures.append(f"overhead agent {node} rates.{key}={rates.get(key)}, want >= 0")

    if (
        agent_counts.get("after_connected") is not None
        and len(connected_nodes) != agent_counts["after_connected"]
    ):
        failures.append(
            f"overhead agents.by_node connected count={len(connected_nodes)}, "
            f"want after_connected={agent_counts['after_connected']}",
        )

    delta_totals = summed_agent_section_values(by_node, "delta", POSITIVE_OVERHEAD_DELTA_KEYS)
    for key, total in delta_totals.items():
        if total <= 0:
            failures.append(f"overhead aggregate delta.{key} is not positive")
    rate_totals = summed_agent_section_values(by_node, "rates", POSITIVE_OVERHEAD_RATE_KEYS)
    for key, total in rate_totals.items():
        if total <= 0:
            failures.append(f"overhead aggregate rates.{key} is not positive")

    server_delta = overhead.get("server_delta")
    if not isinstance(server_delta, dict):
        failures.append("overhead server_delta is missing")
        server_delta = {}
    for key in SERVER_DROP_KEYS:
        value = required_numeric_for(server_delta, key)
        if value is None:
            failures.append(f"overhead server_delta.{key} is missing or not numeric")
        elif value < 0:
            failures.append(f"overhead server_delta.{key}={server_delta.get(key)}, want >= 0")
        elif value > max_drop_delta:
            failures.append(f"overhead server_delta.{key}={server_delta.get(key)}, want <= {max_drop_delta}")

    raw_resources = overhead.get("resources")
    resources = raw_resources if isinstance(raw_resources, dict) else {}
    thresholds = resources.get("thresholds") or {}
    if require_resource_thresholds and not has_resource_thresholds(thresholds):
        failures.append("overhead resources.thresholds missing required CPU/memory budget")
    if require_resource_thresholds:
        expected_resource_agents = expected_connected_agents or agent_counts.get("after_total")
        expected_resource_nodes = connected_nodes if expected_connected_agents is not None else (
            set(after_nodes) if after_nodes is not None else None
        )
        failures.extend(
            validate_resource_samples(
                raw_resources,
                "overhead",
                expected_agent_count=expected_resource_agents,
                expected_agent_nodes=expected_resource_nodes,
            ),
        )
    if resources.get("failures"):
        failures.append(f"overhead resource failures={resources.get('failures')!r}")

    return failures


def validate_soak(
    soak: dict[str, Any] | None,
    spec: ProtocolSpec,
    max_drop_delta: int,
    require_soak: bool,
    require_resource_thresholds: bool,
) -> list[str]:
    failures: list[str] = []
    if soak is None:
        if require_soak:
            return ["missing soak summary"]
        return []

    if soak.get("status") != "pass":
        failures.append(f"soak status={soak.get('status')!r}, want 'pass'")
    if soak.get("protocol") != spec.overhead_protocol:
        failures.append(f"soak protocol={soak.get('protocol')!r}, want {spec.overhead_protocol!r}")
    if soak.get("failures"):
        failures.append(f"soak failures={soak.get('failures')!r}")
    duration = required_numeric_for(soak, "duration_seconds")
    if duration is None or duration <= 0:
        failures.append("soak duration_seconds is not positive")
    observed_max_drop_delta = required_numeric_for(soak, "max_drop_delta")
    if observed_max_drop_delta is None:
        failures.append("soak max_drop_delta is missing or not numeric")
    elif observed_max_drop_delta < 0:
        failures.append(f"soak max_drop_delta={soak.get('max_drop_delta')}, want >= 0")
    elif observed_max_drop_delta > max_drop_delta:
        failures.append(f"soak max_drop_delta={soak.get('max_drop_delta')}, want <= {max_drop_delta}")

    overhead = soak.get("overhead") or {}
    if overhead.get("protocol") != spec.overhead_protocol:
        failures.append(f"soak overhead.protocol={overhead.get('protocol')!r}, want {spec.overhead_protocol!r}")
    if require_resource_thresholds and not has_resource_thresholds(overhead.get("resource_thresholds")):
        failures.append("soak overhead.resource_thresholds missing required CPU/memory budget")

    restart = soak.get("restart_check")
    if not isinstance(restart, dict):
        failures.append("soak restart_check is missing")
    else:
        if restart.get("identity_checked") is not True:
            failures.append("soak restart_check.identity_checked is not true")
        checked_pods = required_int_for(restart, "checked_pods")
        if checked_pods is None or checked_pods <= 0:
            failures.append("soak restart_check.checked_pods is not positive")
        checked_containers = required_int_for(restart, "checked_containers")
        if checked_containers is None or checked_containers <= 0:
            failures.append("soak restart_check.checked_containers is not positive")
        if "failures" not in restart:
            failures.append("soak restart_check.failures is missing")
        elif not isinstance(restart.get("failures"), list):
            failures.append("soak restart_check.failures is not a list")
        elif restart.get("failures"):
            failures.append(f"soak restart failures={restart.get('failures')!r}")

    smoke = soak.get("smoke") or {}
    if smoke.get("enabled") is not True:
        failures.append("soak smoke.enabled is not true")
    expectations = smoke.get("expectations") or {}
    for key in spec.soak_expectations:
        if not isinstance(expectations, dict) or key not in expectations:
            failures.append(f"soak smoke.expectations.{key} is missing")
        elif expectations.get(key) is not True:
            failures.append(f"soak smoke.expectations.{key} is not true")

    return failures


def validate_cleanup(cleanup: dict[str, Any] | None, spec: ProtocolSpec) -> list[str]:
    failures: list[str] = []
    if cleanup is None:
        return ["missing protocol cleanup summary"]

    if cleanup.get("protocol") != spec.cleanup_protocol:
        failures.append(
            f"cleanup protocol={cleanup.get('protocol')!r}, want {spec.cleanup_protocol!r}",
        )
    if cleanup.get("config_key") != spec.cleanup_config_key:
        failures.append(
            f"cleanup config_key={cleanup.get('config_key')!r}, want {spec.cleanup_config_key!r}",
        )
    if cleanup.get("config_disabled") is not True:
        failures.append("cleanup config_disabled is not true")
    if cleanup.get("config_value") != "false":
        failures.append(f"cleanup config_value={cleanup.get('config_value')!r}, want 'false'")

    if cleanup.get("agent_bpf_protocol_filter_checked") is not True:
        failures.append("cleanup agent_bpf_protocol_filter_checked is not true")
    if cleanup.get("agent_bpf_protocol_filter_expected") != DEFAULT_BPF_PROTOCOL_FILTER:
        failures.append(
            "cleanup agent_bpf_protocol_filter_expected="
            f"{cleanup.get('agent_bpf_protocol_filter_expected')!r}, want {DEFAULT_BPF_PROTOCOL_FILTER!r}",
        )
    if cleanup.get("agent_bpf_protocol_filter_default") is not True:
        failures.append("cleanup agent_bpf_protocol_filter_default is not true")
    if cleanup.get("failures"):
        failures.append(f"cleanup failures={cleanup.get('failures')!r}")
    if cleanup.get("agent_bpf_protocol_filter_errors"):
        failures.append(
            "cleanup agent_bpf_protocol_filter_errors="
            f"{cleanup.get('agent_bpf_protocol_filter_errors')!r}",
        )

    filters = cleanup.get("agent_bpf_protocol_filters") or {}
    if not isinstance(filters, dict) or not filters:
        failures.append("cleanup agent_bpf_protocol_filters is empty")
    elif any(value != DEFAULT_BPF_PROTOCOL_FILTER for value in filters.values()):
        failures.append(f"cleanup agent_bpf_protocol_filters={filters!r}")

    return failures


def main() -> int:
    args = parse_args()
    spec = PROTOCOLS[args.protocol]
    objects = extract_json_objects(read_log(args.log))
    if not objects:
        print("[protocol-gate] FAIL: no JSON summaries found", file=sys.stderr)
        return 1

    smoke = last_matching(objects, is_smoke_summary)
    overhead = last_matching(objects, is_overhead_summary)
    soak = last_matching(objects, is_soak_summary)
    cleanup = last_matching(objects, is_cleanup_summary)

    failures: list[str] = []
    failures.extend(validate_smoke(smoke, spec))
    failures.extend(
        validate_overhead(
            overhead,
            spec,
            args.max_drop_delta,
            args.allow_ssl_events,
            args.require_resource_thresholds,
        ),
    )
    failures.extend(
        validate_soak(
            soak,
            spec,
            args.max_drop_delta,
            args.require_soak,
            args.require_resource_thresholds,
        ),
    )
    failures.extend(validate_cleanup(cleanup, spec))

    if failures:
        print(f"[protocol-gate] FAIL protocol={spec.name}", file=sys.stderr)
        for failure in failures:
            print(f"  - {failure}", file=sys.stderr)
        return 1

    semantic_counts = smoke.get("event_semantic_protocol_counts") if smoke else {}
    topology_counts = smoke.get("topology_protocol_counts") if smoke else {}
    print(
        "[protocol-gate] PASS "
        f"protocol={spec.name} "
        f"semantic={{{', '.join(f'{label}:{count_for(semantic_counts, label)}' for label in spec.semantic_labels)}}} "
        f"topology={{{', '.join(f'{label}:{count_for(topology_counts, label)}' for label in spec.semantic_labels)}}} "
        f"operations={{{operation_summary(smoke, spec)}}} "
        f"details={{{detail_evidence_summary(smoke, spec)}}} "
        f"overhead_protocol={spec.overhead_protocol} "
        f"soak={'present' if soak is not None else 'absent'} "
        f"cleanup={'present' if cleanup is not None else 'absent'}",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
