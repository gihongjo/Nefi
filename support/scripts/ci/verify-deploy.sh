#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$ROOT_DIR"

KUBECTL="${KUBECTL:-kubectl}"
AGENT_IMAGE="${AGENT_IMAGE:-}"
SERVER_IMAGE="${SERVER_IMAGE:-}"
DEMO_WORKLOADS_FILE="${DEMO_WORKLOADS_FILE:-support/deploy/demo-workloads.yaml}"
OWNER_DEMO_WORKLOADS_FILE="${OWNER_DEMO_WORKLOADS_FILE:-support/deploy/demo-owner-workloads.yaml}"
COLLECTOR_NETWORK_POLICY_FILE="${COLLECTOR_NETWORK_POLICY_FILE:-support/deploy/network-policy-collector-agent-only.example.yaml}"

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT

for manifest in agent-daemonset.yaml server-deployment.yaml; do
  if ! cmp -s "support/deploy/${manifest}" "support/deploy/base/${manifest}"; then
    echo "[ci] support/deploy/${manifest} and support/deploy/base/${manifest} differ" >&2
    echo "[ci] keep the compatibility flat YAML in sync with the kustomize base" >&2
    exit 1
  fi
done

render() {
  local path="$1"
  local out="$2"
  echo "[ci] rendering ${path}"
  "$KUBECTL" kustomize "$path" > "$out"
}

require_text() {
  local file="$1"
  local text="$2"
  local reason="$3"
  if ! grep -Fq -- "$text" "$file"; then
    echo "[ci] missing ${reason}: ${text}" >&2
    return 1
  fi
}

reject_text() {
  local file="$1"
  local text="$2"
  local reason="$3"
  if grep -Fq -- "$text" "$file"; then
    echo "[ci] unexpected ${reason}: ${text}" >&2
    return 1
  fi
}

extract_config_value() {
  local file="$1"
  local key="$2"
  awk -v key="${key}:" '
    $1 == key {
      sub(/^[^:]+:[[:space:]]*/, "", $0)
      gsub(/^"|"$/, "", $0)
      print
      exit
    }
  ' "$file"
}

csv_contains() {
  local csv="$1"
  local expected="$2"
  local value
  local -a values

  IFS=',' read -r -a values <<<"$csv"
  for value in "${values[@]}"; do
    value="${value#"${value%%[![:space:]]*}"}"
    value="${value%"${value##*[![:space:]]}"}"
    if [[ "$value" == "$expected" ]]; then
      return 0
    fi
  done
  return 1
}

require_csv_value() {
  local csv="$1"
  local expected="$2"
  local reason="$3"

  if ! csv_contains "$csv" "$expected"; then
    echo "[ci] missing ${reason}: ${expected}" >&2
    return 1
  fi
}

require_positive_int() {
  local value="$1"
  local reason="$2"

  if [[ ! "$value" =~ ^[1-9][0-9]*$ ]]; then
    echo "[ci] ${reason} must be a positive integer, got: ${value:-<empty>}" >&2
    return 1
  fi
}

require_nonnegative_int() {
  local value="$1"
  local reason="$2"

  if [[ ! "$value" =~ ^[0-9]+$ ]]; then
    echo "[ci] ${reason} must be a non-negative integer, got: ${value:-<empty>}" >&2
    return 1
  fi
}

require_percent_up_to_90() {
  local value="$1"
  local reason="$2"

  if [[ ! "$value" =~ ^[0-9]+$ ]] || (( value > 90 )); then
    echo "[ci] ${reason} must be an integer between 0 and 90, got: ${value:-<empty>}" >&2
    return 1
  fi
}

require_duration() {
  local value="$1"
  local reason="$2"

  if [[ -z "$value" || "$value" =~ ^0+([a-zA-Zµ]+)?$ || "$value" == -* ]]; then
    echo "[ci] ${reason} must be a positive duration, got: ${value:-<empty>}" >&2
    return 1
  fi
}

require_bool() {
  local value="$1"
  local reason="$2"

  if [[ "$value" != "true" && "$value" != "false" ]]; then
    echo "[ci] ${reason} must be true or false, got: ${value:-<empty>}" >&2
    return 1
  fi
}

reject_system_grpc_targets() {
  local targets="$1"
  local target namespace system_namespace
  local -a values
  local system_namespaces=(
    kube-system
    kube-public
    kube-node-lease
    nefi
    calico-system
    tigera-operator
  )

  IFS=',' read -r -a values <<<"$targets"
  for target in "${values[@]}"; do
    target="${target#"${target%%[![:space:]]*}"}"
    target="${target%"${target##*[![:space:]]}"}"
    [[ -n "$target" ]] || continue
    if [[ "$target" != */* ]]; then
      echo "[ci] grpc_uprobe_targets entries must be namespace/workload: ${target}" >&2
      return 1
    fi
    namespace="${target%%/*}"
    for system_namespace in "${system_namespaces[@]}"; do
      if [[ "$namespace" == "$system_namespace" ]]; then
        echo "[ci] grpc_uprobe_targets must not target system/CNI namespace: ${target}" >&2
        return 1
      fi
    done
  done
}

client_dry_run() {
  local file="$1"
  echo "[ci] kubectl client dry-run: ${file}"
  "$KUBECTL" apply --dry-run=client --validate=false -f "$file" >/dev/null
}

server_dry_run() {
  local file="$1"
  if [[ "${NEFI_K8S_SERVER_DRY_RUN:-0}" != "1" ]]; then
    return 0
  fi
  echo "[ci] kubectl server dry-run: ${file}"
  "$KUBECTL" apply --dry-run=server -f "$file" >/dev/null
}

extract_component_image() {
  local file="$1"
  local component="$2"
  local reason="$3"
  local image
  image="$(
    awk -v component="$component" '
      $1 == "image:" {
        name = $2
        sub(/^.*\//, "", name)
        if (name ~ ("^" component ":")) {
          print $2
          exit
        }
      }
    ' "$file"
  )"
  if [[ -z "$image" ]]; then
    echo "[ci] missing ${reason} in ${file}" >&2
    return 1
  fi
  printf '%s\n' "$image"
}

reject_latest_image() {
  local image="$1"
  local reason="$2"
  if [[ "$image" == *":latest" ]]; then
    echo "[ci] ${reason} must not use latest tag: ${image}" >&2
    return 1
  fi
}

require_digest_manifest_images() {
  local file="$1"
  local reason="$2"
  local unpinned_images

  unpinned_images="$(
    awk '
      $1 == "image:" && $2 !~ /@sha256:[0-9a-f]{64}$/ {
        print $2
      }
    ' "$file"
  )"
  if [[ -n "$unpinned_images" ]]; then
    echo "[ci] ${reason} images must be digest-pinned:" >&2
    echo "$unpinned_images" >&2
    return 1
  fi
}

require_agent_settings() {
  local file="$1"
  local trace_scope
  local exclude_namespaces
  local deny_processes
  local enable_grpc_uprobe
  local grpc_uprobe_targets
  local enable_sql_semantic
  local enable_kafka_semantic
  local enable_amqp_semantic
  local enable_nats_semantic
  local enable_mongo_semantic
  local enable_cassandra_semantic
  local allowed_pid_refresh_interval
  local grpc_uprobe_scan_interval
  local conn_scan_interval
  local sender_queue_size
  local go_memory_limit_percent

  require_text "$file" "name: nefi-agent-config" "agent settings ConfigMap"
  require_text "$file" "trace_scope:" "agent trace scope setting"
  require_text "$file" "exclude_namespaces:" "agent namespace exclude setting"
  require_text "$file" "deny_processes:" "agent process deny setting"
  require_text "$file" "allowed_pid_refresh_interval:" "agent PID refresh setting"
  require_text "$file" "grpc_uprobe_scan_interval:" "agent gRPC uprobe scan interval setting"
  require_text "$file" "conn_scan_interval:" "agent connection scan interval setting"
  require_text "$file" "sender_queue_size:" "agent sender queue size setting"
  require_text "$file" "go_memory_limit_percent:" "agent Go memory limit percent setting"
  require_text "$file" "enable_grpc_uprobe:" "agent gRPC uprobe enable setting"
  require_text "$file" "grpc_uprobe_targets:" "agent gRPC uprobe target setting"
  require_text "$file" "enable_sql_semantic:" "agent SQL semantic enable setting"
  require_text "$file" "enable_kafka_semantic:" "agent Kafka semantic enable setting"
  require_text "$file" "enable_amqp_semantic:" "agent AMQP semantic enable setting"
  require_text "$file" "enable_nats_semantic:" "agent NATS semantic enable setting"
  require_text "$file" "enable_mongo_semantic:" "agent Mongo semantic enable setting"
  require_text "$file" "enable_cassandra_semantic:" "agent Cassandra semantic enable setting"
  require_text "$file" '--trace-scope=$(NEFI_TRACE_SCOPE)' "agent trace scope arg"
  require_text "$file" '--exclude-namespaces=$(NEFI_EXCLUDE_NAMESPACES)' "agent namespace exclude arg"
  require_text "$file" '--deny-processes=$(NEFI_DENY_PROCESSES)' "agent process deny arg"
  require_text "$file" '--allowed-pid-refresh-interval=$(NEFI_ALLOWED_PID_REFRESH_INTERVAL)' "agent PID refresh arg"
  require_text "$file" '--grpc-uprobe-scan-interval=$(NEFI_GRPC_UPROBE_SCAN_INTERVAL)' "agent gRPC uprobe scan interval arg"
  require_text "$file" '--conn-scan-interval=$(NEFI_CONN_SCAN_INTERVAL)' "agent connection scan interval arg"
  require_text "$file" '--sender-queue-size=$(NEFI_SENDER_QUEUE_SIZE)' "agent sender queue size arg"
  require_text "$file" '--go-memory-limit-percent=$(NEFI_GO_MEMORY_LIMIT_PERCENT)' "agent Go memory limit percent arg"
  require_text "$file" 'name: NEFI_CONTAINER_MEMORY_LIMIT_BYTES' "agent container memory limit env"
  require_text "$file" 'resource: limits.memory' "agent container memory limit resource reference"
  require_text "$file" '--enable-grpc-uprobe=$(NEFI_ENABLE_GRPC_UPROBE)' "agent gRPC uprobe enable arg"
  require_text "$file" '--grpc-uprobe-targets=$(NEFI_GRPC_UPROBE_TARGETS)' "agent gRPC uprobe target arg"
  require_text "$file" '--enable-sql-semantic=$(NEFI_ENABLE_SQL_SEMANTIC)' "agent SQL semantic enable arg"
  require_text "$file" '--enable-kafka-semantic=$(NEFI_ENABLE_KAFKA_SEMANTIC)' "agent Kafka semantic enable arg"
  require_text "$file" '--enable-amqp-semantic=$(NEFI_ENABLE_AMQP_SEMANTIC)' "agent AMQP semantic enable arg"
  require_text "$file" '--enable-nats-semantic=$(NEFI_ENABLE_NATS_SEMANTIC)' "agent NATS semantic enable arg"
  require_text "$file" '--enable-mongo-semantic=$(NEFI_ENABLE_MONGO_SEMANTIC)' "agent Mongo semantic enable arg"
  require_text "$file" '--enable-cassandra-semantic=$(NEFI_ENABLE_CASSANDRA_SEMANTIC)' "agent Cassandra semantic enable arg"
  require_text "$file" '--server-addr=nefi-collector.nefi.svc.cluster.local:9090' "agent collector service address"
  require_text "$file" '--enable-openssl-uprobe=false' "agent OpenSSL uprobe disabled arg"
  require_text "$file" '--tls-uprobe-targets=' "agent TLS uprobe fail-closed target arg"
  require_text "$file" '--dangerously-enable-gotls-uprobe=false' "agent Go TLS uprobe disabled arg"
  require_text "$file" '--log-payload=false' "agent payload logging disabled arg"
  require_text "$file" '--http-body=$(NEFI_HTTP_BODY)' "agent HTTP body capture arg"
  require_text "$file" '--http-body-ring-mib=$(NEFI_HTTP_BODY_RING_MIB)' "agent HTTP body ring size arg"
  require_bool "$(extract_config_value "$file" http_body)" "http_body"
  case "$(extract_config_value "$file" http_body_ring_mib)" in
    1|2|4|8|16|32) ;;
    *) echo "invalid http_body_ring_mib" >&2; exit 1 ;;
  esac
  reject_text "$file" '--server-addr=nefi-server.nefi.svc.cluster.local:9090' "agent connection to HTTP/UI service"
  reject_text "$file" '--send-payload' "agent raw payload forwarding arg"

  trace_scope="$(extract_config_value "$file" trace_scope)"
  exclude_namespaces="$(extract_config_value "$file" exclude_namespaces)"
  deny_processes="$(extract_config_value "$file" deny_processes)"
  enable_grpc_uprobe="$(extract_config_value "$file" enable_grpc_uprobe)"
  grpc_uprobe_targets="$(extract_config_value "$file" grpc_uprobe_targets)"
  enable_sql_semantic="$(extract_config_value "$file" enable_sql_semantic)"
  enable_kafka_semantic="$(extract_config_value "$file" enable_kafka_semantic)"
  enable_amqp_semantic="$(extract_config_value "$file" enable_amqp_semantic)"
  enable_nats_semantic="$(extract_config_value "$file" enable_nats_semantic)"
  enable_mongo_semantic="$(extract_config_value "$file" enable_mongo_semantic)"
  enable_cassandra_semantic="$(extract_config_value "$file" enable_cassandra_semantic)"
  allowed_pid_refresh_interval="$(extract_config_value "$file" allowed_pid_refresh_interval)"
  grpc_uprobe_scan_interval="$(extract_config_value "$file" grpc_uprobe_scan_interval)"
  conn_scan_interval="$(extract_config_value "$file" conn_scan_interval)"
  sender_queue_size="$(extract_config_value "$file" sender_queue_size)"
  go_memory_limit_percent="$(extract_config_value "$file" go_memory_limit_percent)"

  if [[ "$trace_scope" != "all-app-namespaces" ]]; then
    echo "[ci] trace_scope must remain all-app-namespaces for MVP topology coverage, got: ${trace_scope}" >&2
    return 1
  fi

  for namespace in kube-system kube-public kube-node-lease nefi calico-system tigera-operator; do
    require_csv_value "$exclude_namespaces" "$namespace" "excluded namespace"
  done
  for process in calico\* kubelet containerd containerd-shim\* dockerd etcd kube-proxy coredns kube-apiserver kube-controller-manager kube-scheduler; do
    require_csv_value "$deny_processes" "$process" "denied process"
  done
  require_duration "$allowed_pid_refresh_interval" "allowed_pid_refresh_interval"
  require_duration "$grpc_uprobe_scan_interval" "grpc_uprobe_scan_interval"
  require_duration "$conn_scan_interval" "conn_scan_interval"
  require_positive_int "$sender_queue_size" "sender_queue_size"
  require_percent_up_to_90 "$go_memory_limit_percent" "go_memory_limit_percent"
  require_bool "$enable_grpc_uprobe" "enable_grpc_uprobe"
  require_bool "$enable_sql_semantic" "enable_sql_semantic"
  require_bool "$enable_kafka_semantic" "enable_kafka_semantic"
  require_bool "$enable_amqp_semantic" "enable_amqp_semantic"
  require_bool "$enable_nats_semantic" "enable_nats_semantic"
  require_bool "$enable_mongo_semantic" "enable_mongo_semantic"
  require_bool "$enable_cassandra_semantic" "enable_cassandra_semantic"
  reject_system_grpc_targets "$grpc_uprobe_targets"
}

require_server_settings() {
  local file="$1"
  local store_capacity
  local conn_hint_ttl
  local websocket_max_clients

  require_text "$file" "name: nefi-server-config" "server settings ConfigMap"
  require_text "$file" "store_capacity:" "server store capacity setting"
  require_text "$file" "conn_hint_ttl:" "server connection hint TTL setting"
  require_text "$file" "websocket_max_clients:" "server WebSocket max clients setting"
  require_text "$file" '--capacity=$(NEFI_STORE_CAPACITY)' "server store capacity arg"
  require_text "$file" '--conn-hint-ttl=$(NEFI_CONN_HINT_TTL)' "server connection hint TTL arg"
  require_text "$file" '--websocket-max-clients=$(NEFI_WEBSOCKET_MAX_CLIENTS)' "server WebSocket max clients arg"

  store_capacity="$(extract_config_value "$file" store_capacity)"
  conn_hint_ttl="$(extract_config_value "$file" conn_hint_ttl)"
  websocket_max_clients="$(extract_config_value "$file" websocket_max_clients)"
  require_positive_int "$store_capacity" "store_capacity"
  require_duration "$conn_hint_ttl" "conn_hint_ttl"
  require_nonnegative_int "$websocket_max_clients" "websocket_max_clients"
}

require_collector_service_split() {
  local file="$1"

  python3 - "$file" <<'PY'
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])
text = path.read_text()
services = {}

for doc in re.split(r"\n---\s*\n", text):
    if not re.search(r"(?m)^kind:\s*Service\s*$", doc):
        continue
    name_match = re.search(r"(?m)^metadata:\s*\n(?:  .*\n)*?  name:\s*([A-Za-z0-9_.-]+)\s*$", doc)
    if not name_match:
        continue
    name = name_match.group(1)
    type_match = re.search(r"(?m)^\s{2}type:\s*([A-Za-z0-9_.-]+)\s*$", doc)
    ports = [int(port) for port in re.findall(r"(?m)^\s+port:\s*([0-9]+)\s*$", doc)]
    services[name] = {
        "type": type_match.group(1) if type_match else "",
        "ports": ports,
    }

errors = []
server = services.get("nefi-server")
collector = services.get("nefi-collector")

if server is None:
    errors.append("missing nefi-server HTTP/API/UI service")
else:
    if server["type"] != "ClusterIP":
        errors.append(f"nefi-server service must be ClusterIP, got {server['type'] or '<empty>'}")
    if 8080 not in server["ports"]:
        errors.append("nefi-server service must expose HTTP/API/UI port 8080")
    if 9090 in server["ports"]:
        errors.append("nefi-server service must not expose collector port 9090")

if collector is None:
    errors.append("missing nefi-collector gRPC collector service")
else:
    if collector["type"] != "ClusterIP":
        errors.append(f"nefi-collector service must be ClusterIP, got {collector['type'] or '<empty>'}")
    if 9090 not in collector["ports"]:
        errors.append("nefi-collector service must expose collector port 9090")
    if 8080 in collector["ports"]:
        errors.append("nefi-collector service must not expose HTTP/API/UI port 8080")

if errors:
    for error in errors:
        print(f"[ci] {error}", file=sys.stderr)
    sys.exit(1)
PY
}

require_collector_network_policy_example() {
  local file="$1"

  require_text "$file" "kind: NetworkPolicy" "collector NetworkPolicy example kind"
  require_text "$file" "name: nefi-collector-agent-only" "collector NetworkPolicy example name"
  require_text "$file" "app: nefi-server" "collector NetworkPolicy server selector"
  require_text "$file" "app: nefi-agent" "collector NetworkPolicy agent source selector"
  require_text "$file" "port: 9090" "collector NetworkPolicy collector port"
  require_text "$file" "port: 8080" "collector NetworkPolicy HTTP/API/UI port"
}

base_render="$tmp_dir/base.yaml"
canary_render="$tmp_dir/canary.yaml"
prod_render="$tmp_dir/prod.yaml"

render support/deploy "$base_render"
render support/deploy/overlays/canary "$canary_render"
render support/deploy/overlays/prod "$prod_render"

if [[ -z "$AGENT_IMAGE" ]]; then
  AGENT_IMAGE="$(extract_component_image "$prod_render" "nefi-agent" "prod agent image")"
fi
if [[ -z "$SERVER_IMAGE" ]]; then
  SERVER_IMAGE="$(extract_component_image "$prod_render" "nefi-server" "prod server image")"
fi

echo "[ci] expected agent image: ${AGENT_IMAGE}"
echo "[ci] expected server image: ${SERVER_IMAGE}"

reject_latest_image "$AGENT_IMAGE" "agent image pin"
reject_latest_image "$SERVER_IMAGE" "server image pin"

for file in "$base_render" "$canary_render" "$prod_render"; do
  require_text "$file" "image: ${AGENT_IMAGE}" "agent image pin"
  require_text "$file" "image: ${SERVER_IMAGE}" "server image pin"
  require_agent_settings "$file"
  require_server_settings "$file"
  reject_text "$file" "type: LoadBalancer" "public LoadBalancer service exposure"
  reject_text "$file" "type: NodePort" "public NodePort service exposure"
  require_collector_service_split "$file"
  client_dry_run "$file"
  server_dry_run "$file"
done

require_text "$canary_render" "nefi-agent: enabled" "canary node selector"
reject_text "$prod_render" "nefi-agent: enabled" "prod node selector"

require_digest_manifest_images "$DEMO_WORKLOADS_FILE" "demo workloads"
client_dry_run "$DEMO_WORKLOADS_FILE"
server_dry_run "$DEMO_WORKLOADS_FILE"

require_digest_manifest_images "$OWNER_DEMO_WORKLOADS_FILE" "owner demo workloads"
client_dry_run "$OWNER_DEMO_WORKLOADS_FILE"
server_dry_run "$OWNER_DEMO_WORKLOADS_FILE"

require_collector_network_policy_example "$COLLECTOR_NETWORK_POLICY_FILE"
client_dry_run "$COLLECTOR_NETWORK_POLICY_FILE"
server_dry_run "$COLLECTOR_NETWORK_POLICY_FILE"

echo "[ci] deploy manifests are reproducible"
