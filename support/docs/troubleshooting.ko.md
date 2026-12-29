# Troubleshooting

이 문서는 MVP 운영 중 문제를 좁히는 순서를 고정한다. 기본 전제는 Kustomize overlay 배포, system/CNI namespace 제외, gRPC uprobe opt-in 유지다.

## 1. 설치 전 요구 사항

클러스터와 노드:

```bash
kubectl config current-context
kubectl get nodes -o wide
kubectl get nodes -L kubernetes.io/os,nefi-agent
```

확인 기준:

- Linux worker node가 있다.
- agent를 canary로 시작하려면 대상 node에 `nefi-agent=enabled` label이 있다.
- node에서 eBPF와 ring buffer를 사용할 수 있는 Linux kernel이 필요하다.
- agent DaemonSet은 `privileged`, `hostPID`, `hostNetwork`, `/sys/kernel/debug`, `/sys/fs/bpf` 접근이 필요하다.

배포 manifest:

```bash
make deploy-verify
make deploy-diff-canary
```

확인 기준:

- `make deploy-verify`가 render와 client dry-run을 통과한다.
- canary overlay는 `nodeSelector: nefi-agent: enabled`를 유지한다.
- prod overlay는 canary node selector를 제거한다.
- image tag가 `latest`가 아니다.

## 2. Agent/Server Health Checklist

Pod와 rollout:

```bash
kubectl -n nefi get pod -o wide
kubectl -n nefi rollout status deployment/nefi-server --timeout=180s
kubectl -n nefi rollout status daemonset/nefi-agent --timeout=180s
kubectl -n nefi logs -l app=nefi-server --tail=100
kubectl -n nefi logs -l app=nefi-agent --tail=100 --max-log-requests=20
```

API:

```bash
kubectl -n nefi port-forward svc/nefi-server 18081:8080
curl -fsS http://127.0.0.1:18081/healthz
curl -fsS http://127.0.0.1:18081/api/v1/agents
curl -fsS 'http://127.0.0.1:18081/api/v1/topology?limit=20'
```

정상 기준:

- `nefi-server` Pod가 Ready 상태다.
- canary에서는 label이 붙은 node에만 `nefi-agent`가 떠 있다.
- prod에서는 schedulable Linux worker node마다 agent가 떠 있다.
- `/api/v1/agents`에 모든 agent가 connected로 보인다.
- agent telemetry의 drop/reserve failure delta가 증가하지 않는다.

## 2.1 Linux Agent CI Docker Build 실패

`make ci-linux-agent`는 기본적으로 `support/Dockerfile.agent`의 `agent-build-base`
stage를 fresh build한 뒤 Linux package test를 실행한다. `apt-get update`에서
`At least one invalid signature was encountered` 같은 repository metadata 오류가
나오면 먼저 host Docker/cache 상태와 네트워크를 확인한다.

```bash
docker system df
docker image inspect nefi-ebpf-generate:local
```

기존 `nefi-ebpf-generate:local` 이미지가 있고 fresh build 실패가 외부 apt
metadata 문제로 분리된 경우에만 로컬 검증을 이어갈 수 있다.

```bash
NEFI_LINUX_AGENT_SKIP_IMAGE_BUILD=1 make ci-linux-agent
```

이 옵션은 기존 이미지를 재사용해 package test만 실행한다. CI나 release evidence는
기본 fresh build 경로를 우선하며, 이미지가 없으면 옵션을 켜도 실패해야 정상이다.

## 3. Calico/CNI 영향 확인

restart count:

```bash
kubectl -n calico-system get pod -o wide
kubectl -n tigera-operator get pod -o wide
kubectl -n kube-system get pod -o wide
```

soak 기준 확인:

```bash
make demo-soak
```

확인 기준:

- `calico-system`, `tigera-operator`, `kube-system` container restart count가 증가하지 않는다.
- topology에 Calico/CoreDNS/kube-system workload endpoint가 섞이지 않는다.
- agent 로그에 Calico, kubelet, containerd 같은 핵심 프로세스 attach 시도가 반복되지 않는다.

문제가 있으면:

- prod 확장을 중단한다.
- canary라면 `make agent-disable-node NODE=<canary-node>`로 agent를 제거한다.
- `support/deploy/overlays/*/agent-config-patch.yaml`에서 system/CNI namespace exclude가 유지되는지 확인한다.
- `support/deploy/overlays/*/agent-config-patch.yaml`의 `grpc_uprobe_targets`에 system/CNI namespace가 들어갔는지 확인한다.

## 4. gRPC Uprobe Disabled/Failed

disabled:

- agent 로그에 `Go gRPC uprobes disabled`가 있으면 gRPC method/status/latency는 수집되지 않는다.
- 이 경우 TCP edge는 보일 수 있지만 gRPC semantic metric은 없다.
- `support/deploy/overlays/*/agent-config-patch.yaml`의 `enable_grpc_uprobe`가 `"true"`인지 확인한다.

opt-in 확인:

```bash
kubectl -n <namespace> get pod <pod> -o yaml | grep -A5 'nefi.io/grpc-uprobe'
```

정상 opt-in 방법:

- workload annotation 또는 label: `nefi.io/grpc-uprobe: "enabled"` 또는 `"true"`
- 명시 target: `grpc_uprobe_targets: namespace/workload`

failed/retry pending:

```bash
curl -fsS http://127.0.0.1:18081/api/v1/agents
curl -fsS http://127.0.0.1:18081/api/v1/agents \
  | jq '.agents[] | {node:.node_name, grpc:.telemetry.grpc_uprobe_targets, reasons:.telemetry.grpc_uprobe_failure_reasons}'
kubectl -n nefi logs -l app=nefi-agent --tail=300 --max-log-requests=20 | grep -E 'GRPC|grpc'
```

확인 기준:

- `grpc_uprobe_failed == 0`
- steady state에서 `grpc_uprobe_retry_pending == 0`
- demo 기준 `grpcbin`이 있는 node에서만 `grpc_uprobe_attached == 1`이고 다른 node는 0일 수 있다.

문제가 있으면:

- target binary가 Go gRPC binary인지 확인한다.
- `grpc_uprobe_failure_reasons.stripped_binary > 0`: target image의 Go symbol table이 제거되어 offset 계산이 불가능하다.
- `grpc_uprobe_failure_reasons.symbol_not_found > 0`: gRPC transport symbol 이름이 현재 빌드와 맞지 않는다. Go gRPC 버전과 컴파일 옵션을 확인한다.
- `grpc_uprobe_failure_reasons.permission_denied > 0`: agent 권한, `hostPID`, `privileged`, node 보안 정책을 확인한다.
- `grpc_uprobe_failure_reasons.file_missing > 0`: 스캔 중 process가 사라진 경우다. short-lived Pod이면 stale state가 다음 scan에서 정리되는지 확인한다.
- `grpc_uprobe_targets[]`는 `/proc` path 대신 `namespace/workload`, `status`, `reason`, `attempts`, `next_retry_unix`만 노출한다. 실제 path가 필요하면 agent 로그의 `[GRPC] attach skipped` 또는 `[GRPC] attach failed`를 확인한다.
- allowlist를 줄이고 canary에서 다시 `make demo-overhead`를 실행한다.

## 5. Topology Edge가 없을 때

demo workload:

```bash
make demo-up
make demo-test
```

API 순서:

```bash
curl -fsS http://127.0.0.1:18081/api/v1/agents
curl -fsS 'http://127.0.0.1:18081/api/v1/topology?limit=20'
curl -fsS 'http://127.0.0.1:18081/api/v1/topology?limit=20&namespace=nefi-demo'
```

확인 순서:

- agent가 connected인지 본다.
- demo traffic generator Pod가 Running인지 본다.
- 관측하려는 namespace가 `exclude_namespaces`에 들어가 있지 않은지 확인한다.
- UI namespace/protocol/filter 조합 때문에 edge가 숨겨진 것은 아닌지 확인한다.
- TCP-only edge는 보이는데 HTTP/gRPC detail이 없으면 semantic parsing 또는 gRPC uprobe 경로를 확인한다.
- service edge는 보이는데 backend edge가 없으면 Service selector와 Pod label을 확인한다.

## 6. Drop/Reserve Failure 증가

빠른 확인:

```bash
make demo-overhead
```

장시간 확인:

```bash
NEFI_SOAK_DURATION_SECONDS=1800 make demo-soak
```

주요 지표:

- `events_dropped`
- `conn_hints_dropped`
- `telemetry_dropped`
- `bpf_main_ringbuf_reserve_failed`
- `bpf_grpc_ringbuf_reserve_failed`
- `bpf_ssl_ringbuf_reserve_failed`
- `store_subscriber_drops`
- `hub_client_drops`

대응:

- gRPC target 수를 줄인다.
- `enable_grpc_uprobe`를 일시적으로 `"false"`로 내려 TCP topology만 유지한다.
- agent/server resource limit을 높인다.
- traffic burst가 큰 namespace를 exclude하거나 canary 범위를 줄인다.
- drop이 계속 증가하면 prod 확장을 중단하고 [rollback.ko.md](rollback.ko.md)를 따른다.

## 7. MVP Demo 성공 기준

```bash
make demo-up
make demo-test
make demo-overhead
```

성공 기준:

- HTTP semantic edge가 보인다.
- gRPC semantic event, edge, latency detail이 보인다.
- DNS semantic edge가 보인다.
- Redis semantic edge가 보인다.
- external IP edge와 node endpoint edge가 보인다.
- workload -> service edge와 service -> backend edge가 보인다.
- DNS server remote endpoint를 제외한 unexpected namespace endpoint가 demo topology에 섞이지 않는다.
- drop/reserve failure delta가 0이다.
- overhead summary의 `verdict.status=pass`이고 `primary_cause`, `reason`, `action`이 있다.

## 8. 선택형 Protocol Demo 확인

SQL, Kafka, AMQP, NATS, MongoDB, Cassandra CQL semantic은 기본 off다.
canary node에서 하나씩 켜고 선택형 demo smoke를 실행한다.

운영 승격 evidence는 아래 개별 target을 수동으로 이어 붙인 결과가 아니라
`make demo-protocol-validate-gated PROTOCOL=<name>` 결과를 기준으로 남긴다. 지원
label은 `sql`, `mysql-live`, `kafka`, `kafka-live`, `amqp`, `nats`, `mongo`,
`cassandra`, `cassandra-live`다. gated 검증은 smoke, overhead, 60초 short soak, cleanup summary,
CPU/memory budget, agent BPF protocol filter 원복을 함께 확인한다. smoke summary의
`semantic_status_codes_consistent=false` 또는 `semantic_status_code_violations`는
protocol parser가 노출한 `ERROR_<code>` 문자열과 numeric status code가 충돌한다는 뜻이다.
Kafka에서는 `kafka_status_codes_sane=false` 또는 `kafka_status_code_violations`도
확인한다. 개별 target은 실패 원인을 나눠 볼 때 사용한다.

운영 승격 evidence를 남길 때는 아래처럼 gated target을 우선 사용한다.
각 명령은 `NEFI_SMOKE_OUTPUT=summary`,
`NEFI_SOAK_SMOKE_OUTPUT=summary`, `NEFI_OVERHEAD_OUTPUT=summary`,
`NEFI_SOAK_OVERHEAD_OUTPUT=summary`, `NEFI_SOAK_DURATION_SECONDS=60`,
`NEFI_OVERHEAD_MAX_AGENT_CPU_MILLICORES=250`,
`NEFI_OVERHEAD_MAX_AGENT_MEMORY_MIB=256`,
`NEFI_OVERHEAD_MAX_SERVER_CPU_MILLICORES=500`,
`NEFI_OVERHEAD_MAX_SERVER_MEMORY_MIB=512`, `RUN_SOAK=1`과 함께 실행한다.
gated 검증의 smoke topology/edge-latency window는 기본 120초다. 직전 optional
protocol의 stale topology evidence가 반복되면
`NEFI_PROTOCOL_GATE_SMOKE_WINDOW_SECONDS=60`으로 줄여 같은 window를 preflight, smoke,
soak smoke에 적용한다. 값은 1~300초 범위에서만 허용한다.

```bash
make demo-protocol-validate-gated PROTOCOL=sql LOG=/tmp/nefi-sql.log
make demo-protocol-validate-gated PROTOCOL=mysql-live LOG=/tmp/nefi-mysql-live.log
make demo-protocol-validate-gated PROTOCOL=kafka LOG=/tmp/nefi-kafka.log
make demo-protocol-validate-gated PROTOCOL=kafka-live LOG=/tmp/nefi-kafka-live.log
make demo-protocol-validate-gated PROTOCOL=amqp LOG=/tmp/nefi-amqp.log
make demo-protocol-validate-gated PROTOCOL=nats LOG=/tmp/nefi-nats.log
make demo-protocol-validate-gated PROTOCOL=mongo LOG=/tmp/nefi-mongo.log
make demo-protocol-validate-gated PROTOCOL=cassandra LOG=/tmp/nefi-cassandra.log
make demo-protocol-validate-gated PROTOCOL=cassandra-live LOG=/tmp/nefi-cassandra-live.log
```

```bash
# PostgreSQL/MySQL
make demo-protocol-enable PROTOCOL=sql
make demo-sql-up
make demo-sql-test
make demo-sql-overhead
NEFI_SOAK_DURATION_SECONDS=60 make demo-sql-soak
make demo-sql-down
make demo-protocol-disable PROTOCOL=sql

# MySQL live server/client canary
make demo-protocol-enable PROTOCOL=sql
make demo-mysql-live-up
make demo-mysql-live-test
make demo-mysql-live-overhead
NEFI_SOAK_DURATION_SECONDS=60 make demo-mysql-live-soak
make demo-mysql-live-down
make demo-protocol-disable PROTOCOL=sql

# Kafka
make demo-protocol-enable PROTOCOL=kafka
make demo-kafka-up
make demo-kafka-test
make demo-kafka-overhead
NEFI_SOAK_DURATION_SECONDS=60 make demo-kafka-soak
make demo-kafka-down
make demo-protocol-disable PROTOCOL=kafka

# Kafka live broker/client canary
make demo-protocol-enable PROTOCOL=kafka
make demo-kafka-live-up
make demo-kafka-live-test
make demo-kafka-live-overhead
NEFI_SOAK_DURATION_SECONDS=60 make demo-kafka-live-soak
make demo-kafka-live-down
make demo-protocol-disable PROTOCOL=kafka

# AMQP
make demo-protocol-enable PROTOCOL=amqp
make demo-amqp-up
make demo-amqp-test
make demo-amqp-overhead
NEFI_SOAK_DURATION_SECONDS=60 make demo-amqp-soak
make demo-amqp-down
make demo-protocol-disable PROTOCOL=amqp

# NATS
make demo-protocol-enable PROTOCOL=nats
make demo-nats-up
make demo-nats-test
make demo-nats-overhead
NEFI_SOAK_DURATION_SECONDS=60 make demo-nats-soak
make demo-nats-down
make demo-protocol-disable PROTOCOL=nats

# MongoDB
make demo-protocol-enable PROTOCOL=mongo
make demo-mongo-up
make demo-mongo-test
make demo-mongo-overhead
NEFI_SOAK_DURATION_SECONDS=60 make demo-mongo-soak
make demo-mongo-down
make demo-protocol-disable PROTOCOL=mongo

# Cassandra CQL
make demo-protocol-enable PROTOCOL=cassandra
make demo-cassandra-up
make demo-cassandra-test
make demo-cassandra-overhead
NEFI_SOAK_DURATION_SECONDS=60 make demo-cassandra-soak
make demo-cassandra-down
make demo-protocol-disable PROTOCOL=cassandra

# Cassandra CQL live server/client smoke
make demo-protocol-enable PROTOCOL=cassandra
make demo-cassandra-live-up
make demo-cassandra-live-test
make demo-cassandra-live-overhead
NEFI_SOAK_DURATION_SECONDS=60 make demo-cassandra-live-soak
make demo-cassandra-live-down
make demo-protocol-disable PROTOCOL=cassandra
```

MySQL live canary는 실제 MySQL 8.x server/client 경로에서 `mysql` semantic edge와
latency detail이 생성되는지 검증한다. 2026-07-15 현재
operation/command/table/status attribute gate 기준 아래 gated 검증은 smoke,
overhead, 60초 short soak, cleanup summary, CPU/memory resource budget,
agent/server resource sample과 gate checker를 통과해야 한다.

```bash
NEFI_SMOKE_OUTPUT=summary \
NEFI_SOAK_SMOKE_OUTPUT=summary \
NEFI_OVERHEAD_OUTPUT=summary \
NEFI_SOAK_OVERHEAD_OUTPUT=summary \
NEFI_SOAK_DURATION_SECONDS=60 \
NEFI_OVERHEAD_MAX_AGENT_CPU_MILLICORES=250 \
NEFI_OVERHEAD_MAX_AGENT_MEMORY_MIB=256 \
NEFI_OVERHEAD_MAX_SERVER_CPU_MILLICORES=500 \
NEFI_OVERHEAD_MAX_SERVER_MEMORY_MIB=512 \
RUN_SOAK=1 \
make demo-protocol-validate-gated PROTOCOL=mysql-live LOG=/tmp/nefi-mysql-live.log
```

이 경로는 MySQL CLI가 COM_QUERY command 뒤에 단일 NUL byte를 둔 payload를
보내는 경우를 parser가 framing padding으로 건너뛰는 fallback까지 포함한다.
성공한 로그에는 `protocol_cleanup` summary가 포함되어야 하며,
`config_disabled=true`와 `agent_bpf_protocol_filter_default=true`가 아닌 경우
optional protocol flag나 agent BPF protocol filter 원복 실패로 본다.
smoke summary의 `semantic_status_code_violations=[]`가 아니면 semantic status 문자열과
numeric status code가 일관되지 않은 것이므로 parser/enricher 경로를 먼저 확인한다.
현재 gate checker는 `semantic_status_code_violations`와
`kafka_status_code_violations` 필드가 누락된 로그도 거부하며,
Kafka 검증은 `kafka_status_code_violations=[]`를 통과해야 한다. 오래된 로그를
재판정하다가 이 실패가 나오면 parser 문제가 아니라 evidence 포맷이 낡은
것이므로 같은 image/tag에서 gated 검증 로그를 다시 캡처한다.
overhead summary는 양수 `duration_seconds`와 agent별 `delta`, `rates` telemetry
schema도 포함해야 한다.
`overhead duration_seconds is not positive`가 나오면 overhead summary가 잘렸거나
오래된 evidence 포맷이므로 같은 image/tag에서 gated 검증 로그를 다시 캡처한다.
`overhead max_drop_delta is missing or not numeric` 또는
`overhead server_delta.hub_client_drops is missing or not numeric`,
`overhead server_delta.store_subscriber_drops is missing or not numeric`이 나오면
drop이 없다는 뜻이 아니라 drop summary schema가 부족한 stale evidence다. 같은
image/tag에서 `make demo-protocol-validate-gated`를 다시 실행해 현재 overhead
summary를 캡처한다.
`events_read`, `events_filtered`, `events_enqueued`, `events_sent`, `bpf_main_events_submitted` 또는
각 `*_per_sec` rate field가 빠졌다는 실패는 drop이 없다는 뜻이 아니라 현재
overhead evidence schema가 부족하다는 뜻이다. 같은 image/tag에서
`NEFI_OVERHEAD_OUTPUT=summary`와 `NEFI_SOAK_OVERHEAD_OUTPUT=summary`를 켠 gated
검증 로그를 다시 캡처한다.
`overhead aggregate delta.* is not positive` 또는
`overhead aggregate rates.* is not positive`가 나오면 schema는 최신이지만 overhead
측정 구간에 실제 event/read/enqueue/send/BPF submit 흐름이 없었다는 뜻이다.
traffic generator, protocol flag, canary workload 상태를 확인한 뒤 같은 image/tag에서
다시 캡처한다.
overhead summary의 `verdict.status=pass`, `primary_cause`, `reason`, `action`,
`agents.before_connected/before_total`, `agents.after_connected/after_total`이 없거나
`agents.by_node` 항목 수가 `agents.after_total`과 다르면
원인 분리 또는 agent 연결 evidence가 부족한 stale log다. `verdict.status=fail`이면
`primary_cause`, `reason`, `action`을 먼저 보고 BPF ring buffer, agent sender,
server backpressure, resource budget, gRPC uprobe attach 중 어느 경로를 줄일지
정한 뒤 재검증한다.
base와 optional protocol canary overhead를 비교할 때는 같은 duration으로 캡처한
base log와 canary log를 아래처럼 비교한다. `protocol-overhead-compare`가 baseline
`protocol=base`, candidate `protocol=<protocol>`, 동일한 양수 `duration_seconds`,
동일한 `max_drop_delta`, 동일한 `agents.after_total`, 각 로그 내부의 동일한
`agents.before_nodes`/`agents.after_nodes`, baseline/candidate 간 동일한 agent
node set을 요구하므로 30초 base와 60초 canary, 서로 다른 drop threshold,
서로 다른 agent 수나 node set, 측정 중 agent node 교체로 캡처한 evidence
mismatch를 먼저 걸러낸다.
baseline 또는 candidate의 `events_read`, `events_enqueued`, `events_sent`,
`bpf_main_events_submitted`와 대응 rate가 0이면 traffic 없는 evidence로 보고
비교를 거부한다.
또한 compare는 baseline과 candidate 양쪽의 `max_drop_delta`, agent `delta`/`rates`
전체 telemetry key, server `hub_client_drops`, `store_subscriber_drops`가 모두
숫자로 존재해야 한다. `baseline max_drop_delta is missing or not numeric` 또는
`candidate server_delta.store_subscriber_drops is missing or not numeric` 같은
실패는 overhead 차이가 0이라는 뜻이 아니라 오래된/incomplete evidence를 비교한
것이므로 두 로그를 같은 image/tag 기준으로 다시 캡처한다.
`candidate resources.after is unavailable`,
`candidate resources.after.pods has no server sample`, 또는
`candidate resources.after.pods agent sample count=...`,
`candidate resources.after.pods.*.node_name is missing`, 또는
`candidate resources.after.pods agent node set=...`이 나오면 resource delta
threshold를 생략했더라도 연결된 agent/server를 모두 비교할 CPU/memory evidence가 부족한 상태다.
metrics-server 또는 resource snapshot 수집 경로를 복구한 뒤 baseline과 canary를
같은 조건으로 다시 캡처한다. agent resource delta 초과 실패는 같은 node의
baseline/canary agent sample을 비교한 증가분으로 해석한다. overhead 수집기는
rollout 직후 완전한 agent/server sample을 기본 60초까지 기다리고, 측정 창에서
기본 5초 간격으로 수집한 중앙값을 `cpu_millicores`/`memory_mib`로 비교한다.
절대 budget은 `cpu_millicores_max`/`memory_mib_max`를 사용한다. 대기 시간을
조정하려면 `NEFI_OVERHEAD_RESOURCE_WAIT_SECONDS`, 표본 간격은
`NEFI_OVERHEAD_RESOURCE_SAMPLE_INTERVAL_SECONDS`를 양의 초 단위로 지정한다.
standalone overhead 실행에서 `resources:agent_sample_missing` 또는
`resources:server_sample_missing`이 나오면 `kubectl top pods -n nefi` 결과에
nefi-agent 또는 nefi-server pod sample이 빠진 것이다. metrics-server 상태,
namespace, pod label/이름, rollout 진행 중 여부를 먼저 확인한다.

```bash
make protocol-overhead-compare \
  BASELINE_LOG=/tmp/nefi-base.log \
  CANDIDATE_LOG=/tmp/nefi-kafka.log \
  PROTOCOL=kafka \
  MAX_AGENT_CPU_DELTA_MILLICORES=10 \
  MAX_AGENT_MEMORY_DELTA_MIB=8
```

soak summary는 `duration_seconds`가 양수이고 `smoke.enabled=true`이며 대상
protocol expectation이 true여야 하며 `max_drop_delta`, `restart_check.checked_containers`,
빈 `restart_check.failures`를 포함해야 한다.
이 값이 없거나 false면 short soak 중 protocol smoke와 drop threshold를 실제로
재확인했다는 증거가 부족하므로 승격 evidence로 보지 않는다. `soak
max_drop_delta is missing or not numeric`이 나오면 같은 image/tag에서 gated
검증 로그를 다시 캡처한다. `soak restart_check is missing` 또는
`soak restart_check.failures is missing`이 나오면 restart count evidence가 없는
오래된 soak summary이므로 같은 경로로 다시 캡처한다.
protocol-filtered latency detail의 `sample_count`, `sample_limit`,
`total_latency_samples`, `matched_events`, `scanned_events`, `scan_limit`,
`method_summary_count`, `method_summary_limit`, edge-level `avg_latency_ms`,
`p50_ms`, `p95_ms`, `p99_ms`가 없거나 양수가 아니거나 `p50_ms <= p95_ms <= p99_ms`
순서를 만족하지 않거나 추가 거래가 없을 때 `sample_count <= total_latency_samples <= matched_events <= scanned_events <= scan_limit`
관계를 만족하지 않으면 latency sample 집계가 비어 있거나 오래된 evidence 포맷을
재판정한 것이다. `sample_count < total_latency_samples`인데 `samples_truncated=false`이거나
`method_summary_count > method_summary_limit`인데 `method_summaries_truncated=false`여도
같은 계열의 stale/invalid evidence로 본다. 한 I/O에 여러 최종 응답이 있으면
`total_latency_samples <= matched_events + additional_result_count`를 적용한다.
추가 거래는 매칭된 I/O당 최대 63개이며 스캔 수에는 더하지 않는다.
gate checker는 이 경우 `smoke <detail>.p50_ms is missing or not positive`,
`smoke <detail>.p50_ms=6 exceeds p95_ms=5`,
`smoke <detail>.total_latency_samples=3 exceeds matched_events=2`처럼 field-level
원인을 함께 출력한다.
smoke summary의 `topology_window_sec`, `edge_latency_window_sec`가 없거나
latency detail의 `window_sec`가 없거나 `edge_latency_window_sec`와 일치하지 않아도
같은 stale evidence로 본다.
`samples_truncated`, `scan_limited`, `method_summaries_truncated`가 bool로
없어도 같은 stale evidence로 본다. 같은 image/tag에서 gated 검증 로그를 다시
캡처하고, 재현되면 `/api/v1/topology/edge/latency` aggregation과 smoke summary
생성 경로를 확인한다.
`demo-protocol-validate-gated`가 optional protocol enable 전에
`[latency-schema] FAIL`로 중단되고 `p50_ms=missing` 또는 `p50_ms=null` 계열
오류를 출력하면 parser 문제가 아니라 현재 배포된 `nefi-server` image가 edge
latency schema 변경보다 오래된 상태다. `make demo-latency-schema-check`로 같은
실패를 단독 재현한 뒤, current server image를 배포하고 `p50_ms`가 양수로 나오는지
확인한 다음 gated 검증을 다시 실행한다. 이 live server latency schema preflight는
canary workload와 optional protocol flag를 건드리기 전에 실패하도록 둔다.
protocol-filtered latency detail의 `methods[].status_counts`에 성공 status code
`0` count가 없으면 UI의 status distribution과 smoke 판정이 어긋난 것이므로
server latency aggregation 또는 agent `semantic_status_code` 생성 경로를 확인한다.
`methods[].attributes`에 protocol-specific metadata가 없으면 UI detail과 gated
evidence가 protocol 내용을 설명할 수 없으므로 server latency aggregation의
attribute allowlist와 API serialization 경로를 확인한다.
반대로 `methods[].attributes`에 `payload`, `body`, `query`, `document`,
`headers`, `key`, `value`처럼 protocol allowlist 밖의 raw성 key가 섞이면 gate
checker가 같은 실패 메시지로 거부한다. 이 경우 traffic 증거가 부족한 문제가
아니라 agent/server/UI 중 하나가 metadata-only allowlist를 우회한 것이므로
`source/internal/model/protocol.go`, sender, collector, API/WebSocket serialization,
`support/scripts/k8s-smoke-test.sh`의 semantic attribute allowlist를 함께 확인한다.
smoke summary의 `event_semantic_operation_counts`에서 protocol별 필수 operation이
빠지거나 count가 0이면 parser/enricher가 semantic operation을 만들지 못했거나
오래된 evidence 포맷을 재판정한 것이다. 같은 image/tag에서 gated 검증 로그를
다시 캡처하고, 재현되면 protocol별 parser와 semantic operation mapping을 확인한다.
`mysql-live` server pod와 trafficgen pod의 CPU/memory는 live 검증 workload 비용이므로
nefi agent/server 오버헤드는 overhead summary의 agent/server resource budget으로
따로 판단한다.
cleanup 직후 `BPF protocol filter log not found`만 보이면 rollout 이후 startup
log가 아직 조회되지 않은 race일 수 있다. 최신 cleanup script는 기본적으로 재시도하며,
필요하면 `NEFI_PROTOCOL_CLEANUP_LOG_ATTEMPTS`와
`NEFI_PROTOCOL_CLEANUP_LOG_DELAY_SECONDS`를 늘려 확인한다.

실패 summary에서 `events_dropped=0`, `bpf_main_ringbuf_reserve_failed=0`이어도
`event_protocol_counts`에 `mysql(3)`이 없거나 `sample_protocol_events.mysql`이
비어 있으면 queue/drop 문제가 아니라 live client/server I/O 경로 또는 post-auth
framing 문제로 본다. 이 경우 agent 로그의 rate-limited `filtered semantic
candidate: protocol=MySQL` 항목에서 캡처 길이 `captured`, header-only 여부
`mysql_header_only`, parser 판정 `mysql_kind`, 구조화 command `mysql_command`를
확인한다. raw SQL이나 payload 바이트를 숫자로 인코딩한 로그도 남기지 않는다.

MySQL TLS에서 `bpf_ssl_events_submitted > 0`인데 semantic이 0이면 readiness 등
짧은 별도 연결의 TLS event만 잡힌 것인지 구분한다. attach 전에 만들어진 장기 연결은
`SSL_set_fd`를 놓치고 socket-specific syscall에서도 fd를 얻지 못할 수 있다.
`make demo-openssl-mysql-validate`는 attach 뒤 target/control demo client만 재연결해
이 조건을 통제한다. 운영 application을 자동 재시작하거나 fd를 추측해서 연결하지 않는다.
semantic edge와 latency는 있는데 smoke의 `target_event_count`만 0이면 event API의
`remote_addr`와 legacy `remote_ip`도 확인한다. IPv4-mapped IPv6 소켓은 IPv4 주소와
같은 nonzero `remote_ip`로 전송되어야 하며, native IPv6의 legacy 값은 0이어야 한다.

사전 조건:

- 기본 demo가 먼저 떠 있어야 한다: `make demo-up`
- agent canary 설정에서 해당 flag가 `"true"`여야 한다. 위 `make demo-protocol-enable PROTOCOL=<name>`이 ConfigMap patch와 agent restart를 함께 수행한다.
  - SQL: `enable_sql_semantic`
  - Kafka: `enable_kafka_semantic`
  - AMQP: `enable_amqp_semantic`
  - NATS: `enable_nats_semantic`
  - MongoDB: `enable_mongo_semantic`
  - Cassandra CQL: `enable_cassandra_semantic`
- flag를 수동으로 바꾼 뒤에는 agent를 재시작하고 rollout을 기다린다.

```bash
kubectl -n nefi rollout restart daemonset/nefi-agent
kubectl -n nefi rollout status daemonset/nefi-agent --timeout=180s
```

정상 기준:

- 선택한 protocol label이 `/api/v1/topology` edge의 `protocols[]`에 나타난다.
- `/api/v1/topology/edge/latency`에 protocol별 operation/resource summary와 allowlist metadata(`methods[].attributes`)가 나타난다.
- `/api/v1/events`와 `/ws`에 raw `payload` 필드, SQL 원문, message body, MongoDB document, Cassandra CQL 원문이 노출되지 않는다.
- protocol별 `*-overhead`와 짧은 `*-soak`에서 drop/reserve failure delta가 0이다.

문제가 있으면:

- smoke 출력의 `sample_<protocol>_edge`, `<protocol>_detail`,
  `<protocol>_latency_error`를 먼저 확인한다.
- 선택형 protocol을 연속으로 검증한 뒤 직전 protocol edge가 남아 보이면
  `optional_protocol_window`, `stale_optional_topology_edges`,
  `unexpected_optional_api_events`, `event_semantic_protocol_counts`,
  `sample_protocol_events`를 함께 본다. ConfigMap flag와 agent BPF protocol
  filter가 기본값으로 돌아간 상태의 `stale_optional_topology_edges`는 현재
  수집 증거가 아니라 API window에 남은 topology edge로 해석한다.
- edge가 없으면 agent flag, demo trafficgen rollout, namespace filter를 확인한다.
- edge는 있는데 detail이 없으면 parser/correlation 경로를 확인한다.
- SQL/CQL에서 query 원문이 보이면 즉시 사용을 중단하고 redaction/fingerprint 경로를 수정한다.
- Kafka, AMQP, NATS에서 payload, key/value, header, body가 보이면 사용을 중단한다.
- MongoDB에서 document/filter/update body가 보이면 사용을 중단한다.
- latency detail이나 UI의 `methods[].attributes`에 `document`, `query`, `payload`, `body`, `key_value` 같은 금지 필드가 보이면 사용을 중단하고 server allowlist와 parser metadata 생성을 함께 수정한다.
- AMQP Basic.Return, Channel.Close, Connection.Close는 error status만 노출한다. reply-text 원문이 보이면 사용을 중단하고 parser redaction 경로를 수정한다.
- `protocol_observation`/`outcome unconfirmed` 관계는 성공 여부를 모르는 정상 관측 상태다. 성공률·latency가 없는 것이 오류는 아니다. 관측 수를 요청 성공 수로 해석하지 않는다.
- gate의 `observation_contract_violations`가 비어 있지 않으면 관측의 완료 status/latency 오염, 잘못된 edge 분류 또는 summary cap/count 위반을 확인한다. `observation_contract_version`이 없거나 지원되지 않는 오류는 새 계약 이전의 로그라는 뜻이므로 현재 이미지로 다시 검증한다. AMQP/NATS의 관측 event/topology count가 없다고 기존 confirmed response 검사를 끄거나 로그에 count를 수동으로 채우지 않는다.
- AMQP publish latency는 Confirm.Select가 관측된 channel에서 Basic.Publish와 Basic.Ack/Basic.Nack을 매칭해 계산한다. edge는 있는데 latency가 0이면 publisher confirm mode가 켜졌는지, trafficgen/client가 ACK/NACK frame을 작은 `recv_exact` 호출로 쪼개지 않고 `recv(4096)` 같은 buffered read로 수신하는지, Ack/Nack frame이 AMQP로 분류되는지 확인한다.
- NATS request latency는 `PUB subject reply-to`와 같은 연결의 reply subject `MSG`를 매칭해 계산한다. edge는 있는데 latency가 0이면 trafficgen/responder가 reply `MSG`를 만들고 있는지와 `enable_nats_semantic` 설정을 함께 확인한다.
- MongoDB semantic edge는 requestID/responseTo correlation으로 latency를 계산하므로, edge는 보이는데 latency가 0이면 response frame이 BPF에서 MongoDB로 분류되는지와 `enable_mongo_semantic` 설정을 함께 확인한다.

Kafka, AMQP와 Cassandra CQL demo 주의:

- `make demo-kafka-test`는 frame-aware sink/client로 Produce/FETCH parser와 latency correlation을 빠르게 검증한다.
- `make demo-kafka-live-test`는 Redpanda broker와 controlled Python Kafka client 경로에서 실제 broker에 대한 Produce/FETCH semantic edge와 latency detail이 유지되는지 검증한다. `rpk`는 topic 생성 init 단계에만 쓰고, steady traffic은 Python client가 같은 socket에서 `sendall`/`recv(4096)`로 만든다.
- `make demo-amqp-test`는 RabbitMQ endpoint로 confirm-mode publish를 수행해 Basic.Publish/Basic.Ack latency correlation을 검증한다.
- `make demo-cassandra-test`는 Alpine 기반 CQL sink로 `SELECT`와 prepared `INSERT EXECUTE` request/response correlation, latency, query fingerprint를 검증한다. 실제 Cassandra 서버가 query를 accept했는지는 검증하지 않는다.
- `make demo-cassandra-live-test`는 실제 Cassandra server/client 경로에서 CQL query accept와 latency correlation을 검증한다.
- Cassandra live를 승격 evidence로 쓸 때는 `make demo-protocol-validate-gated PROTOCOL=cassandra-live LOG=/tmp/nefi-cassandra-live.log`로 smoke, overhead, 60초 short soak, cleanup을 함께 통과해야 한다.
- live Cassandra demo는 JVM 비용이 크므로 canary node와 짧은 soak에서만 실행하고 검증 후 `make demo-cassandra-live-down`으로 제거한다. Cassandra server/client pod 리소스는 검증 workload 비용이며, nefi agent/server 오버헤드와 분리해서 본다.

## 9. 로컬/CI 디스크 부족

증상:

- `no space left on device`가 Go compile, Linux cross compile, Docker build, Playwright screenshot 검증 중 발생한다.
- `df -h` 기준 host 여유 공간이 몇 GiB 이하로 떨어진다.
- `docker system df`에서 build cache나 dangling image가 크게 보인다.

확인:

```bash
df -h . /private/tmp
docker system df
du -sh . source/ui/node_modules source/ui/node_modules/playwright-core/.local-browsers source/web/dist 2>/dev/null || true
```

낮은 디스크 여유에서 검증할 때:

```bash
GO_TEST_PARALLELISM=1 support/scripts/ci/test-go.sh
GO_TEST_PARALLELISM=1 make ci-security-privacy
GO_TEST_PARALLELISM=1 support/scripts/ci/test-linux-compile.sh
```

정리:

```bash
docker builder prune -af
docker volume prune -f
docker image prune -f
PLAYWRIGHT_BROWSERS_PATH=0 npm --prefix source/ui exec -- playwright uninstall --all
```

주의:

- `docker builder prune -af`는 build cache만 지운다. 다음 image build는 느려질 수 있다.
- `docker image prune -f`는 dangling image만 지우며 tag가 붙은 release/demo image는 유지한다.
- Playwright browser cache를 지우면 다음 `make ui-topology-screenshot`에서 browser를 다시 설치한다.
- UI edge semantics만 확인할 때는 browser runtime이 필요 없는 `make ci-ui-topology`를 먼저 사용한다.
