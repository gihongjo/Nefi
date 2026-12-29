# nefi 사용자 가이드

이 문서는 nefi를 Kubernetes 클러스터에 배포하고, topology UI를 열어 네트워크 흐름을 해석하며, 기본 검증과 문제 대응을 수행하는 운영자용 가이드다. 내부 구조 설명은 [architecture-runtime.ko.md](architecture-runtime.ko.md), 배포 절차의 세부 기준은 [deployment.ko.md](deployment.ko.md), 설정값은 [configuration.ko.md](configuration.ko.md)를 기준으로 한다.

## 대상 사용자

이 문서는 다음 작업을 수행하는 사용자를 대상으로 한다.

- application namespace 전체의 서비스 간 네트워크 흐름을 보고 싶은 운영자
- canary 노드에서 nefi agent를 먼저 검증한 뒤 prod 범위로 확장하려는 사용자
- topology edge가 실제 HTTP/gRPC metric인지, TCP 연결 힌트인지, Kubernetes Service metadata인지 구분해야 하는 사용자
- nefi가 클러스터에 주는 오버헤드를 확인하고 배포 중단 또는 확장 여부를 판단해야 하는 사용자

## 핵심 개념

nefi는 두 컴포넌트로 동작한다.

| 컴포넌트 | 역할 |
| --- | --- |
| `nefi-agent` | 각 노드에서 eBPF event를 읽고 Kubernetes metadata를 붙인 뒤 server로 전송한다. DaemonSet으로 실행된다. |
| `nefi-server` | agent event를 수집하고 topology, dashboard, REST API, WebSocket UI를 제공한다. Deployment 1개 replica로 실행된다. |

기본 Service는 두 개로 나뉜다.

| Service | Port | 용도 |
| --- | --- | --- |
| `nefi-server` | `8080` | HTTP/API/UI/WebSocket 읽기 경로 |
| `nefi-collector` | `9090` | agent event와 telemetry write 경로 |

운영자가 브라우저로 접근하는 대상은 기본적으로 `nefi-server:8080`이다. `nefi-collector:9090`은 agent 전용 write 경로로 보고, ingress나 port-forward 대상으로 쓰지 않는다.

## 빠른 시작 요약

처음 검증할 때는 아래 순서만 먼저 따른다.

```bash
kubectl config current-context
kubectl get nodes -o wide

make deploy-verify
make agent-enable-node NODE=<canary-node>
make deploy-diff-canary
make deploy-canary

kubectl -n nefi rollout status deployment/nefi-server --timeout=180s
kubectl -n nefi rollout status daemonset/nefi-agent --timeout=180s
kubectl -n nefi port-forward svc/nefi-server 18081:8080
```

브라우저에서 `http://127.0.0.1:18081`을 열고, 다른 터미널에서 demo와 overhead 검증을 실행한다.

```bash
make demo-up
make demo-test
make demo-ipv6-loopback-test
make demo-overhead
```

`make demo-ipv6-loopback-test`는 `nefi-agent=enabled` label이 정확히 한 노드에만 있고
그 노드에 agent가 실행 중일 때만 동작한다. 임시 Pod 안에서 `::1` HTTP를 발생시켜
canonical `remote_addr`, legacy `remote_ip=0`, loopback semantic edge를 확인한 뒤
성공/실패와 관계없이 workload를 삭제한다. 실제 dual-stack Pod/Service/external IPv6
검증을 대체하지는 않는다.

이 빠른 경로가 통과하면 세부 해석과 prod 확장 기준을 아래 절에서 확인한다.

## 배포 전 확인

필요 조건:

- Linux worker node
- Kubernetes 1.24 이상
- BPF ring buffer를 지원하는 Linux kernel 5.8 이상
- privileged DaemonSet, `hostPID`, `hostNetwork`, hostPath mount를 허용하는 클러스터 정책
- 현재 `kubectl` context가 배포 대상 클러스터를 가리킬 것

먼저 현재 context와 노드를 확인한다.

```bash
kubectl config current-context
kubectl get nodes -o wide
kubectl get nodes -L nefi-agent,kubernetes.io/os
```

배포 manifest가 현재 정책을 만족하는지 확인한다.

```bash
make deploy-verify
```

정상 기준:

- base, canary, prod render가 모두 통과한다.
- `nefi-server` Service는 `8080`만 노출한다.
- `nefi-collector` Service는 `9090`만 노출한다.
- 제거된 `--send-payload`가 manifest에 다시 들어오지 않는다.
- system/CNI namespace와 핵심 프로세스 제외 정책이 유지된다.

## Canary 배포

처음에는 agent를 한 노드에만 배포한다.

```bash
make agent-enable-node NODE=<canary-node>
make deploy-diff-canary
make deploy-canary
```

rollout 상태를 확인한다.

```bash
kubectl -n nefi rollout status deployment/nefi-server --timeout=180s
kubectl -n nefi rollout status daemonset/nefi-agent --timeout=180s
kubectl -n nefi get pods -o wide
kubectl -n nefi get svc nefi-server nefi-collector
```

기대 상태:

- `nefi-server` Pod가 Ready다.
- `nefi-agent` Pod는 canary node에만 떠 있다.
- `nefi-server` Service는 `ClusterIP`와 `8080`을 가진다.
- `nefi-collector` Service는 `ClusterIP`와 `9090`을 가진다.

## UI 열기

로컬에서 UI를 볼 때는 HTTP/API/UI Service만 port-forward한다.

```bash
kubectl -n nefi port-forward svc/nefi-server 18081:8080
```

브라우저에서 연다.

```text
http://127.0.0.1:18081
```

`nefi-collector` Service는 agent write 경로다. UI 확인 용도로 `9090`을 port-forward하지 않는다.

## Demo Traffic 검증

demo workload를 올리고 smoke test를 실행한다.

```bash
make demo-up
make demo-test
```

정상 기준:

- HTTP semantic edge가 보인다.
- gRPC semantic edge가 보인다.
- DNS semantic edge가 보인다.
- Redis semantic edge 또는 TCP-only fallback edge가 보인다.
- Kubernetes Service backend edge가 보인다.
- node/external endpoint가 workload로 오인되지 않는다.
- `/api/v1/events`와 `/ws`에 raw payload가 노출되지 않는다.

## 선택형 Protocol 검증

기본 demo smoke는 HTTP, gRPC, DNS, Redis, TCP hint, Service backend edge를
검증한다. SQL, Kafka, AMQP, NATS, MongoDB, Cassandra CQL semantic은
구현되어 있지만 운영 기본값은 꺼져 있다. 이 protocol들은 canary에서 명시
flag를 켠 뒤 선택형 demo로 검증한다.

| Protocol | Enable flag | Demo | Smoke | Overhead/soak |
| --- | --- | --- | --- | --- |
| PostgreSQL/MySQL | `enable_sql_semantic=true` | `make demo-sql-up` | `make demo-sql-test` | `make demo-sql-overhead`, `make demo-sql-soak` |
| MySQL live server/client canary | `enable_sql_semantic=true` | `make demo-mysql-live-up` | `make demo-mysql-live-test` | `make demo-mysql-live-overhead`, `make demo-mysql-live-soak` |
| Kafka | `enable_kafka_semantic=true` | `make demo-kafka-up` | `make demo-kafka-test` | `make demo-kafka-overhead`, `make demo-kafka-soak` |
| Kafka live broker/client canary | `enable_kafka_semantic=true` | `make demo-kafka-live-up` | `make demo-kafka-live-test` | `make demo-kafka-live-overhead`, `make demo-kafka-live-soak` |
| AMQP | `enable_amqp_semantic=true` | `make demo-amqp-up` | `make demo-amqp-test` | `make demo-amqp-overhead`, `make demo-amqp-soak` |
| NATS | `enable_nats_semantic=true` | `make demo-nats-up` | `make demo-nats-test` | `make demo-nats-overhead`, `make demo-nats-soak` |
| MongoDB | `enable_mongo_semantic=true` | `make demo-mongo-up` | `make demo-mongo-test` | `make demo-mongo-overhead`, `make demo-mongo-soak` |
| Cassandra CQL | `enable_cassandra_semantic=true` | `make demo-cassandra-up` | `make demo-cassandra-test` | `make demo-cassandra-overhead`, `make demo-cassandra-soak` |
| Cassandra CQL live | `enable_cassandra_semantic=true` | `make demo-cassandra-live-up` | `make demo-cassandra-live-test` | `make demo-cassandra-live-overhead`, `make demo-cassandra-live-soak` |

공통 절차:

```bash
make deploy-verify
make deploy-diff-canary
make deploy-canary
```

그 뒤 필요한 protocol flag를 켜고 demo만 올린다. 운영 승격 evidence를 남길 때는
개별 target을 손으로 이어 붙이지 말고 gated 검증 target을 사용한다.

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
make demo-protocol-validate-gated PROTOCOL=sql LOG=/tmp/nefi-sql.log
```

같은 gated 경로는 선택형 protocol 전체에 적용한다. 아래 예시도 위의
`NEFI_*` resource budget과 `RUN_SOAK=1` 환경변수를 유지한 상태에서 실행한다.
각 gated 검증은 smoke, overhead, 60초 short soak와 gate checker를 통과해야
운영 승격 evidence로 본다.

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

`demo-protocol-validate-gated`는 `enable -> up -> test -> overhead -> soak ->
down -> disable` 순서를 실행하고, 출력 전체를 `LOG`에 저장한 뒤 smoke/overhead/soak
summary와 cleanup summary를 gate checker로 판정한다. 실패해도 demo workload 제거와
semantic flag disable을 시도한다. 승격 evidence용 경로라서 soak summary, cleanup
summary, soak smoke expectation, CPU/memory threshold, overhead summary의
agent/server CPU/memory resource sample이 모두 필수다. cleanup summary는
`config_disabled=true`와 `agent_bpf_protocol_filter_default=true`를 포함해야 한다.
gated 검증은 기본적으로 smoke topology와 edge-latency 판정 window를 120초로
맞춘다. 이전 protocol 검증의 optional edge가 topology window에 오래 남아 stale evidence를
만들면 `NEFI_PROTOCOL_GATE_SMOKE_WINDOW_SECONDS=60`처럼 줄이고, 더 긴 관찰이 필요하면
최대 300초까지 늘린다.
smoke summary의 `topology_window_sec`와 `edge_latency_window_sec`는 해당 로그가
어떤 window로 판정됐는지 보여야 하며, protocol-filtered latency detail의
`window_sec`는 `edge_latency_window_sec`와 일치해야 한다.
optional protocol을 enable하기 전에는 `make demo-latency-schema-check`와 같은
live server latency schema preflight를 먼저 실행한다. 이 preflight는 현재 배포된
`nefi-server`의 `/api/v1/topology/edge/latency`가 edge-level `avg_latency_ms`,
`p50_ms`, `p95_ms`, `p99_ms`를 내보내는지 확인한다. `p50_ms`가 없거나 `null`인
오래된 server image는 protocol canary workload를 띄우기 전에 거부된다.
디버깅 중 이미 schema를 별도로 확인한 경우에만
`NEFI_PROTOCOL_GATE_SCHEMA_PREFLIGHT=0`으로 건너뛴다.
overhead summary는 양수 `duration_seconds`, `max_drop_delta`, agent별
`before_connected/before_total`, `after_connected/after_total`,
`events_filtered`, `events_sent`, `bpf_main_events_submitted` 같은 `delta`와
`*_per_sec` `rates` telemetry, server `hub_client_drops`,
`store_subscriber_drops` delta를 포함해야 하며, soak summary는
`duration_seconds`, `max_drop_delta`, `smoke.enabled=true`, 대상 protocol
expectation, `restart_check.checked_containers`, 빈 `restart_check.failures`를 포함해야 한다.
또한 overhead 구간이 실제 traffic을 관측했다는 증거로 agent 전체 합산
`events_read`, `events_enqueued`, `events_sent`, `bpf_main_events_submitted`와
대응 `*_per_sec` rate가 모두 양수여야 한다.
overhead summary의 `verdict.status=pass`, `primary_cause`, `reason`, `action`도 승격
evidence의 일부다. 이 필드가 없으면 drop이 없다는 뜻이 아니라 오래된
overhead evidence 포맷이므로 같은 image/tag에서 다시 캡처한다.
`max_drop_delta`, agent 연결 count, `agents.by_node` coverage,
`hub_client_drops`, `store_subscriber_drops`가 없거나 숫자가
아니면 drop이 0이라는 뜻이 아니라 drop summary schema가 부족한 stale
evidence로 보고 같은 image/tag에서 다시 캡처한다.
soak summary의 `max_drop_delta`와 `restart_check`도 같은 필수 evidence다.
base와 optional protocol canary의 overhead를 직접 비교해야 할 때는 같은
duration으로 캡처한 base log와 canary log를 `protocol-overhead-compare`에 넣는다.
이 비교는 baseline `protocol=base`, candidate `protocol=<protocol>`, 동일한
양수 `duration_seconds`, 동일한 `max_drop_delta`, 동일한 `agents.after_total`,
각 로그 내부의 동일한 `agents.before_nodes`/`agents.after_nodes`, baseline/candidate
간 동일한 agent node set을 요구한다. baseline과
candidate 모두 agent 전체 합산 `events_read`, `events_enqueued`, `events_sent`,
`bpf_main_events_submitted`와 대응 rate가 양수여야 하며, agent `delta`/`rates`
전체 schema, server `hub_client_drops`, `store_subscriber_drops`가 양쪽 로그에
모두 있어야 한다. resource delta threshold를 지정하지 않아도 baseline과
candidate 양쪽의 `resources.after.available=true`, 기본 검증에서는
`agents.after_total`, 명시적 단일 노드 canary에서는 `expected_connected_agents`와
일치하는 agent pod별 `node_name`/`cpu_millicores`/`memory_mib` sample, server pod별
`cpu_millicores`/`memory_mib` sample은 필수다. 이 sample이 없으면 CPU/memory
증가가 0이라는 뜻이 아니라 resource evidence가 빠진 stale/incomplete 로그로
보고 다시 캡처한다. agent CPU/memory delta는 같은 `node_name`의 agent sample끼리
비교한 증가분 중 최댓값으로 판단한다. 현재 overhead 수집기는 metrics-server가
rollout 직후 sample을 만들 때까지 기본 60초를 기다리고, 측정 창에서 기본 5초
간격으로 수집한 중앙값을 `cpu_millicores`/`memory_mib`에 기록한다. 절대 resource
budget은 `cpu_millicores_max`/`memory_mib_max`로 검사하므로 순간 최대값을 숨기지 않는다.
대기와 표본 간격은 `NEFI_OVERHEAD_RESOURCE_WAIT_SECONDS`,
`NEFI_OVERHEAD_RESOURCE_SAMPLE_INTERVAL_SECONDS`로 조정한다.

```bash
make protocol-overhead-compare \
  BASELINE_LOG=/tmp/nefi-base.log \
  CANDIDATE_LOG=/tmp/nefi-kafka.log \
  PROTOCOL=kafka \
  MAX_AGENT_CPU_DELTA_MILLICORES=10 \
  MAX_AGENT_MEMORY_DELTA_MIB=8
```

smoke summary의 `unexpected_edges`와
`unexpected_nodes`도 0이어야 한다. 모든 semantic event는
`semantic_status_codes_consistent=true`와 `semantic_status_code_violations=[]`를
통과해야 하며, Kafka 검증은 추가로 `kafka_status_codes_sane=true`와
`kafka_status_code_violations=[]`를 요구한다. protocol별 latency detail은
`window_sec`, `sample_count`, `sample_limit`, `total_latency_samples`,
`matched_events`, `scanned_events`, `scan_limit`, `method_summary_count`,
`method_summary_limit`, edge-level `avg_latency_ms`, `p50_ms`, `p95_ms`, `p99_ms`가
양수여야 하며 `p50_ms <= p95_ms <= p99_ms` 순서를 만족해야 한다.
추가 거래가 없으면 `sample_count <= total_latency_samples <= matched_events <= scanned_events <= scan_limit`
관계를 만족해야 한다. [TCP 추적](connection-steps.ko.md)에서 하나의 I/O에 여러 응답이
끝나면 `total_latency_samples`의 상한은 `matched_events + additional_result_count`다.
`matched_events`와 `scanned_events`는 계속 I/O 단위다.
`samples_truncated`, `scan_limited`, `method_summaries_truncated`는 bool 값으로
존재해야 한다. `sample_count < total_latency_samples`이면 `samples_truncated=true`,
`method_summary_count > method_summary_limit`이면 `method_summaries_truncated=true`여야 한다.
대상 protocol의 `methods[].status_counts`에 성공 status code `0` count가 있어야
하며, `methods[].attributes`에는 protocol-specific metadata가 있어야 한다.
`methods[].attributes`에는 protocol allowlist 밖의 raw성 key가 없어야 하며,
`payload`, `body`, `query`, `document`, `headers`, `key`, `value` 같은 key가
섞인 evidence는 metadata-only 정책 위반으로 보고 운영 승격에 사용하지 않는다.
smoke summary의 `event_semantic_operation_counts`에는 protocol별 필수 operation
count가 있어야 smoke가 통과한다.
`RUN_SOAK=0`이나 resource budget env 누락은
초기에 거부한다. cleanup 직후 agent startup log 조회가 늦는 클러스터에서는
`NEFI_PROTOCOL_CLEANUP_LOG_ATTEMPTS`와
`NEFI_PROTOCOL_CLEANUP_LOG_DELAY_SECONDS`로 BPF protocol filter 확인 retry를
조정한다. 개별 단계를 디버깅해야 할 때만 `demo-protocol-enable`,
`demo-<protocol>-up`, `demo-<protocol>-test`, `demo-<protocol>-down`,
`demo-protocol-disable`을 직접 실행한다.

승격 evidence 로그를 나중에 재판정할 때도 위 두 violation 필드는 반드시
빈 list로 존재해야 하고, protocol-filtered latency detail summary에는
`sample_count`, `sample_limit`, `total_latency_samples`, `samples_truncated`,
`matched_events`, `scanned_events`, `scan_limit`, `scan_limited`,
`avg_latency_ms`, `p50_ms`, `p95_ms`, `p99_ms`, `method_summary_count`,
`method_summary_limit`, `method_summaries_truncated`, `status_counts`, `attributes`가,
smoke summary에는 `topology_window_sec`, `edge_latency_window_sec`,
`event_semantic_operation_counts`가 포함돼야 한다. 필드가 빠진 오래된 로그는
현재 gate 기준을 충족하지 않는 stale evidence로 보고, 같은 image/tag에서
gated 검증을 다시 캡처한다.

실제 MySQL server/client 조합만 별도로 확인하려면 같은 SQL flag를 켠 뒤
`demo-mysql-live-*` target을 사용한다. 이 target은 digest-pinned MySQL 8.x
server와 MySQL CLI client를 사용하고, TLS/auth 변수를 줄이기 위해
`--ssl-mode=DISABLED`와 `mysql_native_password`를 명시한다. 2026-07-15
현재 operation/command/table/status attribute gate 기준
`demo-protocol-validate-gated PROTOCOL=mysql-live`가 smoke, overhead, 60초 short
soak와 gate checker를 통과했다. MySQL CLI가 COM_QUERY command 뒤에
단일 NUL byte를 둔 payload를 보내는 경로도 parser가 framing padding으로 처리하며,
SQL 원문은 보내지 않고 query fingerprint/table/status metadata만 검증한다. 이때
`mysql-live` server pod와 trafficgen pod의 CPU/memory는 live 검증 workload 비용이며,
nefi agent/server 오버헤드는 overhead summary의 agent/server budget으로 따로 판단한다.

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

선택형 `demo-<protocol>-up` target은 rollout 후 trafficgen의 성공 로그를
기다린다. 예를 들어 SQL은 `postgres trafficgen query count=`와
`mysql trafficgen query count=`, MySQL live는
`mysql live trafficgen query count=`, Kafka live는
`kafka live trafficgen request count=`, NATS는
`nats trafficgen request count=`를 확인한다. 이 단계에서 실패하면 nefi smoke를
보기 전에 demo traffic 자체부터 복구해야 한다.

정상 기준:

- 선택한 protocol label이 `/api/v1/topology` edge의 `protocols[]`에 나타난다.
- `/api/v1/topology/edge/latency`에 operation/resource/status/latency summary와 protocol별 allowlist metadata(`methods[].attributes`)가 나타난다.
- SQL 원문, message body, Redis value, Kafka payload/key/value, AMQP/NATS body, MongoDB document/filter, Cassandra CQL 원문은 `/api/v1/events`, `/ws`, UI detail에 노출되지 않는다.
- protocol별 `demo-<protocol>-overhead`와 짧은 `NEFI_SOAK_DURATION_SECONDS=60 make demo-<protocol>-soak`에서 drop/reserve failure delta가 0이다.

선택형 protocol을 연속으로 검증하면 server store의 API window 안에 직전
protocol edge가 잠시 남을 수 있다. 현재 검증 대상인지 판단할 때는 smoke
summary의 `optional_protocol_window`, `stale_optional_topology_edges`,
`unexpected_optional_api_events`, `event_semantic_protocol_counts`,
`sample_protocol_events`를 함께 본다. cleanup 후 ConfigMap flag가 `false`이고
agent BPF protocol filter가 `HTTP,HTTP2,DNS,Redis` 기본값으로 돌아갔다면,
`stale_optional_topology_edges`는 현재 활성 protocol 증거로 보지 않는다. gated
검증은 이 cleanup 상태를 `protocol_cleanup` summary로 요구한다.

관측/결과 분리 버전에서 NATS PUB/SUB/unsolicited MSG와 confirm 없는 AMQP
publish/deliver는 `protocol_observation` 관계로 표시한다. Dashboard의 관측 수는
확인된 결과 수와 별개다. 이 관계에 성공률과 latency가 없는 것은 정상이며,
broker Ack나 reply 수신도 consumer 업무 처리 성공을 뜻하지 않는다.
Topology의 `Observations` 필터와 capped operation/resource 상세에서 확인한다.

현재 승격 로그에는 `observation_contract_version=1`과
`observation_contract_violations=[]`가 있어야 한다. AMQP/NATS는
`observation_event_protocol_counts`와 `observation_topology_protocol_counts`에 대상
protocol의 양수 count도 요구하며 기존 confirmed response latency 조건도 유지한다.
새 계약을 기록하지 않은 과거 로그는 현재 버전의 승격 근거로 쓰지 않는다.

AMQP demo는 실제 RabbitMQ confirm-mode publish와 Basic.Ack latency correlation을
검증한다. AMQP trafficgen은 ACK/NACK frame이 BPF에서 분할되지 않도록
`recv(4096)` 기반 buffered read를 사용한다. 같은 연결의 별도 channel 2에서는
confirm 없는 발행도 만들어 관측 관계를 검사한다. 관측 발행은 성공 응답으로 세지 않으며,
데모 traffic이 증가했으므로 이전 overhead 로그를 그대로 재사용하지 않는다. MySQL 기본 demo는 frame-aware
sink/client로 parser/topology 경로를 빠르게 검증하고,
`make demo-mysql-live-test`는 실제 MySQL 8.x server/client 경로에서 command,
query fingerprint/table/status, latency correlation을 검증한다. MySQL live
canary를 운영 승격 근거로 쓸 때는 같은 image/tag에서
`make demo-protocol-validate-gated PROTOCOL=mysql-live`가 smoke, overhead,
짧은 soak, cleanup gate까지 통과해야 한다.
Kafka 기본 demo는 frame-aware sink/client로 Produce/FETCH parser/topology 경로를
빠르게 검증하고, `make demo-kafka-live-test`는 Redpanda broker와 controlled
Python Kafka client 경로에서 실제 broker에 대한 Produce/FETCH semantic edge와
latency detail이 유지되는지 검증한다. `rpk`는 live topic 생성 init 단계에만
사용하고, steady traffic은 `recv(4096)` 기반 Python client로 만든다.
Cassandra 기본 demo는 경량 CQL sink로 parser/topology 경로를 빠르게 검증하고,
`make demo-cassandra-live-test`는 실제 Cassandra server/client 경로에서 query
accept와 latency correlation을 검증한다.
live Cassandra demo는 JVM 비용이 크므로 canary node와 짧은 soak에서만 실행하고
검증 후 제거한다. Cassandra live의 server/client pod CPU/memory도 검증 workload
비용이며, nefi 오버헤드는 agent/server resource budget으로 분리해서 판단한다.

OpenSSL HTTP/1.x, HTTP/2 gRPC, Redis, PostgreSQL, MySQL TLS 관측은 별도 canary 단계다. 기본 manifest의
`--enable-openssl-uprobe=false`는 유지하고, custom canary에서 한 workload에만
`nefi.io/tls-uprobe=enabled`를 붙이거나 `--tls-uprobe-targets=namespace/workload`를
명시한다. target이 없으면 TLS scanner와 전용 BPF PID/cgroup map이 fail-closed다.
현재는 fd가 복원된 완료 HTTP response의 method/path/status/latency, gRPC
response의 path/status/stream/latency, Redis response의 command/redacted key
shape/status/latency, PostgreSQL/MySQL response의 operation/query fingerprint/capped table/status/latency만 전송하며,
TLS plaintext는 unsafe payload debug 모드에서도 agent 밖으로 보내지 않는다.
구체적인 설정과 검증 기준은 [configuration.ko.md](configuration.ko.md)의
`TLS Uprobe Canary`를 따른다.

한 노드에서 baseline, target/control 격리, overhead 비교, 60초 soak, 원복을
한 번에 검증하려면 현재 checkout short SHA가 포함된 immutable agent/server image를 사용한다.
`nefi-agent=enabled` label이 붙은 Ready node는 정확히 하나여야 한다.

```bash
RUN_SOAK=1 make demo-openssl-http-validate \
  AGENT_IMAGE=ghcr.io/<owner>/nefi-agent:openssl-<date>-<current-short-sha> \
  SERVER_IMAGE=ghcr.io/<owner>/nefi-server:openssl-<date>-<current-short-sha>

RUN_SOAK=1 make demo-openssl-h2-grpc-validate \
  AGENT_IMAGE=ghcr.io/<owner>/nefi-agent:openssl-h2-<date>-<current-short-sha> \
  SERVER_IMAGE=ghcr.io/<owner>/nefi-server:openssl-h2-<date>-<current-short-sha>

RUN_SOAK=1 make demo-openssl-custom-bio-validate \
  AGENT_IMAGE=ghcr.io/<owner>/nefi-agent:openssl-bio-<date>-<current-short-sha> \
  SERVER_IMAGE=ghcr.io/<owner>/nefi-server:openssl-bio-<date>-<current-short-sha>

RUN_SOAK=1 make demo-openssl-h2-grpc-custom-bio-validate \
  AGENT_IMAGE=ghcr.io/<owner>/nefi-agent:openssl-h2-bio-fork-<date>-<current-short-sha> \
  SERVER_IMAGE=ghcr.io/<owner>/nefi-server:openssl-h2-bio-fork-<date>-<current-short-sha>

RUN_SOAK=1 make demo-openssl-redis-validate \
  AGENT_IMAGE=ghcr.io/<owner>/nefi-agent:openssl-redis-<date>-<current-short-sha> \
  SERVER_IMAGE=ghcr.io/<owner>/nefi-server:openssl-redis-<date>-<current-short-sha>

RUN_SOAK=1 make demo-openssl-postgres-validate \
  AGENT_IMAGE=ghcr.io/<owner>/nefi-agent:openssl-postgres-<date>-<current-short-sha> \
  SERVER_IMAGE=ghcr.io/<owner>/nefi-server:openssl-postgres-<date>-<current-short-sha>

RUN_SOAK=1 make demo-openssl-mysql-validate \
  AGENT_IMAGE=ghcr.io/<owner>/nefi-agent:openssl-mysql-<date>-<current-short-sha> \
  SERVER_IMAGE=ghcr.io/<owner>/nefi-server:openssl-mysql-<date>-<current-short-sha>
```

runner는 원래 agent DaemonSet image, args, node selector와 server Deployment image를
저장하고 성공/실패 모두에서 OpenSSL demo resource를 삭제한 뒤 복구한다. server gate는
Nginx의 `SSL_set_fd` path를, HTTP/2 gate는 같은 path의 gRPC metadata와 방향별
HPACK/연결별 stream correlation을, custom BIO gate는 curl/OpenSSL 3.3의 `SSL_set0_rbio`와
`SSL_set0_wbio` client path를 검증한다. 통합 gate는 같은 custom BIO client에서 HTTP/1.x와
HTTP/2 gRPC, TLS 호출 사이에 분할된 preface/frame, HEADERS/CONTINUATION 재조립을 함께
검증한다. Redis gate는 동일 Redis/libssl image의 target/control server를 배치해 target의
완료된 RESP response만 `redis` semantic edge와 latency detail로 보이고 control event/edge는
0이며 key/value 원문이 노출되지 않는지 확인한다. PostgreSQL gate는 동일 PostgreSQL/libssl
image의 target/control server를 배치해 반대 방향 backend response로 완료된 query만
`postgresql` semantic edge와 latency detail로 보이고 control event/edge는 0이며 SQL 원문과
bind 값이 노출되지 않는지 확인한다. MySQL gate는 동일 MySQL 8.4/libssl target/control에서
CREATE/INSERT/SELECT와 latency, control 0건, SQL/값 미노출을 검증한다. 이 gate는 attach
확인 뒤 `openssl-mysql-client`와 `openssl-mysql-control-client` demo만 재연결한다.
attach 이전의 장기 TLS 연결은 `SSL_set_fd`를 관측하지 못했고 다른 안전한 fd 근거도 없으면
semantic을 수집하지 못할 수 있다. 일반 운영 workload를 자동 재시작하지 않으며, 연결이
재성립되거나 fd 근거가 확보될 때까지 TCP hint 수준으로 관측한다.
custom BIO는 같은 스레드의
`sendto`/`sendmsg`/`recvfrom`/`recvmsg`에서 단일
socket fd가 확인되거나, fork 상속 또는 PID 미등록 cgroup 허용 process에서 connected
socket이 정확히 하나인 경우만 지원한다. scanner가 직접 등록한 장기 실행 PID에는 이 추론을
적용하지 않고, 두 번째 fd가 보이면 해당 process의 fallback은 fail-closed한다.
plain `read/write`만 쓰는 BIO, 한 process의 여러 fd, 비동기·다중 스레드 BIO, OpenSSL custom
BIO IPv6 client path, Go TLS, BoringSSL까지 지원하는 것으로 해석하면 안 된다.
일반 syscall BPF와 endpoint schema의 native IPv6 지원은 별도 `make demo-ipv6-loopback-test`로
검증한다. HTTP/2 parser는
frame payload/header block 각각 16KiB, cache 1024개 connection-direction, TTL 30초를
한도로 사용하며, 4096-byte BPF capture가 잘리거나 한도를 넘은 입력은 폐기한다.

세부 확장 계획은 [protocol-expansion-roadmap.ko.md](protocol-expansion-roadmap.ko.md),
edge 기대값은 [topology-edge-matrix.ko.md](topology-edge-matrix.ko.md)를 기준으로
한다.

## Topology 해석

Topology 화면은 여러 출처의 edge를 함께 보여준다.

| Edge 종류 | 의미 | 해석 |
| --- | --- | --- |
| HTTP/gRPC semantic metric | agent가 protocol metadata를 추출한 실제 application request/response edge | method/path/status/latency를 볼 수 있다. |
| TCP-only connection hint | payload parsing 전 또는 semantic metadata가 없는 TCP 연결 edge | 연결 관계는 보이지만 method/status/latency는 없다. |
| Service backend edge | Kubernetes Service와 backend workload metadata로 추론한 edge | 실제 request metric이 아니라 Kubernetes metadata edge다. |
| node endpoint | node IP가 관련된 edge | hostNetwork, node-local traffic, 외부 경로 판단에 사용한다. |
| external endpoint | 클러스터 밖 IP 또는 이름으로 해석되는 edge | 외부 의존성을 확인할 때 사용한다. |

판단 기준:

- success rate와 latency가 있는 edge만 application metric으로 해석한다.
- `TCP-only` edge는 “통신이 있었다”는 연결 힌트로만 본다.
- `BACKEND` 또는 metadata-only edge는 Service wiring 확인용이다.
- system/CNI namespace endpoint가 topology에 나타나면 배포 확장을 중단하고 원인을 확인한다.

세부 edge 조합은 [topology-edge-matrix.ko.md](topology-edge-matrix.ko.md)를 기준으로 해석한다.

## UI Protocol Filter

Dashboard, Topology, Latency 화면은 같은 protocol registry 순서와 label을 사용한다.

- Dashboard의 protocol filter는 endpoint metric 행을 좁힌다. TCP-only connection hint는 endpoint metric이 아니므로 Dashboard에서 TCP만 선택하면 행이 없을 수 있다.
- Topology의 protocol filter는 edge의 `protocols[]` 기준으로 graph edge를 좁힌다. HTTP+TCP처럼 semantic metric과 TCP hint가 병합된 edge는 HTTP 또는 TCP 필터 양쪽에서 보일 수 있다.
- TCP만 선택한 Topology/Latency detail은 semantic latency API를 조회하지 않고 connection hint 설명 상태를 표시한다.
- Latency의 protocol filter는 edge 목록과 `/api/v1/topology/edge/latency?protocol=<name>` detail 조회 범위를 함께 좁힌다. 단, TCP-only filter는 latency metric이 아닌 connection hint 범위라서 detail query 대상에서 제외한다.
- protocol filter로 행이나 edge가 사라졌다면 먼저 `All`로 초기화한 뒤 namespace filter, edge source filter, traffic 발생 여부를 분리해 확인한다.

## gRPC Method/Status/Latency 확인

gRPC method, status, latency는 전역 attach가 아니라 opt-in 방식이다.

workload에 annotation 또는 label을 추가한다.

```yaml
metadata:
  annotations:
    nefi.io/grpc-uprobe: enabled
```

또는 overlay 설정에서 명시 target을 사용한다.

```yaml
data:
  grpc_uprobe_targets: nefi-demo/grpcbin,payments/api
```

주의:

- system/CNI namespace를 target에 넣지 않는다.
- target을 넓힌 뒤에는 `make demo-overhead`를 실행한다.
- `grpc_uprobe_failed` 또는 `grpc_uprobe_retry_pending`이 지속되면 stripped binary, symbol mismatch, permission 문제일 수 있다.

상태 확인:

```bash
curl -fsS http://127.0.0.1:18081/api/v1/agents | jq .
```

확인 필드:

- `agents[].telemetry.grpc_uprobe_attached`
- `agents[].telemetry.grpc_uprobe_failed`
- `agents[].telemetry.grpc_uprobe_retry_pending`
- `agents[].telemetry.grpc_uprobe_failure_reasons`
- `agents[].telemetry.grpc_uprobe_targets`

## 오버헤드 확인

canary 검증 중에는 반드시 overhead check를 실행한다.

```bash
make demo-overhead
```

정상 기준:

- 연결된 agent 수가 기대값과 같다.
- `events_dropped`, `conn_hints_dropped`, `telemetry_dropped` delta가 0이다.
- `bpf_main_ringbuf_reserve_failed`, `bpf_grpc_ringbuf_reserve_failed`, `bpf_ssl_ringbuf_reserve_failed` delta가 0이다.
- `store_subscriber_drops`, `hub_client_drops` delta가 0이다.
- `grpc_uprobe_failed`, `grpc_uprobe_retry_pending`이 steady state에서 0이다.
- summary의 `verdict.status=pass`이고 `primary_cause`, `reason`, `action`이 있다.

짧은 soak:

```bash
NEFI_SOAK_DURATION_SECONDS=60 make demo-soak
```

운영 승격 전 권장 soak:

```bash
NEFI_SOAK_DURATION_SECONDS=1800 make demo-soak
```

자세한 budget과 중단 기준은 [operational-safety.ko.md](operational-safety.ko.md)를 따른다.

## Prod 확장

canary 검증이 통과한 뒤 prod overlay로 확장한다.

```bash
make deploy-diff-prod
make deploy-prod
kubectl -n nefi rollout status deployment/nefi-server --timeout=180s
kubectl -n nefi rollout status daemonset/nefi-agent --timeout=180s
```

확장 후 다시 확인한다.

```bash
make demo-test
make demo-overhead
```

prod 확장을 중단해야 하는 경우:

- system/CNI namespace Pod restart가 증가한다.
- agent/server drop delta가 증가한다.
- BPF ring buffer reserve failure가 증가한다.
- gRPC attach failure 또는 retry pending이 지속된다.
- topology에 system/CNI endpoint가 섞인다.
- node/external endpoint가 workload로 잘못 분류된다.

## 운영 노출

기본 접근 방식은 `kubectl port-forward`다.

```bash
kubectl -n nefi port-forward svc/nefi-server 18081:8080
```

내부 ingress나 인증 프록시 뒤로 노출하려면 다음 조건을 먼저 만족해야 한다.

- TLS, 인증, 인가, 감사 로그가 있다.
- `--allowed-origins`가 실제 UI origin으로 제한된다.
- topology metadata가 조직 내부 구조로 취급될 때 공유 범위가 정해져 있다.
- `nefi-collector:9090`은 외부 ingress, `NodePort`, `LoadBalancer`로 노출하지 않는다.
- raw payload forwarding 경로가 없고 `--log-payload`, TLS uprobe가 운영 기본값에서 꺼져 있다.

collector 접근 제한을 더 강화하려면 선택 적용용 NetworkPolicy 예제를 검토한다.

```bash
kubectl apply -f support/deploy/network-policy-collector-agent-only.example.yaml
```

주의: `nefi-agent`는 `hostNetwork`를 사용한다. CNI에 따라 hostNetwork Pod가 NetworkPolicy source selector에 기대대로 매칭되지 않을 수 있으므로 canary에서 먼저 `make demo-test`와 `make demo-overhead`를 실행한다.

자세한 기준은 [security-privacy.ko.md](security-privacy.ko.md)와 [collector-write-path-security.ko.md](collector-write-path-security.ko.md)를 따른다.

## 설정 변경

운영 설정은 overlay patch에서 바꾼다.

| 설정 | 위치 | 검증 |
| --- | --- | --- |
| namespace exclude | `support/deploy/overlays/*/agent-config-patch.yaml` | `make deploy-verify`, `make demo-test` |
| gRPC uprobe target | `support/deploy/overlays/*/agent-config-patch.yaml` | `make demo-overhead` |
| scanner interval | `support/deploy/overlays/*/agent-config-patch.yaml` | `make demo-overhead` |
| sender queue size | `support/deploy/overlays/*/agent-config-patch.yaml` | drop delta 확인 |
| store capacity | `support/deploy/overlays/*/server-config-patch.yaml` | server memory 확인 |
| conn hint TTL | `support/deploy/overlays/*/server-config-patch.yaml` | TCP-only edge freshness 확인 |

변경 절차:

```bash
make deploy-verify
make deploy-diff-canary
make deploy-canary
make demo-test
make demo-overhead
```

설정 상세는 [configuration.ko.md](configuration.ko.md)를 따른다.

## 문제 대응

가장 먼저 확인할 명령:

```bash
kubectl -n nefi get pods -o wide
kubectl -n nefi logs -l app=nefi-server --tail=100
kubectl -n nefi logs -l app=nefi-agent --tail=100
curl -fsS http://127.0.0.1:18081/api/v1/agents | jq .
```

흔한 증상:

| 증상 | 우선 확인 |
| --- | --- |
| UI가 열리지 않음 | `kubectl port-forward svc/nefi-server 18081:8080`, server Pod Ready 상태 |
| agent가 연결되지 않음 | `nefi-collector` Service 존재, agent `--server-addr`, NetworkPolicy 적용 여부 |
| edge가 부족함 | canary node 범위, namespace exclude, traffic 발생 여부 |
| gRPC metric이 없음 | opt-in annotation/label, `grpc_uprobe_targets`, `/api/v1/agents` attach 상태 |
| drop delta 증가 | `make demo-overhead`, agent queue, BPF reserve failure, server hub/store drops |
| system/CNI endpoint 표시 | 배포 확장 중단, exclude namespace와 process deny 설정 확인 |

자세한 진단 순서는 [troubleshooting.ko.md](troubleshooting.ko.md)를 따른다.

## Rollback

배포 중 문제가 생기면 prod 확장을 중단하고 canary 범위로 되돌린다.

```bash
make agent-disable-node NODE=<canary-node>
kubectl -n nefi rollout status daemonset/nefi-agent --timeout=180s
```

server 또는 agent image를 이전 revision으로 되돌릴 때는 rollback 문서를 따른다.

```bash
make rollback-server
make rollback-agent
```

rollback 이후에도 다시 확인한다.

```bash
make demo-test
make demo-overhead
```

정식 절차는 [rollback.ko.md](rollback.ko.md)를 따른다.

## 운영자가 기억해야 할 원칙

- 기본 관측 범위는 모든 application namespace다.
- system/CNI namespace와 핵심 프로세스 제외 정책은 유지한다.
- HTTP, gRPC, DNS, Redis는 기본 semantic path이고, SQL/Kafka/AMQP/NATS/MongoDB/Cassandra CQL은 metadata-only canary opt-in으로 검증한 뒤 확장한다.
- gRPC method/status/latency는 opt-in workload에서만 기대한다.
- `nefi-server:8080`은 사람이 보는 읽기 경로다.
- `nefi-collector:9090`은 agent write 경로이며 외부 노출하지 않는다.
- topology edge는 semantic metric, TCP-only hint, Service metadata edge를 구분해서 해석한다.
- prod 확장은 `make demo-test`, `make demo-overhead`, 가능하면 `make demo-soak` 이후에만 진행한다.
