# 배포 설정

이 문서는 MVP 기준 배포 설정 노출 방식을 설명한다. 기본 설치 경로는 Kustomize overlay이며, canary와 prod overlay별로 설정을 조정한다.

## 설정 파일

agent 설정:

- `support/deploy/overlays/canary/agent-config-patch.yaml`
- `support/deploy/overlays/prod/agent-config-patch.yaml`

server 설정:

- `support/deploy/overlays/canary/server-config-patch.yaml`
- `support/deploy/overlays/prod/server-config-patch.yaml`

agent/server resource:

- `support/deploy/overlays/canary/agent-resources-patch.yaml`
- `support/deploy/overlays/canary/server-resources-patch.yaml`
- `support/deploy/overlays/prod/agent-resources-patch.yaml`
- `support/deploy/overlays/prod/server-resources-patch.yaml`

`support/deploy/base/agent-daemonset.yaml`과 `support/deploy/agent-daemonset.yaml`은 compatibility 기본값을 가진다. MVP 운영 배포에서는 overlay patch를 기준으로 설정한다.

## Service 노출

기본 배포는 server Pod를 두 Service로 나눈다.

| Service | Port | 용도 |
| --- | --- | --- |
| `nefi-server` | `8080` | HTTP/API/UI/WebSocket 읽기 경로 |
| `nefi-collector` | `9090` | agent event와 telemetry write 경로 |

agent `--server-addr`는 `nefi-collector.nefi.svc.cluster.local:9090`를 사용한다. `nefi-server` Service에 collector port를 다시 추가하지 않는다. 선택 적용용 [network-policy-collector-agent-only.example.yaml](../deploy/network-policy-collector-agent-only.example.yaml)은 collector source를 `nefi-agent`로 줄이는 예제지만, agent가 `hostNetwork`를 사용하므로 CNI별 동작을 canary에서 먼저 확인한다. collector write path의 agent identity 설계 기준은 [collector-write-path-security.ko.md](collector-write-path-security.ko.md)를 따른다.

## Namespace 제외

`exclude_namespaces`는 tracing에서 제외할 namespace 목록이다.

```yaml
data:
  exclude_namespaces: kube-system,kube-public,kube-node-lease,nefi,calico-system,tigera-operator
```

원칙:

- `kube-system`, `kube-public`, `kube-node-lease`, `nefi`는 기본 제외를 유지한다.
- CNI namespace인 `calico-system`, `tigera-operator`는 기본 제외를 유지한다.
- 모든 application namespace topology를 보려면 trace scope를 넓히는 것이 아니라 system/CNI exclude만 유지한 채 기본 `all-app-namespaces`를 사용한다.

## gRPC Uprobe Allowlist

`enable_grpc_uprobe`는 gRPC uprobe 기능 자체를 켜거나 끈다.

```yaml
data:
  enable_grpc_uprobe: "true"
```

`grpc_uprobe_targets`는 명시 workload allowlist다.

```yaml
data:
  grpc_uprobe_targets: ""
```

빈 값이면 `nefi.io/grpc-uprobe=true|enabled` annotation/label이 있는 workload만 opt-in 된다. 명시 target을 추가하려면 comma-separated `namespace/workload` 형식을 사용한다.

```yaml
data:
  grpc_uprobe_targets: nefi-demo/grpcbin,payments/api
```

주의:

- system/CNI namespace를 target으로 넣지 않는다.
- target을 넓힌 뒤에는 `make demo-overhead` 또는 운영 equivalent로 `grpc_uprobe_failed`, `grpc_uprobe_retry_pending`, `bpf_grpc_ringbuf_reserve_failed`를 확인한다.
- `enable_grpc_uprobe: "false"`로 바꾸면 gRPC method/status/latency 수집은 중단되고 TCP edge만 남는다.

## Protocol Semantic Opt-in

HTTP, gRPC, DNS, Redis는 현재 기본 semantic path에 포함된다. SQL, Kafka, AMQP, NATS, MongoDB, Cassandra는 parser와 agent pipeline이 준비되어 있지만 운영 기본값은 모두 `false`다. 새 프로토콜은 먼저 canary overlay에서 켜고, drop/reserve failure와 CPU/memory 기준을 통과한 뒤 prod 확장을 판단한다.

agent ConfigMap:

| Key | Flag | 대상 protocol | 기본값 |
| --- | --- | --- | --- |
| `enable_sql_semantic` | `--enable-sql-semantic` | PostgreSQL/MySQL | `false` |
| `enable_kafka_semantic` | `--enable-kafka-semantic` | Kafka | `false` |
| `enable_amqp_semantic` | `--enable-amqp-semantic` | AMQP | `false` |
| `enable_nats_semantic` | `--enable-nats-semantic` | NATS | `false` |
| `enable_mongo_semantic` | `--enable-mongo-semantic` | MongoDB | `false` |
| `enable_cassandra_semantic` | `--enable-cassandra-semantic` | Cassandra CQL | `false` |

원칙:

- raw payload, message body, query 원문, document 원문, bind value, key/value는 agent 밖으로 보내지 않는다.
- SQL/CQL은 query fingerprint와 operation을 보내며, SQL table과 Cassandra CQL keyspace/table metadata는 추정 가능한 경우에만 cap을 적용해 추가한다.
- Kafka/AMQP/NATS/Redis는 topic, routing key, queue, subject, command, producer/consumer direction 같은 metadata만 cap을 적용해 보낸다.
- MongoDB는 command와 capped database/collection metadata만 보낸다.
- protocol flag는 ConfigMap에 boolean 문자열 `true` 또는 `false`로 둔다. `make deploy-verify`가 key, args, boolean 형식을 확인한다.

canary 절차:

```bash
# 예: Kafka semantic만 canary에서 활성화
make demo-protocol-enable PROTOCOL=kafka
make demo-kafka-up
make demo-kafka-test
make demo-kafka-overhead

# 검증 후 원복
make demo-kafka-down
make demo-protocol-disable PROTOCOL=kafka
```

운영 반영은 overlay 파일을 수정한 뒤 수행한다.

```bash
make deploy-verify
make deploy-diff-canary
make deploy-canary
```

통과 기준:

- `events_dropped`, sender queue drop, server hub/store drop이 증가하지 않는다.
- `bpf_*_reserve_failed`가 지속 증가하지 않는다.
- agent/server CPU와 memory가 resource budget 안에 남는다.
- Dashboard/Topology/Latency UI에서 같은 registry label과 protocol filter가 적용된다.
- Topology/Latency UI에서 새 protocol badge와 summary가 metadata-only로 표시된다.
- Dashboard는 endpoint metric table만 protocol filter로 좁히므로 TCP-only connection hint는 빈 결과가 될 수 있다.

## TLS Uprobe Canary

TLS plaintext 관측은 기본 protocol opt-in보다 민감하므로 기본 manifest에서 `--enable-openssl-uprobe=false`를 고정한다. custom canary overlay에서 기능을 켜더라도 다음 두 방식 중 하나로 workload를 명시해야 한다.

- workload Pod template에 `nefi.io/tls-uprobe=enabled` annotation 또는 label을 추가한다.
- agent에 `--tls-uprobe-targets=nefi-demo/openssl-client,payments/api`처럼 `namespace/workload` allowlist를 전달한다.

기본 manifest는 `--tls-uprobe-targets=`도 명시한다. 빈 target이고 metadata opt-in도 없으면 scanner와 TLS 전용 BPF PID/cgroup allowlist가 fail-closed이므로, 기능 flag만 실수로 켜도 application process에 attach하지 않는다. system/CNI namespace는 base trace policy가 계속 거부한다.

현재 제품 경로는 fd를 복원할 수 있는 OpenSSL HTTP/1.x, HTTP/2 gRPC, Redis, PostgreSQL canary를 지원한다. request는 agent correlation에만 쓰고 HTTP method/path/status/latency, gRPC path/status/stream/latency, Redis command/redacted key shape/status/latency, PostgreSQL operation/query fingerprint/capped table/status/latency가 완성된 response metadata만 전송한다. TLS plaintext를 포함한 raw payload, Redis full key/value, PostgreSQL SQL 원문과 bind 값은 agent 밖으로 보내지 않는다. Go TLS와 PostgreSQL 외 TLS 위 DB/queue protocol은 아직 semantic 전송 대상이 아니다. HTTP/2 parser는 TLS 호출 사이에 분할된 preface/frame과 HEADERS/CONTINUATION을 재조립하며, frame payload/header block 각각 16KiB, cache 1024개 connection-direction, TTL 30초를 넘거나 4096-byte BPF capture가 잘린 경우 상태를 버린다.

canary에서는 한 노드와 한 workload로 시작해 `bpf_ssl_events_submitted`, `bpf_ssl_ringbuf_reserve_failed`, `events_dropped`, agent/server CPU와 memory, attach 수, 예상하지 않은 edge를 확인한다. 검증 후 OpenSSL flag와 workload metadata/target을 모두 원복한다.

현재 checkout에서 build/push한 immutable image와 정확히 하나의
`nefi-agent=enabled` Ready node가 있으면 아래 gated runner를 사용한다.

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
```

runner는 같은 OpenSSL image를 쓰는 target/control workload로 PID/cgroup filter를 검증하고,
TLS off baseline과 target-only TLS candidate의 5초 간격 resource sample 최대값을 비교한 뒤
60초 soak와 agent/server 원복까지 수행한다. 절대 budget은 측정 sample의 최대 CPU/memory로 검사한다.
`SSL_set_fd` HTTP/1.x path, 같은 path의 HTTP/2 gRPC, `SSL_set0_rbio`/`SSL_set0_wbio`
custom BIO HTTP/1.x, custom BIO HTTP/1.x+HTTP/2 gRPC 통합 경로는 각각 전용 gate가 있다.
Redis gate는 동일 Redis/libssl image의 target/control server를 사용해 target만 완료된 Redis
semantic metadata를 만들고 control은 0건인지, key/value 미노출과 latency detail을 함께 검증한다.
PostgreSQL gate는 동일 PostgreSQL/libssl image의 target/control server를 사용해 target의 완료된
backend response만 `postgresql` semantic metadata로 만들고 control은 0건인지, SQL 원문과 bind 값
미노출, query fingerprint/table/status/latency detail을 함께 검증한다.
custom BIO는 같은 스레드의 socket-specific syscall에서 단일 fd가 확인되거나, fork 상속 또는
PID 미등록 cgroup 허용 process에서 connected socket이 정확히 하나인 범위만 지원한다.
scanner가 직접 등록한 장기 실행 PID에는 이 추론을 적용하지 않고, 두 번째 socket이 보이면 해당
process의 fallback을 모호 상태로 고정한다. endpoint schema와 main/SSL BPF map은 dual-stack이지만
OpenSSL custom BIO live evidence는 IPv4 client에 한정한다. plain `read/write` BIO, 한 process의
여러 fd, 비동기·다중 스레드 BIO, OpenSSL custom BIO IPv6 client, Go TLS, BoringSSL은 아직
운영 지원 대상으로 보지 않는다.

## 운영 튜닝 설정

운영자가 workload 규모에 맞춰 조정할 수 있는 값은 manifest ConfigMap과 binary flag가 일치해야 한다. `make deploy-verify`는 렌더된 base/canary/prod manifest에 아래 설정과 args가 모두 있는지 확인한다.

agent ConfigMap:

| Key | Flag | 기본값 | 조정 기준 |
| --- | --- | --- | --- |
| `allowed_pid_refresh_interval` | `--allowed-pid-refresh-interval` | `10s` | 새 Pod 또는 short-lived child 반영이 늦으면 낮춘다. 너무 낮추면 `/proc` scan 부담이 늘 수 있다. |
| `http_body` | `--http-body` | `false` | [HTTP/1 대형 연속 조각](http-dual-ring.ko.md)을 별도 로컬 링에서 수집한다. 헤더와 같이 온 본문 등은 OFF에서도 일부 읽는다. 전체 본문 재조립·저장·전송은 하지 않는다. `--log-payload`와 동시 사용 불가. |
| `http_body_ring_mib` | `--http-body-ring-mib` | `8` | ON에서만 할당한다. 1·2·4·8·16·32MiB 중 선택. 변경 후 Agent 재시작 필요. |
| `grpc_uprobe_scan_interval` | `--grpc-uprobe-scan-interval` | `5s` | opt-in gRPC workload가 많아 scanner CPU가 보이면 늘린다. 늘리면 attach 반영이 늦어진다. |
| `conn_scan_interval` | `--conn-scan-interval` | `30s` | TCP-only edge freshness와 scan 부담의 균형값이다. 늘리면 TCP hint edge 갱신이 늦어진다. |
| `sender_queue_size` | `--sender-queue-size` | `512` | 기본 전송 채널 항목 수. 가득 차면 별도로 최대 4MiB까지 정제된 메타데이터를 임시 보관한 뒤 순서대로 전송한다. |
| `go_memory_limit_percent` | `--go-memory-limit-percent` | `70` | Downward API로 전달된 container memory limit 중 Go runtime이 사용할 soft limit 비율이다. 나머지는 BPF/native memory와 순간 allocation 여유로 남긴다. `0`은 비활성화하며 `90`을 초과할 수 없다. |

server ConfigMap:

| Key | Flag | 기본값 | 조정 기준 |
| --- | --- | --- | --- |
| `store_capacity` | `--capacity` | `10000` | 최근 event history를 더 오래 유지하려면 늘린다. 늘리면 server memory 사용량이 증가한다. |
| `conn_hint_ttl` | `--conn-hint-ttl` | `90s` | TCP-only edge를 더 오래 유지하려면 늘린다. 너무 길면 사라진 연결이 topology에 오래 남는다. |
| `websocket_max_clients` | `--websocket-max-clients` | `0` | 동시 WebSocket UI client 수 상한이다. `0`은 기존처럼 무제한이며, 외부 노출이나 다중 사용자 환경에서는 canary에서 양수 상한을 검증한 뒤 적용한다. |

고정값:

- agent gRPC remote cache TTL: 30초
- server HTTP/gRPC correlation cache TTL: 30초
- SSL/TLS uprobe scanner interval: 5초, 기능이 켜진 경우에만 동작
- BPF map size와 내부 parser cap: 별도 설계 없이 운영 ConfigMap으로 노출하지 않는다.

agent는 `NEFI_CONTAINER_MEMORY_LIMIT_BYTES`를 Kubernetes `resourceFieldRef: limits.memory`에서 받는다. 기본 `256Mi` limit과 `70%` 설정에서는 Go runtime soft limit이 약 `179MiB`다. agent 로그의 `[memory]` 항목은 5분마다 `heap_alloc_bytes`, `heap_inuse_bytes`, `heap_released_bytes`, `sys_bytes`, `num_gc`, `goroutines`, `go_limit_bytes`를 기록한다. limit에 근접한 상태에서 `heap_alloc_bytes`가 계속 증가하면 실제 live object 보존을, `heap_alloc_bytes`는 낮지만 RSS만 높으면 native/BPF/file mapping 메모리를 우선 조사한다.

주의: Go soft limit은 컨테이너 전체 메모리 상한이 아니다.
[`debug.SetMemoryLimit`](https://pkg.go.dev/runtime/debug#SetMemoryLimit)은 Go runtime이
관리하는 `Sys - HeapReleased`를 제어하고 kernel/BPF, non-Go allocation과 executable
mapping은 포함하지 않는다. 2026-10-20 `d328ec9` TLS-off 한 노드 측정 중 cgroup v1의
kernel charge 표본이 84,385,792 bytes(약 80.5MiB)였다. 설정된 Go 한도와의 단순 예산
합계는 약 259.7MiB로 256MiB보다 크므로, 비율만으로 충분한 headroom을 보장할 수 없다.
이 계산은 동시 peak나 OOM 재현을 뜻하지 않는다. 별도의 비-Go 예약 예산 반영은
추가 설계/검증 대상이며, 현재 70% 정책이 장기 OOM을 해결했다고 보지 않는다.

`python3 -B support/scripts/k8s-agent-memory-snapshot.py --namespace nefi --pod <agent-pod-name>`은
현재 container에 연결된 cgroup 카운터와 선택적 Go memory 로그를 읽는다. 상시 agent
루프나 기본 설정을 변경하지 않는 수동 진단이다. 표본 해석과 지원 범위는
[운영 안전 문서](operational-safety.ko.md)의 `Agent 메모리 진단 snapshot`을 참고한다.

설정 변경 원칙:

- canary overlay에서 먼저 변경하고 `make deploy-verify`, `make deploy-diff-canary`, `make deploy-canary`를 실행한다.
- 변경 후 `make demo-overhead`로 drop/reserve failure와 CPU/memory budget을 확인한다.
- 운영 규모 변경이면 `make demo-soak` 또는 같은 기준의 운영 soak를 수행한다.
- 값은 양수 duration 또는 양수 integer여야 한다. binary startup validation과 deploy verifier가 잘못된 값을 거부한다.
- `websocket_max_clients`만 예외적으로 `0`을 허용한다. `0`은 제한 없음이고 음수는 거부된다.

## Resource 설정

agent/server resource 기본값:

```yaml
resources:
  requests:
    cpu: 50m
    memory: 64Mi
  limits:
    cpu: 500m
    memory: 256Mi
```

조정 위치:

- canary agent: `support/deploy/overlays/canary/agent-resources-patch.yaml`
- canary server: `support/deploy/overlays/canary/server-resources-patch.yaml`
- prod agent: `support/deploy/overlays/prod/agent-resources-patch.yaml`
- prod server: `support/deploy/overlays/prod/server-resources-patch.yaml`

원칙:

- canary에서 먼저 resource 변경을 검증한다.
- CPU limit을 낮추면 event processing 지연과 drop이 늘 수 있다.
- memory limit을 낮추면 ring buffer read loop, sender queue, Kubernetes resolver cache가 압박을 받을 수 있다.
- resource 변경 후 `make demo-overhead`와 가능하면 `make demo-soak`를 수행한다.

## 적용 절차

설정 변경 후 manifest 검증과 canary 검증을 먼저 수행한다.

```bash
make deploy-verify
make deploy-diff-canary
make deploy-canary
```

ConfigMap 값만 바꾼 경우 agent pod가 자동 재시작되지 않을 수 있다. 이때 명시적으로 재시작한다.

```bash
make agent-restart
```

검증:

```bash
make demo-test
make demo-overhead
```

prod 확장은 canary 기준을 통과한 뒤 수행한다.

```bash
make deploy-diff-prod
make deploy-prod
```
