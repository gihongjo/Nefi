# nefi 운영 안전 기준

이 문서는 MVP 단계에서 nefi가 Kubernetes 클러스터에 주는 부담과 실패 상태를 판단하기 위한 기준을 정리한다.

## gRPC uprobe attach 기준

확인 위치:

```bash
kubectl port-forward -n nefi svc/nefi-server 18081:8080
curl -s http://127.0.0.1:18081/api/v1/agents | jq .
```

확인 필드:

- `agents[].telemetry.grpc_uprobe_attached`
- `agents[].telemetry.grpc_uprobe_failed`
- `agents[].telemetry.grpc_uprobe_retry_pending`
- `agents[].telemetry.grpc_uprobe_failure_reasons`
- `agents[].telemetry.grpc_uprobe_targets`
- `agents[].telemetry.bpf_grpc_ringbuf_reserve_failed`

정상 기준:

- `grpc_uprobe_attached`는 해당 노드에서 opt-in 된 Go gRPC 실행 파일 수와 일치해야 한다.
- demo 기준으로는 `nefi-demo/grpcbin`이 떠 있는 노드에서 1, 그 외 노드에서 0이 정상이다.
- `grpc_uprobe_failed`는 0이어야 한다.
- `grpc_uprobe_retry_pending`은 steady state에서 0이어야 한다. target Pod 시작 직후 일시적으로 증가할 수 있으나 다음 scanner/backoff 주기 후에도 유지되면 실패로 본다.
- `bpf_grpc_ringbuf_reserve_failed` delta는 0이어야 한다.

장애 판단:

- `grpc_uprobe_failed > 0`: opt-in 대상 바이너리를 찾았지만 symbol lookup 또는 attach가 실패한 상태다. 먼저 `grpc_uprobe_failure_reasons`와 `grpc_uprobe_targets`를 확인한다.
- `grpc_uprobe_retry_pending > 0`이 지속: `grpc_uprobe_targets[].status=retry_pending`인 target의 `reason`, `attempts`, `next_retry_unix`를 확인한다. stripped binary, symbol mismatch, permission 문제, 사라진 `/proc/<pid>/root/...` 경로 가능성이 있다.
- `grpc_uprobe_attached`가 기대보다 크다: opt-in 범위가 넓거나 allowlist가 잘못 잡힌 것이다. system/CNI namespace에 attach되면 안 된다.
- `bpf_grpc_ringbuf_reserve_failed` delta가 증가: gRPC header 이벤트 ring buffer pressure가 생긴 것이다. attach 대상 축소 또는 ring buffer/전송 큐 조정이 필요하다.

reason 해석:

| Reason | 의미 | 조치 |
| --- | --- | --- |
| `stripped_binary` | Go build info는 있지만 ELF symbol table이 없어 offset을 계산할 수 없음 | target image를 debug symbol 포함 빌드로 검증하거나 gRPC semantic metric 없이 TCP edge만 사용 |
| `symbol_not_found` | 예상 gRPC transport 함수 symbol이 없음 | Go gRPC 버전/컴파일 옵션 mismatch 확인 |
| `permission_denied` | `/proc/<pid>/root/...` 또는 uprobe attach 권한 부족 | agent 권한, hostPID, privileged, node 보안 정책 확인 |
| `file_missing` | 스캔 중 process 또는 proc-root path가 사라짐 | short-lived Pod이면 stale record가 정리되는지 확인하고 재현 workload에서 검증 |
| `invalid_elf` | 대상 파일이 ELF가 아니거나 손상됨 | 잘못된 executable path 또는 runtime 확인 |
| `unsupported_runtime` | 현재 gRPC uprobe가 지원하지 않는 architecture/runtime | TCP edge fallback으로 관측하고 지원 범위 확장 검토 |
| `attach_failed` | symbol lookup 이후 link attach 실패 | kernel/eBPF 권한, uprobe attach limit, agent 로그 확인 |

## 주기와 backoff

현재 코드/manifest 기준값:

- gRPC uprobe scanner: 기본 5초, `grpc_uprobe_scan_interval` / `--grpc-uprobe-scan-interval`로 조정
- SSL/TLS uprobe scanner: 5초, 기능이 켜진 경우에만 동작
- allowed PID refresh: 기본 10초, `--allowed-pid-refresh-interval`로 조정
- main BPF tracepoint: socket I/O syscall과 `sched_process_fork/exit`를 사용한다. short-lived child 보강은 parent가 허용된 경우에만 child PID를 allowlist에 상속한다.
- agent telemetry 전송: 10초
- TCP connection hint scanner: 기본 30초, `conn_scan_interval` / `--conn-scan-interval`로 조정
- gRPC attach 실패 backoff: 30초 시작, 최대 10분
- gRPC attach status 로그: 1분

운영 기준:

- scanner 주기는 현재 MVP demo traffic에서는 충분히 낮은 빈도다.
- `--allowed-pid-refresh-interval`을 10초보다 크게 늘리면 새 Pod attach/allow 반영이 늦어진다.
- 5초 gRPC scanner가 CPU를 의미 있게 올리면 먼저 opt-in 대상 수를 줄이고, 그 다음 `grpc_uprobe_scan_interval`을 canary에서 늘려 검증한다.

## Cardinality와 TTL

현재 코드 기준값:

- agent gRPC remote cache TTL: 30초
- server HTTP/gRPC correlation cache TTL: 30초
- server HTTP/gRPC correlation cleanup: 10초
- TCP connection hint TTL: 기본 90초, `conn_hint_ttl` / `--conn-hint-ttl`로 조정
- topology/stats 최대 window: 300초
- default stats window: 60초
- edge별 protocol/operation/resource key cap: 64개 (`model.SemanticOperationResourceKeyLimit`)
- edge latency detail sample cap: 최근 1000개
- edge latency detail method summary cap: 8개
- agent sender queue: 기본 512개 이벤트, `sender_queue_size` / `--sender-queue-size`로 조정. 포화 시 직렬화된 메타데이터를 최대 4MiB까지 메모리에 임시 보관한다.
  `overflow dequeued`는 한 번에 누적 512개 이상 임시 보관한 메시지를 큐에서 모두 꺼냈다는 뜻이다.
  서버 수신 확인은 아니다. 한도 초과나 전송 실패는 메시지 종류별 drop 지표에 반영한다.
- Dashboard와 Topology의 `부분 수집`을 열면 연결 중인 노드별 누락 가능 범위를 확인할 수 있다.
  예를 들어 `sendto/recvfrom`이 꺼진 노드에서는 DNS 조회가 보이지 않아도 요청이 없다고 단정할 수 없다.
  수집 그룹이 빠져 있으면 drop이 0이어도 완전한 수집 결과가 아니다.
- agent Go runtime memory: container memory limit의 기본 70%, `go_memory_limit_percent` / `--go-memory-limit-percent`로 조정. `0`은 비활성화, 최댓값은 90
- server in-memory event store 기본 capacity: 10000개, `store_capacity` / `--capacity`로 조정

운영 기준:

- edge별 protocol/operation/resource cardinality가 높은 서비스는 `method_count`가 64에 도달할 수 있다. 이 경우 상세 분해는 cap 이후 일부만 보이고, edge total/success/latency 집계는 계속 유지된다.
- TCP connection hint edge는 90초 안에 재관측되지 않으면 topology에서 사라진다.
- 운영 튜닝 값은 [configuration.ko.md](configuration.ko.md)의 `운영 튜닝 설정` 표를 기준으로 canary에서 먼저 변경한다.
- `events_dropped`, `conn_hints_dropped`, `telemetry_dropped`, `store_subscriber_drops`, `hub_client_drops` delta는 demo 기준 0이어야 한다.
- `bpf_*_ringbuf_reserve_failed` delta는 demo 기준 0이어야 한다.

## 기본 검증

```bash
make demo-test
make demo-overhead
make demo-soak
```

`make demo-overhead`는 30초 동안 agent/server counter delta를 비교한다. demo 기준 실패 조건은 다음과 같다.

- 연결된 agent 수가 기대보다 적다.
- agent drop/reserve failure delta가 0보다 크다.
- server subscriber/client drop delta가 0보다 크다.
- `grpc_uprobe_failed > 0`
- `grpc_uprobe_retry_pending > 0`

summary 출력은 실패 조건 외에도 protocol gate와 event rate 판단에 필요한 비교용 telemetry를 포함한다. 출력의 `protocol` 필드는 이 overhead run이 기본 경로(`base`)인지 `sql`, `kafka`, `amqp`, `nats`, `mongo`, `cassandra` 같은 선택형 protocol 검증인지 표시한다. `events_read`, `events_filtered`, `events_enqueued`, `events_sent`, `bpf_main_events_submitted`, `bpf_grpc_events_submitted`, `bpf_ssl_events_submitted`는 node별 delta와 per-second rate로 보고, 선택형 protocol enable 전후에 BPF 제출량과 agent filtering 비율이 어떻게 변했는지 확인한다. 이 값들은 drop/reserve failure처럼 단독 실패 조건은 아니며, canary에서 기준선을 비교하는 입력으로 사용한다. `verdict.status=pass`는 drop/reserve/resource/server/gRPC attach 실패가 없다는 승격 조건이고, 실패 시 `primary_cause`와 `action`은 target 축소, UI/WebSocket 축소, resource 조정, gRPC target 재검토 중 어떤 대응을 먼저 할지 정하는 입력이다.

server subscriber/client drop counter는 운영 metrics가 연결된 경로에서 증가해야
하고, test/embedding처럼 metrics가 없는 경로에서는 drop 발생 시에도 panic이
나지 않아야 한다. 이 조건은 `go test ./source/internal/server/hub
./source/internal/server/store/memory`에서 고정한다.
UI/API를 외부 노출하거나 여러 운영자가 동시에 접속하는 환경에서는
`websocket_max_clients`를 0이 아닌 값으로 canary에서 먼저 설정한다. 상한에
도달한 새 `/ws` 연결은 503으로 거절되며, 이미 연결된 느린 client로 인한
broadcast drop은 계속 `hub_client_drops`로 판단한다.

`make demo-soak`는 기본 30분 동안 같은 overhead delta 기준을 적용하고, 시작/종료 시점의 Pod UID, Pod와 container status의 존재 여부, phase, 삭제 진행 상태와 init/일반 container restart count를 비교한다. Pod가 삭제되거나 같은 이름의 새 UID로 교체된 경우, container restart count가 초기화된 경우도 실패로 판단한다. Pending/Failed/Unknown 또는 container status가 불완전한 Pod가 있으면 안정 상태로 인정하지 않는다. 기존에 완료된 Succeeded Pod가 그대로 남아 있는 것은 허용한다. 또한 soak 전후에 `make demo-test`와 같은 topology smoke 기준을 실행해 HTTP/gRPC/DNS/Redis/node/external/service edge가 유지되는지 확인한다. 짧은 검증은 다음처럼 실행한다.

```bash
NEFI_SOAK_DURATION_SECONDS=60 make demo-soak
```

선택형 protocol을 canary에서 켠 경우에는 protocol별 smoke expectation을 포함한
target을 사용한다. 예를 들어 Kafka는 다음처럼 실행한다.

```bash
make demo-kafka-test
make demo-kafka-overhead
NEFI_SOAK_DURATION_SECONDS=60 make demo-kafka-soak
```

PostgreSQL/MySQL, AMQP, NATS, MongoDB, Cassandra CQL도 같은 패턴의
`demo-<protocol>-overhead`와 `demo-<protocol>-soak` target을 가진다.
실제 MySQL server/client 검증은 `demo-mysql-live-*` target을 사용한다. 2026-06-30
재검증 기준 MySQL 8.x CLI/server traffic의 smoke, overhead gate, 60초 short soak는
통과했다. 다만 기본 SQL demo의 MySQL frame-aware sink보다 비용이 더 들기 때문에
canary node와 짧은 soak에서 먼저 실행하고, long soak 승격 전에는 drop/reserve
failure와 restart delta를 다시 확인한다. Kafka 실제 broker/client 검증은
`demo-kafka-live-*` target을 사용한다. Redpanda broker와 controlled Python
client pod의 resource 사용량은 검증 workload 비용이며, nefi agent/server
overhead budget과 분리해서 본다. `rpk`는 topic 생성 init 단계 비용으로만 본다.
live Cassandra 검증은 `demo-cassandra-live-*` target을 사용하며,
JVM 비용이 크므로 canary node와 짧은 soak에서만 실행한다.

soak가 통과하면 마지막에 structured summary를 출력한다. 이 summary에는
`protocol`, `smoke.expectations`, `overhead.protocol`,
`overhead.resource_thresholds`, `restart_check`가 포함되어 protocol별 canary
evidence를 나중에 비교할 때 어떤 검증을 수행했는지 확인할 수 있다.
`restart_check`에는 `identity_checked=true`, `checked_pods`, `checked_containers`,
`failures`가 포함된다. Pod/restart 비교가 실패해도 `status=fail`인 summary를
출력하며 종료 코드는 0이 아니다. Pod 목록 조회나 snapshot 파싱 자체가 실패하면
성공 summary를 만들지 않는다. snapshot은 Pod spec/env를 보존하지 않고 식별자와
상태만 남긴다.

측정 중 정상적인 rollout/scale 또는 외부 관리 작업이 발생해도 비교 대상이 바뀌므로
해당 측정은 실패다. 이는 nefi가 장애를 일으켰다는 판정이 아니라 안정성/오버헤드
비교 조건이 유지되지 않았다는 뜻이다. 외부 작업이 끝난 안정 상태에서 다시 실행한다.
시작/종료 snapshot만 비교하므로 중간에 생성됐다가 사라진 임시 Pod와 Deployment,
Service 자체의 변경은 완전히 감지하지 못한다. 전체 기간의 변경 주체 확인에는
Kubernetes audit log 등 별도 증거가 필요하다.

OpenSSL `demo-openssl-*-validate`는 의도한 agent/server rollout과 demo client 재연결,
첫 semantic smoke가 끝난 뒤 전체 namespace의 Pod snapshot을 잡고, candidate overhead와
선택적 short soak 및 최종 smoke가 끝난 뒤 공통 검증기로 비교한다. 이 구간에서
Pod/restart 변화가 있으면 PASS 전에 실패하고 기존 cleanup/rollback을 수행한다.
이 비교가 보호하는 범위는 후보 측정 구간이며 초기 배포나 rollback 전체 기간은 아니다.

단일 노드 canary는 요청한 patch JSON만 보고 범위가 제한됐다고 판단하지 않는다.
OpenSSL runner는 첫 server 배포 전에 agent patch를 server dry-run하고,
`support/scripts/canary-scope-check.py`로 API 서버 응답의 selector/image/args가 요청과
일치하는지 검사한다. 각 agent patch 직전에도 같은 검사를 수행하며, rollout
직후에는 DaemonSet generation/status와 실제 Running/Ready Pod가 선택 노드의
1개인지 확인한다. 다른 노드에 후보 이미지 Pod가 있으면 Terminating 상태라도
거부한다. 가드 실패 시 측정을 진행하지 않고 기존 cleanup/rollback을 수행한다.
이 API 조회는 검증 실행 시에만 추가되며 agent의 상시 수집 루프에는 들어가지 않는다.
원래 selector map이 비어 있지 않은 경우에도 rollback patch는 원래 값들을 보존하고,
원래 없던 `nefi-agent` key만 명시적으로 삭제한다. strategic merge에서 해당 key를
생략하기만 하면 canary selector가 남기 때문에, 원복 renderer를 별도 회귀 테스트로 검증한다.

원복 성공은 patch/rollout의 성공만으로 판정하지 않는다. OpenSSL runner는 각 controller를
다시 조회하고 `support/scripts/canary-restore-check.py`로 kind/name/namespace/UID 및 전체 Pod
template이 최초 snapshot과 같은지 확인한 뒤 recovery 상태를 해제한다. 빈 `List`,
누락된 식별자, 재생성된 controller, 남아 있는 canary selector는 실패다. API 조회 실패도
실패로 전파하고 복구 snapshot을 보존한다. server patch의 응답을 받지 못한 경우에도
이미 적용됐을 수 있으므로 mutation 전에 복구 필요 상태를 표시한다.

2026-10-20 `d328ec9` TLS-off 단일 노드 30분 재검증은 마지막 정상 범위 확인이
1467초인 시점 이후 로컬 PC에서 Kubernetes API로 `network is unreachable` 오류가
발생해 중단됐다. 최종 overhead/soak summary가 없어 통과 증거가 아니다. 자동 원복도
API 접속 실패로 종료 코드 1이었고, 연결 복구 후 보존한 patch를 다시 적용해 원복했다.
빈 API List를 순회하던 임시 script의 성공 문구는 유효하지 않았으며 위 가드는 이
오판을 막기 위한 것이다. 새 가드는 실제 원복된 agent/server 응답에서도 통과했다.
원래 2-node agent와 server의 Pod template 일치, 두 Node Ready 및 기본 demo smoke를
재확인했고, system/CNI 10개 Pod/21개 init+일반 container의 UID/restart는 유지됐다.
전체 전후 비교에는 `lako-dev` migration Pod 6쌍의 제거/추가가 있으므로 전체 클러스터
무변경을 주장하지 않는다. 메모리 예산과 별개로 안정적인 PC/API 연결이 확보된 구간의
새 측정이 필요하다.

환경변수:

- `NEFI_SOAK_DURATION_SECONDS`: 기본 1800초
- `NEFI_SOAK_MAX_DROP_DELTA`: 기본 0
- `NEFI_SOAK_RESTART_NAMESPACES`: 기본 `nefi,nefi-demo,kube-system,calico-system,tigera-operator`. `ingress-nginx`, `traefik` 등 운영 구성요소도 검사하려면 명시적으로 추가한다. 빈 문자열을 명시하면 전체 namespace를 비교한다.
- `NEFI_SOAK_LOCAL_PORT`: 기본 18091
- `NEFI_SOAK_OVERHEAD_OUTPUT`: 기본 `summary`. `full`이면 soak 내부 overhead check의 상세 JSON을 출력한다.
- `NEFI_SOAK_RUN_SMOKE`: 기본 1. 0이면 soak 전후 topology smoke를 생략한다.
- `NEFI_SOAK_SMOKE_WAIT_SECONDS`: 기본 120초
- `NEFI_SOAK_SMOKE_LOCAL_PORT`: 기본 18080
- `NEFI_SOAK_SMOKE_OUTPUT`: 기본 `summary`. `full`이면 soak 전후 smoke의 상세 JSON을 출력한다.
- `NEFI_OVERHEAD_OUTPUT`: `make demo-overhead` 상세 수준. 기본 `full`, `summary`로 줄일 수 있다.
- `NEFI_OVERHEAD_PROTOCOL`: overhead summary의 protocol context label. 기본 `base`이며 `demo-<protocol>-overhead` target은 이 값을 자동으로 설정한다.
- `NEFI_SOAK_OVERHEAD_PROTOCOL`: soak 내부 overhead summary의 protocol context label. 기본은 `NEFI_OVERHEAD_PROTOCOL` 값 또는 `base`이며 `demo-<protocol>-soak` target은 이 값을 자동으로 설정한다.
- `NEFI_SMOKE_OUTPUT`: `make demo-test` 상세 수준. 기본 `full`, `summary`로 줄일 수 있다.

## Agent 메모리 진단 snapshot

Go와 커널 메모리 예산을 검토할 때는 기존 `kubectl top`과 함께 다음 명령을 사용한다.
현재 context/KUBECONFIG에서 명시한 agent Pod 하나만 읽으며 배포나 메모리 정책을
변경하지 않는다. 자동 node/Pod 선택이나 polling은 하지 않는다.

```bash
python3 -B support/scripts/k8s-agent-memory-snapshot.py \
  --namespace nefi --pod <현재-agent-pod-name>
```

- `get pod`, `logs`, `exec -- cat`을 사용한다. 호출자에게 Pod/log 조회와 `pods/exec` 권한이 필요하다. manifest/RBAC 권한을 자동 추가하지 않는다.
- Pod의 `nefi-agent` label/container, Running/Ready 상태와 read-only `/host/sys/fs/cgroup` host mount를 확인한다. exec의 `/proc/self/cgroup` 경로 마지막 요소가 API의 현재 container ID와 정확히 일치해야 카운터를 읽는다. `/`, 상대 경로, namespace 때문에 숨겨진 경로, 다른 container/Pod/node cgroup은 추측하지 않고 실패한다.
- 현재 manifest의 표준 host mount layout을 대상으로 v1 `memory/`와 v2 unified 경로를 지원한다. 수집 전후 Pod UID/container ID/image/restart count가 바뀌면 유효한 snapshot을 출력하지 않는다.
- `cgroup.current_bytes`, `limit_bytes`, `kernel_bytes`, allowlist 통계와 이벤트/실패 카운터를 JSON으로 기록한다. 누락된 optional 값은 `null`과 `missing_optional`로 남기며 0으로 만들지 않는다. 필수 파일/API 조회 실패나 잘못된 숫자는 종료 코드 1이다.
- `limit_bytes`는 선택한 cgroup 파일의 값이며 상위 cgroup까지 합산한 유효 제한을 계산하지 않는다. v2 `memory.max=max`는 `null`이고 상위 제한이 없다는 뜻이 아니다. v1의 큰 unlimited 표현도 파일의 숫자 그대로다. v2 `memory.events`는 해당 hierarchy 범위이고, v1 `failcnt`는 한도 도달 카운터이지 OOM kill 횟수가 아니다. 파일 의미는 [Linux v1](https://www.kernel.org/doc/html/latest/admin-guide/cgroup-v1/memory.html), [v2](https://www.kernel.org/doc/html/latest/admin-guide/cgroup-v2.html) 문서를 따른다.
- `kernel_bytes`는 전체 kernel charge 표본이지 BPF에만 귀속한 양이 아니다. v1 usage는 metrics-server working set과 다른 카운터이므로 `kubectl top`과 값이 같을 필요가 없다.
- Go는 최근 10분/최대 200개 로그 중 `[memory]`의 알려진 숫자 필드만 반환한다. `go_runtime.sample.managed_bytes`는 해당 로그의 `Sys - HeapReleased`다. 표본 timestamp를 별도로 기록하며, 로그가 없으면 `available=false`다. `reported.go_limit_bytes=0`은 agent가 제한을 구성하지 않았다는 로그값이지 외부 `GOMEMLIMIT`까지 조회한 실제 runtime 한도가 아니다.
- `non_atomic=true`다. cgroup 파일끼리, Go 로그와 cgroup 카운터 사이에 시간차가 있다. 둘을 빼서 정확한 비-Go 사용량을 계산하지 않는다. `exec cat`의 짧은 프로세스도 표본에 영향을 줄 수 있으므로 이 진단을 0-overhead 측정이라고 보지 않는다.
- stdout에는 정제된 JSON만 출력하고 Pod spec/env, raw log, kubectl 인증 오류 원문은 보존/출력하지 않는다. 이것만으로 protocol overhead/soak gate를 통과한 것으로 판단하지 않는다.

2026-10-20 기존 `protocol-20260702-fccf8dc0cba2` agent 한 Pod에서 v1 live 확인을
수행했다. 표본은 container usage 113,250,304 bytes(약 108MiB), kernel charge
83,193,856 bytes(약 79.3MiB), memory limit 268,435,456 bytes와 `failcnt=0`이었다.
구버전의 Go memory 로그는 없어서 `go_runtime.available=false`였다. 이는 해당 시점의
진단 표본이며 새 memory 정책, 장기 OOM 안정성 또는 운영 최대 사용량의 증거가 아니다.
v2는 fixture 회귀 테스트로 확인했으며 v2 Kubernetes live 검증은 아직 하지 않았다.

## 운영 규모별 resource budget

아래 값은 MVP 이후 운영 승격을 위한 초기 gate다. 실제 클러스터의 평상시 기준이 더 엄격하면 그 기준을 우선한다. 기준 초과는 즉시 장애라는 뜻이 아니라 prod 확장 중단, target 축소, 설정 축소, rollback 판단을 시작해야 한다는 뜻이다.

| Profile | 적용 규모 | Traffic/UI 가정 | 최소 soak | Agent budget | Server budget | 실패 기준 |
| --- | --- | --- | --- | --- | --- | --- |
| `demo` | `nefi-demo`와 1-2개 노드 검증 | demo traffic, UI 1개 이하 | 30분 | CPU 250m 이하, memory 256Mi 이하 | CPU 500m 이하, memory 512Mi 이하 | drop/reserve/restart/gRPC failure delta 0 |
| `small` | 10개 이하 application namespace, 200 Pod 이하 | 주요 HTTP/gRPC/TCP edge, UI 1-2개 | 1시간 | CPU 300m 이하, memory 256Mi 이하 | CPU 750m 이하, memory 768Mi 이하 | drop/reserve/restart/gRPC failure delta 0 |
| `medium` | 50개 이하 application namespace, 1000 Pod 이하 | 고정 dashboard/UI 3-5개, opt-in gRPC 제한 | 2시간 | CPU 500m 이하, memory 384Mi 이하 | CPU 1000m 이하, memory 1Gi 이하 | drop/reserve/restart/gRPC failure delta 0, topology API timeout 없음 |
| `large` | 50개 초과 namespace 또는 1000 Pod 초과 | UI 5-10개, high-cardinality 서비스 포함 | 4시간 이상 또는 업무 피크 구간 | CPU 1000m 이하, memory 512Mi 이하 | CPU 2000m 이하, memory 2Gi 이하 | drop/reserve/restart/gRPC failure delta 0, API/UI 응답 지연 원인 분석 필요 |

운영 profile 판정에는 다음 입력을 같이 남긴다.

- node 수와 schedulable Linux worker 수
- application namespace 수와 Pod 수
- opt-in gRPC workload 수
- `/api/v1/agents`의 node별 event rate, drop/reserve failure delta
- `kubectl top pods -n nefi`의 agent/server CPU, memory
- UI/API 동시 접속 수와 polling 주기
- system/CNI namespace restart delta

`make demo-overhead`와 `make demo-soak`는 선택적 resource threshold를 받을 수 있다. threshold를 주지 않으면 기존처럼 drop/reserve/restart 중심으로만 판단한다.
반면 `make demo-protocol-validate-gated`와 `make protocol-gate-check`는 protocol
승격 evidence용이므로 agent/server CPU와 memory threshold 네 가지와 overhead summary의
agent/server CPU/memory resource sample을 모두 요구한다.
또한 gated log의 overhead summary에서 `verdict.status=pass`, `primary_cause`,
`action`이 있는지 확인하고, cleanup summary에서 선택형 protocol ConfigMap flag가 `false`로
돌아갔고 agent BPF protocol filter가 `HTTP,HTTP2,DNS,Redis` 기본값인지 확인한다.
smoke summary의 `unexpected_edges`와 `unexpected_nodes`가 0이 아니면 system/CNI
namespace 또는 다른 namespace endpoint가 demo topology window에 섞인 것이므로
승격 evidence로 쓰지 않는다.
threshold 없이 빠른 동작 확인만 할 때는 gated target이 아니라
`make demo-protocol-validate` 또는 protocol별 `demo-<protocol>-overhead`/`soak`
target을 사용한다.

```bash
NEFI_OVERHEAD_OUTPUT=summary \
NEFI_OVERHEAD_MAX_AGENT_CPU_MILLICORES=250 \
NEFI_OVERHEAD_MAX_AGENT_MEMORY_MIB=256 \
NEFI_OVERHEAD_MAX_SERVER_CPU_MILLICORES=500 \
NEFI_OVERHEAD_MAX_SERVER_MEMORY_MIB=512 \
make demo-overhead
```

soak에서도 같은 threshold를 넘겨 운영 profile gate로 사용한다.

```bash
NEFI_SOAK_DURATION_SECONDS=1800 \
NEFI_SOAK_OVERHEAD_OUTPUT=summary \
NEFI_OVERHEAD_MAX_AGENT_CPU_MILLICORES=250 \
NEFI_OVERHEAD_MAX_AGENT_MEMORY_MIB=256 \
NEFI_OVERHEAD_MAX_SERVER_CPU_MILLICORES=500 \
NEFI_OVERHEAD_MAX_SERVER_MEMORY_MIB=512 \
make demo-soak
```

## Rollback/config 축소 기준

아래 조건 중 하나라도 발생하면 prod 확장 또는 target 확대를 중단한다.

- `events_dropped`, `conn_hints_dropped`, `telemetry_dropped` delta가 0보다 크다.
- `bpf_main_ringbuf_reserve_failed`, `bpf_grpc_ringbuf_reserve_failed`, `bpf_ssl_ringbuf_reserve_failed` delta가 0보다 크다.
- `store_subscriber_drops`, `hub_client_drops` delta가 0보다 크다.
- system/CNI namespace 또는 `nefi` namespace restart count가 증가한다.
- `grpc_uprobe_failed` 또는 `grpc_uprobe_retry_pending`이 steady state에서 0으로 내려오지 않는다.
- profile별 CPU/memory budget을 초과한다.
- topology에 system/CNI endpoint가 섞이거나 application namespace edge가 빠진다.

축소 순서:

1. prod 확장 전이면 canary label을 제거하고 agent를 1대 이하로 되돌린다.
2. opt-in gRPC target 수를 줄인다.
3. UI/API 외부 노출이나 다중 WebSocket client를 줄인다.
4. high-cardinality workload를 별도 namespace/profile로 분리해 다시 soak한다.
5. resource limit이 너무 낮아 생긴 throttling이면 canary에서 resource patch를 조정한 뒤 재검증한다.
6. drop/reserve failure가 계속 증가하면 해당 image를 rollback한다.

## 현재 남은 hardening 방향

- raw payload forwarding CLI와 server-side payload parser가 제거된 상태를 CI와 canary/soak에서 계속 검증한다.
- scanner 주기, conn hint TTL, sender queue, store capacity는 manifest/env/flag로 노출됐다. 다음 hardening은 profile별 권장값과 변경 후 soak 기준을 실제 운영 규모에서 보정하는 것이다.
- 운영 profile별 soak에서 topology smoke, drop delta, CNI/demo/nefi restart, CPU/memory 안정성을 확인한다.
