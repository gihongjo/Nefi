# nefi 아키텍처: 통신 관측에서 화면까지

> 작성 기준: 2026-10-31, `c387fcf`의 제품 코드와 빌드·배포·검증 정의를 대조했다.
> 현재 구현을 설명하는 문서이며, 개발 계획이나 현재 클러스터 배포 상태의 증명은 아니다.

nefi는 **운영체제가 본 통신을 Kubernetes workload의 관계와 지표로 번역하는 도구**다.
각 노드의 agent가 통신을 관측하고, 중앙 server가 결과를 모아 웹 화면에 제공한다.
애플리케이션마다 SDK나 사이드카를 넣는 구조는 아니다.

처음에는 1~4장으로 전체 흐름을 잡고, 이후 필요한 계층을 찾아 읽으면 된다.

## 목차

1. [전체 구조](#1-전체-구조)
2. [핵심 용어와 데이터](#2-핵심-용어와-데이터)
3. [관계를 만드는 세 경로](#3-관계를-만드는-세-경로)
4. [HTTP 요청 하나를 따라가기](#4-http-요청-하나를-따라가기)
5. [agent의 책임](#5-agent의-책임)
6. [프로토콜과 선택형 uprobe](#6-프로토콜과-선택형-uprobe)
7. [server의 저장과 집계](#7-server의-저장과-집계)
8. [API와 화면](#8-api와-화면)
9. [실행 설정과 배포](#9-실행-설정과-배포)
10. [손실·오버헤드·보안](#10-손실오버헤드보안)
11. [현재 한계와 미완료 기능](#11-현재-한계와-미완료-기능)
12. [읽기·수정·디버깅 순서](#12-읽기수정디버깅-순서)

## 1. 전체 구조

```text
Application processes on each Kubernetes node
  |
  +-- socket I/O --> eBPF --> shared ring buffer --> nefi-agent
  |                                                   |
  +-- /proc socket state --> TCP connection scanner ---+
                                                      |
                               Kubernetes names + protocol metadata
                                                      |
                                        gRPC stream (:9090)
                                                      v
                                                nefi-server
                                       +--------------+--------------+
                                       |              |              |
                                    events         TCP hints      telemetry
                                       |              |              |
                                     Store        ConnStore      AgentState
                                       |
                                   Aggregator
                                       |
                Kubernetes metadata ---+---> REST API / WebSocket (:8080)
                                                        |
                                                    Svelte UI
```

| 단위 | 하는 일 | 하지 않는 일 |
| --- | --- | --- |
| eBPF | socket I/O의 제한된 내용과 PID·FD·시간·상대 주소 관측 | Kubernetes 이름이나 성공률을 직접 결정하지 않음 |
| agent | 관측 대상 선택, Kubernetes 식별, protocol parsing, 요청/응답 연결, metadata 전송 | 원문을 server로 보내거나 장기 이력을 저장하지 않음 |
| server | metadata 정제, 최근 저장, 집계, topology 구성, API 제공 | payload에서 HTTP/SQL 등을 다시 parsing하지 않음 |
| UI | 목록·그래프·지연시간 상세 표시 | 자체적으로 socket을 관측하거나 결과를 확정하지 않음 |

주요 기술은 BPF C와 `bpf2go`/`cilium/ebpf`, Go/gRPC/Gin, Svelte/Vite/Cytoscape,
Kubernetes/Kustomize다. BPF object는 빌드 때 생성하고 Go loader가 로드한다.
파일·로그의 CO-RE 표기만으로 현재 capture가 kernel socket 수명을 검증한다고 해석하면 안 된다.

제품 구현은 [source](../../source/), 운영 도구와 문서는 [support](../)에 있다.
전체 폴더 분류는 [저장소 구조](repository-layout.ko.md)를 참고한다.

### 목표와 안전 범위

- 기본 목표는 **모든 application namespace의 네트워크 관계 시각화**다.
- `kube-system`, `nefi`, `calico-system` 등 system/CNI namespace와 핵심 프로세스는 local tracing에서 제외한다.
- application이 DNS 등 system 서비스에 접근하면 상대가 화면에 나타날 수 있다. system 프로세스에 직접 uprobe를 붙였다는 뜻은 아니다.
- 일반 관측 범위와 uprobe 허용 목록은 별개다. 특정 workload만 gRPC uprobe에 허용해도 다른 application의 TCP 관계 관측을 함께 끄지는 않는다.

## 2. 핵심 용어와 데이터

| 용어 | 의미 |
| --- | --- |
| PID | host 프로세스 번호. Pod 식별의 출발점 |
| FD | 프로세스가 사용하는 socket 등의 번호. 재사용되므로 연결 고유 ID가 아님 |
| workload | Deployment·StatefulSet 등 Pod를 묶어 표현하는 대상 |
| endpoint | 그래프의 끝점. workload, Service, Node, 주소 기반 대상 등이 있음 |
| semantic metadata | HTTP method/status, Redis command처럼 protocol 의미를 해석한 정보 |
| correlation | 요청을 기억했다가 대응하는 응답과 연결하는 처리 |
| TCP hint | 연결 상태를 관측했다는 정보. 요청 수나 성공 여부는 모름 |
| ring buffer | 고정된 공간을 순환 사용하는 버퍼. 커널 전달용과 server 저장용은 서로 다름 |

### DataEvent: 커널에서 agent로

[BPF C 구조체](../../source/bpf/nefi_trace.c)와 [Go 구조체](../../source/internal/model/events.go)가 대응한다.
현재 ABI의 최대 크기는 **4160 bytes packed layout**이며 최대 4096-byte 메시지 영역을 포함한다.
일반 inline 레코드는 메인·TLS·gRPC 각 BPF 컬렉션의 CPU별 임시 버퍼 하나에서 64바이트 헤더와
`min(msg_size, 4096)`바이트만 `bpf_ringbuf_output`으로 공유 링에 기록한다. 커널 헤더 8바이트와
8바이트 정렬을 포함하면 100바이트 캡처는 176바이트, 4096바이트 캡처는 4168바이트를 점유한다.
PID, FD, 방향, protocol 번호, 상대 주소, 관측 시각과 제한된 원문이 들어 있다.
C/Go 필드 순서·크기를 함께 맞춰야 하며, 연결 수명 ID와 방향별 연속성 정보는 아직 없다.

[HTTP/1 대형 연속 조각](http-dual-ring.ko.md)은 원래 `msg_size`를 보존하면서
기본 링에 헤더만(점유 72바이트), 또는 헤더와 본문 ID만(점유 80바이트) 기록한다.
본문 ID는 두 링의 동일 I/O를 연결하는 값이다. 해당 레코드의 `Payload()`는 비어 있다.

### TraceEvent: agent에서 server로

계약은 [events.proto](../../source/proto/nefi/v1/events.proto)다.
Pod/namespace/node 이름과 HTTP/gRPC 또는 generic semantic metadata를 담는다.
같은 메시지 형식에 `is_conn_hint`와 `agent_telemetry`도 있지만 server에서는 별도로 처리한다.

`payload`는 호환용 필드만 남아 있다. sender는 채우지 않고 collector는 들어온 값도 지운다.
canonical 주소는 `remote_addr`이며 `remote_ip`는 IPv4 호환용으로 유지한다.

**I/O 이벤트 하나, protocol 메시지 하나, 논리적 요청 하나는 같지 않다.**
요청이 여러 I/O로 나뉘거나 한 I/O에 여러 frame이 들어올 수 있다.
MySQL/Kafka의 합성 prefix 경로에서는 `msg_size`도 실제 I/O 길이와 다를 수 있다.

## 3. 관계를 만드는 세 경로

### A. Protocol 해석

```text
eBPF -> agent parser/correlation -> TraceEvent -> Store -> Aggregator
```

요청/응답을 해석해 method·operation·status·latency 등을 만든다.
단, AMQP/NATS의 발행·구독·전달 관측은 확인된 성공·실패와 구분한다.

### B. TCP 연결 관측

```text
/proc socket scan -> is_conn_hint -> ConnStore -> topology API
```

시작 직후와 기본 30초 주기로 ESTABLISHED TCP socket을 스캔한다.
이미 열렸거나 protocol을 해석하지 못한 연결에도 관계를 표시하기 위한 경로다.
주기 사이에 끝난 짧은 연결은 놓칠 수 있다.

방향은 Service 주소 여부와 port 범위를 이용해 추정한다. ephemeral 기준은 `32768`이며
모호한 경우 hint를 보내지 않는다. 모든 환경의 연결 방향을 확정하는 방법은 아니다.

### C. Kubernetes metadata

```text
Service selector + Running Pod labels + ownerReference -> Service backend relation
```

실제 관측에 나타난 Service에 한해 selector와 일치하는 Running Pod의 workload를 연결한다.
EndpointSlice/readiness나 실제 load-balancing 결과를 복원한 것은 아니다.
특정 요청이 그 backend로 전달됐다는 뜻도 아니다.

### 화면의 선은 모두 같은 의미가 아니다

| UI metric state | 근거 | 지표 해석 |
| --- | --- | --- |
| `semantic_metric` | protocol 결과로 집계한 event | 관측된 결과 범위의 성공률·latency |
| `protocol_only` | 발행·구독·전달 등의 observation | 결과 미확인. 성공률·latency에는 포함하지 않음 |
| `tcp_only` | TCP connection hint | 연결만 관측. 요청 지표 없음 |
| `metadata_only` | Service backend metadata | 설정상 관계이며 트래픽 증거가 아님 |

API의 `kind`는 각각 `traffic_metric`, `protocol_observation`, `tcp_hint`, `service_backend`다.
UI 상태로의 변환은 [topologyGraph.js](../../source/ui/src/lib/topologyGraph.js)가 담당한다.

`observed_by=both`는 semantic 근거와 TCP hint가 겹친다는 뜻이다.
client/server 양쪽의 동일 요청을 검증했다거나 중복 제거했다는 뜻은 아니다.

## 4. HTTP 요청 하나를 따라가기

예시는 `frontend -> catalog`, `GET /products -> 200 OK`다.
정상적으로 요청과 응답을 관측하고 연결한 경우 다음 순서로 처리한다.

| 단계 | 처리 | 주 코드 |
| --- | --- | --- |
| 1 | syscall 진입 인자를 저장하고 완료 시 socket I/O 캡처 | [nefi_trace.c](../../source/bpf/nefi_trace.c) |
| 2 | ring buffer를 읽어 `DataEvent`로 변환 | [loader.go](../../source/internal/agent/ebpf/loader.go) |
| 3 | PID와 상대 주소를 Kubernetes 대상으로 해석하고 정책 적용 | [agent main](../../source/cmd/nefi-agent/main.go), [resolver](../../source/internal/agent/k8s/resolver.go) |
| 4 | 요청의 method/path/시각을 캐시에 저장 | [enrichHTTP](../../source/cmd/nefi-agent/semantic_enricher.go) |
| 5 | 응답 status를 읽고 캐시와 연결해 시간 차 계산 | 같은 enricher |
| 6 | metadata를 `TraceEvent`로 만들어 전송 큐에 넣음 | [sender.go](../../source/internal/agent/grpc/sender.go) |
| 7 | collector가 정제한 event를 저장하고 구독자에게 전달 | [collector](../../source/internal/server/collector/collector.go), [memory store](../../source/internal/server/store/memory/store.go) |
| 8 | endpoint/edge의 결과와 latency 집계 | [aggregator.go](../../source/internal/server/aggregator/aggregator.go) |
| 9 | 집계와 TCP/metadata 관계를 합쳐 graph 응답 생성 | [handler.go](../../source/internal/server/api/handler.go) |
| 10 | graph와 상세 표시 | [Topology.svelte](../../source/ui/src/pages/Topology.svelte) |

응답 SEND는 local이 server이므로 edge 방향을 뒤집고,
응답 RECV는 local이 client이므로 local에서 remote로 향하게 한다.
단순히 송신 방향으로만 화살표를 그리지 않는다.

latency는 해당 관측 지점의 요청/응답 시간 차다. 순수 network RTT나
애플리케이션 내부 실행 시간만을 측정한 것이 아니다.
현재 HTTP 캐시는 `(pod, PID, FD)` 중심이다. 이 정상 예시가 모든 연결 상황의 정확성을 보장하지는 않는다.

## 5. agent의 책임

### 시작 순서

1. CLI 설정을 검증하고 Go soft memory limit과 자체 상태 로그를 설정한다.
2. Kubernetes resolver를 초기화한다. 초기화 실패 시 안전한 대상 선택을 위해 종료한다.
3. server 주소가 있으면 sender 연결을 시작하고, 기본 BPF를 로드·attach한 뒤 protocol mask를 설정한다.
4. ring buffer 소비자를 먼저 시작하고 PID/cgroup allowlist를 채운다. 소비자는 이벤트를 순서대로 해석하고 전송한다.
5. 소비 중에 기존 socket seed와 선택형 TLS/gRPC loader·scanner를 초기화한다.
6. CO-RE 재배치가 끝나면 커널 BTF 캐시를 비운다. server 주소가 있으면 telemetry와 TCP scanner를 시작한다.

server 주소가 없으면 stdout/debug 경로다. 이때 server 전송용 semantic pipeline과 TCP hint 전송을 시작하지 않는다.

### 커널 호환성 확인

- 시작 로그에 커널·아키텍처, ring buffer와 tracepoint 지원 여부, fork 타입 출처,
  실제 연결한 hook 수와 write 경로가 표시된다. 사전 검사 결과로 수집을 건너뛰지 않는다.
  기본 BPF 로드 실패 시에만 주요 helper를 추가 검사하며 verifier 거부와 attach 실패를 구분한다.
- 기본 및 SSL BPF는 `sched_process_fork`의 `parent_pid`, `child_pid`를 CO-RE로 재배치한다.
  커널 BTF 또는 해당 타입이 없으면 tracefs `format`에서 두 필드 위치를 읽어 재배치한다.
  고정 길이 `comm`이나 커널 버전으로 위치를 추정하지 않는다.
- `sys_enter_write`의 tracefs `format`에 동적 필드(`__data_loc`)가 있는 환경에서
  연결에 성공해도 일부 쓰기 이벤트가 전달되지 않는 현상이 관측됐다.
  이 형식이면 `raw_syscalls/sys_enter`에서 대상 아키텍처의 `write`만 선별한다.
  syscall마다 번호 비교 비용이 추가되며, 기존 `sys_enter_write`와 동시에 연결하지 않는다.
  두 경로는 동일한 PID·소켓 필터와 `sys_exit_write`를 사용한다.
- `fork/exit`, `connect/accept/accept4/close`, `read/write` 및 필터는 필수다.
  필수 hook을 연결할 수 없거나 PID/cgroup 허용 목록 동기화에 실패하면 Agent를 중단한다.
  이미 종료한 PID를 다시 삭제할 때의 `ENOENT`는 동기화 실패가 아니다.
- `readv/writev`, `sendmsg/recvmsg`, `sendto/recvfrom`은 각기 다른 선택 그룹이다.
  같은 map을 공유하되 그룹별로 로드한다. 한 hook이라도 실패하면 그 그룹의 진입·종료
  hook을 전부 해제하고 나머지는 유지한다. 해제를 확인할 수 없으면 중단한다.
  실패 그룹은 `DEGRADED` 로그와 `/api/v1/agents`의 `telemetry.unavailable_capture_groups`로 확인한다.
  설정에서 켠 TLS/gRPC loader의 초기 로드 실패도 이 목록에 포함한다.
- 기본 CI는 권한 없이 AMD64·ARM64 오브젝트의 fork 재배치, write 경로 선택,
  tracepoint 구성 및 개별 hook 실패 시 격리·중단을 검사한다.
- Linux 테스트 노드에서 host PID, tracefs, BPF 권한 및 `sleep`이 있으면 저장소 루트에서
  `NEFI_TEST_LIVE_BPF=1 go test -count=1 -run '^TestLiveCapture$' ./source/internal/agent/ebpf`
  로 PID 상속·정리, 네 가지 방식의 loopback HTTP 송수신, 선택 기능 장애를 검증할 수 있다.
  Kubernetes에서는 `python3 support/scripts/ci/test-live-capture.py --context CONTEXT --namespace nefi NODE1 NODE2`를 사용한다.
  지정 노드별로 로컬 소스를 컴파일하고 기존 Agent 이미지로 임시 privileged Pod를 실행·삭제한다.
  이 검사는 일반 CI와 분리되어 있으며 정상 모드에서 선택 그룹까지 모두 작동해야 통과한다.
  `--burst`를 추가하면 테스트 전용 링의 읽기를 멈추고 2,048건을 발생시켜 포화 시점과
  예약 실패를 확인한 뒤, 읽기를 재개하고 20,000건을 더 발생시킨다. 각 구간에서
  `read = submitted`, `read + reserve_failed = attempts`를 확인하고, 재개 후에는
  링 한 개 분량보다 많이 읽어야 한다. `reserve_failed`로 실제 손실을 별도 확인한다.
  이 측정은 loopback I/O부터 디코딩까지만 포함하며, 프로토콜 분석·서버 전송은 제외한다.

### 관측 대상 선택

[policy](../../source/internal/agent/policy/policy.go)는 namespace와 process deny 규칙을 평가한다.
기본 `trace_scope=all-app-namespaces`이며 Pod를 찾지 못한 프로세스는 기본 제외한다.

허용 결과는 `allowed_pids`, `allowed_cgroups` BPF map에 기본 10초마다 반영한다.
초기 등록은 각 loader가 준비되는 즉시 한다. 이후 같은 주기의 갱신은 `/proc`을 한 번 순회하며
PID별 실행 경로·이름과 필요한 cgroup 조회만 공유한다. 허용 판단과 중복 제거는 loader별로
독립적이며, gRPC uprobe는 PID만 사용한다. 다음 주기에 이전 프로세스 정보를 재사용하지 않는다.
`sched_process_fork`는 허용 parent의 짧은 child를 보강하고 exit에서 정리한다.
이는 불필요한 payload 생성을 줄이지만 probe 실행 비용까지 없애는 것은 아니다.

### Kubernetes 식별은 agent와 server에 나뉜다

| 위치 | 책임 |
| --- | --- |
| agent resolver | `/proc/<pid>/cgroup`의 Pod UID, 해당 노드 Pod, cluster-wide Pod/Service/Node 주소 연결 |
| server metadata lister | ownerReference로 Pod를 workload로 묶고 Service backend 관계 제공 |

두 컴포넌트는 metadata를 기본 30초마다 갱신한다.
agent는 전체 Pod 목록을 한 번 읽어 현재 노드의 PID 해석용 UID 인덱스와
클러스터의 상대 주소 인덱스를 만든다. hostNetwork Pod는 UID로만 찾는다.
정규화한 상대 주소는 같은 캐시에서 Pod → Service → Node 순서로 조회한다.
agent는 hostNetwork Pod를 상대 PodIP lookup에서 제외하고 알려진 Node 주소를 별도 endpoint로 해석한다.
이를 통해 node IP가 임의의 infra Pod 이름으로 붙는 것을 피한다.

server는 Deployment의 경우 `Pod -> ReplicaSet -> Deployment` owner chain을 따른다.
resolver가 없거나 해석에 실패하면 Pod 이름 heuristic fallback이 남아 있다.
주소 기반 `external_ip`라는 분류만으로 실제 클러스터 외부임을 증명하지는 못한다.

### BPF와 agent의 경계

- BPF는 socket FD/주소 추적, 작은 probe buffer로 protocol 추론, 제한된 capture 제출을 담당한다.
- agent는 protocol parser, pending 요청, prepared statement, stream 상태와 metadata 정제를 담당한다.
- `protocol_enable_mask`는 선택하지 않은 protocol의 기본 BPF 전송을 제한한다.
- MySQL/Kafka에는 분할 header 저장·prefix 합성 경로가 있어 모든 입력을 순수한 연속 byte로 취급하면 안 된다.
- 현재 `close`는 BPF map을 지우지만 agent에 연결 종료나 새 수명 ID를 전달하지 않는다.

관련 구현은 [기본 BPF](../../source/bpf/nefi_trace.c), [loader/scanner](../../source/internal/agent/ebpf),
[semantic enricher](../../source/cmd/nefi-agent/semantic_enricher.go)에 있다.

## 6. 프로토콜과 선택형 uprobe

### 구현과 기본 활성화는 다르다

[protocol registry](../../source/internal/model/protocol.go)는 protocol 번호·표시 이름·parser·필터·redaction 정책을 묶는다.
registry 항목이나 parser 테스트가 있다는 사실은 운영 지원 gate 완료와 다르다.

| 경로 | 현재 기본/선택 상태 | metadata 예 |
| --- | --- | --- |
| HTTP/1.x | 기본 semantic 경로 | method, path, status, correlation latency |
| HTTP/2 기반 gRPC | 기본 capture/해석 경로. 관측 시작점과 HPACK 상태에 의존 | RPC path, status, stream ID |
| DNS | 기본 semantic 경로 | qtype, 제한된 이름 요약, rcode |
| Redis | 기본 semantic 경로 | command, redacted key shape, OK/ERR |
| PostgreSQL / MySQL | `--enable-sql-semantic` opt-in | operation, query fingerprint, 제한된 table, error code |
| Kafka | `--enable-kafka-semantic` opt-in | API, topic, 방향, status |
| AMQP | `--enable-amqp-semantic` opt-in | publish/deliver/confirm, 제한된 exchange/route |
| NATS | `--enable-nats-semantic` opt-in | publish/subscribe/message, 제한된 subject |
| MongoDB | `--enable-mongo-semantic` opt-in | command, database/collection, status |
| Cassandra CQL | `--enable-cassandra-semantic` opt-in | operation, keyspace/table, status |
| TCP hint | server 전송 설정이 있으면 별도 scanner | protocol 내용 없이 연결 관계 |

parser는 [internal/semantic](../../source/internal/semantic)에 있다.
parser는 bytes를 해석하고 enricher는 요청/응답의 상태를 관리한다.
모든 parser가 임의의 분할·합쳐진 frame과 손실을 완전히 처리하는 공통 TCP 재조립 엔진은 아니다.

### 관측과 결과 분리

| generic `semantic_result` | 의미 | 집계 |
| --- | --- | --- |
| `0` | 요청/unknown/pending | 완료 결과로 집계하지 않음 |
| `1` | protocol이 확인한 success | 성공 결과 |
| `2` | protocol이 확인한 error | 오류 결과 |
| `3` | observed, 결과 미확인 | `observed_count`와 제한된 summary만 증가 |

예를 들어 confirm 없는 AMQP publish를 성공으로 세지 않는다.
broker ACK가 있어도 consumer의 업무 처리 완료를 뜻하는 것은 아니다.
sender와 collector는 observed event의 latency/status와 충돌하는 HTTP/gRPC 완료 필드를 제거한다.
자세한 의미는 [메시징 결과 설계](messaging-result-semantics.ko.md)에 있다.

### Go gRPC uprobe

[grpc_trace.c](../../source/bpf/grpc_trace.c)는 Go gRPC 내부 함수에서 디코딩된 `:path`, `grpc-status`를 얻는다.
socket I/O와 다른 capture source이며 binary 옵션과 workload opt-in이 함께 필요하다.
opt-in은 `nefi.io/grpc-uprobe=true|enabled` 또는 `--grpc-uprobe-targets`다.
symbol/Go binary 조건, attach 실패와 재시도 상태는 별도 tracker가 관리한다.

**현재 decoded header 이벤트의 FD는 socket FD가 아니라 stream ID다.**
PID/stream 기반 agent 캐시와 server의 제한적인 peer 보정이 있고 모호한 peer는 거부하지만,
진짜 연결 수명 식별의 대체물은 아니다. scanner 활성화만으로 method/status 수집을 보장하지 않는다.

### TLS uprobe

[ssl_trace.c](../../source/bpf/ssl_trace.c)는 OpenSSL/GoTLS 평문 관측 경로다.
모든 암호화 통신을 자동으로 해석하는 별도 semantic protocol이 아니다.

- base manifest는 OpenSSL/GoTLS 모두 off다. 명시 workload만 별도 PID/cgroup allowlist를 통과한다.
- opt-in은 `nefi.io/tls-uprobe=true|enabled` 또는 `--tls-uprobe-targets`다.
- OpenSSL은 `SSL_set_fd`, `SSL_free`, `SSL_set0_rbio`, `SSL_set0_wbio`와 같은-thread socket syscall 등으로 FD 연결을 시도한다.
- fork 상속/PID 미등록 cgroup 허용 process에만 제한적인 단일 socket fallback이 있다. 여러 socket이면 모호 상태로 처리한다.
- 상대 주소는 dual-stack `connect` 기반 TLS 전용 cache와 main accept의 `conn_info`로 보강한다.
- OpenSSL HTTP/1.x, HTTP/2 gRPC, Redis, PostgreSQL, MySQL 처리 경로가 있다. FD 근거가 없거나 지원하지 않는 평문은 semantic 전송하지 않는다.
- HTTP/2 frame/header block 한도는 각각 16KiB다. HPACK state는 방향별로 분리하고 1024개 entry와 TTL 등으로 제한한다.
- GoTLS의 안전한 FD 연결은 미해결이며 현재 semantic 전송 대상으로 인정하지 않는다. queue TLS도 완료 기능이 아니다.

**유효한 FD를 얻었다고 connection-safe correlation이 완성된 것은 아니다.**
FD 재사용 문제는 TLS에도 적용된다. 과거 custom BIO live evidence는 IPv4 client 범위이며,
모든 architecture/방향의 지원 검증으로 확대해 해석하지 않는다.

선택형 canary 명령은 `demo-openssl-http-validate`, `demo-openssl-h2-grpc-validate`,
`demo-openssl-custom-bio-validate`, `demo-openssl-h2-grpc-custom-bio-validate`,
`demo-openssl-redis-validate`, `demo-openssl-postgres-validate`, `demo-openssl-mysql-validate`다.
matching agent image와 `SERVER_IMAGE`, 운영 gate가 필요하다.
실행 절차는 [사용자 가이드](user-guide.ko.md)와 [protocol 로드맵](protocol-expansion-roadmap.ko.md)을 따른다.

## 7. server의 저장과 집계

[server main](../../source/cmd/nefi-server/main.go)이 설정을 받아
[app/server.go](../../source/internal/server/app/server.go)로 컴포넌트를 조립한다.
collector는 metadata를 정제하고 다음 세 갈래로 분배한다.

```text
TraceEvent stream
  +-- agent_telemetry --> AgentState registry --> /api/v1/agents
  +-- is_conn_hint   --> ConnStore -----------> topology API
  +-- other event    --> sanitize --> Memory Store
                                         +--> Aggregator --> stats / topology / timeseries
                                         +--> Hub --------> WebSocket events
                                         +---------------> recent events / latency samples
```

TCP hint와 telemetry까지 모두 event store에 쌓는 것은 아니다.

| 컴포넌트 | 저장 단위와 수명 | 주의점 |
| --- | --- | --- |
| Memory Store | 최근 event, 기본 10,000개 ring | 가득 차면 오래된 event 덮어쓰기. 재시작 시 사라짐 |
| Aggregator | 1초 bucket, 최대 300초, endpoint/edge counters | server 처리 시각 기준. 구독 전달 drop은 집계 누락으로 이어질 수 있음 |
| ConnStore | 방향이 있는 endpoint pair, 기본 TTL 90초 | 같은 edge hint는 갱신. hint count는 socket 수나 요청 수가 아님 |
| AgentState | 접속 stream과 마지막 telemetry | 진단 상태이며 영구 이력/인증된 identity 저장소가 아님 |

최근 event가 덮어써져도 aggregator가 이미 받은 bucket은 남을 수 있다.
그래서 그래프 지표는 있는데 상세 sample은 적거나 없는 상황이 생긴다.

### 무엇을 집계하는가

- HTTP는 `http_status != 0`인 event를 받아 2xx/3xx를 성공, 4xx 이상을 오류로 분류한다.
- gRPC는 유효한 status와 RPC path가 있어야 하며 status `0`을 성공으로 본다.
- generic semantic은 알려진 protocol의 success/error와 observed를 분리한다.
- 평균 latency는 `LatencyNs > 0`인 결과 event만 분모에 넣는다. `0`은 미측정 표현으로 쓰인다.
- method/operation/resource 요약과 observation summary는 각 edge의 한도 64개로 제한하고 생략 여부를 표시한다.

현재 숫자는 **관측 event 기반 집계**다. HTTP 최종 응답 판정이나 client/server 양쪽의
전역 request ID 기반 중복 제거를 완성한 계측 모델로 간주하면 안 된다.
protocol별 correlation 한계도 함께 적용된다.

### graph 구성

server의 workload resolver를 aggregator, ConnStore, API에 공유한다.
`workload`, `service`, `node`, 주소 기반 endpoint를 구분하며 알려진 Node는 `node/<node-name>`으로 표현한다.

API는 semantic edge와 TCP edge를 source/target ID로 합친 뒤 관측된 Service의 backend 관계를 추가한다.
이는 실제 호출 경로 전체를 복원한 것이 아니다.
topology의 `limit`는 최근 event 조회 등에 쓰이며 모든 graph edge 수의 강제 상한은 아니다.

## 8. API와 화면

UI 원본은 [source/ui](../../source/ui), 공통 API 호출은 [client.js](../../source/ui/src/api/client.js)다.
Svelte가 화면 상태를 관리하고 Cytoscape가 topology를 그린다.

| 화면 | 주소 | 갱신 방식 |
| --- | --- | --- |
| Dashboard | `/` | 60초 window는 WebSocket stats. 다른 window는 기본 2초 REST polling |
| Topology | `/topology` | 기본 10초 조회, edge 선택 시 latency 상세 조회 |
| Latency | `/latency` | 기본 10초 조회, 선택한 edge의 protocol별 상세 조회 |
| Settings | `/settings` | browser localStorage의 테마·그래프 옵션. cluster 설정 화면은 아님 |

공통 namespace 목록은 기본 30초마다 갱신한다.
browser WebSocket에는 재연결 시도가 있지만 영구 replay나 무제한 재시도 기능은 없다.

| server 경로 | 의미 |
| --- | --- |
| `/healthz` | HTTP server 생존 확인. agent 연결이나 관측 정확성의 합격 판정은 아님 |
| `/api/v1/agents` | agent 연결·telemetry·attach 진단과 server drop |
| `/api/v1/stats` | endpoint 집계. window 기본 60초, 최대 300초 |
| `/api/v1/events` | 최근 metadata event 목록 |
| `/api/v1/topology` | semantic, observation, TCP, backend를 합친 graph |
| `/api/v1/topology/edge/latency` | 제한된 sample, percentile, method summary, 시계열 |
| `/api/v1/namespaces` | metadata/관측 근거를 합친 namespace 목록 |
| `/ws` | 최근 event history 최대 100개와 이후 event/stats push |

### latency 상세 읽는 법

- 최근 저장 event를 최대 10,000개 범위에서 스캔한다. 서로 다른 namespace의 edge는 양쪽에 조회량을 나눈다.
- percentile용 양수 latency sample은 최대 1,000개, 반환 method summary는 최대 8개다.
- `samples_truncated`, `scan_limited`, `method_summaries_truncated`는 상세 생략 신호다.
- 현재 `window`는 aggregator 시계열에 적용된다. raw event 스캔에는 동일한 시간 cutoff를 적용하지 않는다.
- 따라서 percentile은 지정 시간 구간의 전체 요청이 아니라 **현재 저장·스캔한 표본**의 분포다. 시계열 평균과 상세 평균이 다를 수 있다.
- observation과 TCP hint는 완료 latency sample로 사용하지 않는다.

UI는 `confirmed_protocols` 등으로 mixed edge의 다른 protocol 지표를 잘못 보여주지 않도록 한다.
숫자 `0`을 곧바로 성공률 0%나 latency 0ms로 해석하지 않고 edge 근거를 먼저 구분해야 한다.

## 9. 실행 설정과 배포

### binary와 manifest의 기본값은 다르다

아래는 저장소 설정이며 실제 배포 image/ConfigMap을 조회한 결과가 아니다.

| 항목 | binary 기본값 | base manifest |
| --- | --- | --- |
| application 관측 범위 | `all-app-namespaces` | 동일 |
| Go gRPC uprobe | off | on, 단 workload opt-in 필요 |
| 기존 socket seed | off | on |
| SQL/Kafka/AMQP/NATS/MongoDB/CQL semantic | off | 모두 off |
| OpenSSL/GoTLS uprobe | off | 모두 off |
| event/payload 로그 | off | off |
| sender queue | 512개 | 512개 |
| Go soft memory target | container 한도 환경 값에 설정 비율 적용 | 70% |

PID/cgroup 갱신 10초, gRPC scanner 5초, TCP scanner 30초, telemetry 10초가 기본이다.
세부 flag와 환경 변수는 [설정 문서](configuration.ko.md)를 따른다.

### Kubernetes 구성

- agent는 DaemonSet이며 host PID/network, privileged 권한과 hostPath를 사용한다.
- server는 기본 Deployment 1 replica다. 두 Service가 같은 server를 바라본다.
- `nefi-collector:9090`은 gRPC write, `nefi-server:8080`은 HTTP/API/UI/WebSocket 경로다.
- agent RBAC는 Pod/Service/Node list, server RBAC는 Pod/Service/ReplicaSet metadata 조회를 허용한다.
- base/canary는 `nefi-agent=enabled` nodeSelector를 사용하고 prod overlay는 제거한다.
- label이 여러 노드에 있으면 canary도 여러 agent가 배치될 수 있으므로 실제 배치 검사가 필요하다.
- base의 agent/server limit은 각각 CPU 500m, memory 256Mi다. 실제 overhead 측정값은 아니다.

정의는 [base](../deploy/base), [canary](../deploy/overlays/canary), [prod](../deploy/overlays/prod)에 있다.
현재 manifest는 과거 `protocol-20260702-fccf8dc0cba2` image를 가리킨다.
**현재 source 기능이 그 image에 모두 들어 있다고 가정하지 않는다.**

### 빌드와 생성물

- 루트 `go.work`가 `source/go.mod`를 연결한다. Go import 경로는 `github.com/gihongjo/nefi/...`다.
- proto 원본은 `source/proto`, 생성 Go 코드는 `source/gen/go`다.
- BPF 생성 `.go`와 `.o`는 `source/internal/agent/ebpf`에 함께 있으며 `make generate-ebpf`로 재생성한다.
- UI는 `source/ui`에서 `source/web/dist`로 빌드하고 server는 `embedui` tag로 포함한다.
- 일반 `source/web` 빌드는 empty filesystem stub이다. UI 빌드만 하고 `embedui` 없이 server를 빌드하면 UI가 포함되지 않는다.
- 루트 Makefile이 `support/Makefile`을 연결한다. Dockerfile·CI·release 도구는 support 아래에 있다.

명령과 경로 대응은 [저장소 구조](repository-layout.ko.md)에 있다.
직전 정리에서 발견한 Docker 용량 부족, 기존 server arm64 설정과 dependency audit 경고도 그 문서에 구분해 기록돼 있다.

## 10. 손실·오버헤드·보안

### 느린 처리보다 제한된 손실을 선택하는 지점

| 지점 | 정책 | 신호 |
| --- | --- | --- |
| syscall 인자 맵 | 등록 실패 시 해당 스레드의 이전 인자를 지운다. 송수신은 해당 I/O 수집 생략, accept는 성공 FD만 등록하고 이전 상대 주소 폐기 | Agent 로그 `[capture-args-loss]` |
| BPF ring buffer | 4MiB. 출력 실패 시 event 생략 | `bpf_*_ringbuf_reserve_failed` |
| HTTP body ring | 기본 OFF, ON 시 기본 8MiB. 기본 이벤트 제출 후 본문만 별도 예약 | `http_body_submitted`, `http_body_read`, `http_body_dropped` (정상 생략은 `http_body_omitted`) |
| sender queue | 기본 512개 + 필요 시 최대 4MiB 직렬화 버퍼. 한도 초과 시 새 메시지 drop | `events_dropped`, hint/telemetry drop |
| gRPC 전송 | 실패한 event drop. 1~30초 backoff로 재연결 | sent/drop과 연결 상태 |
| Store 구독 채널 | 구독자당 256개. 느리면 전달 생략 | `store_subscriber_drops` |
| WebSocket client | client당 256개 send queue. 느리면 전달 생략 | `hub_client_drops` |

채널이 차면 정제한 메타데이터만 메모리에 직렬화해 FIFO로 이어 붙이고, 소진한 블록은 해제한다.
4MiB는 프레임 길이와 블록 여유분을 포함한 추가 버퍼 용량이다. 프로세스 종료 시 사라지며,
이미 전송을 시도한 메시지는 중복 방지를 위해 재전송하지 않는다. 영구 저장이나 exactly-once 처리는 없다.
`events_sent`도 server가 영구 저장했다는 per-event ACK가 아니다.
새 링 예약 실패는 `[capture-loss]` 로그에서 확인한다. [손실 재현과 계측 해석](capture-loss-diagnosis.ko.md)에
테스트 전용 부하 생성기, 단계별 비교, 운영 로그의 범위를 정리했다.
bucket이 최대 300개여도 endpoint/edge cardinality와 구독자 수에 따라 메모리는 달라진다.

### 메모리와 자체 진단

PID/cgroup 허용 목록은 최대 항목 수를 유지하되 항목별 메모리를 필요할 때 할당한다.
`/proc` 소켓 주소 보정은 PID별 TCP 스냅샷 하나를 2초간 재사용한다.
캐시가 있을 때만 2초마다 만료 항목을 정리하므로 종료된 PID도 다시 조회할 필요 없이 제거된다.
TCP 테이블은 연결 상태가 `ESTABLISHED`인 행만 inode까지 파싱하고 IP를 바이너리로 검증한다.
1,024행(연결 512개) 기준 비교: `go test -run '^$' -bench BenchmarkProcTCPTable -benchmem ./source/internal/agent/ebpf`.
진행 중인 I/O 인자는 송신·수신별로 최대 65,536개까지 동적 할당한다.
한 방향이 가득 차도 다른 방향의 슬롯은 유지된다. 두 맵의 합산 메모리는
[초기 Linux 6.8 실측](connection-inflight-maps.ko.md)에서 비어 있을 때 약 2MiB였다.
당시 포화 수치는 이후 TCP·UDP 근거가 추가된 인자 구조체의 크기에 적용할 수 없다.
`accept`·`accept4`는 별도의 동적 인자 맵 65,536 슬롯을 공유한다.
[실소켓 검증](connection-integration.ko.md)에서 상대 주소 등록에 실패해도 성공한
소켓 FD는 등록하고 송수신 인자 맵과 독립적으로 처리했다.
등록 실패 누계가 바뀌면 기존 telemetry 주기에 `[capture-args-loss]`를 한 번 기록한다.
`full_total`은 슬롯 소진, `no_memory_total`은 메모리 할당 실패, `other_total`은 나머지 오류다.
진입 시점에는 실제 I/O 성공 여부와 바이트 수를 알 수 없어 링 실패나 `socket_io`에 더하지 않는다.

소비자는 가변 길이 packed 레코드와
디코딩된 이벤트를 재사용한다. 다음 읽기 이후에도 보관하는 데이터는 복사해야 한다.
디코더 비교: `go test -bench BenchmarkEventDecode -benchmem ./source/internal/agent/ebpf`.

agent에는 protocol별 TTL/cap이 있다. 일반 pending TTL은 30초이며,
MySQL/PostgreSQL/CQL prepared metadata는 5분·최대 2048개 같은 별도 한도를 사용한다.
cap은 상태 증가를 제한할 뿐 parser 정확성이나 총 메모리 상한을 보장하지 않는다.

Go memory limit은 **soft target**이다. BPF map·kernel charge는 Go 한도 밖의 부담이다.
256Mi에서 70%를 Go에 배정했다고 OOM 안전성이 증명되지 않는다.
미승인 128MiB 목표나 추가 reserve 정책을 현재 구현으로 설명하지 않는다.

진단은 telemetry, attach tracker, 5분 주기 runtime memory 로그와 [운영 도구](../scripts)에 나뉜다.
`[capture-loss]`의 `pressure_reads`는 링 점유율이 75% 이상일 때 읽은 건수이고
`pressure_http_4k`는 그중 4,096B를 캡처한 HTTP 건수다. [대형 이벤트 재현과 운영 측정](agent-peer-2026-12-25.ko.md) 참고.
overhead는 동일 부하의 baseline/canary로 비교해야 한다. 폴더 구조나 resource request만으로 측정이 끝난 것은 아니다.
[2026-12-24 Agent 측정 기록](agent-performance-2026-12-24.ko.md)에 실환경 표본과 스캔·링 단독 실험 조건을 정리했다.

### 전송·접근과 프라이버시

- parser는 agent 내부에서 제한된 원문을 읽는다. 경계는 "원문 미관측"이 아니라 "agent 밖으로 원문 미전송"이다.
- sender/collector는 path·semantic field·attribute를 정제한다. generic attribute에는 registry allowlist와 길이 제한을 적용한다.
- 예외적인 payload stdout 로그에는 `--log-payload`와 `NEFI_UNSAFE_ALLOW_LOG_PAYLOAD=1`이 필요하다. 기본 운영에서는 사용하지 않는다.
- collector는 현재 insecure gRPC이며 agent 인증/mTLS가 없다. browser API에도 사용자 로그인 기능이 없다.
- CORS/WebSocket origin 검사는 인증의 대체물이 아니다. ClusterIP도 내부 client의 identity를 검증하지 않는다.
- collector 외부 노출은 금지한다. NetworkPolicy 예제는 선택 적용이며 hostNetwork/CNI별 동작을 검증해야 한다.

상세 기준은 [보안·프라이버시](security-privacy.ko.md), [collector write 경로](collector-write-path-security.ko.md),
[운영 안전](operational-safety.ko.md)을 따른다.

## 11. 현재 한계와 미완료 기능

| 항목 | 현재 상태 |
| --- | --- |
| 연결 수명 분리 | PID/FD·stream ID 재사용으로 과거 pending/confirm/prepared/HPACK 상태가 새 연결에 섞일 수 있는 P1 재현이 있음 |
| 공통 연결 ID/순서/손실 envelope | 설계 단계. DataEvent ABI에 아직 없음 |
| NATS stream parser | bounded `StreamParser`와 테스트는 있지만 agent의 `enrichNATS`는 여전히 `natsparse.Parse` 호출. 통합 완료가 아님 |
| capture 완전성 | truncation, ringbuf loss, 분할 I/O, 늦은 attach와 동시 I/O를 모든 protocol에서 해결한 상태가 아님 |
| 미해석 UDP 관계 | TCP scanner는 UDP를 보완하지 않음. DNS semantic 관측과 임의 UDP flow의 포괄적 시각화는 다름 |
| gRPC/TLS 전체 지원 | workload, binary/symbol/FD와 관측 경계에 의존. 선택형 경로가 전역 지원을 뜻하지 않음 |
| 정확한 업무 요청 수 | 관측 event 기반이며 전역 중복 제거/완전한 request accounting을 보장하지 않음 |
| latency 전체 분포 | 제한된 최근 sample이며 지정 시간 구간의 전체 분포를 보장하지 않음 |
| 장기 이력·HA | 영구 DB, 재시작 복구, 여러 server 간 공유 집계가 없음 |
| 분산 trace | 하나의 사용자 요청이 여러 서비스를 거친 인과관계나 trace tree를 복원하지 않음 |

연결 수명 문제는 [설계와 실패 재현](connection-lifecycle-design.ko.md)에 정리돼 있다.
agent 입력 모델의 재현이며 live cluster 오집계 확인과 다르다.
기본 테스트와 별도의 `nefi_lifecycle_repro` 태그에서 현재 실패하도록 남아 있다.
**기본 CI green은 P1 해결이나 protocol 운영 승격 완료의 증거가 아니다.**

후속 구현은 [protocol 확장 로드맵](protocol-expansion-roadmap.ko.md),
개선 우선순위는 [개선 로드맵](improvement-roadmap.ko.md)에서 관리한다.
이 문서는 미완료 계획을 현재 기능으로 합쳐 설명하지 않는다.

## 12. 읽기·수정·디버깅 순서

### 처음 읽는 순서

1. [DataEvent](../../source/internal/model/events.go)와 [TraceEvent](../../source/proto/nefi/v1/events.proto)의 차이를 본다.
2. [agent main](../../source/cmd/nefi-agent/main.go)의 초기화와 event loop를 읽는다.
3. [enricher](../../source/cmd/nefi-agent/semantic_enricher.go)의 `enrichHTTP`와 테스트로 요청/응답 하나를 따라간다.
4. [sender](../../source/internal/agent/grpc/sender.go), [collector](../../source/internal/server/collector/collector.go), [store](../../source/internal/server/store/memory/store.go), [aggregator](../../source/internal/server/aggregator/aggregator.go)를 연결해 읽는다.
5. [API](../../source/internal/server/api/handler.go), [graph 변환](../../source/ui/src/lib/topologyGraph.js), [화면](../../source/ui/src/pages)을 대조한다.
6. [TCP scanner](../../source/internal/agent/ebpf/sockscanner.go)와 [ConnStore](../../source/internal/server/connstore/store.go)로 "연결만 아는 경우"를 비교한다.
7. 이후 [BPF](../../source/bpf), [선택형 loader](../../source/internal/agent/ebpf), protocol parser와 운영 가드로 넓힌다.

### 수정 대상별 영향 범위

| 대상 | 함께 볼 코드/계약 |
| --- | --- |
| 새 protocol | registry -> BPF mask/inference -> parser -> enricher -> proto/sender -> collector -> aggregator/API -> UI -> demo/gate |
| workload 식별 | agent resolver -> server owner resolver -> aggregator/ConnStore/API의 공통 identity |
| capture ABI | 세 BPF producer -> Go DataEvent -> layout test -> 양 arch `.go/.o` -> loader |
| metric 의미 | enricher -> collector 정제 -> 집계 -> 제한된 상세 -> UI의 missing/truncated 표시 |
| 운영 설정 | CLI 기본값 -> base/overlay ConfigMap/args -> 배포 검증 -> 사용자 가이드 |

### 디버깅 출발점

| 증상 | 먼저 확인할 경계 |
| --- | --- |
| 아무 관계도 없음 | agent 배치/연결, resolver, policy, server 주소, TCP scanner와 API 접근 |
| TCP 선만 있음 | protocol 활성화, payload 관측, 암호화/attach 상태, parser/correlation |
| 관측 수는 있지만 성공률 없음 | `protocol_only`인지 확인. 의도된 결과 미확인 상태일 수 있음 |
| edge 평균과 상세가 다름 | aggregator window와 store scan/sample 한도, drop과 turnover |
| gRPC method 없음 | workload opt-in, symbol/attach 진단, stream/HPACK 근거. scanner on만 확인하지 않음 |
| server 재시작 후 이력 없음 | 인메모리 저장소이며 영구 복구 기능이 없음 |

학습용 변경은 parser 단위 테스트부터 시작할 수 있다. macOS의 전체 Go 테스트는
Linux-only agent 코드를 실행하지 않으므로 Linux 테스트와 양 architecture 검증이 별도로 필요하다.
실제 배포는 [배포 가이드](deployment.ko.md), [release gate](release-readiness.ko.md),
[rollback](rollback.ko.md)을 따른다. 문서를 이해하기 위해 운영 workload를 재시작할 필요는 없다.
