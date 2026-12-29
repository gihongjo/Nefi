# 연결 수명과 capture 연속성 설계

## 상태

2026-10-20 `3f6b772` 소스 기준으로 확인한 P1 정확성 문제와 공통 기반 설계 초안이다.
**구현 완료 문서가 아니다.** 사용자는 연결 수명/FD 재사용을 우선 해결하도록
선택했다. 2026-11-18 현재 CL-2의 독립 capability 진단을 진행하며, 최종 식별자와
ABI는 확정하지 않았다. 기본 protocol/메모리 정책과 cluster 배포도 변경하지 않는다.

이 선행 작업은 [protocol 확장 로드맵](protocol-expansion-roadmap.ko.md)의 queue TLS와
NATS stream 연결을 위한 것이다. 목표는 모든 application namespace의 network topology를
유지하면서, 다른 연결의 응답으로 성공/latency를 만들어 내지 않는 것이다.

## 확인한 문제

agent의 AMQP confirm/pending key는 `(pod,pid,fd,channel[,sequence])`다.
`tp_sys_enter_close`는 BPF의 `socket_fds/conn_state/conn_info`만 지운다. agent에는
socket close 이벤트나 새 연결을 구별할 identity가 전달되지 않는다. protocol-level
AMQP close를 보지 못하면 기존 state가 TTL까지 남을 수 있다.

Linux/arm64 컨테이너의 opt-in 재현 테스트에서 다음 두 문제가 발생했다.
같은 remote IP로 재연결하는 경우와 다른 remote IP로 연결하는 경우를 각각 검사한다.

| 사례 | 필요한 결과 | 현재 재현 결과 |
| --- | --- | --- |
| confirm 연결 종료 후 같은 FD/channel로 새 non-confirm publish | `observed=3`, 완료 대기 없음 | 이전 confirm mode를 상속해 `result=0`, pending 1개 |
| 이전 publish가 남은 FD에 새 연결의 ACK 수신 | 이전 요청을 완료하지 않음 | `result=1`, `resource=routing:old.connection`, `latency_ns=300` |

두 번째 사례는 새 연결의 setup/publish가 capture되지 않고 ACK부터 보인 상황이다.
새 연결에 broker Ack가 실제로 어떻게 만들어졌는지를 재현한 kernel/network 시험이
아니라, **현재 agent가 이 입력을 구별하지 못한다는 metadata 경로 재현**이다.
live cluster에서 이 오집계를 관측했다는 뜻은 아니다. 초기 직접 재현은 AMQP였으며,
아래의 후속 audit에서 다른 source와 prepared cache로 범위를 넓혔다.

재현 코드는 `source/cmd/nefi-agent/connection_lifecycle_repro_linux_test.go`에 있다.
수정된 동작을 요구하는 assertion을 유지하며, 현재는 명시적인 태그에서 실패한다.
기본 테스트 통과를 이 문제 해결의 증거로 해석하지 않는다. 구현 후 별도 태그를 제거해
상시 회귀 검사로 옮겨야 한다.

```bash
# Linux에서 실행. 현 소스에서는 두 테스트의 4개 subcase가 실패해야 문제를 재현한 것이다.
go test -tags nefi_lifecycle_repro ./source/cmd/nefi-agent \
  -run '^TestReproAMQPNewSocket' -count=1
```

### 후속 Source/Cache Audit

`973065d` 이후 동일한 입력 모델을 모든 현재 semantic protocol과 지원 중인 TLS
adapter로 넓혔다. source별 정상 연결 대조군이 먼저 기존 correlation을 통과해야
재사용 검사를 실행한다. 새 연결의 request/setup이 capture되지 않은 입력을 사용하며,
동일 peer의 capture 필드가 정상 대조군과 구별되지 않는다는 점을 의도적으로 보존한다.
향후 envelope가 추가되면 fixture에도 실제 연결 수명/연속성 근거를 넣어야 한다.

| Source/State | 같은 peer 재사용 | 다른 peer 재사용 | 현재 재현된 영향 |
| --- | --- | --- | --- |
| HTTP/1.x | 실패 | 실패 | 이전 method/path와 300ns latency가 새 response에 붙음 |
| HTTP/2 gRPC | 실패 | 실패 | 이전 stream path와 latency가 새 status에 붙음 |
| decoded Go gRPC | 실패 | 실패 | 같은 PID/stream ID의 이전 path와 latency가 재사용됨. 여기의 FD는 socket FD가 아님 |
| DNS | 실패 | 통과 | 같은 endpoint/transaction ID 재사용 시 이전 요청 latency가 붙음. 다른 peer는 현재 key로 분리됨 |
| Redis | 실패 | 실패 | 이전 command/key shape를 성공으로 완료하고 latency를 만듦 |
| PostgreSQL/MySQL | 실패 | 실패 | 이전 query fingerprint/operation의 성공과 latency를 만듦 |
| Kafka/NATS/MongoDB/CQL | 실패 | 실패 | 재사용된 protocol correlation ID가 이전 요청을 완료함 |
| TLS HTTP/1, HTTP/2 gRPC, Redis, PostgreSQL, MySQL | 실패 | 실패 | 유효한 FD만으로는 수명이 구분되지 않아 같은 오염이 발생 |
| MySQL prepared statement | 실패 | 실패 | 새 execute에 이전 query fingerprint/table을 상속 |
| PostgreSQL statement/portal | 실패 | 실패 | 새 execute에 이전 portal의 query fingerprint/table을 상속 |
| CQL prepared statement | 실패 | 실패 | 새 execute에 이전 prepared metadata를 상속 |

기본 HTTP/DNS/Redis/gRPC 경로도 설계 검토 대상이며 queue TLS만의 후순위 문제로
한정하지 않는다. prepared/portal 재현은 새 execute request 자체가 들어오는 경우도
검사하므로 pending 응답 cache만 정리하는 수정으로 충분하다고 보지 않는다.

TLS gRPC fixture는 정상 경로처럼 HTTP/2 preface부터 공급한다. preface 없는 최초
HEADERS가 무시되는 것을 연결 오염 방지의 성공으로 세지 않는다. DNS는 response
자체의 question/status를 유지할 수 있으므로 성공 code 자체가 아니라 타 연결에서
가져온 latency를 검사한다. 관측된 response의 직접 metadata와 추정된 request
metadata를 구분하는 기준이다.

정상 대조군 19개와 재사용 검사 42개를 포함한다. 기존 AMQP 4개를 합한 재사용
검사 중 41개가 실패하고 DNS 다른 peer 1개가 통과했다. 이는 **수정 전 실패 재현**이며
프로토콜 지원 gate 통과가 아니다. Linux/arm64 agent 입력 모델의 결과이므로 kernel
capture/실제 broker/모든 traffic shape의 실증으로 일반화하지 않는다.

```bash
# 정상 대조군과 모든 미해결 재현을 함께 실행. 현재 종료 코드 1이 예상된다.
go test -tags nefi_lifecycle_repro ./source/cmd/nefi-agent -run '^TestRepro' -count=1
```

## 단순 수정으로 부족한 이유

- close 알림만 보내면 ringbuf 손실, 관측 시작 이전 연결, `close_range`, FD 교체, process 종료를 모두 설명하지 못한다.
- remote IP/port를 key에 추가해도 같은 broker에 재연결하는 사례는 구별하지 못한다.
- TTL을 줄이면 오염 시간을 줄일 뿐이며, 정상 장기 연결의 state까지 잃는다.
- 새 FD를 처음 본 시각이나 이벤트 timestamp는 실제 socket 생성 근거가 아니다.
- syscall exit 시점의 FD table만 읽으면 그 사이 재사용된 다른 socket을 볼 수 있다.
- `DataEvent.MsgSize`만으로 stream 연속성을 증명할 수 없다. 현재 MySQL/Kafka split-read 경로는 prefix를 합성하고 header-only 이벤트를 생략하며, 실제 syscall byte 수와 전달된 capture 길이가 다를 수 있다.

Linux에서 FD는 close 뒤 재사용될 수 있고, 다른 스레드가 close해도 이미 진행 중인
I/O는 원래 open file description을 참조해 완료될 수 있다. `dup2`는 대상 FD를
원자적으로 교체한다. 근거: [close(2)](https://man7.org/linux/man-pages/man2/close.2.html),
[dup(2)](https://man7.org/linux/man-pages/man2/dup.2.html).
따라서 FD 번호나 endpoint만으로 현재 I/O가 어느 연결에 속하는지 단정하지 않는다.

## 설계 불변 조건

- 2026-12-29 합의: 분석 단위는 개별 이벤트가 아니라 연결 수명이다. 허용된 통신의
  기본 통계는 프로토콜 판별·상세 분석과 분리한다. 전체 스트림 대신 필요한 부분만
  증분 처리하며, 연결별 상태와 전체 메모리에 상한을 둔다. 불확실한 결과는 완료로
  기록하지 않는다. [독립 정답 검증](capture-ground-truth.ko.md)으로 각 조건을 검사한다.
- namespace 목표는 축소하지 않는다. 모든 application namespace의 TCP 관계는 유지하고 system/CNI local tracing 제외 정책도 유지한다.
- 확인된 capture source/연결 수명 안에서만 request/response와 parser state를 공유한다. 불확실한 state를 성공/오류/latency로 승격하지 않는다.
- capture 근거가 없는 노드/연결에서 semantic을 안전하게 제한하는 정책은 node별 진단과 함께 명시한다. 현재 기본 동작을 승인 없이 일괄 변경하지 않는다.
- lifecycle/sequence 값은 agent 내부 근거다. kernel pointer나 원문 payload를 server/API/UI로 내보내지 않는다.
- consumer는 lifecycle와 연속성 검사를 통과한 뒤 protocol parser/correlation을 실행한다.
- kernel identity, tracepoint map epoch, TLS session, decoded gRPC stream을 같은 개념으로 혼용하지 않는다.

## 권장 구조

### Capture identity

실제 I/O가 참조한 kernel socket 수명에 결합된 identity를 얻는 경로를 먼저 검증한다.
FD map의 connect/accept timestamp만을 최종 근거로 삼지 않는다. 생성/해제 및 FD alias,
교체, process 수명과 in-flight I/O를 함께 처리해야 한다.

현재 프로그램은 일반 syscall tracepoint이며 kernel 구조체 CO-RE 접근 기반은 없다.
따라서 socket cookie helper 한 줄을 추가하는 작업으로 간주하지 않는다.
Linux v5.15 upstream의 일반 syscall tracepoint helper dispatch와 BTF tracing의
dispatch는 다르다. BTF tracing의 `tracing_prog_func_proto`에는
`bpf_get_socket_cookie(struct sock *)`와 `sk_storage_get` 경로가 있다.
`tcp_sendmsg`/`tcp_recvmsg`는 실제 I/O socket을 첫 인자로 받으므로 최소 probe의
후보로 삼는다. 실제 vendor 5.15 커널의 helper/attach/BTF capability와 verifier를
별도로 확인해야 한다. 근거: [Linux 5.15 helper dispatch](https://github.com/torvalds/linux/blob/v5.15/kernel/trace/bpf_trace.c),
[Linux 5.15 TCP I/O](https://github.com/torvalds/linux/blob/v5.15/net/ipv4/tcp.c),
[libbpf CO-RE와 BTF](https://docs.kernel.org/bpf/libbpf/libbpf_overview.html).

2026-10-20 read-only 조회에서 현재 두 Node는 `amd64`, `5.15.0-139-generic`이며 두
agent container에서 `/sys/kernel/btf/vmlinux`가 읽기 가능한 것을 확인했다. 이는
feature 구현/프로그램 load/attach의 성공 증거가 아니다. 이 조회에서 배포나 probe는
추가하지 않았고 기존 `protocol-20260702-fccf8dc0cba2` image를 유지했다.

### 식별자 후보와 현재 검증 범위

| 후보 | 역할과 판단 |
| --- | --- |
| socket cookie (`u64` / Go `uint64`) | 1순위 검증 후보. FD alias와 별개인 socket 수명 식별자이며 실제 I/O socket에서 얻어야 함 |
| `sk_storage` + 발급 ID | socket-local 상태 저장 수단. cookie와 병용 가능하나 allocation 실패, clone/동시성, map 재생성을 처리해야 함 |
| socket pointer 내부 map + generation | 대안 후보. pointer 재사용/해제 누락에 취약하며 raw pointer는 외부 전송 금지 |
| PID/FD + generation | 부분 완화책일 뿐 검증된 socket identity로 채택하지 않음. 누락된 경계와 in-flight I/O에 불충분 |

cookie는 같은 socket의 수명 동안 유지된다. 그러나 같은 socket이 `AF_UNSPEC`
disconnect 뒤 다시 연결되는 경우는 별도의 connection epoch가 필요하다.
cookie만 추가해 모든 connection lifetime이 해결된 것으로 보지 않는다.
근거: [cookie helper](https://github.com/torvalds/linux/blob/v5.15/include/uapi/linux/bpf.h),
[connect(2)](https://man7.org/linux/man-pages/man2/connect.2.html).
reload/boot/node 범위와 source별 identity도 따로 명시해야 한다.

CL-2 최소 도구는 `support/tools/connection-lifecycle/`에 추가했다.
[실행 방법과 안전 범위](../tools/connection-lifecycle/README.ko.md)를 따른다.
기본 `load` 모드는 attach하지 않으며, 명시적 `self-test`는 임시 TCP fentry와
자기 PID namespace/TGID의 loopback I/O로 cookie/SO_COOKIE 일치, dup/dup3,
교체 전 시작한 read의 귀속과 방향별 entry 횟수를 검사한다. payload를 읽지 않으며
제품 syscall/SSL/gRPC producer나 ABI에 연결하지 않는다.

2026-11-18 로컬 확인 결과:

- macOS의 권한 없는 evidence/명령어 encoding 검사 통과.
- Linux amd64/arm64 진단 및 fixture test 교차 컴파일 통과. **실행 통과가 아니다.**
- Docker VM은 `6.12.72-linuxkit`/arm64로 운영 5.15/amd64와 다르다.
- Docker 내부 공간 부족으로 새 컨테이너 생성이 실패했다. 따라서 현재 이 도구의
  Linux fixture 실행, BPF load/attach, I/O cookie 일치는 아직 확인하지 못했다.
- 운영 노드 probe/배포, CPU/memory/drop 측정은 하지 않았다. CL-2는 미완료다.

같은 날 후속으로 두 운영 노드를 **읽기 전용**으로 재조회했다. 모두 여전히
amd64/`5.15.0-139-generic`, 기존 `protocol-20260702-fccf8dc0cba2` agent였으며,
각 Pod의 `/sys/kernel/btf/vmlinux`를 로컬 inspector로 스트리밍해 검사했다.
두 BTF는 5,273,546 bytes로 SHA-256도 같았다. `tcp_sendmsg`는 3개,
`tcp_recvmsg`는 6개의 인자를 가지며 첫 두 인자는 각각 `struct sock *`,
`struct msghdr *`, 반환은 signed 32-bit 정수다.
[검사 기록](evidence/connection-lifecycle-btf-20261118.json)에 범위와 한계를 남겼다.
이 결과로 후보 함수 형식은 확인했지만 helper/verifier/load/attach는 여전히 미검증이다.

2026-12-29 후속: [Linux 6.8 실커널 결과](connection-identity-6.8.ko.md).
두 워커의 임시 진단 Pod에서 TCP fentry/fexit 및 syscall 반환을 대조했다.
같은 소켓의 재연결에서 cookie 단독 사용은 기각한다. `sk_disconnects`는 검증한
커널과 경로에서 수명 경계의 후보이며 제품 ABI 채택은 별도 검증 대상이다.

### Connection epoch와 실제 I/O 귀속의 추가 경계

Linux 5.15의 `__inet_stream_connect`는 `AF_UNSPEC`에 대해 기존 `sk`의 disconnect를
호출하고 socket 상태를 unconnected로 바꾼다. `tcp_disconnect`는 같은 `sk`의 상태와
송수신 큐/sequence를 정리한다. 따라서 FD/peer뿐 아니라 cookie까지 같아도 이전
semantic state를 이어 쓰면 안 되는 경로다. 다음 epoch를 단순 `connect` 호출 횟수로
발급하지 않고 실제 연결 전환·실패·중복 호출·Fast Open을 구분하는 근거를 검증해야 한다.
근거: [inet connect](https://github.com/torvalds/linux/blob/v5.15/net/ipv4/af_inet.c),
[TCP disconnect](https://github.com/torvalds/linux/blob/v5.15/net/ipv4/tcp.c).

`tcp_set_state`/`inet_sock_set_state`를 epoch 근거 후보로 쓸 때에도 현재 task를 socket
owner로 단정하지 않는다. TCP 수신 처리의 `tcp_finish_connect`와 passive-open 경로에서도
상태가 바뀌므로 task/PID 기반 필터만으로는 모든 상태 전환을 보장할 수 없다는 설계
판단이다. kernel 소유 상태와 수집 허용 workload를 별개로 연결해야 하며, 관측하지 않은
전환을 새 epoch로 추정하거나 진단 도구의 자기 TGID 필터를 그대로 복사하지 않는다.
근거: [TCP 수신 상태 전환](https://github.com/torvalds/linux/blob/v5.15/net/ipv4/tcp_input.c),
[상태 tracepoint](https://github.com/torvalds/linux/blob/v5.15/include/trace/events/sock.h).

최소 fentry 진단은 socket identity 후보를 확인할 뿐이다. 제품 payload와 연결할 때는
I/O 진입에서 획득한 socket/epoch와 실제 완료 길이를 함께 검증해야 한다. 종료 시점에
FD table을 다시 읽거나 현재 epoch를 대입하면 교체 전 시작한 I/O를 새 연결에 붙일 수
있다. epoch 변화 중 진행되던 I/O는 이전 epoch에 귀속할 근거가 없으면 ambiguous다.
또한 kernel return은 signed 값으로 읽어 실패를 큰 양수 byte 수로 오해하지 않으며,
fexit 인자/반환 위치를 운영 5.15의 인자 수나 다른 커널의 signature 하나로 고정하지 않는다.

이후 최소 검증은 (1) 격리 Linux의 load/attach와 기존 dup3 시험,
(2) close/FD 재사용 및 같은 socket disconnect/reconnect,
(3) 실제 I/O 완료와 epoch 결합 순이다. 이 증거 전에는 cookie-only envelope를 제품에
적용하지 않는다. UDP/DNS, TLS, decoded gRPC는 별도 source 근거가 필요하다.

### 공통 envelope

ABI 확정 전 다음 정보를 구분해 설계한다. 아직 필드명, 크기, offset을 확정한 것은 아니다.

| 정보 | 역할 |
| --- | --- |
| schema/capture source | syscall, OpenSSL plaintext, decoded Go gRPC를 구분 |
| connection lifetime identity | 동일한 PID/FD와 endpoint가 재사용돼도 다른 연결로 분리 |
| 방향별 sequence와 byte offset | 누락/역전/중복/관측 시작점을 판정 |
| 실제 I/O 길이와 capture 길이 | 4096-byte truncation, iov 일부 capture, 합성 prefix와 실제 byte를 구분 |
| continuity/boundary/ambiguity flags | known start, mid-stream attach, loss, map admission 실패, 동시 I/O 등 명시 |

Go gRPC uprobe의 `ProtoGRPCHeader`는 현재 FD 필드를 stream ID로 사용하므로 이 값을
실제 socket FD로 처리하면 안 된다. decoded source의 연결/stream identity와 기존
metadata correlation도 별도 audit한 뒤 새 envelope에 매핑한다.

### 순서와 손실

sequence는 ringbuf 전송에 성공했을 때만 증가시키면 안 된다. reserve 실패와 capture
생략을 다음 이벤트에서 알 수 있어야 한다. protocol inference 이전 손실, 제한된
iov capture와 합성 이벤트도 실제 stream의 연속 byte로 위장하지 않는다.

syscall 진입/완료 시각 순서가 TCP byte 순서라고 가정하지 않는다. 같은 방향의 동시
I/O가 관측되면 검증 가능한 직렬화 근거가 필요하며, 근거가 없으면 ambiguous로
처리한다. 순번을 임의로 정렬해 parser 입력을 복구하지 않는다.

cache TTL/cap 만료나 map full 뒤에도 같은 socket의 본문 중간에서 새 parser를
만들면 안 된다. state 재생성은 새 연결 또는 검증된 시작 경계라는 별도 근거가 필요하다.
close 알림은 조기 정리 수단으로 쓸 수 있지만 정확성의 유일한 근거로 삼지 않는다.

### Agent state

cache key와 정리 책임을 공통 transport 계층으로 옮기되 protocol별 의미는 유지한다.
plain/TLS 상태를 분리하고 같은 연결의 이전 수명, 다른 capture source, 다른 channel,
다른 stream이 섞이지 않게 한다. 손실/모호성이 확인되면 해당 pending/parser state를
함께 폐기하고 이유를 bounded counter로 노출한다.

NATS `StreamParser` 연결은 이 envelope를 통과한 contiguous byte에만 허용한다.
한 이벤트의 여러 frame은 bounded batch로 처리하며 첫 header 시각을 유지한다.
AMQP 관측과 확인된 결과의 분리, normal close/control 제외 정책은 그대로 유지한다.

## 구현 단계와 승인 경계

| 단계 | 산출물 | 검증 |
| --- | --- | --- |
| CL-1 | 이 설계와 AMQP 실패 재현 | opt-in 재현 실패를 기록. 해결된 것으로 표시하지 않음 |
| CL-2 | kernel/capture capability 조사와 최소 probe | 실제 5.15/x86과 arm64 fixture의 BTF/helper/verifier. probe load와 운영 attach를 구분 |
| CL-3 | 공통 envelope와 agent lifecycle gate | 3개 BPF producer, Go ABI, 공유 map, 양 arch generated 파일, fresh source build, source-specific correlation |
| CL-4 | plaintext NATS stream와 AMQP lifecycle 전환 | 아래 matrix, real broker/client, metadata-only와 capped batch, 관측/결과 분리 |
| CL-5 | queue TLS 및 다른 stateful protocol 전환 | protocol/source별 canary, target/control 격리, drop/overhead/soak/원복 |
| CL-6 | 운영 지원 범위 확정 | 모든 application namespace topology, unsupported-node 진단, 사용자 가이드/edge matrix 일치 |

사용자가 연결 수명/FD 재사용 우선 해결을 선택해 CL-2의 독립 조사/진단 도구까지
진행했다. 최종 ABI와 운영 attach/배포는 capability 증거와 범위를 확인한 후 진행한다.
메모리 정책/단일 노드 128MiB 시험에 관한 별도 질문과 이 설계 결정도 혼동하지 않는다.

## 검증 Matrix

| 경계 | 필요한 증거 |
| --- | --- |
| 같은/다른 peer로 FD 재사용 | 이전 confirm/pending/latency가 새 연결에 영향 없음 |
| dup/dup2/dup3, close_range, exec, PID 재사용 | kernel object 수명과 alias가 정확히 구분되거나 명시적으로 fail-closed |
| in-flight read 중 다른 스레드의 close/reuse | 오래된 I/O가 새 연결로 귀속되지 않음 |
| 동시 send/recv, CPU 간 순서 변화 | 단일 방향 byte 순서를 증명하거나 ambiguous 처리 |
| ringbuf drop, partial capture, iov/합성 prefix | loss/길이 근거 보존. 본문을 새 frame으로 재해석하지 않음 |
| map full/TTL/cap, attach 이전 연결 | 중간 지점 parser 재생성 금지. TCP fallback과 진단 유지 |
| 여러 frame, 분할 header/body, control/1xx | bounded batch, 정확한 시작 timestamp와 metadata-only, control은 완료 결과 제외 |
| syscall/OpenSSL/decoded gRPC | source별 identity와 protocol 분리. stream ID를 socket FD로 오인하지 않음 |
| x86/arm64와 kernel capability 차이 | generated 일치/새 checkout build 및 노드별 지원·fallback 판정 |
| canary 보호 | 한 노드 제한, system/CNI 제외, current source, memory budget, 실제 rollback 검사 |

## 오버헤드와 완료 판정

새 envelope는 ringbuf record 크기를 키우며 identity 조회, sequence/동시성 추적과 map
저장 비용이 생길 수 있다. 값 크기만으로 BPF map의 실제 kernel 메모리를 계산하거나
운영 overhead가 0이라고 주장하지 않는다. map 수/용량은 기본 manifest의 메모리
예산과 함께 계산하고, source별 동일 traffic에서 CPU/cgroup memory/drop을 비교한다.

ABI/schema와 노드 capability 정책을 확정하고, opt-in 실패 재현을 상시 green 회귀로
전환하며, matrix 및 단일 노드 운영 gate를 통과하기 전까지 이 선행 작업은 미완료다.
현재의 로컬 broker 시험, 기본 CI green, BTF readable 확인만으로 완료 처리하지 않는다.
