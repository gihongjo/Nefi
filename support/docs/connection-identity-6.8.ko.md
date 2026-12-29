# 연결 식별 실험 — Linux 6.8, 2026-12-29

대상은 `k8s-worker01/02`, 두 노드 모두 `6.8.0-149-generic` amd64다.
[재현 명령](../tools/connection-lifecycle/README.ko.md)과
[제품 기준점](capture-baseline-0359314.ko.md)을 구분한다. 아래는 별도 Pod의 IPv4 TCP
loopback 실험이다. 제품 BPF/Agent/Server가 아니라 독립 실행 파일을 사용했다.

## 1-A~C. 실제 소켓과 read/write 반환

각 노드에서 각 모드를 새 프로세스로 5회 실행한다. `load`와 `identity-load`는
attach 없이 verifier 검사를 거친다. `self-test`는 두 TCP 함수에 fentry를 붙여
방향별 횟수를 대조한다. `identity-test`는 fentry/fexit 네 개와 `raw/sys_exit`를
붙인다. TCP 함수의 첫 인자에서 얻은 cookie를 진입 전 사용자 공간의 `SO_COOKIE`와
대조하며, syscall 종료 시점의 FD 테이블은 조회하지 않는다.

| 검사 | 두 노드 합계 |
| --- | ---: |
| 기본/확장 load 전용 | 각각 10/10 |
| 기본/확장 attach 및 시나리오 전수 통과 | 각각 10/10 |
| 기본 TCP 진입 횟수·방향·cookie 일치 | 100/100 |
| 비허용 자식 TGID의 별도 송수신 유입 | 0/20 |
| 확장 양수 read/write: 사용자 반환 = TCP 반환 = syscall 반환 | 160/160, 2,560B |
| EOF / 비차단 EAGAIN을 양수 길이와 구분 | 각각 10/10 |
| `dup3` 교체 중 기존 read를 원래 소켓에 귀속 | 10/10 |
| 동일 소켓 `AF_UNSPEC` 후 같은 listener 재연결: cookie 동일, `sk_disconnects` 변경 | 10/10 |
| 중복 `connect`의 `EISCONN`: 세대 유지 | 10/10 |
| 차단된 read 도중 disconnect: 양끝 세대가 달라 거부 | 10/10 |

기본과 확장은 별도 실행이다. 양수 바이트는 같은 통신의 송수신 양쪽을 센다.
확장은 `dup` alias를 통해 차단된 read와 동시 송신을 수행하고 FD 교체 후 기존 read가
완료되기 전에 새 소켓에서 통신한다. `unix.Dup2`는 이 Go 모듈의 Linux 구현에서
`dup3(flags=0)`이다. 기존 alias와 FD를 모두 닫은 후 `F_DUPFD_CLOEXEC`로 동일 번호를
재사용한다. 새 FD 번호가 다르면 무효다.

예비 확장 실행에서 기본 시험 도중 `EINTR` 1회로 중단했다. 원인을 단정하지 않고
Go의 비동기 선점 신호를 통제해 전체 실험을 다시 시작했다. 실패 시행의 일부만
성공 표본으로 합치지 않았다. 테스트는 syscall 재시도를 하지 않는다.

## 1-D. 비용과 다음 검증

후속 실험: [진행 중인 syscall 맵 통합 검증](connection-inflight-maps.ko.md).

노드별 20회, 각 회 동일한 연결에서 추가 hook을 붙이기 전·중·후 각 40,000회
1B I/O를 실행했다. 매 구간 직전의 1,000 I/O는 제외한다. 총 480만 I/O 중
attach 구간 160만 I/O의 완료 횟수는 모두 일치했고, 전후 구간의 hook 계수는 0이다.
`cost-test`는 TID별 슬롯에서 TCP 진입·반환을 기록하고 fexit에서 횟수를 센다.
`raw/sys_exit`, 사용자 공간의 매 I/O 확인, strace, ring 전송 및 Agent 분석은 제외한다.

각 시행별 `base = (before + after) / 2`, `delta = attached - base`로 계산한다.
각 열은 개별 시행에서 계산한 값의 중앙값이다. CPU는 **생성기 프로세스** 기준으로
계측용 PID namespace 필터와 완료 카운터의 비용을 포함한다.

| 노드 | 기준 ns/I/O | TCP hook ns/I/O | 차이 ns/I/O (최소~최대) | 상대 차이 | 전후 절대 차이 ns/I/O |
| --- | ---: | ---: | ---: | ---: | ---: |
| worker01 | 3,699 | 4,081 | +328 (−14~883) | +8.92% | 214 |
| worker02 | 3,589 | 3,880 | +300 (−244~580) | +8.45% | 97 |

표본별 변동이 크다. 이 값은 **Agent CPU 증가율 5%**와 분모가 다르다.
제품 경로에서는 기존 PID 필터와 map을 공유하고 발생기와 Agent 비용을 따로 비교해야 한다.

두 노드에서 20회씩 측정한 일반 hash map의 `MapInfo.Memlock()`은 크기별로 동일했다.
key 8B, 최대 65,536항목, 현행 `active_send_args`와 `active_recv_args`의 사양이다.
커널이 보고한 map 할당 추정치이며 프로세스 RSS나 Pod 전체 사용량이 아니다.

| value | map 하나 | 기존 대비 두 map 합산 변화 |
| --- | ---: | ---: |
| 현재 24B | 6,292,656B | — |
| cookie 추가 32B | 6,816,960B | +1,048,608B |
| cookie + 세대 + 정렬 40B | 7,341,264B | +2,097,216B |

**두 맵을 그대로 확장하는 안은 단계별 상시 1MiB 검토선을 넘는다.** 다음 실험은
한 스레드의 동기 syscall 하나만 진행된다는 조건에서 `pid_tgid`별 단일 40B map을
기존 두 map과 대조한다. 같은 65,536항목이라면 단순 계산상 5,244,048B를 절약하지만
송수신 합산 수용량은 감소한다. 방향·호출 종류 교차, 동시 진입 상한, 누락된 exit,
신호/재시작, TID 재사용, map full 시 잘못된 귀속과 손실부터 검증한다.

현재 64B packed 이벤트에 cookie 8B와 세대 4B를 그대로 더하면 76B다. 별도 플래그와
연속성 정보는 제외한 산술값이다. 실제 ring 레코드는 8B 정렬로 8~16B 더 차지할 수 있다.
제품 ABI나 4MiB ring 폭주 시 손실률은 이 실험에서 결정할 수 없다.

## 판정 범위

- **cookie만으로는 부족하다.** 동일 socket의 두 연결에서 같은 값이 관측됐다.
  `sk_disconnects`는 [Linux 6.8의 disconnect 경로](https://github.com/torvalds/linux/blob/v6.8/net/ipv4/af_inet.c#L645-L649)
  에서 증가한다. `sock_error`에서도 바뀔 수 있어 연결 성공 횟수로 해석하지 않는다.
  BTF 필드가 없거나 진입/반환 근거가 다르면 이 방법으로 상태를 이어 붙일 수 없다.
- 이 실험은 한 TID에 한 I/O를 준비한다. 실제 `active_send_args`/`active_recv_args`,
  필터, payload와의 결합, 동시 동일 방향 순서, 누락·map full, 재시작 및 커널별
  호환성은 별도 검증이다. 5.15와 arm64 실커널 및 GT12는 이번 표본에 없다.
- 현재 제품의 FD 재사용 오매칭 재현은 아직 유효하다. 제품 변경 전에는
  [연결 수명 설계](connection-lifecycle-design.ko.md)의 ABI와 매칭 정책을 확정하지 않는다.
