# Socket cookie 최소 진단 도구

CL-2의 독립 실험이다. 제품 agent에 연결하지 않으며 FD 재사용 문제의 수정 완료를
의미하지 않는다. Go dependency는 루트 `go.work`와 `source/go.mod`를 사용한다.
아래 명령은 **저장소 루트**에서 실행한다.

## 확인하려는 것

- BTF `tcp_sendmsg`/`tcp_recvmsg`의 첫 번째 인자 `struct sock *`에서
  `bpf_get_socket_cookie`를 호출할 수 있는가.
- 그 값이 같은 socket의 `SO_COOKIE`와 일치하는가. 최초 I/O는 `SO_COOKIE` 조회
  전에 실행해 helper가 아직 생성되지 않은 cookie도 만들 수 있는지 검사한다.
- `dup`으로 만든 alias는 같은 값을 유지하고, `dup3`로 FD를 다른 socket으로
  교체하면 I/O가 새 cookie로 구분되는가.
- 교체 전 시작한 blocking read는 교체 후에도 원래 socket에 귀속되는가.
- 같은 소켓을 `AF_UNSPEC`으로 끊고 같은 listener에 연결하면 cookie가 유지되는 동안
  `sk_disconnects`가 바뀌는가. 같은 연결의 중복 `connect`와 구분되는가.
- TCP 진입/반환과 syscall 반환을 결합했을 때 짧은 읽기, EOF, 오류, FD 교체,
  진행 중 disconnect를 각각 구분하는가.

Linux 5.15 upstream의
[BTF tracing helper dispatch](https://github.com/torvalds/linux/blob/v5.15/kernel/trace/bpf_trace.c),
[TCP I/O 함수](https://github.com/torvalds/linux/blob/v5.15/net/ipv4/tcp.c)를 근거로
선정했다. 소스에 존재한다는 사실은 실제 배포 커널의 verifier/attach 성공 증거가 아니다.

## 단계별 실행

커널 BTF 파일만 검사하는 도구는 macOS/Linux에서 모두 실행할 수 있다.
BPF syscall을 호출하지 않으며 인가된 파일이나 stdin만 읽는다. 입력 상한은 64MiB다.

```bash
go run support/tools/connection-lifecycle/btf-inspect/main.go < /path/to/vmlinux.btf
```

필요한 함수, socket/message 인자의 구조체 pointer 형식과 signed 32-bit 반환 형식을
검사하고 함수별 인자 수와 입력 SHA-256을 JSON으로 출력한다. 잘못된 형식이나 누락은
exit code 1이다. 인자 수를 고정하지 않으며 **BTF 검사 통과는 helper/load/attach 지원
증거가 아니다.** 신뢰할 수 있는 커널 BTF를 입력하고 raw BTF 자체는 저장소에 넣지 않는다.

권한 없는 검사와 양 아키텍처 교차 컴파일:

```bash
make ci-lifecycle-probe
```

Linux 실행 파일 생성. `GOARCH`는 시험할 노드에 맞춘다:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build \
  -o /tmp/nefi-connection-probe \
  support/tools/connection-lifecycle/probe.go \
  support/tools/connection-lifecycle/main_linux.go \
  support/tools/connection-lifecycle/identity_linux.go \
  support/tools/connection-lifecycle/cost_linux.go
```

허가된 격리 Linux 환경에서 프로그램 load만 검사한다. **기본값은 attach하지 않는다.**

```bash
/tmp/nefi-connection-probe -mode load
```

load와 attach는 다르다. 임시 attach와 loopback 통신을 허용한 환경에서만 다음을 실행한다:

```bash
/tmp/nefi-connection-probe -mode self-test
```

`identity-load`와 `identity-test`는 TCP fentry/fexit와 `raw/sys_exit`의 추가 검증이다.
현재 커널 BTF에서 `sk_disconnects`의 위치와 반환 슬롯을 확인하고 지원 근거가 없으면
실패한다. `self-test`는 `sk_disconnects`가 없는 커널에서도 독립적으로 실행할 수 있다.
`control`은 별도 TGID에서 자식 대조 통신만 실행한다.

두 지정 노드의 일회성 Pod에서 반복하려면 다음과 같이 실행한다. 첫 명령은 load만,
두 번째는 load 후 임시 attach까지 수행한다. 출력은 한 시행당 한 JSON이다.

```bash
python3 support/scripts/ci/verify-connection-identity.py --context lab --nodes k8s-worker01 k8s-worker02
python3 support/scripts/ci/verify-connection-identity.py --context lab --nodes k8s-worker01 k8s-worker02 --attach
python3 support/scripts/ci/verify-connection-identity.py --context lab --nodes k8s-worker01 k8s-worker02 --attach --cost --count 20
```

기존 Agent 이미지에서 `BPF`, `PERFMON` capability와 `Unconfined` seccomp를 사용한다.
host PID/network, hostPath, 서비스 계정 토큰 없이 자체 PID namespace에서 실행한다.
단일 syscall 재현을 위해 진단 프로세스에만 `GOMAXPROCS=1`, `GODEBUG=asyncpreemptoff=1`을
설정한다. 중단된 호출을 재시도해 관측 건수를 왜곡하지 않는다.

JSON에 `kernel`, `arch`, `mode`, `loaded`, `attached`, `checks`를 기록한다.
실패 시 exit code 1과 `error`, 가능한 경우 verifier log를 반환한다.
부분적인 `loaded`/`checks`가 있어도 실패 결과를 성공으로 해석하지 않는다.
`load` 성공만으로 I/O cookie 일치, lifecycle 또는 semantic 정확성을 주장하지 않는다.

## 안전 범위

- 외부 목적지로 접속하지 않는다. 통신은 자기 프로세스의 IPv4 loopback뿐이다.
- helper 호출 전에 자기 PID namespace와 TGID를 검사한다. 컨테이너 PID를 host TGID와
  직접 비교하지 않는다. payload, kernel pointer, FD, endpoint를 map에 복사하지 않는다.
- 단, fentry/fexit 및 raw tracepoint 자체는 전역으로 붙는다. 다른 프로세스도 필터를 통과하기
  전의 짧은 코드를 실행하므로 운영 노드에서 무승인 실행하지 않는다.
- `self-test` map은 최대 16개 key, value는 방향별 entry counter 두 개다. map full/zero cookie는
  key 0에 계수하고 최종 검사를 실패시킨다. pin이나 영구 설정 변경은 하지 않는다.
- `identity-test`는 잠근 OS thread의 TID로 최대 4개 슬롯을 사용한다. 한 read/write 직전
  빈 슬롯을 준비하고 TCP 진입 → 반환 → syscall 반환 순서와 각 시점의 증거를 대조한다.
  TCP 진입과 반환 사이에 `sk_disconnects`가 변한 I/O는 모호한 것으로 거부한다.
- `cost-test`는 같은 loopback 연결에서 TCP hook 전·중·후에 각각 1,000 I/O를
  준비 운동으로 실행한 뒤 40,000 I/O의 프로세스 CPU를 측정한다. 추가 hook은
  TCP fentry/fexit 네 개뿐이다. fexit가 슬롯을 재설정하고 횟수를 세므로 별도의
  사용자 공간 조회나 `raw/sys_exit`가 측정 구간 안에 없다. 현재 `args_t` 크기와
  확장 후보별 hash map(65,536항목, key 8B)을 한 번에 하나씩 생성해 커널의
  `memlock` 추정값도 비교한다. 측정 후 임시 map을 닫는다.
- 반환 시 link/program/map FD를 닫고 프로세스 종료 시 커널도 FD를 회수한다.
  receive/send timeout은 5초이며 in-flight 진입 확인은 BPF counter를 2초간 조회한다.
- load에는 해당 커널의 BPF 권한, self-test에는 추가 tracing 권한과 loopback이 필요하다.
  BTF/함수/helper/권한 부족 실패를 특정 helper 미지원으로 단정하지 않는다.
- 이 진단 전용 namespace helper와 PID scope를 제품의 host-wide 관측 정책으로 사용하지 않는다.

## 아직 증명하지 않는 것

- syscall payload와 cookie를 같은 I/O에 결합하는 제품 capture 경로, byte 순서,
  ringbuf 손실, 같은 방향 동시 호출 및 벡터 I/O.
- 모든 연결 경로에서 성립하는 connection epoch. `sk_disconnects`는 연결 성공 횟수가
  아니다. 가용성, 실패한 connect, Fast Open, wrap 및 다른 커널에서 별도 확인이 필요하다.
- `close` 직후 socket 생성에 의한 자연 할당, `close_range`, fork/PID 재사용, IPv6/UDP, map eviction,
  운영 장기 연결, OpenSSL/Go TLS/decoded gRPC source 연결.
- kernel 5.15/amd64, 다른 vendor kernel과 arm64의 동등성. 각 환경에서 따로 실행해야 한다.
- 운영 CPU/memory/drop overhead. counter map의 구조체 크기가 실제 map 메모리는 아니다.

이 경계와 [연결 수명 설계](../../docs/connection-lifecycle-design.ko.md)의 matrix가
충족되기 전에는 공통 envelope를 확정하거나 protocol 확장 gate를 완료 처리하지 않는다.

2026-11-18 두 운영 노드의 읽기 전용 BTF 검사 결과는
[evidence](../../docs/evidence/connection-lifecycle-btf-20261118.json)에 있다.
이 확인에서 프로그램을 load/attach하거나 image/spec을 변경하지 않았다.
