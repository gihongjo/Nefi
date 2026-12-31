# 연결 중심 분석 확장 (Step 8~14)

[Step 1~7](connection-steps.ko.md)의 선택 설정 `--track-tcp`를 이어서 쓴다.
프로토콜 허용 정책은 별개다. 연결 추적을 켜는 것만으로 SQL이나 메시지 큐가
활성화되지는 않는다.
후속 [Step 15~17](connection-queues-db.ko.md)은 복수 관측 전송과 NATS, MongoDB,
Cassandra의 연결 추적을 다룬다.
[Step 19~21 검증](connection-integration.ko.md)은 프로토콜 보완, 실제 혼합 루프백과 운영 적용 범위를 정리한다.

## 구조와 판정 기준

* `stream.Tracker`는 소켓 세대, 양방향 위치, 만료 및 메모리 예산을 검증한다.
  최초 위치가 0이 아니거나 한쪽 바이트가 빠지면 FD 기반 분석으로 복구하지 않는다.
* 연결마다 팩토리가 해당 세션 하나만 만든다. 길이 기반 코덱은 `packets`가 완전한
  프레임의 끝을 확인한 뒤 전달한다. 한 번에 들어온 프레임은 빌려 읽고, 미완성 조각만 임시로
  복사한다. 보관할 프레임 8KiB, 한 I/O당 64프레임, 테이블별 64개를 넘으면 중단한다.
  Step 19에서는 서버 PostgreSQL DataRow와 패딩 없는 HTTP/2 DATA만 길이가
  확인되면 헤더와 남은 길이로 진행한다. 누락이 다음 프레임을 침범하거나
  바이트 위치가 어긋나면 폐기한다. END_STREAM은 마지막 바이트까지 기다린다.
* `streamMetadata`가 거래만 전송 형식으로 바꾼다. 복수 응답은 같은 I/O 안에
  `additional_results`로 담는다. 원문 SQL, 바인드 값, 레코드 본문은 전송하지 않는다.

## Step 8 PostgreSQL

평문 v3 StartupMessage 또는 첫 Query/Parse에서 시작한다. Simple Query는
CommandComplete 또는 ErrorResponse에서 확정한다. ParseComplete와 BindComplete를
확인한 뒤에만 statement와 portal을 연결한다. Execute에는 해당 SQL 요약을 쓴다.
확장 질의 오류 뒤에는 미처리 요청과 바인딩을 비우고 ReadyForQuery를 기다린다.
Step 19에서 내부 세미콜론이 있는 Simple Query는 SQL을 분할하지 않고
ReadyForQuery까지 기다린다. 복수 결과는 한 요청에 하나의 QUERY로 기록하며
첫 완료·오류까지의 시간과 최종 상태를 쓴다. 첫 테이블을 그룹에 귀속하지 않는다.
결과가 하나라면 원래 작업을 유지한다. SSLRequest 협상과 COPY는 지원 범위 밖이다.

## Step 9 MySQL

v10 인사 패킷 또는 첫 명령부터 추적한다. 인사 후에는 인증 응답과 일반 쿼리
응답을 구분한다. 4바이트 헤더를 따로 읽어도 기존처럼 생략하거나 본문에
중복해서 넣지 않는다. 명령별 패킷 순번을 검사하고, 결과 집합의 첫 열 개수나
빈 필드가 있는 행을 성공으로 세지 않는다. 최종 EOF/OK/ERR가 필요하다. 지연시간은
첫 응답 패킷까지다. PREPARE는 정의 전송이 끝난 뒤 저장하고 CLOSE에서 제거한다.
Step 19에서는 `SERVER_MORE_RESULTS_EXISTS`가 남아 있으면 패킷 순번과 최초
응답 시각을 유지한다. 하나의 호출에서 여러 결과 집합이 와도 최종 응답에서
한 번만 완료한다. 후속 결과가 오류면 이 호출의 상태도 오류다. 일반 EOF와
`CLIENT_DEPRECATE_EOF`의 OK 종료를 구분한다. 압축, 암호화, 251개 이상 열을
가진 결과 집합은 지원하지 않는다.

### Step 19 Redis RESP3

연결 추적 경로에서 `HELLO`와 길이가 정해진 RESP3 응답(맵·집합·null·불리언·
숫자·blob 오류·verbatim string)을 처리한다. 최상위 push와 속성은 대기 요청을
소비하지 않는다. 중첩 속성 뒤에는 원래 값까지 있어야 한다. 값과 키 원문은
전송하지 않는다. 가변 길이 스트리밍과 Pub/Sub 모드 전환은 제외한다.

## Step 10 HTTP/2 및 gRPC

클라이언트 preface로 방향을 정하고, 방향별 HPACK 테이블과 스트림별 요청을 분리한다.
HEADERS와 CONTINUATION의 순서 및 스트림 ID를 검증한다. 일반 HTTP/2는 메서드와
최종 상태를 보고 END_STREAM까지 기다리며, gRPC는 유효한 `grpc-status`가 있는
반대편 END_STREAM에서만 완료한다. RST_STREAM은 폐기한다. 응답 순서가 바뀌거나
한 번에 여러 응답이 끝나도 스트림별 경로를 유지한다. PUSH_PROMISE는 지원하지 않는다.
8KiB 초과 프레임은 확인된 스트림의 패딩 없는 DATA만 처리한다.

## Step 11 Kafka와 AMQP

* Kafka는 Produce/Fetch의 API 버전과 correlation ID를 연결별로 보관한다.
  `acks=0`은 응답 대기 없이 관측으로만 기록한다. 응답
  순서가 달라도 매칭하고 중복 ID와 서로 다른 토픽은 거부한다. 기존 파서의 첫
  토픽·파티션 기준이며 모든 파티션의 성공을 보증하지 않는다.
* AMQP 0-9-1은 Confirm.Select를 본 채널에서만 발행 순번을 붙인다. 반대편
  ACK/NACK의 delivery tag와 multiple 플래그를 적용하며 채널 종료 시 그 채널의
  대기 상태를 지운다. 소비자 ACK와 publisher confirm을 구분한다.

## Step 12 OpenSSL 평문

`--enable-openssl-uprobe`와 `--track-tcp`를 함께 켜면 FD가 확인된 OpenSSL
호출은 바인딩 생성 시각, PID, FD, 양방향 공통 호출 순번을 사용한다. `SSL_set_fd`
성공 또는 custom BIO 소켓 발견 시 새 세대를 만들며, `SSL_free`와 BIO 교체에서
기존 바인딩을 폐기한다. 반환값이 양수인 호출만 세며 링 제출 전 순번을 올린다.
원문 포인터와 바인딩은 서버에 보내지 않는다. 커널 TCP 순번과 다른 근거다.

첫 평문에서 판별 가능한 HTTP/1, gRPC, RESP2, PostgreSQL, MySQL에 적용한다.
소켓 연결이 불명확한 Go TLS, 직접 관측하지 못한 호출, 다른 API(`SSL_sendfile` 등),
라이브러리 내부의 버퍼링과 한 객체를 여러 스레드에서 동시에 쓰는 경우까지
연속성을 보장하지 않는다. 종료·재바인딩 합성 검증은 C ABI 호출 검증이다.

Step 18에서는 `SSL_write_ex`와 `SSL_read_ex` 심볼이 있을 때 함께 연결한다.
일반 호출은 반환 바이트 수를 쓰고 `_ex`는 성공 시에만 네 번째 인자의
`size_t` 결과를 읽는다. 0바이트와 실패는 거래 순번을 소비하지 않는다.
반환 길이를 읽지 못하거나 전달한 버퍼보다 크면 바인딩을 무효화한다.
실제 라이브러리 검증 조건은 [Step 18](connection-queues-db.ko.md)을 참조한다.

## Step 13 DNS/UDP

데이터그램의 응답 코드는 직접 관측하고 지연시간만 요청 기록과 대조한다. 같은
소켓의 동일한 16비트 ID라도 질의 이름, 타입, 클래스, 상대 주소·포트와 방향으로
구분한다. 중복 요청, 30초 만료, 잘린 이름이나 응답, 불명확한 상대 주소는 지연시간을
확정하지 않는다. TCP 바이트 위치를 대입하지 않는다. Step 20부터 `--track-tcp` 사용 시
IPv4/IPv6 UDP 훅이 연결된 주소 계열은 소켓 쿠키와 데이터그램별 커널 상대 주소를
추가로 확인한다. 이 근거가 없는 기존 경로에서는 상대·질문·ID까지 모두 같은 FD
재사용을 구분하지 못한다.

## Step 14 검증과 비용 (2026-12-30)

### 정확성

Linux 6.8 amd64 두 워커에서 합성 루프백 트래픽을 사용했다. 프로토콜 8종을
동시에 허용하고 평문 TCP 양끝의 syscall 길이, 판별, 순서, 완료 여부와 작업명을
검사했다. PostgreSQL, MySQL, HTTP/2와 gRPC, Kafka, AMQP 및 DNS/UDP와 OpenSSL
각 검증은 워커당 5회씩 통과했다. 실제 DB·브로커 장기 부하나 모든 드라이버를
검증한 수치는 아니다. OpenSSL 테스트는 최초에 이미 연결된 fork 훅을 다시
연결했고, 수정 후에는 하위 테스트 스레드가 달라져 일부 호출을 놓쳤다. 중복
연결을 제거하고 fixture를 실행하는 TID를 명시적으로 허용한 뒤 전체를 재실행했다.

### Agent 내부 혼합 재생

`BenchmarkStreamMix`는 HTTP/1, RESP2, PostgreSQL, MySQL, Kafka, AMQP, gRPC,
DNS의 요청과 응답을 같은 비율로 처리하며 매 거래 지연시간을 검사한다.
`alloc_space`의 24.29%가 인터페이스를 통해 전달한 임시 `Result`였다.
소비자당 하나의 임시 결과를 사용하고 반환 직후 참조를 비우도록 변경했다.
전후 ABBA 각 블록 5회, 단일 CPU, 500ms 중앙값: 2,231.5 → 2,069 ns/거래
(−7.3%), 1,041 → 789 B/거래(−24.2%), 12 → 10 할당. 커널·전송은 제외한다.

### 실커널 HTTP 격리 부하

Step 7(`8a5c327`)과 Step 14(`8b6b5a3`)의 추적 OFF/ON 네 조건을 순서와 역순으로
두 워커에서 실행했다. 프로토콜 필터 8종 ON, **발생 트래픽은 HTTP/1**이다.
본문 OFF, 주 링 4MiB, Agent 500m/256MiB, 단일 소비자, Light 계측, strace OFF,
실시간 gRPC 수신기. 480회 중 일반 100B 20,000 I/O/s × 3초는 조건·노드당
20회, 총 960만 I/O와 양끝 합산 480만 거래에서 손실·오매칭이 없었다.

| 워커 | 추적 | Agent µs/I/O 기존 → 신규 | 발생기 µs/I/O 기존 → 신규 | 컨테이너 MiB 기존 → 신규 |
|---|---|---:|---:|---:|
| 01 | OFF | 12.677 → 11.930 | 12.941 → 12.087 | 97.11 → 97.32 |
| 02 | OFF | 11.428 → 11.386 | 10.464 → 10.405 | 97.41 → 97.64 |
| 01 | ON | 12.323 → 12.337 | 13.144 → 13.090 | 97.63 → 97.78 |
| 02 | ON | 11.556 → 12.414 | 11.306 → 12.978 | 97.54 → 98.01 |

워커 02의 ON 중앙값 +7.43%는 5% 검토 기준을 넘었다. 블록별 신규 ON 중앙값
범위가 11.36~15.01 µs/I/O로 넓어 추적 ON만 따로 비교했다.

긴 헤더 4,096B 5,000 I/O/목표 100ms는 조건·노드당 40회다. 실제 소요 시간의
중앙값은 조건별 100.6~135.4ms로 다르다. 전송 드롭·순번 오류는 0건이다.

| 빌드 | 추적 | 링 실패 / 40만 I/O | 매칭 보류 | 오매칭 |
|---|---|---:|---:|---:|
| Step 7 | OFF | 7,962 | 13 | 11 |
| Step 14 | OFF | 2,674 | 15 | 13 |
| Step 7 | ON | 2,266 | 3,360 | 0 |
| Step 14 | ON | 1,084 | 360 | 0 |

**4MiB 추적 ON 손실률 0.271%는 0.1% 미만 목표에 미달한다.** OFF는 기존 FD 경로의
오매칭 가능성이 남는다. 추적은 기본 OFF, 링은 기본 4MiB로 둔다.

### 추가 교차 검증

Step 7과 신규 추적 ON만 5회 단위로 워커 01 ABBA, 02 BAAB 순서로 비교했다.
같은 8종 필터와 일반 HTTP 조건에서 240만 I/O 무손실, 오매칭 0건이었다.
Agent µs/I/O 중앙값은 12.220 → 12.314(+0.77%), 11.593 → 11.678(+0.73%)였다.
컨테이너 메모리는 +0.38/+1.30MiB로 두 번째 워커에서 1MiB 검토 기준을 넘었다.
앞선 비용 편차를 감안해 상시 사용량이 기준 이내라는 결론은 보류한다.

같은 필터로 신규 ON의 8MiB 폭주도 노드당 20회 추가했다. 워커 01은 10만 건 중
235건 실패, 40건 보류, 워커 02는 10만 건 무손실이었다. 두 워커 모두 오매칭과
전송 드롭은 없었다. 합산 손실률 0.1175%로 **8MiB에서도 무손실을 보장하지 않는다.**

```sh
CC=gcc python3 support/scripts/ci/test-live-capture.py --context lab --tcp --openssl --count 5 k8s-worker01 k8s-worker02
go test -run '^$' -bench BenchmarkStreamMix -benchtime=500ms -cpu=1 -count=5 ./source/cmd/nefi-agent
for node in k8s-worker01 k8s-worker02; do
  for order in '' '--reverse'; do
    python3 support/scripts/ci/diagnose-capture.py --context lab --node "$node" \
      --compare-streams --profile transactions --seconds 3 $order
  done
done
```
