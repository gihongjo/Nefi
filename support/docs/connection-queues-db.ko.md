# 연결 중심 분석: 메시지와 I/O의 구분

[Step 8~14](connection-protocols.ko.md)의 `--track-tcp`와 프로토콜별 설정을 함께 사용한다.
TCP 수집은 기존 단일 소비자, 30초 만료, 테이블당 64개 제한을 따른다.

## Step 15: 단방향 메시지와 NATS

한 번의 `write`에서 `PUB` 두 개가 끝나면 I/O와 바이트 수는 한 번 기록하고, 관측은
두 건으로 집계한다. 한 건은 기존 필드에, 나머지는 `additional_observations`에
연산·리소스·잘림 여부만 담는다. 완료된 응답과 섞이면 첫 완료 응답을 기본 필드에 두고
단방향 메시지를 모두 관측 목록에 둔다. `additional_results`는 계속 완료 결과에만
사용한다. 두 목록은 합쳐서 최대 63건이다. 관측은 성공·오류·지연시간 표본을 늘리지 않는다.
기존 서버는 새 필드를 무시하므로 집계에는 새 서버도 필요하다. REST 이벤트와 WebSocket은
같은 필드를 사용한다. Kafka `acks=0`과 AMQP의 확인 응답 없는 발행에도 적용한다.

NATS는 `--enable-nats-semantic`으로 허용한다. 서버 `INFO {`로 시작하는 연결은
첫 I/O부터 추적한다. 방향별 파서가 PUB/MSG, HPUB/HMSG 본문을 선언된 길이만큼
건너뛴다. 서로 반대 방향이고 변환이나 축약 없이 일치하는 회신 주소로만 매칭한다.
1xx 제어 메시지는 대기 요청을 닫지 않는다. 중복 대기 주소, 캡처 손실 또는 잘못된
메시지 경계가 있으면 해당 세대의 분석을 중단한다.

## Step 16: MongoDB

`--enable-mongo-semantic`으로 허용한다. OP_MSG와 기존 OP_QUERY/OP_REPLY를 분리하고
요청 ID와 응답의 `responseTo`를 대조한다. `moreToCome` 쓰기는 응답을 기다리지 않는다.
OP_QUERY의 `$cmd`는 일반 컬렉션과 구분해 사용자 문서의 `ok`를 명령 결과로 읽지 않는다.
압축, 체크섬, 연속 응답(exhaust), 8KiB 초과 프레임은 분석 대상에서 제외한다.

## Step 17: Cassandra

`--enable-cassandra-semantic`으로 허용한다. Native Protocol v3/v4에서 OPTIONS,
STARTUP, REGISTER, 인증 교환은 스트림 ID만 예약하고 거래로 세지 않는다.
QUERY, PREPARE, EXECUTE, BATCH는 같은 연결의 반대 방향에서 해당 ID에 응답할 때
완료한다. 비동기 EVENT는 대기 거래를 닫지 않는다. PREPARE에 성공한 연결 안에서만
실행 대상 요약을 재사용하며 UNPREPARED가 오면 해당 실행 ID의 요약을 지운다.
서버 오류 `ERROR_0`은 코드가 0이어도 오류로 집계한다. v5 전송 프레임 및 압축·
추적 등 추가 플래그가 있는 프레임은 지원하지 않는다.

## 검증 (2026-12-31)

* `76a20c5`에서 NATS PUB 두 건을 한 번에 전송할 때 두 번째 관측이 사라지던
  사례를 고쳤다. 로컬 gRPC 송수신과 저장까지 I/O 1건, 원래 바이트 수, 관측 2건,
  완료 거래 0건을 확인했다. REST·WebSocket과 집계는 별도 회귀 검사로 검증했다.
* `b703ee5`에서 MongoDB 요청의 모든 바이트 분할 위치를 순회하고 두 요청의 응답을
  역순으로 병합해 작업명·오류 코드·지연시간을 확인했다. `42a908b`에서는 CQL의
  스트림 재사용, 역순 응답, 비동기 이벤트, 준비한 쿼리의 무효화와 코드 0 오류를 검사했다.
* 관련 패키지 단위·race 각 5회, 전체 Go 테스트, 진단 태그 vet 및 Linux arm64
  Agent 교차 빌드를 통과했다. Linux 6.8 amd64 워커 두 대에서 `test-live-capture.py
  --tcp --count 5`로 합성 루프백을 실행해 세 프로토콜 모두 각각 10회 통과했다.
  실제 브로커·DB 부하 또는 arm64 커널에서 실행한 결과는 아니다.
* Step 15 직후 기존 8종 `BenchmarkStreamMix` 단일 CPU 300ms 5회 중앙값은
  2,041 ns/거래, 791 B/거래, 10 할당이다. 신규 3종을 포함한 비용은 별도 검증 대상이다.
