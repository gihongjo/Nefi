# Agent 장기 관측과 전송 경로 최적화 · 2026-12-25 KST

## `4060939` 운영과 합성 실험의 차이

[직전 505회 재현](agent-capture-2026-12-25.ko.md)은 해당 부하에서 무손실이었지만
약 13시간 뒤 운영 worker01에서 **메인 링 출력 실패 455건**을 확인했다.
10초 집계 구간별 181·64·73·71·66건이다. 5개 구간 모두 최대 점유량이
4,193,088~4,193,256B였고, 그때 읽은 선두 이벤트는 HTTP 4,096B였다.
각 구간의 CPU 제한 시간은 14.1~36.7ms, 전송 드롭은 0건이다.
실패한 이벤트의 프로토콜과 CPU 제한의 정확한 선후 관계는 이 정보로 알 수 없다.

최초 확인 시 세 Agent 합계 11,116,864건을 읽고 891건 필터링, 11,115,973건 전송,
전송 드롭은 0건이었다. 이후 gt-lab이 일시적으로 NotReady가 된 뒤 복구됐고
해당 Agent에서 스트림 EOF와 전송 드롭 1건이 관측됐다. 링 출력 실패와 별개다.
`events_sent`는 수신 ACK가 아니다. 전송 실패 시 스트림은 재연결하며 실패한 한 건은 재전송하지 않는다.

노드마다 5분 간격 Go 메모리 표본 157개를 확인했다. 첫 12개 → 마지막 12개 표본의
`heap_alloc_bytes` 중앙값은 gt-lab 17.21 → 16.50MB, worker01 3.56 → 3.68MB,
worker02 3.10 → 3.33MB였다. 각 노드의 `sys_bytes` 중앙값은 두 구간이 같았고
goroutine 중앙값은 19개였다. 세 노드의 배포 직후 초기 측정 265.6MiB와 비교해
약 13시간 뒤 91초 구간의 작업 집합 합계는 250.8MiB였다. 이후 노드 연결이 끊겨
정상 워커 두 대를 별도 비교 대상으로 사용한다. 짧은 구간끼리의 차이는 누수 판정 근거가 아니다.

## 중복 작업 제거

- Pod 목록 하나에서 로컬 UID와 전체 주소 인덱스를 만든다. PID 해석은 노드 범위를
  유지하고, hostNetwork는 상대 Pod 주소 인덱스에서 제외한다. Pod의 여러 주소가
  읽기 전용 메타데이터를 공유한다. 갱신 도중 실패하면 기존 캐시를 유지한다.
- 정규화된 주소로 Pod/Service/Node를 한 번의 읽기 잠금 안에서 조회한다.
  gRPC 메시지는 바이너리 주소에서 정규 문자열과 호환 IPv4 필드를 함께 만든다.
  IPv4 매핑·IPv6·fallback 규칙과 메타데이터 필터를 유지한다.
- 링이 75% 이상 찼을 때 읽은 건수와 그중 4KiB HTTP 건수를 함께 센다.
  `pressure_reads`와 `pressure_http_4k`는 **읽은 표본**이며 누락된 메시지의 분포가 아니다.
  평시 최대 점유량 추적 벤치마크는 1.49 → 1.75ns, 할당 0회다.

5회 중앙값, AMD64 i5-9500. 가짜 Kubernetes 클라이언트는 필드 셀렉터를 실제 API처럼
처리하지 않아 두 목록 모두 200개 Pod를 반환한다. 아래 시간에는 네트워크 지연이 없다.

| 벤치마크 | 시간 | 할당량 | 할당 횟수 |
| --- | ---: | ---: | ---: |
| 200 Pod 갱신 | 1.36 → 0.68ms | 2,040,872 → 1,038,065B | 3,981 → 2,128 |
| HTTP 큐 삽입·꺼내기, IPv4 | 677 → 423ns | 488 → 472B | 4 → 3 |
| HTTP 큐 삽입·꺼내기, IPv6 | 658 → 429ns | 488 → 472B | 4 → 3 |

worker02 `steady`는 100B HTTP, 초당 2만 건, 60초 × 5회로 전후 각각
600만 건을 모두 수신했다. Agent 누적 할당량 / 읽기 건수는 948.7 → 916.9B,
CPU 시간 / 읽기 건수는 13.92 → 13.81µs였다. CPU 차이는 작아 성능 보장으로 해석하지 않는다.
이 실험은 미리 채운 Pod 캐시를 사용하며 주기적 API 갱신은 포함하지 않는다.

## 4KiB 부하와 링 크기 대조

worker01의 `large`는 4,096B 이벤트 2천 건/10·25ms, 5천 건/100ms, 2만 건/1초를
각 5회 만든다. 총 145,000건 중 전에는 1회 416건 실패, 이후에는 0건이었다.
목표 25ms에서 생성 시간 중앙값이 53.5 → 28.7ms로 달랐다. 별도 worker02 `workload`의
4,096B 5천 건/100ms 조건은 변경 후에도 5회 중 2회 642건이 누락됐다.

`large-pause`는 worker01에서 4,096B 1만 건/목표 250ms, 2천 건을 읽은 뒤 한 번 정지한다.
`--ring-mib`는 테스트 전용 메인 BPF 맵 크기만 바꾼다. 운영은 4MiB다.

| 정지 목표 | 4MiB 손실 발생 | 8MiB 손실 발생 |
| --- | ---: | ---: |
| 0ms | 0/5 | 0/5 |
| 20ms | 3/5 | 0/5 |
| 35ms | 5/5 | 1/5 |
| 60ms | 5/5 | 5/5 |
| 총 누락 / 20만 건 | 14,416 | 6,685 |

4KiB 이벤트만 연속되면 빈 링의 수용량은 1,006 → 2,012건이다.
크기를 두 배로 해도 긴 정지의 손실은 남는다. 두 크기에서 전송 드롭은 없었다.

```sh
go test -p 1 -run '^$' -bench 'Benchmark(SendHTTP|RefreshPods)$' -benchmem -count=5 ./source/internal/agent/grpc ./source/internal/agent/k8s
python3 support/scripts/ci/diagnose-capture.py --context "$CTX" --node k8s-worker02 --profile steady --repeat 5
python3 support/scripts/ci/diagnose-capture.py --context "$CTX" --node k8s-worker01 --profile large --repeat 5
for mib in 4 8; do
  python3 support/scripts/ci/diagnose-capture.py --context "$CTX" --node k8s-worker01 --profile large-pause --ring-mib "$mib" --repeat 5
done
```
