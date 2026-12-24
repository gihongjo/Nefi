# nefi

**사이드카 없이, 코드 수정 없이, 재시작 없이 — Kubernetes 서비스 간 트래픽을 실시간으로 관측하는 도구**

nefi는 eBPF를 이용해 서비스 간 통신의 메타데이터를 커널 레벨에서 수집하고, 이를 실시간 Kubernetes 토폴로지 그래프로 시각화합니다. raw payload는 agent 밖으로 전송하지 않으며, TLS uprobe는 명시적인 canary/debug opt-in으로만 다룹니다.

> English documentation: [README.md](README.md)

## 저장소 구분

- [source](source/): 제품 소스, 단위 테스트, proto와 자동 생성 코드, UI 원본 및 UI embed 패키지입니다. Go 모듈은 `source/go.mod`에 있습니다.
- [support](support/): 배포 설정, 빌드 정의, 검증 스크립트, 문서와 과거 실험 자료입니다.
- 루트 `Makefile`은 `support/Makefile`을 호출하는 진입점이고 `go.work`는 `source` 모듈을 연결합니다. 기존 `make` 명령은 루트에서 실행하며, 전체 Go 테스트는 `go test ./source/...` 또는 `cd source && go test ./...`입니다.

자세한 분류와 경로는 [저장소 구조](support/docs/repository-layout.ko.md)를 참고하세요.

---

## 배경

마이크로서비스가 많아질수록 "지금 어떤 서비스가 어떤 서비스와 통신하는지" 파악하기가 어려워집니다. 기존 방법들은 각자 한계가 있습니다.

| 방법 | 한계 |
|------|------|
| 서비스 메시 사이드카 (Istio, Linkerd) | 모든 Pod에 Envoy 주입 필요 — 오버헤드 발생, 기존 애플리케이션 재배포 필수 |
| 분산 추적 SDK (Jaeger, Zipkin) | 모든 서비스에 계측 코드를 직접 삽입해야 함 |
| 패킷 캡처 (tcpdump, TC, XDP) | 암호화된 stream만으로는 Kubernetes workload identity와 application semantic을 안정적으로 연결하기 어려움 |

nefi는 이 세 가지를 모두 쓰지 않습니다. 커널 syscall에 eBPF 프로브를 붙이고, user-space 함수 uprobe는 명시적으로 켠 경우에만 사용하기 때문에, **기존 워크로드를 건드리지 않고 즉시 관측을 시작**할 수 있습니다.

---

## 설계 목표

| 목표 | 설명 |
|------|------|
| **Zero-touch** | Pod 재시작 없이, 코드 수정 없이, 사이드카 없이 즉시 관측 시작 |
| **실시간** | 이벤트 발생 후 1초 이내에 대시보드에 반영 |
| **직관적 시각화** | 원시 로그 대신, 서비스 연결 구조를 인터랙티브 그래프로 표시 |

---

## 아키텍처

```
┌─────────────────────────────────────────┐
│  K8s 노드  (DaemonSet — 노드당 1개)     │
│                                          │
│  nefi-agent                              │
│  ├── eBPF 프로브 (syscall + opt-in uprobe) │
│  ├── K8s enrichment (PID → Pod/Service) │
│  └── gRPC 스트리밍 전송                  │
└─────────────────┬───────────────────────┘
                  │ gRPC client streaming
                  ▼
┌─────────────────────────────────────────┐
│  nefi-server                            │
│  ├── gRPC CollectorService   (:9090)    │
│  ├── 인메모리 스토어 (설정 가능)         │  ◀─ 모든 소비자의 단일 원본
│  │     ├── Aggregator (1초 단위 버킷)   │
│  │     │     └── WebSocket 허브         │
│  │     └── WebSocket 허브 (히스토리)    │
│  └── REST API                (:8080)    │
└──────────────┬──────────────────────────┘
               │
       ┌───────┴────────────┐
       │ WebSocket           │ REST (폴링)
       ▼                     ▼
  Dashboard              Topology
  (통계, 1초 push)        (10초 간격)
```

현재 코드 구조와 런타임 데이터 흐름의 상세 설명은 [support/docs/architecture-runtime.ko.md](support/docs/architecture-runtime.ko.md)를 참고하세요.

설치, UI 확인, topology 해석, 운영 검증을 한 흐름으로 따라가려면 [support/docs/user-guide.ko.md](support/docs/user-guide.ko.md)를 참고하세요.

운영 노출 전 API/UI/WebSocket 접근 경로와 민감정보 노출 범위는 [support/docs/security-privacy.ko.md](support/docs/security-privacy.ko.md)를 기준으로 검토하세요.

collector `9090` write 경로와 agent identity 선택 기준은 [support/docs/collector-write-path-security.ko.md](support/docs/collector-write-path-security.ko.md)를 기준으로 검토하세요.

---

## 현재 상태

> **MVP release `v0.1.0-mvp.1`** — 핵심 topology, demo, 오버헤드, UI, 배포, troubleshooting 흐름은 구현됐고 canary/prod smoke, overhead, 30분 soak, release gate 검증을 통과했습니다. v1.0 전까지 API와 데이터 형식은 변경될 수 있습니다.

### 구현 완료

- [x] **nefi-agent** (DaemonSet)
  - eBPF syscall tracepoint (`write` / `read` / `sendto` / `recvfrom`)
  - 선택형 TLS uprobe — `SSL_set_fd`와 socket-specific custom BIO fd 탐색을 지원하는 OpenSSL HTTP/1, HTTP/2 gRPC, Redis, PostgreSQL metadata canary. 실험적 Go `crypto/tls` 캡처를 포함해 기본 manifest에서는 비활성화
  - K8s 메타데이터 enrichment: PID → Pod, IP → Pod/Service
  - 지수 백오프 적용된 gRPC client-streaming 전송
  - 요청 파싱 전에도 토폴로지를 표시하기 위한 ESTABLISHED TCP 연결 힌트

- [x] **nefi-server**
  - 모든 에이전트로부터 이벤트를 수신하는 gRPC `CollectorService`
  - 인메모리 링 버퍼 스토어 (기본 최근 1만 이벤트, `--capacity`로 설정 가능) — 모든 소비자의 단일 원본
  - 슬라이딩 윈도우 집계기 (1초 단위 버킷, 최대 5분)
  - WebSocket 허브: 집계 통계(1초)와 payload 없는 trace event를 연결된 브라우저에 전송
  - 기본 same-origin WebSocket/API 접근, cross-origin 배포 시 `--allowed-origins`로 허용 목록 설정
  - REST API: `GET /stats`, `GET /events`, `GET /topology`

- [x] **Web UI**
  - Dashboard: 엔드포인트별 요청 수·성공률·레이턴시 — WebSocket 실시간(1분 윈도우) 또는 REST 폴링(그 외 윈도우)
  - Topology: 성공률에 따라 색상이 변하는 인터랙티브 서비스 그래프 (cytoscape.js + dagre) — REST 10초 폴링
  - Topology edge는 HTTP/gRPC semantic metric, TCP-only connection hint, 추론된 Service backend edge를 구분
  - Settings: 6가지 테마, 노드/엣지 시각화 커스터마이징

Topology edge 응답은 기존 `observed_by` 필드를 유지하면서
`observation_sources`, `protocols`, `semantic_count`, `tcp_hint_count`,
`method_count`, `has_semantic_metrics`를 함께 제공합니다. UI는 이 필드로
상세 패널을 열기 전에도 edge가 semantic telemetry인지, TCP 연결만
관측된 것인지, Kubernetes Service metadata 기반인지 구분합니다.

- [x] **Kubernetes 배포 파일** — Kustomize base/overlays 및 호환용 flat YAML
- [x] **멀티 아키텍처 Docker 이미지** — `linux/amd64` 및 `linux/arm64`

### 로드맵

상세 MVP 개발 로드맵은 [MVP_ROADMAP.ko.md](support/docs/MVP_ROADMAP.ko.md)를 기준으로 관리합니다.

사용자 가이드는 [support/docs/user-guide.ko.md](support/docs/user-guide.ko.md)에서 관리합니다.

MVP 이후 지속 개선 후보와 우선순위는 [support/docs/improvement-roadmap.ko.md](support/docs/improvement-roadmap.ko.md)에서 관리합니다.

새 개선 후보를 찾는 절차는 [support/docs/improvement-discovery.ko.md](support/docs/improvement-discovery.ko.md)에 정리합니다.

Pixie 수준의 protocol coverage로 확장하기 위한 단계별 계획은 [support/docs/protocol-expansion-roadmap.ko.md](support/docs/protocol-expansion-roadmap.ko.md)에 정리합니다.

Topology edge 조합과 기대 의미는 [support/docs/topology-edge-matrix.ko.md](support/docs/topology-edge-matrix.ko.md)에 고정합니다.

collector `9090` write 경로의 신뢰 경계와 agent identity 선택지는 [support/docs/collector-write-path-security.ko.md](support/docs/collector-write-path-security.ko.md)에 정리합니다.

- [ ] 영구 저장소 연동 (현재 서버 재시작 시 데이터 초기화)
- [ ] 알림 기능 — 성공률·레이턴시 임계값 기반 알림
- [ ] 멀티 클러스터 지원
- [ ] 대시보드 인증
- [ ] Helm chart (post-MVP, MVP 설치 경로는 Kustomize)

MVP release readiness, 현재 live/manifest image 상태와 다음 hardening 항목은
[support/docs/release-readiness.ko.md](support/docs/release-readiness.ko.md)에서 관리합니다.

---

## 요구 사항

- Linux 커널 **5.8+** (BPF ring buffer 지원 필요)
- tracefs의 `events/syscalls/sys_enter_write/format`을 읽을 수 있어야 합니다. 동적 버퍼가 있는 커널에서는 `raw_syscalls/sys_enter`가 필요합니다.
- `sched_process_fork`의 PID 위치는 커널 BTF로 재배치합니다. BTF나 해당 타입이 없으면 tracefs의 `events/sched/sched_process_fork/format`을 읽을 수 있어야 합니다. 둘 다 사용할 수 없으면 Agent는 초기화를 중단합니다.
- Kubernetes **1.24+**
- `privileged` 권한이 있는 DaemonSet Pod (`hostPID`, `hostNetwork` 필요)
- 노드에 `/sys/kernel/debug` 마운트

> k3s v1.34, `arm64` 및 `amd64`에서 동작 확인.

---

## 시작하기

### 배포

기본 관측 범위는 모든 application namespace입니다. `kube-system`, `nefi`, `calico-system`, `tigera-operator` 등 시스템/CNI namespace와 `calico*`, `kubelet`, `containerd*` 같은 핵심 프로세스는 기본 제외됩니다. gRPC method/status/latency 수집은 전역 attach가 아니라 `nefi.io/grpc-uprobe=enabled` annotation/label 또는 명시 target 기반 opt-in입니다.

TLS uprobe는 기본 manifest에서 비활성화되고 workload 경계에서도 fail-closed입니다. custom canary는 `nefi.io/tls-uprobe=enabled` 또는 `--tls-uprobe-targets=namespace/workload`로 대상을 명시해야 하며, scanner와 TLS 전용 BPF PID/cgroup allowlist가 같은 범위를 적용합니다.

raw payload bytes는 agent/server 경계를 통과하지 않습니다. HTTP/HTTP2/gRPC/DNS/Redis와 활성화된 opt-in protocol의 semantic metadata는 agent에서 구조화 필드로 생성해 server로 보내며, legacy protobuf payload 필드는 wire compatibility만 위해 남기고 구버전 sender가 값을 넣어도 collector가 폐기합니다. raw payload stdout logging은 로컬 디버그 기능으로만 남고 별도 `NEFI_UNSAFE_ALLOW_LOG_PAYLOAD=1` guard가 필요합니다.

권장 배포 방식은 kustomize overlay입니다. Helm chart는 MVP 범위에서는 제공하지 않고, `values.yaml` 기반 설치 요구가 생기면 post-MVP에서 도입합니다.

```bash
# 1. canary: nefi-agent=enabled label이 붙은 노드에만 agent 배포
kubectl label node <노드-이름> nefi-agent=enabled --overwrite
make deploy-verify
make deploy-diff-canary
make deploy-canary

# 2. 검증 후 전체 schedulable worker 노드로 확장
make deploy-diff-prod
make deploy-prod

# 3. 대시보드 열기
kubectl port-forward -n nefi svc/nefi-server 8080:8080
# → http://localhost:8080
```

`make deploy-diff-*`는 live cluster와 overlay 차이를 보여주며, 차이가 있는 경우에도 diff 검토를 위해 성공으로 종료합니다. 출력 내용을 확인한 뒤 `deploy-canary` 또는 `deploy-prod`를 실행하세요.

자세한 canary -> prod 전환 기준은 [support/docs/deployment.ko.md](support/docs/deployment.ko.md)를 따릅니다.
image tag와 app version 매핑 규칙은 [support/docs/release-versioning.ko.md](support/docs/release-versioning.ko.md)를 따릅니다.
rollback 절차는 [support/docs/rollback.ko.md](support/docs/rollback.ko.md)를 따릅니다.
resource limit, namespace exclude, gRPC allowlist 설정은 [support/docs/configuration.ko.md](support/docs/configuration.ko.md)를 따릅니다.
문제 진단 순서는 [support/docs/troubleshooting.ko.md](support/docs/troubleshooting.ko.md)를 따릅니다.

flat YAML은 호환성을 위해 남아 있지만, fresh checkout 재현성 검증은 overlay 기준으로 수행합니다.

```bash
make deploy-verify
```

특정 노드 canary 대상을 바꾸려면:

```bash
make agent-enable-node NODE=<노드-이름>
make agent-disable-node NODE=<노드-이름>
```

### 소스에서 빌드

> Docker `buildx`와 eBPF 프로그램 컴파일을 위한 Linux 환경(`clang`, `libbpf-dev`, `libelf-dev`)이 필요합니다.

```bash
# 서버 이미지 빌드 및 push (UI 빌드 포함)
make server-image SERVER_IMAGE=<registry>/nefi-server:<tag> TARGETARCH=amd64

# 에이전트 이미지 빌드 및 push
make agent-image AGENT_IMAGE=<registry>/nefi-agent:<tag> TARGETARCH=amd64
```

기본 레지스트리는 `ghcr.io/gihongjo`입니다. release/build 때는 명시 image tag를 넘깁니다:

```bash
make server-deploy SERVER_IMAGE=<registry>/nefi-server:<tag>
make agent-deploy  AGENT_IMAGE=<registry>/nefi-agent:<tag>
```

### Kubernetes smoke test

실제 클러스터에서는 명시 server/agent image를 빌드하고 rollout한 뒤 demo traffic을 검증합니다.

```bash
make server-image SERVER_IMAGE=<registry>/nefi-server:<tag> TARGETARCH=amd64
make agent-image AGENT_IMAGE=<registry>/nefi-agent:<tag> TARGETARCH=amd64
make server-deploy-image SERVER_IMAGE=<registry>/nefi-server:<tag>
make agent-deploy-image AGENT_IMAGE=<registry>/nefi-agent:<tag>
make demo-up
make demo-test
```

`server-deploy-image`와 `agent-deploy-image`는 이미 존재하는 live resource의
image만 교체합니다. manifest를 다시 적용하거나 현재 canary/prod agent 범위를
바꾸지 않으므로, 범위 전환은 `deploy-canary` 또는 `deploy-prod`를 사용하세요.

전체 타겟 목록은 `make help`로 확인하세요.

---

## 기여

기여는 언제나 환영합니다. PR을 보내기 전에 먼저 이슈를 열어 변경 사항을 논의해 주세요.

- **버그 리포트**: 커널 버전, 아키텍처, 발생 현상과 예상 동작을 함께 기재해 주세요.
- **기능 제안**: 해결하고자 하는 문제와 사용 사례를 설명해 주세요.

---

## 라이선스

[MIT](LICENSE)
