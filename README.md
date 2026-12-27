# nefi

**Zero-touch network observability for Kubernetes — no sidecars, no code changes, no restarts.**

nefi uses eBPF to capture metadata for service-to-service traffic at the kernel level and visualizes it as a real-time Kubernetes topology graph. Raw payload forwarding is disabled by default, and TLS uprobes are explicit canary/debug opt-ins.

> 한국어 문서는 [README.ko.md](README.ko.md)를 참고하세요.

## Repository Layout

- [source](source/): product code, unit tests, protocol definitions, generated bindings, UI sources, and the UI embedding package. The Go module lives in `source/go.mod`.
- [support](support/): deployment manifests, build definitions, verification scripts, documentation, notes, and legacy experiments.
- The root `Makefile` includes `support/Makefile`; `go.work` connects the source module. Run existing `make` targets from the root. Run Go tests with `go test ./source/...` or `cd source && go test ./...`.

See the [repository layout guide](support/docs/repository-layout.ko.md) for details.

---

## Motivation

As microservices scale, understanding which services talk to which becomes increasingly difficult. Common approaches each come with trade-offs:

| Approach | Trade-off |
|----------|-----------|
| Service mesh sidecars (Istio, Linkerd) | Envoy injected into every Pod — CPU/memory overhead, requires redeployment |
| Distributed tracing SDKs (Jaeger, Zipkin) | Instrumentation code must be added to every service |
| Packet capture (tcpdump, TC, XDP) | Cannot reliably map encrypted streams to Kubernetes workload identity and application semantics |

nefi takes none of these approaches. By attaching eBPF probes to kernel syscalls, and to selected user-space functions only when explicitly enabled, it **works on existing workloads with zero application changes**.

---

## Design Goals

| Goal | Description |
|------|-------------|
| **Zero-touch** | No Pod restarts. No code changes. No sidecars. Observability starts immediately. |
| **Real-time** | Events reach the dashboard within one second of occurring. |
| **Intuitive** | Service connections are shown as an interactive graph, not raw logs. |

---

## Architecture

```
┌─────────────────────────────────────────┐
│  K8s Node  (DaemonSet — one per node)   │
│                                          │
│  nefi-agent                              │
│  ├── eBPF probes (syscall + opt-in uprobes) │
│  ├── K8s enrichment (PID → Pod/Service) │
│  └── gRPC streaming sender              │
└─────────────────┬───────────────────────┘
                  │ gRPC client streaming
                  ▼
┌─────────────────────────────────────────┐
│  nefi-server                            │
│  ├── gRPC CollectorService   (:9090)    │
│  ├── In-memory store (configurable)     │  ◀─ source of truth
│  │     ├── Aggregator (1s buckets)      │     for all consumers
│  │     │     └── WebSocket hub          │
│  │     └── WebSocket hub (history)      │
│  └── REST API                (:8080)    │
└──────────────┬──────────────────────────┘
               │
       ┌───────┴────────────┐
       │ WebSocket           │ REST (polling)
       ▼                     ▼
  Dashboard              Topology
  (stats, 1s push)       (10s interval)
```

---

## Status

> **MVP release `v0.1.0-mvp.1`** — core topology, demo, overhead, UI, deployment, and troubleshooting flows are implemented and have passed canary/prod smoke, overhead, 30-minute soak, and release-gate validation. APIs and data formats may still change before v1.0.

### Done

- [x] **nefi-agent** (DaemonSet)
  - eBPF syscall tracepoints (`write` / `read` / `sendto` / `recvfrom`)
  - [Small-CPU tuning](support/docs/agent-hot-path-2026-12-27.ko.md): with HTTP body capture off and a cgroup v2 limit of 500m or less, the agent reduces Go's two-way default to one at startup. Set `GOMAXPROCS=2` to keep two. Restart after resizing the CPU limit.
  - Optional TLS uprobes — OpenSSL HTTP/1, HTTP/2 gRPC, Redis, and PostgreSQL metadata canaries with `SSL_set_fd` and socket-specific custom BIO fd discovery; experimental Go `crypto/tls` capture remains disabled in default manifests
  - K8s metadata enrichment: PID → Pod, IP → Pod/Service
  - gRPC client-streaming sender with exponential backoff
  - TCP connection hints from established sockets for topology visibility before request parsing

- [x] **nefi-server**
  - gRPC `CollectorService` receiving events from all agents
  - In-memory ring buffer (default last 10k events, configurable with `--capacity`) — single source of truth
  - Sliding-window aggregator (1s buckets, up to 5-minute window)
  - WebSocket hub: pushes aggregated stats (1s) and payload-free trace events to connected browsers
  - Same-origin WebSocket/API access by default, with optional `--allowed-origins` for cross-origin deployments
  - REST API: `GET /stats`, `GET /events`, `GET /topology`

- [x] **Web UI**
  - Dashboard: per-endpoint request count, success rate, latency — live via WebSocket (1-minute window) or REST polling (other windows)
  - Agents badge: [ring submission rates and socket I/O totals](support/docs/capture-reliability.ko.md) by node, protocol and direction (`GET /api/v1/agents`). These counters precede userspace filtering and are separate from request success rates.
  - Topology: interactive service graph (cytoscape.js + dagre), color-coded by success rate — refreshed every 10s via REST
  - Topology edges distinguish semantic HTTP/gRPC metrics from TCP-only connection hints and inferred Service backend edges
  - Settings: 6 themes, node/edge visual customization

Topology edge responses keep the legacy `observed_by` field and also expose
`observation_sources`, `protocols`, `semantic_count`, `tcp_hint_count`,
`method_count`, and `has_semantic_metrics`. This lets the UI show whether an
edge is semantic telemetry, TCP connectivity only, or Kubernetes Service
metadata without requiring a detail-panel lookup.

- [x] **Kubernetes manifests** — Kustomize base/overlays plus compatibility flat YAML
- [x] **Multi-arch Docker images** — `linux/amd64` and `linux/arm64`

### Roadmap

The detailed MVP roadmap is tracked in [MVP_ROADMAP.ko.md](support/docs/MVP_ROADMAP.ko.md).

The Korean user guide for installation, UI usage, topology interpretation, and operational checks is tracked in [support/docs/user-guide.ko.md](support/docs/user-guide.ko.md).

Post-MVP improvement candidates and priorities are tracked in [support/docs/improvement-roadmap.ko.md](support/docs/improvement-roadmap.ko.md) (Korean).

Methods for discovering new post-MVP improvement candidates are tracked in [support/docs/improvement-discovery.ko.md](support/docs/improvement-discovery.ko.md) (Korean).

Protocol expansion toward Pixie-like coverage is tracked in [support/docs/protocol-expansion-roadmap.ko.md](support/docs/protocol-expansion-roadmap.ko.md) (Korean).

Security/privacy exposure criteria for API/UI/WebSocket access are tracked in [support/docs/security-privacy.ko.md](support/docs/security-privacy.ko.md) (Korean).

Collector `9090` write-path trust boundaries and agent identity options are tracked in [support/docs/collector-write-path-security.ko.md](support/docs/collector-write-path-security.ko.md) (Korean).

Supported topology edge combinations are tracked in [support/docs/topology-edge-matrix.ko.md](support/docs/topology-edge-matrix.ko.md) (Korean).

- [ ] Persistent storage (server restart currently loses all data)
- [ ] Alerting — configurable thresholds on success rate or latency
- [ ] Multi-cluster support
- [ ] Dashboard authentication
- [ ] Helm chart (post-MVP; Kustomize is the MVP install path)

MVP release readiness, current live/manifest image state, and next hardening
items are tracked in [support/docs/release-readiness.ko.md](support/docs/release-readiness.ko.md).

---

## Requirements

- Linux kernel **5.8+** (BPF ring buffer required)
- Readable tracefs `events/syscalls/sys_enter_write/format`. Kernels with a dynamic write buffer need `raw_syscalls/sys_enter` for write entry.
- Fork PID offsets are relocated using kernel BTF. If BTF or the event type is absent, the agent needs readable `events/sched/sched_process_fork/format` in tracefs. Startup fails if neither source is available.
- Kubernetes **1.24+**
- Privileged DaemonSet pods with `hostPID` and `hostNetwork`
- `/sys/kernel/debug` mounted on nodes

> Tested on k3s v1.34, `arm64` and `amd64`.

---

## Getting Started

### Deploy

The default observation scope is all application namespaces. System/CNI namespaces such as `kube-system`, `nefi`, `calico-system`, and `tigera-operator`, plus core processes such as `calico*`, `kubelet`, and `containerd*`, are excluded by default. gRPC method/status/latency collection is not attached globally; it requires `nefi.io/grpc-uprobe=enabled` on the workload or an explicit target allowlist.

TLS uprobes stay disabled in the default manifests and also fail closed at the workload boundary. A custom canary must opt in a workload with `nefi.io/tls-uprobe=enabled` or `--tls-uprobe-targets=namespace/workload`; the scanner and dedicated BPF PID/cgroup allowlists enforce the same scope.

Raw payload bytes never cross the agent/server boundary. The agent derives HTTP/HTTP2/gRPC/DNS/Redis and enabled opt-in protocol semantic metadata as structured fields before sending events; the legacy protobuf payload field is retained only for wire compatibility and the collector discards it if an outdated sender supplies it. Raw payload stdout logging remains a local debug feature and requires the separate `NEFI_UNSAFE_ALLOW_LOG_PAYLOAD=1` guard.

The recommended deployment path is the kustomize overlays. The MVP does not ship a Helm chart; Helm should be added post-MVP if `values.yaml`-driven installs become a release requirement.

```bash
# 1. Canary: deploy the agent only on nodes labelled nefi-agent=enabled
kubectl label node <node-name> nefi-agent=enabled --overwrite
make deploy-verify
make deploy-diff-canary
make deploy-canary

# 2. After validation, expand to all schedulable worker nodes
make deploy-diff-prod
make deploy-prod

# 3. Open the dashboard
kubectl port-forward -n nefi svc/nefi-server 8080:8080
# → http://localhost:8080
```

`make deploy-diff-*` shows differences between the live cluster and the selected overlay, and exits successfully even when differences exist so the diff can be reviewed. Inspect the output before running `deploy-canary` or `deploy-prod`.

For the detailed canary-to-prod checklist, follow [support/docs/deployment.ko.md](support/docs/deployment.ko.md).
Image tag and app version mapping rules are documented in [support/docs/release-versioning.ko.md](support/docs/release-versioning.ko.md).
Rollback procedures are documented in [support/docs/rollback.ko.md](support/docs/rollback.ko.md).
Resource limits, namespace exclusions, and gRPC allowlists are documented in [support/docs/configuration.ko.md](support/docs/configuration.ko.md).
Troubleshooting steps are documented in [support/docs/troubleshooting.ko.md](support/docs/troubleshooting.ko.md).

The flat YAML files are kept for compatibility, but fresh-checkout reproducibility is verified through the overlays.

```bash
make deploy-verify
```

To change canary node targeting:

```bash
make agent-enable-node NODE=<node-name>
make agent-disable-node NODE=<node-name>
```

### Build from source

> Requires Docker with `buildx`, and a Linux host (or CI) for compiling the eBPF programs (`clang`, `libbpf-dev`, `libelf-dev`).

```bash
# Build and push the server image (includes UI build)
make server-image SERVER_IMAGE=<registry>/nefi-server:<tag> TARGETARCH=amd64

# Build and push the agent image
make agent-image AGENT_IMAGE=<registry>/nefi-agent:<tag> TARGETARCH=amd64
```

The default registry is `ghcr.io/gihongjo`. For release builds and rollouts, pass explicit image tags:

```bash
make server-deploy SERVER_IMAGE=<registry>/nefi-server:<tag>
make agent-deploy  AGENT_IMAGE=<registry>/nefi-agent:<tag>
```

### Regenerate eBPF bindings

The `bpf2go` generated Go files and embedded `.o` files under
`source/internal/agent/ebpf/` are committed so Linux cross-build tests work from a
clean checkout. Regenerate them through the Docker Linux toolchain:

```bash
make generate-ebpf
```

### Kubernetes smoke test

For a real cluster, build and push explicit server/agent images, roll them out,
then verify demo traffic through the server API:

```bash
make server-image SERVER_IMAGE=<registry>/nefi-server:<tag> TARGETARCH=amd64
make agent-image AGENT_IMAGE=<registry>/nefi-agent:<tag> TARGETARCH=amd64
make server-deploy-image SERVER_IMAGE=<registry>/nefi-server:<tag>
make agent-deploy-image AGENT_IMAGE=<registry>/nefi-agent:<tag>
make demo-up
make demo-test
```

`server-deploy-image` and `agent-deploy-image` only update the image on existing
live resources. They do not apply manifests or change the current canary/prod
agent scope; use `deploy-canary` or `deploy-prod` for scope changes.

Run `make help` to see all available targets.

---

## Contributing

Contributions are welcome. Please open an issue before submitting a pull request to discuss the change.

- **Bug reports**: include kernel version, architecture, and a description of the observed vs. expected behavior.
- **Feature requests**: describe the use case and what problem it solves.

---

## License

[MIT](LICENSE)
