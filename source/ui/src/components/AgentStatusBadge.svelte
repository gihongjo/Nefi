<script>
  import { onMount, onDestroy } from 'svelte';
  import { fetchAgents } from '../api/client.js';

  let loaded = $state(false);
  let connected = $state(0);
  let total = $state(0);
  let agents = $state([]);
  let server = $state(null);
  let pollTimer = null;
  const coverage = {
    'readv/writev': '여러 버퍼를 한 번에 읽고 쓰는 통신',
    'sendmsg/recvmsg': '메시지 단위로 주고받는 통신',
    'sendto/recvfrom': 'DNS 등 일부 UDP·소켓 통신',
    'grpc-uprobe': 'Go gRPC 헤더',
    'tls-uprobe': 'TLS 암호화 전후 통신',
    'http-body': 'HTTP 본문 선택 수집'
  };
  const partial = $derived(agents.filter(a => a.connected &&
    (a.telemetry?.unavailable_capture_groups?.length || a.telemetry?.http_body_dropped)));

  async function load() {
    try {
      const data = await fetchAgents();
      connected = data.connected ?? 0;
      total = data.total ?? 0;
      agents = data.agents ?? [];
      server = data.server ?? null;
      loaded = true;
    } catch {
      loaded = true;
      connected = 0;
      total = 0;
      agents = [];
      server = null;
    }
  }

  function hasProblems() {
    if (!loaded) return false;
    if (total === 0 || connected < total || partial.length) return true;
    if ((server?.store_subscriber_drops || 0) > 0 || (server?.hub_client_drops || 0) > 0) return true;
    return agents.some(a => {
      const t = a.telemetry;
      return (t?.events_dropped || 0) > 0
        || (t?.conn_hints_dropped || 0) > 0
        || (t?.telemetry_dropped || 0) > 0
        || bpfReserveFailed(t) > 0
        || (t?.grpc_uprobe_failed || 0) > 0
        || !!t?.bpf_stats_last_error
        || !!t?.resolver_last_error;
    });
  }

  function bpfSubmitted(t) {
    return (t?.bpf_main_events_submitted || 0)
      + (t?.bpf_grpc_events_submitted || 0)
      + (t?.bpf_ssl_events_submitted || 0);
  }

  function submissionRate(row) {
    const total = row.submitted + row.failed;
    if (!total) return '—';
    const rate = (100 * row.submitted / total).toFixed(3);
    return row.failed && rate === '100.000' ? '<100%' : `${rate}%`;
  }

  function bpfReserveFailed(t) {
    return (t?.bpf_main_ringbuf_reserve_failed || 0)
      + (t?.bpf_grpc_ringbuf_reserve_failed || 0)
      + (t?.bpf_ssl_ringbuf_reserve_failed || 0);
  }

  function grpcFailureReasonText(t) {
    const reasons = t?.grpc_uprobe_failure_reasons || {};
    const parts = Object.keys(reasons)
      .sort()
      .map(k => `${k}:${reasons[k]}`);
    return parts.length ? ` reasons=${parts.join(',')}` : '';
  }

  function grpcTargetText(t) {
    const targets = t?.grpc_uprobe_targets || [];
    if (!targets.length) return '';
    const values = targets.map(target => {
      const reason = target.reason ? `/${target.reason}` : '';
      return `${target.target || 'unknown'}:${target.status || 'unknown'}${reason}`;
    });
    const suffix = t?.grpc_uprobe_targets_truncated ? ',...' : '';
    return ` targets=${values.join(',')}${suffix}`;
  }

  function titleText() {
    if (!loaded) return 'Agent 상태 확인 중';
    if (agents.length === 0) return '연결된 agent 없음';
    const lines = agents.map(a => {
      const t = a.telemetry;
      const base = `${a.connected ? 'connected' : 'disconnected'} ${a.node_name || a.peer_addr || a.id}`;
      if (!t) return `${base} (${a.received || 0} received)`;
      const body = t.http_body_ring_mib
        ? ` body=${t.http_body_ring_mib}MiB submitted=${t.http_body_submitted} read=${t.http_body_read} dropped=${t.http_body_dropped}`
        : ` body_omitted=${t.http_body_omitted || 0}`;
      const missing = (t.unavailable_capture_groups?.length ? ` DEGRADED: ${t.unavailable_capture_groups.join(', ')}` : '') + body;
      const resolver = t.resolver_last_error ? ` resolver_error=${t.resolver_last_error}` : '';
      const bpfError = t.bpf_stats_last_error ? ` bpf_error=${t.bpf_stats_last_error}` : '';
      const bpfByLoader = `main=${t.bpf_main_events_submitted || 0}/${t.bpf_main_ringbuf_reserve_failed || 0} grpc=${t.bpf_grpc_events_submitted || 0}/${t.bpf_grpc_ringbuf_reserve_failed || 0} ssl=${t.bpf_ssl_events_submitted || 0}/${t.bpf_ssl_ringbuf_reserve_failed || 0}`;
      const grpcAttach = `grpc_attach=${t.grpc_uprobe_attached || 0}/${t.grpc_uprobe_failed || 0}/${t.grpc_uprobe_retry_pending || 0}`;
      return `${base}${missing} read=${t.events_read || 0} sent=${t.events_sent || 0} user_drop=${t.events_dropped || 0} hints=${t.conn_hints_sent || 0}/${t.conn_hints_dropped || 0} bpf=${bpfSubmitted(t)}/${bpfReserveFailed(t)} (${bpfByLoader}) ${grpcAttach}${grpcFailureReasonText(t)}${grpcTargetText(t)}${resolver}${bpfError}`;
    });
    if (server) {
      lines.push(`server store_drops=${server.store_subscriber_drops || 0} hub_drops=${server.hub_client_drops || 0}`);
    }
    return lines.join('\n');
  }

  onMount(() => {
    load();
    pollTimer = setInterval(load, 5000);
  });

  onDestroy(() => clearInterval(pollTimer));
</script>

<details class="io-stats">
  <summary
    class="agent-badge"
    class:healthy={loaded && !hasProblems()}
    class:degraded={loaded && hasProblems()}
    title={titleText()}
  >
    Agents {loaded ? `${connected}/${total}` : '...'}
  </summary>
  <div class="coverage-info">
    <strong>기본 링 제출률 · Agent 시작 이후 누계</strong>
    <div>커널에서 분류한 I/O 기준 · 최종 프로세스 필터 적용 전</div>
    {#each agents.filter(a => a.connected) as a}
      <p>{a.node_name || a.peer_addr || a.id}</p>
      {#if !a.telemetry?.bpf_stats_last_error && (a.telemetry?.socket_send_calls || a.telemetry?.socket_recv_calls)}
        <div>분류 전 소켓 I/O · 송신 {a.telemetry.socket_send_calls.toLocaleString()}건
          ({a.telemetry.socket_send_bytes.toLocaleString()} B) · 수신 {a.telemetry.socket_recv_calls.toLocaleString()}건
          ({a.telemetry.socket_recv_bytes.toLocaleString()} B)</div>
      {/if}
      {#if a.telemetry?.bpf_stats_last_error || !a.telemetry?.socket_io?.length}
        <div>측정값 없음</div>
      {:else}
        <table>
          <thead><tr><th>프로토콜</th><th>제출률</th><th>성공</th><th>실패</th><th>전체 B</th><th>실패 B</th></tr></thead>
          <tbody>
            {#each a.telemetry.socket_io as row}
              <tr class:loss={row.failed > 0}>
                <td>{row.protocol} {row.direction === 'send' ? '송신' : '수신'}</td>
                <td>{submissionRate(row)}</td>
                <td>{row.submitted.toLocaleString()}</td><td>{row.failed.toLocaleString()}</td>
                <td>{row.bytes.toLocaleString()}</td><td>{row.failed_bytes.toLocaleString()}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      {/if}
    {:else}
      <div>연결된 Agent 없음</div>
    {/each}
  </div>
</details>
{#if partial.length}
  <details class="coverage">
    <summary>부분 수집 · {partial.length}개 노드</summary>
    <div class="coverage-info">
      <strong>아래 통신은 누락될 수 있습니다.</strong>
      {#each partial as a}
        <p>{a.node_name || a.peer_addr || a.id}</p>
        {#if a.telemetry.http_body_dropped}
          <div>HTTP 본문 누락 누계 {a.telemetry.http_body_dropped}건 · 기본 이벤트 손실과 별도</div>
        {/if}
        {#each a.telemetry.unavailable_capture_groups ?? [] as group}
          <div>{coverage[group] ?? '선택 수집 기능'} <code>{group}</code></div>
        {/each}
      {/each}
    </div>
  </details>
{/if}

<style>
  .io-stats, .coverage {
    position: relative;
    align-self: flex-end;
    margin-bottom: 2px;
    color: #fcd34d;
    font-size: 12px;
  }
  .io-stats summary { cursor: pointer; }
  .io-stats .coverage-info { width: min(570px, 78vw); border-color: #475569; }
  table { width: 100%; text-align: right; white-space: nowrap; font-variant-numeric: tabular-nums; }
  th, td { padding: 2px 4px; }
  th:first-child, td:first-child { text-align: left; }
  .loss { color: #fca5a5; }
  .coverage summary {
    cursor: pointer;
    padding: 4px 9px;
    background: #422006;
    border-radius: 8px;
    white-space: nowrap;
  }
  .coverage-info {
    position: absolute;
    z-index: 20;
    top: calc(100% + 6px);
    width: min(320px, 65vw);
    max-height: 40vh;
    overflow: auto;
    overflow-wrap: anywhere;
    padding: 12px;
    border: 1px solid #854d0e;
    border-radius: 8px;
    background: #0f172a;
    color: #cbd5e1;
    line-height: 1.6;
  }
  .coverage-info p { margin: 8px 0 0; color: #fcd34d; }
  .agent-badge {
    font-size: 12px;
    padding: 4px 10px;
    border-radius: 99px;
    font-weight: 500;
    background: #1e293b;
    color: #94a3b8;
    align-self: flex-end;
    margin-bottom: 2px;
    white-space: nowrap;
  }
  .agent-badge.healthy {
    background: #14532d;
    color: #4ade80;
  }
  .agent-badge.degraded {
    background: #450a0a;
    color: #f87171;
  }
</style>
