import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { SEMANTIC_OPERATION_RESOURCE_KEY_LIMIT } from '../../source/ui/src/lib/protocols.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../..');
const requireFromUI = createRequire(path.join(repoRoot, 'source/ui', 'package.json'));
const distDir = path.join(repoRoot, 'source/web', 'dist');
const outputPath = process.env.NEFI_TOPOLOGY_SCREENSHOT || '/private/tmp/nefi-topology-ir008.png';
const port = Number.parseInt(process.env.NEFI_TOPOLOGY_SCREENSHOT_PORT || '0', 10);
const serveOnly = process.env.NEFI_TOPOLOGY_SCREENSHOT_SERVE_ONLY === '1';
const browserChannel = process.env.NEFI_TOPOLOGY_SCREENSHOT_CHANNEL || '';
const browserExecutablePath = process.env.NEFI_TOPOLOGY_SCREENSHOT_EXECUTABLE_PATH || '';
const singleProcessLaunch = process.env.NEFI_TOPOLOGY_SCREENSHOT_SINGLE_PROCESS === '1';
const now = Math.floor(Date.now() / 1000);

const topology = {
  nodes: [
    { id: 'nefi-demo/client', namespace: 'nefi-demo', display_name: 'client', type: 'workload', workload_kind: 'Deployment' },
    { id: 'nefi-demo/server', namespace: 'nefi-demo', display_name: 'server', type: 'workload', workload_kind: 'Deployment' },
    { id: 'service/nefi-demo/server', namespace: 'nefi-demo', display_name: 'server', type: 'service' },
    { id: 'kube-system/coredns', namespace: 'kube-system', display_name: 'coredns', type: 'workload', workload_kind: 'Deployment' },
    { id: 'nefi-demo/db-client', namespace: 'nefi-demo', display_name: 'db-client', type: 'workload', workload_kind: 'Deployment' },
    { id: 'nefi-demo/postgres', namespace: 'nefi-demo', display_name: 'postgres', type: 'workload', workload_kind: 'StatefulSet' },
    { id: 'nefi-demo/protocol-suite', namespace: 'nefi-demo', display_name: 'protocol-suite', type: 'workload', workload_kind: 'Deployment' },
    { id: '10.0.0.15', namespace: '', display_name: '10.0.0.15', type: 'external_ip' },
  ],
  edges: [
    {
      id: 'nefi-demo/client->nefi-demo/server',
      source: 'nefi-demo/client',
      target: 'nefi-demo/server',
      source_type: 'workload',
      target_type: 'workload',
      kind: 'traffic_metric',
      observed_by: 'both',
      observation_sources: ['metrics', 'conn_hint'],
      protocols: ['http', 'tcp'],
      has_semantic_metrics: true,
      semantic_count: 12,
      tcp_hint_count: 1,
      method_count: 2,
      method_key_limit: SEMANTIC_OPERATION_RESOURCE_KEY_LIMIT,
      method_keys_truncated: true,
      total: 12,
      success: 12,
      error: 0,
      success_rate: 100,
      avg_latency_ms: 4.2,
      last_seen: now,
    },
    {
      id: 'nefi-demo/client->kube-system/coredns',
      source: 'nefi-demo/client',
      target: 'kube-system/coredns',
      source_type: 'workload',
      target_type: 'workload',
      kind: 'traffic_metric',
      observed_by: 'metrics',
      observation_sources: ['metrics'],
      protocols: ['dns'],
      has_semantic_metrics: true,
      semantic_count: 7,
      tcp_hint_count: 0,
      method_count: 3,
      method_key_limit: SEMANTIC_OPERATION_RESOURCE_KEY_LIMIT,
      method_keys_truncated: true,
      total: 7,
      success: 6,
      error: 1,
      success_rate: 85.7,
      avg_latency_ms: 1.8,
      last_seen: now,
    },
    {
      id: 'nefi-demo/db-client->nefi-demo/postgres',
      source: 'nefi-demo/db-client',
      target: 'nefi-demo/postgres',
      source_type: 'workload',
      target_type: 'workload',
      kind: 'traffic_metric',
      observed_by: 'both',
      observation_sources: ['metrics', 'conn_hint'],
      protocols: ['postgresql', 'tcp'],
      has_semantic_metrics: true,
      semantic_count: 5,
      tcp_hint_count: 1,
      method_count: 2,
      method_key_limit: SEMANTIC_OPERATION_RESOURCE_KEY_LIMIT,
      method_keys_truncated: true,
      total: 5,
      success: 5,
      error: 0,
      success_rate: 100,
      avg_latency_ms: 8.6,
      last_seen: now,
    },
    {
      id: 'nefi-demo/db-client->nefi-demo/protocol-suite',
      source: 'nefi-demo/db-client',
      target: 'nefi-demo/protocol-suite',
      source_type: 'workload',
      target_type: 'workload',
      kind: 'traffic_metric',
      observed_by: 'metrics',
      observation_sources: ['metrics'],
      protocols: ['redis', 'kafka', 'amqp', 'nats', 'mongodb', 'cassandra'],
      has_semantic_metrics: true,
      semantic_count: 18,
      tcp_hint_count: 0,
      method_count: 6,
      method_key_limit: SEMANTIC_OPERATION_RESOURCE_KEY_LIMIT,
      method_keys_truncated: false,
      total: 18,
      success: 17,
      error: 1,
      success_rate: 94.4,
      avg_latency_ms: 6.4,
      last_seen: now,
    },
    {
      id: 'nefi-demo/client->10.0.0.15',
      source: 'nefi-demo/client',
      target: '10.0.0.15',
      source_type: 'workload',
      target_type: 'external_ip',
      kind: 'tcp_hint',
      observed_by: 'conn_hint',
      observation_sources: ['conn_hint'],
      protocols: ['tcp'],
      observed_only: true,
      has_semantic_metrics: false,
      semantic_count: 0,
      tcp_hint_count: 1,
      method_count: 0,
      total: 0,
      success: 0,
      error: 0,
      success_rate: 0,
      avg_latency_ms: 0,
      last_seen: now,
    },
    {
      id: 'service/nefi-demo/server->nefi-demo/server',
      source: 'service/nefi-demo/server',
      target: 'nefi-demo/server',
      source_type: 'service',
      target_type: 'workload',
      kind: 'service_backend',
      observed_by: 'service_backend',
      observation_sources: ['service_backend'],
      observed_only: true,
      has_semantic_metrics: false,
      semantic_count: 0,
      tcp_hint_count: 0,
      method_count: 0,
      total: 0,
      success: 0,
      error: 0,
      success_rate: 0,
      avg_latency_ms: 0,
    },
  ],
};

const statsPayload = {
  endpoints: [
    {
      namespace: 'nefi-demo',
      workload_name: 'client',
      pod_name: 'client-7d9f',
      protocol: 'http',
      method: 'GET',
      path: '/api',
      total: 12,
      success: 12,
      error: 0,
      success_rate: 100,
      avg_latency_ms: 4.2,
    },
    {
      namespace: 'nefi-demo',
      workload_name: 'client',
      pod_name: 'client-7d9f',
      protocol: 'dns',
      method: 'A',
      path: 'svc.cluster.local',
      total: 7,
      success: 6,
      error: 1,
      success_rate: 85.7,
      avg_latency_ms: 1.8,
    },
    {
      namespace: 'nefi-demo',
      workload_name: 'db-client',
      pod_name: 'db-client-744d',
      protocol: 'postgresql',
      method: 'SELECT',
      path: 'query:pg-3f2a91',
      total: 3,
      success: 3,
      error: 0,
      success_rate: 100,
      avg_latency_ms: 7.5,
    },
    {
      namespace: 'nefi-demo',
      workload_name: 'protocol-suite-client',
      pod_name: 'protocol-suite-client-54cf',
      protocol: 'kafka',
      method: 'PRODUCE',
      path: 'topic:orders',
      total: 3,
      success: 3,
      error: 0,
      success_rate: 100,
      avg_latency_ms: 5.1,
    },
    {
      namespace: 'nefi-demo',
      workload_name: 'protocol-suite-client',
      pod_name: 'protocol-suite-client-54cf',
      protocol: 'cassandra',
      method: 'SELECT',
      path: 'query:cql-77af',
      total: 2,
      success: 2,
      error: 0,
      success_rate: 100,
      avg_latency_ms: 9.5,
    },
  ],
};

const observationEdgeID = 'nefi-demo/client->nefi-demo/nats-broker';
topology.nodes.push({ id: 'nefi-demo/nats-broker', namespace: 'nefi-demo', display_name: 'nats-broker', type: 'workload' });
topology.edges.push({
  id: observationEdgeID, source: 'nefi-demo/client', target: 'nefi-demo/nats-broker',
  source_type: 'workload', target_type: 'workload', kind: 'protocol_observation',
  observed_by: 'both', observation_sources: ['protocol_observation', 'conn_hint'],
  protocols: ['nats', 'tcp'], observed_only: true, has_semantic_metrics: false,
  total: 0, success: 0, error: 0, success_rate: 0, avg_latency_ms: 0,
  semantic_count: 0, observed_count: 9, observed_protocol_counts: { nats: 9 },
  tcp_hint_count: 1, method_count: 0, last_seen: now,
  observation_summaries: [{ protocol: 'nats', operation: 'PUBLISH', resource: 'subject:orders', count: 9 }],
  observation_summary_limit: 64, observation_summaries_truncated: true,
});
const mixedEdge = topology.edges.find(edge => edge.id === 'nefi-demo/client->nefi-demo/server');
Object.assign(mixedEdge, {
  protocols: ['http', 'nats', 'tcp'], confirmed_protocols: ['http'],
  observation_sources: ['metrics', 'protocol_observation', 'conn_hint'],
  observed_count: 4, observed_protocol_counts: { nats: 4 },
  observation_summaries: [{ protocol: 'nats', operation: 'PUBLISH', resource: 'subject:notifications', count: 4 }],
  observation_summary_limit: 64,
});
statsPayload.endpoints.push({ namespace: 'nefi-demo', workload_name: 'client', pod_name: 'client-7d9f',
  protocol: 'nats', method: 'OBSERVED', path: '(observations)', total: 0, success: 0, error: 0,
  success_rate: 0, avg_latency_ms: 0, observed_count: 9 });

const latencyByEdge = {
  'nefi-demo/client->nefi-demo/server': {
    avg_latency_ms: 4.2,
    p50_ms: 4.2,
    p95_ms: 7.1,
    p99_ms: 9.3,
    sample_count: 12,
    sample_limit: 1000,
    total_latency_samples: 12,
    samples_truncated: false,
    matched_events: 12,
    timeseries: [
      { t: now - 2, avg_ms: 4.0 },
      { t: now - 1, avg_ms: 4.2 },
      { t: now, avg_ms: 4.8 },
    ],
    methods: [
      {
        protocol: 'http',
        method: 'GET',
        path: '/api',
        total: 12,
        success: 12,
        error: 0,
        success_rate: 100,
        avg_latency_ms: 4.2,
        status_counts: [{ status: 200, count: 12 }],
      },
    ],
  },
  'nefi-demo/client->kube-system/coredns': {
    avg_latency_ms: 1.8,
    p50_ms: 1.8,
    p95_ms: 3.4,
    p99_ms: 4.2,
    sample_count: 7,
    sample_limit: 1000,
    total_latency_samples: 7,
    samples_truncated: false,
    matched_events: 7,
    method_summary_limit: 2,
    method_summary_count: 3,
    method_summaries_truncated: true,
    timeseries: [
      { t: now - 2, avg_ms: 1.4 },
      { t: now - 1, avg_ms: 1.8 },
      { t: now, avg_ms: 2.1 },
    ],
    methods: [
      {
        protocol: 'dns',
        method: 'A',
        path: 'svc.cluster.local',
        attributes: { qtype: 'A', rcode: 'NOERROR' },
        total: 5,
        success: 5,
        error: 0,
        success_rate: 100,
        avg_latency_ms: 1.7,
        status_counts: [{ status: 0, count: 5 }],
      },
      {
        protocol: 'dns',
        method: 'AAAA',
        path: 'api.internal.example...',
        attributes: { qtype: 'AAAA', rcode: 'NXDOMAIN', truncated: 'true' },
        total: 2,
        success: 1,
        error: 1,
        success_rate: 50,
        avg_latency_ms: 2.4,
        status_counts: [{ status: 3, count: 1 }],
      },
    ],
  },
  'nefi-demo/db-client->nefi-demo/postgres': {
    avg_latency_ms: 8.6,
    p50_ms: 8.6,
    p95_ms: 12.9,
    p99_ms: 15.1,
    sample_count: 5,
    sample_limit: 1000,
    total_latency_samples: 5,
    samples_truncated: false,
    matched_events: 5,
    method_summary_limit: 8,
    method_summary_count: 2,
    method_summaries_truncated: false,
    timeseries: [
      { t: now - 2, avg_ms: 7.8 },
      { t: now - 1, avg_ms: 8.6 },
      { t: now, avg_ms: 9.1 },
    ],
    methods: [
      {
        protocol: 'postgresql',
        method: 'SELECT',
        path: 'query:pg-3f2a91',
        attributes: { operation: 'SELECT', status: 'OK', table: 'orders' },
        total: 3,
        success: 3,
        error: 0,
        success_rate: 100,
        avg_latency_ms: 7.5,
        status_counts: [{ status: 0, count: 3 }],
      },
      {
        protocol: 'postgresql',
        method: 'INSERT',
        path: 'query:pg-91c2a4',
        attributes: { operation: 'INSERT', status: 'OK', table: 'orders' },
        total: 2,
        success: 2,
        error: 0,
        success_rate: 100,
        avg_latency_ms: 10.1,
        status_counts: [{ status: 0, count: 2 }],
      },
    ],
  },
  'nefi-demo/db-client->nefi-demo/protocol-suite': {
    avg_latency_ms: 6.4,
    p50_ms: 6.4,
    p95_ms: 18.2,
    p99_ms: 24.8,
    sample_count: 18,
    sample_limit: 1000,
    total_latency_samples: 18,
    samples_truncated: false,
    matched_events: 18,
    method_summary_limit: 8,
    method_summary_count: 6,
    method_summaries_truncated: false,
    timeseries: [
      { t: now - 2, avg_ms: 5.9 },
      { t: now - 1, avg_ms: 6.4 },
      { t: now, avg_ms: 7.2 },
    ],
    methods: [
      {
        protocol: 'redis',
        method: 'GET',
        path: 'key:tenant:*',
        attributes: { command: 'GET', key_shape: 'tenant:*', key_count: '1', status: 'OK' },
        total: 4,
        success: 4,
        error: 0,
        success_rate: 100,
        avg_latency_ms: 1.9,
        status_counts: [{ status: 0, count: 4 }],
      },
      {
        protocol: 'kafka',
        method: 'PRODUCE',
        path: 'topic:orders',
        attributes: { api: 'PRODUCE', direction: 'producer', topic: 'orders', status: 'OK' },
        total: 3,
        success: 3,
        error: 0,
        success_rate: 100,
        avg_latency_ms: 5.1,
        status_counts: [{ status: 0, count: 3 }],
      },
      {
        protocol: 'amqp',
        method: 'PUBLISH',
        path: 'route:orders.*',
        attributes: { method: 'Basic.Publish', direction: 'producer', exchange: 'orders', routing_key: 'orders.*', status: 'OK' },
        total: 3,
        success: 3,
        error: 0,
        success_rate: 100,
        avg_latency_ms: 4.6,
        status_counts: [{ status: 0, count: 3 }],
      },
      {
        protocol: 'nats',
        method: 'REQUEST',
        path: 'subject:orders.lookup',
        attributes: { command: 'REQUEST', direction: 'producer', subject: 'orders.lookup', reply_to: '_INBOX.nefi', status: '(multiple)' },
        total: 3,
        success: 2,
        error: 1,
        success_rate: 66.7,
        avg_latency_ms: 10.2,
        status_counts: [{ status: 0, count: 2 }, { status: 1, count: 1 }],
      },
      {
        protocol: 'mongodb',
        method: 'FIND',
        path: 'collection:shop.demo_items',
        attributes: { command: 'find', database: 'shop', collection: 'demo_items', status: 'OK' },
        total: 3,
        success: 3,
        error: 0,
        success_rate: 100,
        avg_latency_ms: 6.8,
        status_counts: [{ status: 0, count: 3 }],
      },
      {
        protocol: 'cassandra',
        method: 'SELECT',
        path: 'query:cql-77af',
        attributes: { operation: 'SELECT', keyspace: 'shop', table: 'orders', status: 'OK' },
        total: 2,
        success: 2,
        error: 0,
        success_rate: 100,
        avg_latency_ms: 9.5,
        status_counts: [{ status: 0, count: 2 }],
      },
    ],
  },
};

const emptySemanticLatency = {
  avg_latency_ms: 0,
  p50_ms: 0,
  p95_ms: 0,
  p99_ms: 0,
  sample_count: 0,
  sample_limit: 1000,
  total_latency_samples: 0,
  samples_truncated: false,
  matched_events: 0,
  method_summary_limit: 8,
  method_summary_count: 0,
  method_summaries_truncated: false,
  timeseries: [],
  methods: [],
};

const latencyRequests = [];

function latencyProtocols(url) {
  return url.searchParams.getAll('protocol')
    .flatMap(value => value.split(','))
    .map(value => value.trim().toLowerCase())
    .filter(Boolean);
}

function latencyResponseFor(edgeID, protocols) {
  if (protocols.length === 1 && protocols[0] === 'tcp') {
    return { ...emptySemanticLatency };
  }
  return latencyByEdge[edgeID] || latencyByEdge['nefi-demo/client->nefi-demo/server'];
}

function sendJSON(res, value) {
  res.writeHead(200, { 'content-type': 'application/json' });
  res.end(JSON.stringify(value));
}

function webSocketAcceptKey(key) {
  return crypto
    .createHash('sha1')
    .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
    .digest('base64');
}

function webSocketTextFrame(value) {
  const payload = Buffer.from(JSON.stringify(value));
  if (payload.length < 126) {
    return Buffer.concat([Buffer.from([0x81, payload.length]), payload]);
  }
  if (payload.length <= 0xffff) {
    const header = Buffer.alloc(4);
    header[0] = 0x81;
    header[1] = 126;
    header.writeUInt16BE(payload.length, 2);
    return Buffer.concat([header, payload]);
  }
  const header = Buffer.alloc(10);
  header[0] = 0x81;
  header[1] = 127;
  header.writeBigUInt64BE(BigInt(payload.length), 2);
  return Buffer.concat([header, payload]);
}

async function sendFile(res, urlPath) {
  const cleanPath = urlPath === '/' ? '/index.html' : decodeURIComponent(urlPath);
  const target = path.normalize(path.join(distDir, cleanPath));
  if (!target.startsWith(distDir)) {
    res.writeHead(403);
    res.end('forbidden');
    return;
  }
  try {
    const data = await fs.readFile(target);
    const ext = path.extname(target);
    const type = ext === '.js' ? 'text/javascript' : ext === '.css' ? 'text/css' : ext === '.html' ? 'text/html' : 'application/octet-stream';
    res.writeHead(200, { 'content-type': type });
    res.end(data);
  } catch {
    const index = await fs.readFile(path.join(distDir, 'index.html'));
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end(index);
  }
}

function startServer() {
  const wsSockets = new Set();
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    if (url.pathname === '/api/v1/stats') return sendJSON(res, statsPayload);
    if (url.pathname === '/api/v1/topology') return sendJSON(res, topology);
    if (url.pathname === '/api/v1/topology/edge/latency') {
      const edgeID = `${url.searchParams.get('src') || ''}->${url.searchParams.get('dst') || ''}`;
      const protocols = latencyProtocols(url);
      latencyRequests.push({ edgeID, protocols });
      return sendJSON(res, latencyResponseFor(edgeID, protocols));
    }
    if (url.pathname === '/api/v1/namespaces') return sendJSON(res, { namespaces: ['nefi-demo'] });
    if (url.pathname === '/api/v1/agents') return sendJSON(res, {
      connected: 2, total: 2,
      agents: [
        { connected: true, node_name: 'worker-a', telemetry: {} },
        { connected: true, node_name: 'worker-b', telemetry: { unavailable_capture_groups: ['sendto/recvfrom'] } },
      ],
    });
    return sendFile(res, url.pathname);
  });
  server.on('upgrade', (req, socket) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    if (url.pathname !== '/ws') {
      socket.destroy();
      return;
    }
    const key = req.headers['sec-websocket-key'];
    if (!key) {
      socket.destroy();
      return;
    }
    wsSockets.add(socket);
    socket.on('close', () => wsSockets.delete(socket));
    socket.write([
      'HTTP/1.1 101 Switching Protocols',
      'Upgrade: websocket',
      'Connection: Upgrade',
      `Sec-WebSocket-Accept: ${webSocketAcceptKey(key)}`,
      '',
      '',
    ].join('\r\n'));
    socket.write(webSocketTextFrame({ type: 'stats', endpoints: statsPayload.endpoints }));
  });
  server.on('close', () => {
    for (const socket of wsSockets) socket.destroy();
    wsSockets.clear();
  });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => resolve(server));
  });
}

function isMacSandboxLaunchFailure(err) {
  return /MachPortRendezvous|Permission denied|EPERM|SIGABRT/.test(String(err?.stack || err?.message || err));
}

function browserLaunchOptions(overrides = {}) {
  const options = { headless: true };
  if (browserChannel) options.channel = browserChannel;
  if (browserExecutablePath) options.executablePath = browserExecutablePath;
  if (singleProcessLaunch || overrides.singleProcess) options.args = ['--single-process'];
  return options;
}

async function canvasStats(page) {
  return page.evaluate(() => {
    const canvases = Array.from(document.querySelectorAll('.cy canvas'));
    let coloredPixels = 0;
    for (const canvas of canvases) {
      const ctx = canvas.getContext('2d', { willReadFrequently: true });
      if (!ctx || canvas.width === 0 || canvas.height === 0) continue;
      const data = ctx.getImageData(0, 0, canvas.width, canvas.height).data;
      for (let i = 0; i < data.length; i += 4) {
        if (data[i + 3] > 0 && (data[i] > 20 || data[i + 1] > 20 || data[i + 2] > 20)) coloredPixels += 1;
      }
    }
    return { canvases: canvases.length, coloredPixels };
  });
}

async function selectEdgePanelText(page, edgeID) {
  const selected = await page.evaluate(id => window.__nefiTopologyTest?.selectEdge(id) === true, edgeID);
  assert.equal(selected, true, `test hook should select edge ${edgeID}`);
  const panel = page.locator('[data-testid="topology-edge-panel"]');
  await panel.waitFor({ state: 'visible', timeout: 5000 });
  return panel.innerText();
}

async function selectLatencyRowText(page, rowText) {
  const row = page.locator('tbody tr', { hasText: rowText }).first();
  await row.waitFor({ state: 'visible', timeout: 5000 });
  await row.click();
  const panel = page.locator('[data-testid="latency-detail-panel"]');
  await panel.waitFor({ state: 'visible', timeout: 5000 });
  await page.waitForFunction(
    () => {
      const text = document.querySelector('[data-testid="latency-detail-panel"]')?.innerText || '';
      return text.includes('평균') && text.includes('Operation /') && !text.includes('계산 중');
    },
    null,
    { timeout: 5000 },
  );
  return panel.innerText();
}

async function waitForLatencyRequest(page, predicate, description) {
  for (let i = 0; i < 30; i++) {
    if (latencyRequests.some(predicate)) return;
    await page.waitForTimeout(100);
  }
  assert.fail(`${description}; requests=${JSON.stringify(latencyRequests)}`);
}

async function main() {
  await fs.access(path.join(distDir, 'index.html'));

  const server = await startServer();
  const address = server.address();
  const baseURL = `http://127.0.0.1:${address.port}`;
  if (serveOnly) {
    console.log(`[ui-topology-screenshot] serving ${baseURL}/topology?__nefi_test=1`);
    console.log('[ui-topology-screenshot] open this URL in a browser to review semantic protocol, TCP-only, and service-backend edge rendering');
    await new Promise(resolve => {
      const stop = () => resolve();
      process.once('SIGINT', stop);
      process.once('SIGTERM', stop);
    });
    await new Promise(resolve => server.close(resolve));
    return;
  }

  let browser;
  try {
    const { chromium } = requireFromUI('playwright');
    try {
      browser = await chromium.launch(browserLaunchOptions());
    } catch (err) {
      if (!singleProcessLaunch && isMacSandboxLaunchFailure(err)) {
        console.error('[ui-topology-screenshot] Chromium launch was blocked by this macOS sandbox; retrying with --single-process for screenshot verification.');
        browser = await chromium.launch(browserLaunchOptions({ singleProcess: true }));
      } else {
        throw err;
      }
    }
    const page = await browser.newPage({ viewport: { width: 1280, height: 800 }, deviceScaleFactor: 1 });
    await page.goto(`${baseURL}/topology?__nefi_test=1`, { waitUntil: 'networkidle' });
    await page.waitForTimeout(1500);
    await page.waitForFunction(() => window.__nefiTopologyTest?.summary?.().edges === 7, null, { timeout: 5000 });

    const warning = page.getByText('부분 수집 · 1개 노드', { exact: true });
    await warning.click();
    const coverage = await page.locator('.coverage-info').innerText();
    assert.match(coverage, /worker-b/);
    assert.doesNotMatch(coverage, /worker-a/);
    assert.match(coverage, /DNS.*sendto\/recvfrom/);
    await warning.click();

    const bodyText = await page.locator('body').innerText();
    assert.match(bodyText, /4\s+metrics/);
    assert.match(bodyText, /1\s+TCP-only/);
    assert.match(bodyText, /1\s+service backend/);
    assert.match(bodyText, /service backend/);

    const stats = await canvasStats(page);
    assert.ok(stats.canvases > 0, 'cytoscape canvas should be present');
    assert.ok(stats.coloredPixels > 500, `cytoscape canvas should be nonblank, got ${stats.coloredPixels} colored pixels`);

    latencyRequests.length = 0;
    const observationText = await selectEdgePanelText(page, observationEdgeID);
    assert.match(observationText, /Outcome unconfirmed/);
    assert.match(observationText, /Observations \(unconfirmed\)/);
    assert.match(observationText, /9 observations/);
    assert.match(observationText, /subject:orders/);
    assert.match(observationText, /최대 64개/);
    assert.match(observationText, /TCP hints/);
    assert.doesNotMatch(observationText, /Success rate|P50|P95|0\.0%|100\.0%/);
    assert.equal(latencyRequests.length, 0, 'observation-only panel must not fetch latency');
    await page.screenshot({ path: outputPath.replace(/\.png$/, '-observations.png'), fullPage: false });
    await page.getByLabel('Observations', { exact: true }).uncheck();
    await page.waitForFunction(() => window.__nefiTopologyTest?.summary?.().protocolObservationEdges === 0);
    await page.getByLabel('Observations', { exact: true }).check();

    const semanticText = await selectEdgePanelText(page, 'nefi-demo/client->nefi-demo/server');
    assert.match(semanticText, /metrics/);
    assert.match(semanticText, /Total/);
    assert.match(semanticText, /Success rate/);
    assert.match(semanticText, /Methods/);
    assert.match(semanticText, /TCP hints/);
    await page.waitForFunction(() => {
      const text = document.querySelector('[data-testid="topology-edge-panel"]')?.innerText || '';
      return text.includes('P50') && text.includes('P95');
    }, null, { timeout: 5000 });

    assert.match(await page.getByTestId('observation-summary').innerText(), /4 observations/);
    latencyRequests.length = 0;
    await page.locator('.protocol-filters label', { hasText: 'NATS' }).locator('input').check();
    await page.waitForFunction(() => document.querySelector('[data-testid="topology-edge-panel"]')?.innerText.includes('Outcome unconfirmed'));
    const mixedFilteredText = await page.getByTestId('topology-edge-panel').innerText();
    assert.match(mixedFilteredText, /subject:notifications/);
    assert.doesNotMatch(mixedFilteredText, /Success rate|P50|100\.0%/);
    assert.equal(latencyRequests.length, 0, 'NATS observation filter must not fetch confirmed HTTP latency');
    await page.locator('.protocol-filters .filter-clear').click();
    await page.waitForFunction(() => document.querySelector('[data-testid="topology-edge-panel"]')?.innerText.includes('P50'));

    latencyRequests.length = 0;
    await page.locator('.protocol-filters label', { hasText: 'TCP' }).locator('input').check();
    await page.waitForFunction(
      () => document.querySelector('[data-testid="topology-edge-panel"]')?.innerText.includes('TCP 필터는 connection hint만 표시합니다.'),
      null,
      { timeout: 5000 },
    );
    await page.waitForTimeout(250);
    assert.equal(
      latencyRequests.filter(req => req.edgeID === 'nefi-demo/client->nefi-demo/server').length,
      0,
      'topology TCP-only protocol filter should not fetch semantic latency detail',
    );
    await page.locator('.protocol-filters .filter-clear').click();
    await page.waitForFunction(() => window.__nefiTopologyTest?.summary?.().edges === 7, null, { timeout: 5000 });

    const dnsText = await selectEdgePanelText(page, 'nefi-demo/client->kube-system/coredns');
    assert.match(dnsText, /DNS/);
    assert.match(dnsText, /Queries/);
    assert.match(dnsText, /DNS query\/name/);
    await page.waitForFunction(() => document.querySelector('[data-testid="topology-edge-panel"]')?.innerText.includes('Query / Name'), null, { timeout: 5000 });
    const dnsDetailText = await page.locator('[data-testid="topology-edge-panel"]').innerText();
    assert.match(dnsDetailText, /Query \/ Name/);
    assert.match(dnsDetailText, /svc\.cluster\.local/);
    assert.match(dnsDetailText, /api\.internal\.example\.\.\./);
    assert.match(dnsDetailText, /qtype=A/);
    assert.match(dnsDetailText, /rcode=NOERROR/);
    assert.match(dnsDetailText, /NOERROR x5/);
    assert.match(dnsDetailText, /NXDOMAIN x1/);
    assert.match(dnsDetailText, /truncated=true/);

    const sqlText = await selectEdgePanelText(page, 'nefi-demo/db-client->nefi-demo/postgres');
    assert.match(sqlText, /SQL/);
    assert.match(sqlText, /Operations/);
    assert.match(sqlText, /TCP hints/);
    assert.match(sqlText, /SQL operation\/resource/);
    await page.waitForFunction(() => document.querySelector('[data-testid="topology-edge-panel"]')?.innerText.includes('Operation / Fingerprint'), null, { timeout: 5000 });
    const sqlDetailText = await page.locator('[data-testid="topology-edge-panel"]').innerText();
    assert.match(sqlDetailText, /Operation \/ Fingerprint/);
    assert.match(sqlDetailText, /query:pg-3f2a91/);
    assert.match(sqlDetailText, /operation=SELECT/);
    assert.match(sqlDetailText, /status=OK/);
    assert.match(sqlDetailText, /OK x3/);
    assert.match(sqlDetailText, /table=orders/);
    assert.doesNotMatch(sqlDetailText, /SELECT \* FROM/);

    const expandedText = await selectEdgePanelText(page, 'nefi-demo/db-client->nefi-demo/protocol-suite');
    assert.match(expandedText, /REDIS/);
    assert.match(expandedText, /KAFKA/);
    assert.match(expandedText, /AMQP/);
    assert.match(expandedText, /NATS/);
    assert.match(expandedText, /MONGO/);
    assert.match(expandedText, /CQL/);
    assert.match(expandedText, /Operations/);
    await page.waitForFunction(() => document.querySelector('[data-testid="topology-edge-panel"]')?.innerText.includes('Operation / Resource'), null, { timeout: 5000 });
    const expandedDetailText = await page.locator('[data-testid="topology-edge-panel"]').innerText();
    assert.match(expandedDetailText, /Operation \/ Resource/);
    assert.match(expandedDetailText, /command=GET/);
    assert.match(expandedDetailText, /key_shape=tenant:\*/);
    assert.match(expandedDetailText, /api=PRODUCE/);
    assert.match(expandedDetailText, /topic=orders/);
    assert.match(expandedDetailText, /method=Basic\.Publish/);
    assert.match(expandedDetailText, /routing_key=orders\.\*/);
    assert.match(expandedDetailText, /command=REQUEST/);
    assert.match(expandedDetailText, /reply_to=_INBOX\.nefi/);
    assert.match(expandedDetailText, /OK x2 · ERROR x1/);
    assert.match(expandedDetailText, /command=find/);
    assert.match(expandedDetailText, /collection=demo_items/);
    assert.match(expandedDetailText, /operation=SELECT/);
    assert.match(expandedDetailText, /keyspace=shop/);
    assert.doesNotMatch(expandedDetailText, /record-payload|raw-value|SELECT \* FROM/);

    const tcpOnlyText = await selectEdgePanelText(page, 'nefi-demo/client->10.0.0.15');
    assert.match(tcpOnlyText, /TCP only/);
    assert.match(tcpOnlyText, /TCP connection only/);
    assert.match(tcpOnlyText, /TCP hints/);
    assert.doesNotMatch(tcpOnlyText, /Total/);
    assert.doesNotMatch(tcpOnlyText, /Success rate/);
    assert.doesNotMatch(tcpOnlyText, /Methods/);

    const backendText = await selectEdgePanelText(page, 'service/nefi-demo/server->nefi-demo/server');
    assert.match(backendText, /metadata only/);
    assert.match(backendText, /selector backend/);
    assert.match(backendText, /Service backend metadata/);
    assert.doesNotMatch(backendText, /Protocol/);
    assert.doesNotMatch(backendText, /Total/);
    assert.doesNotMatch(backendText, /Success rate/);
    assert.doesNotMatch(backendText, /Methods/);
    assert.doesNotMatch(backendText, /TCP hints/);

    await page.goto(`${baseURL}/latency`, { waitUntil: 'networkidle' });
    await page.waitForSelector('table tbody tr', { timeout: 5000 });
    const latencyBodyText = await page.locator('body').innerText();
    assert.match(latencyBodyText, /서비스 레이턴시/);
    assert.match(latencyBodyText, /REDIS\+KAFKA\+AMQP\+NATS\+MONGO\+CQL/);

    const latencyExpandedText = await selectLatencyRowText(page, 'protocol-suite');
    assert.match(latencyExpandedText, /P50/);
    assert.match(latencyExpandedText, /Operation \/ Resource/);
    assert.match(latencyExpandedText, /OK x2 · ERROR x1/);
    assert.match(latencyExpandedText, /command=REQUEST/);
    assert.match(latencyExpandedText, /reply_to=_INBOX\.nefi/);
    assert.match(latencyExpandedText, /collection=demo_items/);
    assert.match(latencyExpandedText, /keyspace=shop/);
    assert.doesNotMatch(latencyExpandedText, /record-payload|raw-value|SELECT \* FROM/);

    latencyRequests.length = 0;
    await page.locator('.filter-row label', { hasText: 'KAFKA' }).locator('input').check();
    await waitForLatencyRequest(
      page,
      req => req.edgeID === 'nefi-demo/db-client->nefi-demo/protocol-suite' && req.protocols.length === 1 && req.protocols[0] === 'kafka',
      'latency detail should refetch with the active Kafka protocol filter',
    );
    await page.locator('.filter-row .filter-clear').click();
    await waitForLatencyRequest(
      page,
      req => req.edgeID === 'nefi-demo/db-client->nefi-demo/protocol-suite' && req.protocols.length === 0,
      'latency detail should refetch after clearing the protocol filter',
    );
    const latencySQLText = await selectLatencyRowText(page, 'postgres');
    assert.match(latencySQLText, /Operation \/ Fingerprint/);
    assert.match(latencySQLText, /query:pg-3f2a91/);
    latencyRequests.length = 0;
    await page.locator('.filter-row label', { hasText: 'TCP' }).locator('input').check();
    await page.waitForFunction(
      () => document.querySelector('[data-testid="latency-detail-panel"]')?.innerText.includes('TCP 필터는 connection hint만 표시합니다.'),
      null,
      { timeout: 5000 },
    );
    await page.waitForTimeout(250);
    assert.equal(
      latencyRequests.filter(req => req.edgeID === 'nefi-demo/db-client->nefi-demo/postgres').length,
      0,
      'latency TCP-only protocol filter should not fetch semantic latency detail',
    );

    await page.goto(`${baseURL}/`, { waitUntil: 'domcontentloaded' });
    await page.waitForSelector('table tbody tr', { timeout: 5000 });
    const dashboardLiveText = await page.locator('body').innerText();
    assert.match(dashboardLiveText, /Live/);
    assert.match(dashboardLiveText, /확인된 결과/);
    await page.locator('.protocol-filters label', { hasText: 'NATS' }).locator('input').check();
    await page.waitForFunction(() => document.querySelectorAll('tbody tr').length === 1);
    const observationRow = await page.locator('tbody tr').innerText();
    assert.match(observationRow, /9 observed/);
    assert.doesNotMatch(observationRow, /0\.0%|100\.0%|\d+ req|\d+ err|\d+ ms/);
    assert.equal(await page.getByTestId('dashboard-observations').count(), 1);
    await page.locator('.protocol-filters .filter-clear').click();
    assert.match(dashboardLiveText, /Protocol/);
    assert.match(dashboardLiveText, /Operation/);
    assert.match(dashboardLiveText, /Resource/);
    assert.match(dashboardLiveText, /topic:orders/);
    await page.locator('.protocol-filters label', { hasText: 'PostgreSQL' }).locator('input').check();
    await page.waitForFunction(() => document.querySelectorAll('tbody tr').length === 1, null, { timeout: 5000 });
    const dashboardLiveSQLRow = await page.locator('tbody tr').first().innerText();
    assert.match(dashboardLiveSQLRow, /db-client/);
    assert.match(dashboardLiveSQLRow, /SQL/);
    assert.match(dashboardLiveSQLRow, /SELECT/);
    assert.match(dashboardLiveSQLRow, /query:pg-3f2a91/);
    assert.doesNotMatch(dashboardLiveSQLRow, /topic:orders|svc\.cluster\.local/);
    await page.locator('.protocol-filters .filter-clear').click();
    await page.locator('.protocol-filters label', { hasText: 'TCP' }).locator('input').check();
    await page.waitForSelector('text=선택한 프로토콜의 endpoint metric이 없습니다.', { timeout: 5000 });
    const dashboardLiveTCPText = await page.locator('.empty').innerText();
    assert.match(dashboardLiveTCPText, /선택한 프로토콜의 endpoint metric이 없습니다\./);

    await page.locator('.protocol-filters .filter-clear').click();
    await page.locator('select').selectOption('300');
    await page.waitForSelector('table tbody tr', { timeout: 5000 });
    const dashboardRESTText = await page.locator('body').innerText();
    assert.match(dashboardRESTText, /확인된 결과/);
    assert.match(dashboardRESTText, /Protocol/);
    assert.match(dashboardRESTText, /Operation/);
    assert.match(dashboardRESTText, /Resource/);
    assert.match(dashboardRESTText, /topic:orders/);
    await page.locator('.protocol-filters label', { hasText: 'PostgreSQL' }).locator('input').check();
    await page.waitForFunction(() => document.querySelectorAll('tbody tr').length === 1, null, { timeout: 5000 });
    const dashboardRESTSQLRow = await page.locator('tbody tr').first().innerText();
    assert.match(dashboardRESTSQLRow, /db-client/);
    assert.match(dashboardRESTSQLRow, /SQL/);
    assert.match(dashboardRESTSQLRow, /SELECT/);
    assert.match(dashboardRESTSQLRow, /query:pg-3f2a91/);
    assert.doesNotMatch(dashboardRESTSQLRow, /topic:orders|svc\.cluster\.local/);
    await page.locator('.protocol-filters .filter-clear').click();
    await page.locator('.protocol-filters label', { hasText: 'TCP' }).locator('input').check();
    await page.waitForSelector('text=선택한 프로토콜의 endpoint metric이 없습니다.', { timeout: 5000 });
    const dashboardTCPText = await page.locator('.empty').innerText();
    assert.match(dashboardTCPText, /선택한 프로토콜의 endpoint metric이 없습니다\./);

    await page.screenshot({ path: outputPath, fullPage: false });
    console.log(`[ui-topology-screenshot] PASS ${outputPath} canvases=${stats.canvases} colored_pixels=${stats.coloredPixels}`);
  } finally {
    if (browser) await browser.close();
    await new Promise(resolve => server.close(resolve));
  }
}

main().catch(err => {
  console.error(`[ui-topology-screenshot] FAIL: ${err.stack || err.message}`);
  const launchFailure = String(err.stack || err.message);
  if (isMacSandboxLaunchFailure(err)) {
    console.error('[ui-topology-screenshot] Chromium is present, but this macOS execution sandbox blocked browser launch.');
    console.error('[ui-topology-screenshot] Rerun from a normal local terminal or an enabled browser automation session:');
    console.error('  make ui-topology-screenshot');
    console.error('[ui-topology-screenshot] Or force the local sandbox fallback:');
    console.error('  NEFI_TOPOLOGY_SCREENSHOT_SINGLE_PROCESS=1 make ui-topology-screenshot');
    console.error('[ui-topology-screenshot] Or use an existing browser executable from a normal local terminal:');
    console.error('  NEFI_TOPOLOGY_SCREENSHOT_EXECUTABLE_PATH="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" make ui-topology-screenshot-existing-browser');
  } else if (/Executable doesn't exist|browserType\.launch/.test(launchFailure)) {
    console.error('[ui-topology-screenshot] Install a local Chromium runtime, then rerun:');
    console.error('  make ui-topology-screenshot');
    console.error('[ui-topology-screenshot] Or point to an existing Chromium-based browser executable:');
    console.error('  NEFI_TOPOLOGY_SCREENSHOT_EXECUTABLE_PATH=/path/to/chrome make ui-topology-screenshot-existing-browser');
  }
  process.exit(1);
});
