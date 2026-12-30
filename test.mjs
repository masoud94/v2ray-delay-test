#!/usr/bin/env node
// V2ray config delay tester.
// Downloads configs, tests each one through Xray, writes results to results/.
// Works with Node 18+ and Bun.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { spawn, execFile } from 'node:child_process';

const SOURCE = process.env.SOURCE_URL ||
  'https://raw.githubusercontent.com/MohammadBahemmat/V2ray-Collector/main/all_servers.txt';
const XRAY = process.env.XRAY_BIN || 'xray';
const CONCURRENCY = Number(process.env.CONCURRENCY || 32);
const TIMEOUT = Number(process.env.TIMEOUT_SEC || 6);
const LIMIT = Number(process.env.LIMIT || 0);
const PER_SCHEME = Number(process.env.PER_SCHEME || 0);
const OUT_DIR = process.env.OUT_DIR || 'results';
const MAX_DELAY = Number(process.env.MAX_DELAY_MS || 250);
const PORT_BASE = 21000;
const TEST_URL = 'https://www.gstatic.com/generate_204';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function b64decode(s) {
  return Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
}

function stripBrackets(h) {
  return h.startsWith('[') && h.endsWith(']') ? h.slice(1, -1) : h;
}

function splitHostPort(s) {
  s = s.trim();
  let host, port;
  if (s.startsWith('[')) {
    const i = s.indexOf(']');
    host = s.slice(1, i);
    port = s.slice(i + 2);
  } else {
    const i = s.lastIndexOf(':');
    host = s.slice(0, i);
    port = s.slice(i + 1);
  }
  port = Number(port);
  if (!host || !port) return { error: 'bad address' };
  return { host, port };
}

function buildStream(q, defaultSecurity) {
  const type = (q.get('type') || 'tcp').toLowerCase();
  const network = ({
    tcp: 'raw', raw: 'raw', ws: 'ws', grpc: 'grpc', h2: 'http', http: 'http',
    httpupgrade: 'httpupgrade', xhttp: 'xhttp', splithttp: 'xhttp', kcp: 'kcp',
  })[type] || type;

  const ss = { network };
  const security = (q.get('security') || defaultSecurity || 'none').toLowerCase();
  const sni = q.get('sni') || q.get('peer') || '';

  if (security === 'tls') {
    ss.security = 'tls';
    const tls = {
      allowInsecure: q.get('allowInsecure') === '1' || q.get('insecure') === '1',
      fingerprint: q.get('fp') || 'chrome',
    };
    if (sni) tls.serverName = sni;
    if (q.get('alpn')) tls.alpn = q.get('alpn').split(',');
    ss.tlsSettings = tls;
  } else if (security === 'reality') {
    ss.security = 'reality';
    ss.realitySettings = {
      show: false,
      serverName: sni,
      fingerprint: q.get('fp') || 'chrome',
      publicKey: q.get('pbk') || '',
      shortId: q.get('sid') || '',
      spiderX: q.get('spx') || '',
    };
  } else if (security === 'none') {
    ss.security = 'none';
  } else {
    return { error: `unsupported security: ${security}` };
  }

  if (network === 'ws') {
    ss.wsSettings = { path: q.get('path') || '/' };
    if (q.get('host')) ss.wsSettings.host = q.get('host');
  } else if (network === 'grpc') {
    ss.grpcSettings = {
      serviceName: q.get('serviceName') || q.get('path') || '',
      multiMode: q.get('mode') === 'multi',
    };
    if (q.get('authority')) ss.grpcSettings.authority = q.get('authority');
  } else if (network === 'http') {
    return { error: 'http/h2 transport removed in xray v26' };
  } else if (network === 'httpupgrade') {
    ss.httpupgradeSettings = { path: q.get('path') || '/' };
    if (q.get('host')) ss.httpupgradeSettings.host = q.get('host');
  } else if (network === 'xhttp') {
    ss.xhttpSettings = { path: q.get('path') || '/', mode: q.get('mode') || 'auto' };
    if (q.get('host')) ss.xhttpSettings.host = q.get('host');
  } else if (network === 'kcp') {
    ss.kcpSettings = { header: { type: q.get('headerType') || 'none' } };
    if (q.get('seed')) ss.kcpSettings.seed = q.get('seed');
  } else if (network === 'raw') {
    if ((q.get('headerType') || '').toLowerCase() === 'http') {
      ss.rawSettings = {
        header: {
          type: 'http',
          request: {
            path: [q.get('path') || '/'],
            headers: { Host: q.get('host') ? [q.get('host')] : [] },
          },
        },
      };
    }
  } else {
    return { error: `unsupported network: ${network}` };
  }

  return { ss, network };
}

function parseVless(line) {
  const u = new URL(line);
  const host = stripBrackets(u.hostname);
  const port = Number(u.port) || 443;
  const q = u.searchParams;
  const r = buildStream(q, 'none');
  if (r.error) return r;
  let flow = q.get('flow') || '';
  if (flow && r.network !== 'raw') flow = '';
  return {
    protocol: 'vless',
    server: `${host}:${port}`,
    outbound: {
      protocol: 'vless',
      settings: {
        address: host,
        port,
        id: decodeURIComponent(u.username),
        encryption: q.get('encryption') || 'none',
        flow,
      },
      streamSettings: r.ss,
    },
  };
}

function parseTrojan(line) {
  const u = new URL(line);
  const host = stripBrackets(u.hostname);
  const port = Number(u.port) || 443;
  const r = buildStream(u.searchParams, 'tls');
  if (r.error) return r;
  return {
    protocol: 'trojan',
    server: `${host}:${port}`,
    outbound: {
      protocol: 'trojan',
      settings: { address: host, port, password: decodeURIComponent(u.username) },
      streamSettings: r.ss,
    },
  };
}

function parseVmess(line) {
  const raw = line.slice('vmess://'.length).split('#')[0].trim();
  let c;
  try {
    c = JSON.parse(b64decode(raw));
  } catch {
    return { error: 'bad vmess base64/json' };
  }
  const host = String(c.add || '').trim();
  const port = Number(c.port);
  if (!host || !port || !c.id) return { error: 'bad vmess fields' };

  const type = String(c.net || 'tcp').toLowerCase();
  const network = ({ tcp: 'raw', raw: 'raw', ws: 'ws', grpc: 'grpc', h2: 'http', http: 'http', httpupgrade: 'httpupgrade', xhttp: 'xhttp', kcp: 'kcp' })[type] || type;
  const ss = { network };
  const tls = String(c.tls || '').toLowerCase();
  if (tls === 'tls') {
    ss.security = 'tls';
    ss.tlsSettings = {
      serverName: c.sni || c.host || host,
      fingerprint: c.fp || 'chrome',
      allowInsecure: false,
    };
    if (c.alpn) ss.tlsSettings.alpn = String(c.alpn).split(',');
  } else {
    ss.security = 'none';
  }

  if (network === 'ws') {
    ss.wsSettings = { path: c.path || '/' };
    if (c.host) ss.wsSettings.host = c.host;
  } else if (network === 'grpc') {
    ss.grpcSettings = { serviceName: c.path || '' };
  } else if (network === 'http') {
    return { error: 'http/h2 transport removed in xray v26' };
  } else if (network === 'raw') {
    if (String(c.type || '').toLowerCase() === 'http') {
      ss.rawSettings = {
        header: {
          type: 'http',
          request: {
            path: [c.path || '/'],
            headers: { Host: c.host ? [c.host] : [] },
          },
        },
      };
    }
  } else if (network === 'kcp') {
    ss.kcpSettings = { header: { type: c.type || 'none' } };
  } else {
    return { error: `unsupported network: ${network}` };
  }

  return {
    protocol: 'vmess',
    server: `${host}:${port}`,
    outbound: {
      protocol: 'vmess',
      settings: { address: host, port, id: c.id, security: c.scy || 'auto' },
      streamSettings: ss,
    },
  };
}

function parseShadowsocks(line) {
  let body = line.slice('ss://'.length);
  const hashIdx = body.indexOf('#');
  if (hashIdx >= 0) body = body.slice(0, hashIdx);
  let query = '';
  const qi = body.indexOf('?');
  if (qi >= 0) {
    query = body.slice(qi + 1);
    body = body.slice(0, qi);
  }
  if (query.includes('plugin=')) return { error: 'ss plugin not supported' };

  let method, password, hostport;
  const at = body.lastIndexOf('@');
  if (at >= 0) {
    const userinfo = body.slice(0, at);
    let decoded;
    try {
      decoded = decodeURIComponent(userinfo);
    } catch {
      decoded = userinfo;
    }
    if (!decoded.includes(':')) {
      try {
        decoded = b64decode(userinfo);
      } catch {}
    }
    if (!decoded.includes(':')) return { error: 'bad ss userinfo' };
    const i = decoded.indexOf(':');
    method = decoded.slice(0, i);
    password = decoded.slice(i + 1);
    hostport = body.slice(at + 1);
  } else {
    let decoded;
    try {
      decoded = b64decode(body);
    } catch {
      return { error: 'bad ss base64' };
    }
    const a2 = decoded.lastIndexOf('@');
    const c = decoded.indexOf(':');
    if (a2 < 0 || c < 0) return { error: 'bad ss' };
    method = decoded.slice(0, c);
    password = decoded.slice(c + 1, a2);
    hostport = decoded.slice(a2 + 1);
  }

  const hp = splitHostPort(hostport);
  if (hp.error) return { error: `ss: ${hp.error}` };
  return {
    protocol: 'ss',
    server: `${hp.host}:${hp.port}`,
    outbound: {
      protocol: 'shadowsocks',
      settings: { address: hp.host, port: hp.port, method, password },
    },
  };
}

function parseSocks(line) {
  let body = line.slice(line.indexOf('://') + 3);
  const hashIdx = body.indexOf('#');
  if (hashIdx >= 0) body = body.slice(0, hashIdx);
  const qi = body.indexOf('?');
  if (qi >= 0) body = body.slice(0, qi);

  let user = '', pass = '', hostport = body;
  const at = body.lastIndexOf('@');
  if (at >= 0) {
    const userinfo = body.slice(0, at);
    let decoded;
    try {
      decoded = decodeURIComponent(userinfo);
    } catch {
      decoded = userinfo;
    }
    if (!decoded.includes(':')) {
      try {
        decoded = b64decode(userinfo);
      } catch {}
    }
    if (decoded.includes(':')) {
      const i = decoded.indexOf(':');
      user = decoded.slice(0, i);
      pass = decoded.slice(i + 1);
    }
    hostport = body.slice(at + 1);
  }
  const hp = splitHostPort(hostport);
  if (hp.error) return { error: `socks: ${hp.error}` };
  return {
    protocol: 'socks',
    server: `${hp.host}:${hp.port}`,
    outbound: {
      protocol: 'socks',
      settings: { address: hp.host, port: hp.port, user, pass },
    },
  };
}

function parseLine(line) {
  const scheme = line.slice(0, line.indexOf('://')).toLowerCase();
  try {
    if (scheme === 'vless') return parseVless(line);
    if (scheme === 'vmess') return parseVmess(line);
    if (scheme === 'trojan') return parseTrojan(line);
    if (scheme === 'ss') return parseShadowsocks(line);
    if (scheme === 'socks') return parseSocks(line);
    return { error: `unsupported scheme: ${scheme}` };
  } catch (e) {
    return { error: `parse error: ${e.message}` };
  }
}

function waitPort(port, timeoutMs) {
  const start = Date.now();
  return new Promise((resolve) => {
    const tryOnce = () => {
      const s = net.connect(port, '127.0.0.1');
      const done = (ok) => {
        s.destroy();
        if (ok) return resolve(true);
        if (Date.now() - start > timeoutMs) return resolve(false);
        setTimeout(tryOnce, 60);
      };
      s.once('connect', () => done(true));
      s.once('error', () => done(false));
    };
    tryOnce();
  });
}

function runCurl(proxyPort) {
  return new Promise((resolve) => {
    execFile(
      'curl',
      [
        '-s', '-o', os.devNull,
        '-w', '%{http_code} %{time_total}',
        '-x', `http://127.0.0.1:${proxyPort}`,
        '--max-time', String(TIMEOUT),
        TEST_URL,
      ],
      { timeout: TIMEOUT * 1000 + 2000 },
      (err, stdout) => {
        const parts = String(stdout || '').trim().split(/\s+/);
        const code = Number(parts[0]) || 0;
        const ms = Math.round((Number(parts[1]) || 0) * 1000);
        resolve({ code, ms });
      },
    );
  });
}

async function testOne(item, port, tmpDir, workerId) {
  const cfgFile = path.join(tmpDir, `cfg-${workerId}.json`);
  fs.writeFileSync(cfgFile, JSON.stringify({
    log: { loglevel: process.env.DEBUG === '1' ? 'warning' : 'none' },
    inbounds: [{ listen: '127.0.0.1', port, protocol: 'http', settings: {} }],
    outbounds: [item.outbound],
  }));

  const child = spawn(XRAY, ['run', '-c', cfgFile], { stdio: ['ignore', 'pipe', 'pipe'] });
  let exited = false;
  let errText = '';
  const cap = (d) => { if (errText.length < 4000) errText += d.toString(); };
  child.stdout.on('data', cap);
  child.stderr.on('data', cap);
  child.on('exit', () => { exited = true; });
  child.on('error', (e) => { exited = true; errText += e.message; });

  try {
    const ready = await waitPort(port, 2500);
    if (!ready) {
      if (process.env.DEBUG === '1') console.log(`[debug] exited=${exited} ${item.server}\n${errText.slice(0, 1200)}`);
      return { status: exited ? 'invalid-config' : 'xray-start-failed', delay: null };
    }
    const { code, ms } = await runCurl(port);
    if (code === 204 || code === 200) return { status: 'ok', delay: ms };
    if (code === 0) return { status: 'timeout', delay: null };
    return { status: `failed(HTTP ${code})`, delay: null };
  } finally {
    try { child.kill('SIGKILL'); } catch {}
    await sleep(40);
  }
}

async function main() {
  console.log(`Fetching configs from ${SOURCE}`);
  const res = await fetch(SOURCE, { signal: AbortSignal.timeout(60000) });
  if (!res.ok) throw new Error(`fetch failed: HTTP ${res.status}`);
  let text = await res.text();
  text = text.replace(/&amp;/g, '&').replace(/\r/g, '');

  const all = text.split('\n').map((l) => l.trim()).filter((l) => l && l.includes('://') && !l.startsWith('#'));
  let lines = all;
  if (PER_SCHEME > 0) {
    // Take the first N configs of each scheme (useful for quick manual checks).
    const counts = {};
    lines = all.filter((l) => {
      const s = l.slice(0, l.indexOf('://')).toLowerCase();
      counts[s] = (counts[s] || 0) + 1;
      return counts[s] <= PER_SCHEME;
    });
  } else if (LIMIT > 0) {
    lines = all.slice(0, LIMIT);
  }
  console.log(`Testing ${lines.length} configs, concurrency ${CONCURRENCY}, timeout ${TIMEOUT}s`);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'v2test-'));
  const results = new Array(lines.length);
  let next = 0;
  let doneCount = 0;

  async function worker(workerId) {
    while (true) {
      const idx = next++;
      if (idx >= lines.length) return;
      const line = lines[idx];
      const parsed = parseLine(line);
      let result;
      if (parsed.error) {
        result = { status: 'unsupported', detail: parsed.error, delay: null, protocol: line.slice(0, line.indexOf('://')), server: '' };
      } else {
        const port = PORT_BASE + (idx % 20000);
        const r = await testOne(parsed, port, tmpDir, workerId);
        result = { status: r.status, delay: r.delay, protocol: parsed.protocol, server: parsed.server };
      }
      results[idx] = { line, ...result };
      doneCount++;
      if (doneCount % 25 === 0 || doneCount === lines.length) {
        const ok = results.filter((x) => x && x.status === 'ok').length;
        console.log(`Progress: ${doneCount}/${lines.length} (working: ${ok})`);
      }
    }
  }

  await Promise.all(Array.from({ length: CONCURRENCY }, (_, i) => worker(i)));
  try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}

  const workingAll = results.filter((r) => r.status === 'ok').sort((a, b) => a.delay - b.delay);
  const working = workingAll.filter((r) => r.delay < MAX_DELAY);
  const unsupported = results.filter((r) => r.status === 'unsupported');
  const failed = results.filter((r) => r.status !== 'ok' && r.status !== 'unsupported');
  const now = new Date().toISOString().replace(/\.\d+Z$/, 'Z');

  fs.mkdirSync(OUT_DIR, { recursive: true });

  const configsOut = [
    '# V2ray delay test results',
    `# Updated (UTC): ${now}`,
    `# Source: ${SOURCE}`,
    '# Tested from: GitHub Actions runner (outside Iran)',
    `# Test URL: ${TEST_URL}`,
    `# Working (delay < ${MAX_DELAY} ms): ${working.length} / ${results.length} configs, sorted by delay (lowest first)`,
    '',
    ...working.map((r) => r.line),
    '',
  ].join('\n');
  fs.writeFileSync(path.join(OUT_DIR, 'configs.txt'), configsOut);

  const statusStats = {};
  for (const r of failed) statusStats[r.status] = (statusStats[r.status] || 0) + 1;

  const reportOut = [
    '# V2ray delay test report',
    `Updated (UTC): ${now}`,
    `Source: ${SOURCE}`,
    'Tested from: GitHub Actions runner (outside Iran). Delay is NOT measured with Iranian internet.',
    `Test URL: ${TEST_URL}`,
    `Configs tested: ${results.length} | Working (< ${MAX_DELAY} ms): ${working.length} | Failed: ${failed.length} | Unsupported: ${unsupported.length}`,
    `Working but over ${MAX_DELAY} ms (removed from list): ${workingAll.length - working.length}`,
    '',
    `# Working configs with delay < ${MAX_DELAY} ms (sorted by delay)`,
    '# rank | delay(ms) | protocol | server',
    ...working.map((r, i) => `${i + 1} | ${r.delay} | ${r.protocol} | ${r.server}`),
    '',
    '# Failed / unreachable summary',
    ...Object.entries(statusStats).map(([k, v]) => `${k}: ${v}`),
    '',
    '# Unsupported configs (skipped)',
    ...unsupported.map((r) => `${r.protocol}: ${r.detail}`).slice(0, 200),
    '',
  ].join('\n');
  fs.writeFileSync(path.join(OUT_DIR, 'report.txt'), reportOut);

  console.log(`Done. Working: ${working.length}/${results.length}. Files: ${path.join(OUT_DIR, 'configs.txt')}, ${path.join(OUT_DIR, 'report.txt')}`);
}

main().catch((e) => {
  console.error('Fatal:', e);
  process.exit(1);
});
