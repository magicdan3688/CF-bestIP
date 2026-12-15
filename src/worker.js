import { BEST_DATA } from './best-data.js';

const ISP_LABELS = {
  CM: '移动',
  CU: '联通',
  CT: '电信',
  ALL: '优选',
};

const VALID_PROTOCOLS = new Set(['vless-ws', 'vless-xhttp', 'vless-grpc', 'anytls']);

function toBase64Utf8(str) {
  const bytes = new TextEncoder().encode(str);
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

function formatHostForUri(host) {
  const clean = String(host || '').trim();
  if (clean.includes(':') && !clean.startsWith('[')) {
    return `[${clean}]`;
  }
  return clean;
}

function parseBool(value, defaultVal) {
  if (value === null || value === undefined || value === '') return defaultVal;
  const v = String(value).toLowerCase();
  return v === '1' || v === 'true' || v === 'yes' || v === 'on';
}

function parseNumber(value, defaultVal, min = 0, max = 100000) {
  if (value === null || value === undefined || value === '') return defaultVal;
  const n = Number(value);
  if (!Number.isFinite(n)) return defaultVal;
  return Math.min(max, Math.max(min, n));
}

function isIPv6Host(host) {
  return host.includes(':');
}

// 过滤容易对普通自定义域名返回 403 Forbidden 的 CF 专用/Enterprise 段（如 198.41.x.x、162.158/159.x.x）
function isBlockedSpecialCfIp(ip) {
  return (
    ip.startsWith('198.41.') ||
    ip.startsWith('162.158.') ||
    ip.startsWith('162.159.')
  );
}

function matchIsp(itemIsp, allowedIsps) {
  if (!allowedIsps || allowedIsps.size === 0 || allowedIsps.has('ALL')) return true;
  const code = String(itemIsp || 'ALL').toUpperCase();
  if (code === 'ALL') return true;
  return allowedIsps.has(code);
}

// 实时拉取 HostMonit 三网动态优选 IP
async function fetchHostMonitLive({ ipv4, ipv6, allowedIsps }) {
  const lineToCode = { CM: 'CM', CU: 'CU', CT: 'CT' };
  const fetchOne = async (isV6) => {
    try {
      const payload = isV6 ? { key: 'iDetkOys', type: 'v6' } : { key: 'iDetkOys' };
      const res = await fetch('https://api.hostmonit.com/get_optimization_ip', {
        method: 'POST',
        headers: {
          'User-Agent': 'Mozilla/5.0',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(payload),
      });
      if (!res.ok) return [];
      const data = await res.json();
      if (!data || data.code !== 200 || !Array.isArray(data.info)) return [];

      const out = [];
      for (const entry of data.info) {
        const ip = String(entry?.ip || '').trim();
        const isp = lineToCode[String(entry?.line || '').toUpperCase()] || 'ALL';
        if (!ip || isBlockedSpecialCfIp(ip) || !matchIsp(isp, allowedIsps)) continue;
        const colo = entry?.colo && entry.colo !== 'Default' ? String(entry.colo) : 'Live';
        out.push({
          host: ip,
          port: 443,
          isp,
          colo,
          latencyMs: Number(entry?.latency) || 0,
          speedMbps: 0,
          label: `${ISP_LABELS[isp] || '优选'}${isV6 ? 'v6' : ''}-${colo}`,
          kind: 'live',
        });
      }
      return out;
    } catch {
      return [];
    }
  };

  const tasks = [];
  if (ipv4) tasks.push(fetchOne(false));
  if (ipv6) tasks.push(fetchOne(true));
  const chunks = await Promise.all(tasks);
  return chunks.flat();
}

// 解析自定义远程优选 IP 文本（支持 ip、ip:port、ip:port#备注、[ipv6]:port#备注）
async function fetchCustomList(customUrl, defaultPort) {
  if (!customUrl) return [];
  try {
    const u = new URL(customUrl);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return [];
    const res = await fetch(u.toString(), {
      headers: { 'User-Agent': 'CF-bestIP/1.0' },
    });
    if (!res.ok) return [];
    const text = await res.text();
    const lines = text.split(/\r?\n/);
    const out = [];
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#') || line.startsWith('//')) continue;
      let addrPart = line;
      let remark = '';
      const hashIdx = line.indexOf('#');
      if (hashIdx !== -1) {
        addrPart = line.slice(0, hashIdx).trim();
        remark = line.slice(hashIdx + 1).trim();
      }
      let host = addrPart;
      let port = defaultPort;

      if (addrPart.startsWith('[')) {
        const endBracket = addrPart.indexOf(']');
        if (endBracket !== -1) {
          host = addrPart.slice(1, endBracket);
          const rest = addrPart.slice(endBracket + 1);
          if (rest.startsWith(':')) {
            const p = Number(rest.slice(1));
            if (Number.isInteger(p) && p > 0 && p <= 65535) port = p;
          }
        }
      } else {
        const colonCount = (addrPart.match(/:/g) || []).length;
        if (colonCount === 1) {
          const [h, pStr] = addrPart.split(':');
          host = h.trim();
          const p = Number(pStr);
          if (Number.isInteger(p) && p > 0 && p <= 65535) port = p;
        }
      }

      if (!host) continue;
      out.push({
        host,
        port,
        isp: 'ALL',
        colo: 'Custom',
        latencyMs: 0,
        speedMbps: 0,
        label: remark || `自定义-${host}`,
        kind: 'custom',
      });
    }
    return out;
  } catch {
    return [];
  }
}

// 聚合优选端点列表
async function collectEndpoints(params) {
  const includeTested = parseBool(params.get('tested'), true);
  const includeDomains = parseBool(params.get('domains'), true);
  const includeLive = parseBool(params.get('live'), true);
  const ipv4 = parseBool(params.get('ipv4'), true);
  const ipv6 = parseBool(params.get('ipv6'), false);
  const maxDelay = parseNumber(params.get('maxDelay'), 350, 0, 10000);
  const minSpeed = parseNumber(params.get('minSpeed'), 0, 0, 1000);
  const limit = parseNumber(params.get('limit'), 40, 1, 200);
  const defaultPort = parseNumber(params.get('port'), 443, 1, 65535);
  const customUrl = (params.get('customUrl') || '').trim();

  const ispRaw = (params.get('isp') || 'ALL').toUpperCase();
  const allowedIsps = new Set(
    ispRaw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
  );

  const merged = [];

  // 1. 经过 GitHub Actions 真实链路复验与测速的优选 IP（最高优先级）
  if (includeTested && Array.isArray(BEST_DATA.ips)) {
    for (const item of BEST_DATA.ips) {
      if (!item.ip || isBlockedSpecialCfIp(item.ip)) continue;
      if (isIPv6Host(item.ip) && !ipv6) continue;
      if (!isIPv6Host(item.ip) && !ipv4) continue;
      if (!matchIsp(item.isp, allowedIsps)) continue;
      if (maxDelay > 0 && item.latencyMs > 0 && item.latencyMs > maxDelay) continue;
      if (minSpeed > 0 && item.speedMbps < minSpeed) continue;

      const ispName = ISP_LABELS[item.isp] || '优选';
      const metrics = [
        item.colo || 'CF',
        item.latencyMs ? `${item.latencyMs}ms` : '',
        item.speedMbps ? `${item.speedMbps}MB/s` : '',
      ]
        .filter(Boolean)
        .join('·');

      merged.push({
        host: item.ip,
        port: defaultPort || item.port || 443,
        isp: item.isp || 'ALL',
        colo: item.colo || 'CF',
        latencyMs: item.latencyMs || 0,
        speedMbps: item.speedMbps || 0,
        label: `${ispName}-${metrics}`,
        kind: 'tested',
      });
    }
  }

  // 2. 经过链路复验的优选域名
  if (includeDomains && Array.isArray(BEST_DATA.domains)) {
    for (const d of BEST_DATA.domains) {
      if (!d.domain) continue;
      if (!matchIsp(d.isp, allowedIsps)) continue;
      if (maxDelay > 0 && d.latencyMs > 0 && d.latencyMs > maxDelay) continue;
      const suffix = d.latencyMs ? `·${d.latencyMs}ms` : '';
      merged.push({
        host: d.domain,
        port: defaultPort,
        isp: d.isp || 'ALL',
        colo: d.colo || 'CF',
        latencyMs: d.latencyMs || 0,
        speedMbps: 0,
        label: `${d.name || d.domain}${suffix}`,
        kind: 'domain',
      });
    }
  }

  // 3. 实时三网动态优选 IP（HostMonit） + 自定义 URL（并行拉取）
  const [liveList, customList] = await Promise.all([
    includeLive ? fetchHostMonitLive({ ipv4, ipv6, allowedIsps }) : Promise.resolve([]),
    customUrl ? fetchCustomList(customUrl, defaultPort) : Promise.resolve([]),
  ]);

  for (const item of liveList) {
    merged.push({ ...item, port: defaultPort });
  }
  for (const item of customList) {
    merged.push(item);
  }

  // 按 host:port 去重，保留优先级最高（先出现）的条目
  const seen = new Set();
  const deduped = [];
  for (const item of merged) {
    const key = `${item.host.toLowerCase()}:${item.port}`;
    if (seen.has(key)) continue;
    seen.add(key);
    deduped.push(item);
    if (deduped.length >= limit) break;
  }

  return deduped;
}

// 生成单条节点 URI（Sub-Store 原生兼容）
function buildNodeUri(protocol, ep, cfg, index) {
  const addr = formatHostForUri(ep.host);
  const port = ep.port || cfg.port;
  const idx = String(index + 1).padStart(2, '0');
  const tagMap = {
    'vless-ws': 'WS',
    'vless-xhttp': 'XHTTP',
    'vless-grpc': 'gRPC',
    anytls: 'AnyTLS',
  };
  const nodeName = `${cfg.prefix ? `${cfg.prefix}-` : ''}${tagMap[protocol]}-${ep.label}-${idx}`;
  const encodedName = encodeURIComponent(nodeName);

  if (protocol === 'vless-ws') {
    const q = new URLSearchParams({
      encryption: cfg.encryption || 'none',
      security: 'tls',
      sni: cfg.sni,
      fp: cfg.fp,
      type: 'ws',
      host: cfg.hostHeader,
      path: cfg.wsPath,
    });
    if (cfg.alpn) q.set('alpn', cfg.alpn);
    if (cfg.insecure) q.set('allowInsecure', '1');
    return `vless://${encodeURIComponent(cfg.uuid)}@${addr}:${port}?${q.toString()}#${encodedName}`;
  }

  if (protocol === 'vless-xhttp') {
    const q = new URLSearchParams({
      encryption: cfg.encryption || 'none',
      security: 'tls',
      sni: cfg.sni,
      fp: cfg.fp,
      type: 'xhttp',
      host: cfg.hostHeader,
      path: cfg.xhttpPath,
      mode: cfg.xhttpMode,
    });
    if (cfg.extra) q.set('extra', cfg.extra);
    if (cfg.alpn) q.set('alpn', cfg.alpn);
    if (cfg.insecure) q.set('allowInsecure', '1');
    return `vless://${encodeURIComponent(cfg.uuid)}@${addr}:${port}?${q.toString()}#${encodedName}`;
  }

  if (protocol === 'vless-grpc') {
    const q = new URLSearchParams({
      encryption: cfg.encryption || 'none',
      security: 'tls',
      sni: cfg.sni,
      fp: cfg.fp,
      type: 'grpc',
      serviceName: cfg.grpcService,
      mode: 'gun',
    });
    if (cfg.alpn) q.set('alpn', cfg.alpn);
    if (cfg.insecure) q.set('allowInsecure', '1');
    return `vless://${encodeURIComponent(cfg.uuid)}@${addr}:${port}?${q.toString()}#${encodedName}`;
  }

  if (protocol === 'anytls') {
    const q = new URLSearchParams({
      sni: cfg.sni,
      fp: cfg.fp,
    });
    if (cfg.alpn) q.set('alpn', cfg.alpn);
    if (cfg.insecure) q.set('insecure', '1');
    return `anytls://${encodeURIComponent(cfg.password)}@${addr}:${port}?${q.toString()}#${encodedName}`;
  }

  return '';
}

async function handleSubRequest(request, url) {
  const params = url.searchParams;
  const host = (params.get('host') || params.get('domain') || '').trim();
  const sni = (params.get('sni') || host).trim();
  const hostHeader = (params.get('hostHeader') || host).trim();
  const uuid = (params.get('uuid') || '').trim();
  const password = (params.get('password') || params.get('pwd') || uuid).trim();
  const port = parseNumber(params.get('port'), 443, 1, 65535);
  const fp = (params.get('fp') || 'chrome').trim();
  const alpn = (params.get('alpn') || '').trim();
  const encryption = (params.get('encryption') || 'none').trim();
  const extra = (params.get('extra') || '').trim();
  const insecure = parseBool(params.get('insecure'), false);
  const wsPath = (params.get('wsPath') || params.get('path') || '/?ed=2560').trim();
  const xhttpPath = (params.get('xhttpPath') || '/xhttp').trim();
  const xhttpMode = (params.get('xhttpMode') || 'auto').trim();
  const grpcService = (params.get('grpcService') || 'grpc').trim();
  const prefix = (params.get('prefix') || '').trim();
  const format = (params.get('format') || 'base64').toLowerCase();

  const protocolsRaw = (params.get('protocols') || 'vless-ws').toLowerCase();
  const protocols = protocolsRaw
    .split(',')
    .map((p) => p.trim())
    .filter((p) => VALID_PROTOCOLS.has(p));

  if (protocols.length === 0) {
    return new Response('Invalid protocols parameter. Supported: vless-ws, vless-xhttp, vless-grpc, anytls', {
      status: 400,
      headers: { 'Content-Type': 'text/plain; charset=utf-8' },
    });
  }

  if (!host) {
    return new Response('Missing required parameter: host (your backend domain / SNI)', {
      status: 400,
      headers: { 'Content-Type': 'text/plain; charset=utf-8' },
    });
  }

  const needsUuid = protocols.some((p) => p.startsWith('vless-'));
  const needsPassword = protocols.includes('anytls');
  if (needsUuid && !uuid) {
    return new Response('Missing required parameter: uuid (required for VLESS protocols)', {
      status: 400,
      headers: { 'Content-Type': 'text/plain; charset=utf-8' },
    });
  }
  if (needsPassword && !password) {
    return new Response('Missing required parameter: password (required for AnyTLS)', {
      status: 400,
      headers: { 'Content-Type': 'text/plain; charset=utf-8' },
    });
  }

  const endpoints = await collectEndpoints(params);
  if (endpoints.length === 0) {
    return new Response('No endpoints matched your filter criteria.', {
      status: 404,
      headers: { 'Content-Type': 'text/plain; charset=utf-8' },
    });
  }

  const cfg = {
    sni,
    hostHeader,
    uuid,
    password,
    port,
    fp,
    alpn,
    encryption,
    extra,
    insecure,
    wsPath,
    xhttpPath,
    xhttpMode,
    grpcService,
    prefix,
  };

  const uris = [];
  for (const proto of protocols) {
    endpoints.forEach((ep, idx) => {
      const uri = buildNodeUri(proto, ep, cfg, idx);
      if (uri) uris.push(uri);
    });
  }

  const plainText = uris.join('\n');
  const body = format === 'raw' || format === 'text' ? plainText : toBase64Utf8(plainText);

  return new Response(body, {
    status: 200,
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'no-store, max-age=0',
      'Profile-Update-Interval': '6',
      'Access-Control-Allow-Origin': '*',
      'X-CF-BestIP-Count': String(uris.length),
      'X-CF-BestIP-Updated': BEST_DATA.updatedAt || '',
    },
  });
}

async function handleIpsTxt(url) {
  const endpoints = await collectEndpoints(url.searchParams);
  const lines = [
    `# CF-bestIP | Updated: ${BEST_DATA.updatedAt} | Count: ${endpoints.length}`,
    ...endpoints.map((ep) => `${formatHostForUri(ep.host)}:${ep.port}#${ep.label}`),
  ];
  return new Response(lines.join('\n') + '\n', {
    status: 200,
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'no-store',
      'Access-Control-Allow-Origin': '*',
    },
  });
}

function handleIpsJson() {
  return new Response(JSON.stringify(BEST_DATA, null, 2), {
    status: 200,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'Access-Control-Allow-Origin': '*',
    },
  });
}

function renderHtml(origin) {
  const ips = Array.isArray(BEST_DATA.ips) ? BEST_DATA.ips : [];
  const domains = Array.isArray(BEST_DATA.domains) ? BEST_DATA.domains : [];
  const minLatency = ips.length ? Math.min(...ips.map((i) => i.latencyMs || 999)) : 0;
  const maxSpeed = ips.length ? Math.max(...ips.map((i) => i.speedMbps || 0)) : 0;

  const ipRows = ips.length
    ? ips
        .map(
          (item, i) => `
          <tr>
            <td>${i + 1}</td>
            <td class="mono">${item.ip}:${item.port || 443}</td>
            <td><span class="tag">${ISP_LABELS[item.isp] || item.isp || '优选'}</span></td>
            <td><span class="tag colo">${item.colo || 'CF'}</span></td>
            <td class="${item.latencyMs <= 120 ? 'good' : item.latencyMs <= 220 ? 'warn' : 'bad'}">${item.latencyMs} ms</td>
            <td>${item.lossRate ?? 0}%</td>
            <td class="speed">${item.speedMbps} MB/s</td>
          </tr>`
        )
        .join('')
    : `<tr><td colspan="7" class="empty">尚未运行测速任务，推送后等待 GitHub Actions 自动执行或手动触发即可填充实测数据（当前可直接使用实时三网接口与优选域名）。</td></tr>`;

  const domainBadges = domains
    .map(
      (d) =>
        `<span class="domain-chip">${d.name} <code class="mono">${d.domain}</code>${d.latencyMs ? ` <em>${d.latencyMs}ms</em>` : ''}</span>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>CF-bestIP · 优选 IP 与 Sub-Store 订阅中心</title>
  <style>
    :root {
      --bg: #0b1020;
      --card: #121933;
      --card-2: #182142;
      --border: #26335e;
      --text: #e6ecff;
      --muted: #8ea0c9;
      --accent: #4f8cff;
      --accent-2: #22c55e;
      --warn: #f59e0b;
      --danger: #ef4444;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif;
      background: radial-gradient(circle at top right, #16224a 0%, var(--bg) 55%);
      color: var(--text);
      line-height: 1.55;
    }
    .wrap { max-width: 1080px; margin: 0 auto; padding: 28px 18px 60px; }
    header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 22px; }
    h1 { margin: 0; font-size: 26px; letter-spacing: 0.3px; }
    .sub-title { color: var(--muted); font-size: 13px; margin-top: 4px; }
    .pill { background: rgba(79,140,255,.15); border: 1px solid rgba(79,140,255,.35); color: #9fc0ff; padding: 6px 12px; border-radius: 999px; font-size: 12px; }
    .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 20px; }
    .stat { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; }
    .stat .k { font-size: 12px; color: var(--muted); }
    .stat .v { font-size: 22px; font-weight: 700; margin-top: 4px; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 20px; margin-bottom: 20px; }
    .card h2 { margin: 0 0 14px; font-size: 17px; display: flex; align-items: center; gap: 8px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
    label.field { display: flex; flex-direction: column; gap: 6px; font-size: 13px; color: var(--muted); }
    input[type="text"], input[type="number"], select {
      background: var(--card-2); border: 1px solid var(--border); color: var(--text);
      padding: 9px 11px; border-radius: 8px; font-size: 13px; outline: none;
    }
    input:focus, select:focus { border-color: var(--accent); }
    .checks { display: flex; flex-wrap: wrap; gap: 10px 18px; margin: 12px 0; }
    .checks label { display: inline-flex; align-items: center; gap: 6px; font-size: 13px; cursor: pointer; }
    .btn-row { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 16px; }
    button {
      border: none; border-radius: 8px; padding: 9px 16px; font-size: 13px; font-weight: 600;
      cursor: pointer; transition: transform .1s ease, opacity .15s ease;
    }
    button:active { transform: scale(.98); }
    .btn-primary { background: var(--accent); color: #fff; }
    .btn-green { background: var(--accent-2); color: #06210f; }
    .btn-ghost { background: var(--card-2); color: var(--text); border: 1px solid var(--border); }
    .out-box { margin-top: 16px; display: grid; gap: 10px; }
    .out-row { display: flex; gap: 8px; align-items: center; }
    .out-row input { flex: 1; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
    .import-box {
      background: rgba(79,140,255,.08);
      border: 1px dashed rgba(79,140,255,.45);
      border-radius: 10px;
      padding: 12px 14px;
      margin-bottom: 16px;
    }
    .import-box .tip { font-size: 12px; color: var(--muted); margin-bottom: 8px; }
    .import-row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    .import-row input { flex: 1; min-width: 240px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
    pre.preview {
      margin: 12px 0 0; padding: 12px; border-radius: 10px; background: #080d1a;
      border: 1px solid var(--border); max-height: 240px; overflow: auto;
      font-size: 12px; color: #b8cdfc; display: none; white-space: pre-wrap; word-break: break-all;
    }
    .table-wrap { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid rgba(38,51,94,.7); }
    th { color: var(--muted); font-weight: 600; font-size: 12px; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    .tag { display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 12px; background: rgba(79,140,255,.16); color: #a7c5ff; }
    .tag.colo { background: rgba(34,197,94,.16); color: #86efac; }
    .good { color: #4ade80; font-weight: 600; }
    .warn { color: #fbbf24; font-weight: 600; }
    .bad { color: #f87171; font-weight: 600; }
    .speed { color: #60a5fa; font-weight: 600; }
    .empty { text-align: center; color: var(--muted); padding: 24px 10px; }
    .domains { display: flex; flex-wrap: wrap; gap: 8px; }
    .domain-chip { background: var(--card-2); border: 1px solid var(--border); padding: 6px 10px; border-radius: 8px; font-size: 12px; }
    .domain-chip code { color: #9fc0ff; margin-left: 4px; }
    .domain-chip em { color: #4ade80; font-style: normal; margin-left: 4px; }
    .toast { position: fixed; right: 20px; bottom: 20px; background: #1e293b; border: 1px solid var(--accent); color: #fff; padding: 10px 16px; border-radius: 10px; font-size: 13px; opacity: 0; pointer-events: none; transition: opacity .2s; }
    .toast.show { opacity: 1; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>CF-bestIP 优选订阅中心</h1>
        <div class="sub-title">自动链路复验 + 测速筛选 + Sub-Store 通用订阅（VLESS WS / XHTTP / gRPC / AnyTLS）</div>
      </div>
      <div class="pill">更新于：${BEST_DATA.updatedAt || '尚未同步'}</div>
    </header>

    <section class="stats">
      <div class="stat"><div class="k">实测优选 IP</div><div class="v">${ips.length}</div></div>
      <div class="stat"><div class="k">存活优选域名</div><div class="v">${domains.length}</div></div>
      <div class="stat"><div class="k">最低平均延迟</div><div class="v">${minLatency ? `${minLatency} ms` : '-'}</div></div>
      <div class="stat"><div class="k">最高下载速度</div><div class="v">${maxSpeed ? `${maxSpeed} MB/s` : '-'}</div></div>
    </section>

    <section class="card">
      <h2>Sub-Store 通用订阅生成器</h2>
      <div class="import-box">
        <div class="tip">已有旧订阅链接或单条节点？粘贴下方即可自动识别并回填端口、UUID、协议与各项勾选状态，改完直接生成新链接：</div>
        <div class="import-row">
          <input id="importUrl" type="text" placeholder="粘贴已有 /sub?... 订阅链接、旧版 /{UUID}/sub?... 或 vless:// / anytls:// 节点链接" />
          <button type="button" class="btn-primary" id="btnParse">识别并回填</button>
          <button type="button" class="btn-ghost" id="btnClearImport">清空</button>
        </div>
      </div>
      <div class="grid">
        <label class="field">节点域名 / SNI（必填）
          <input id="host" type="text" placeholder="example.yourdomain.com" />
        </label>
        <label class="field">VLESS UUID（启用 VLESS 时必填）
          <input id="uuid" type="text" placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" />
        </label>
        <label class="field">AnyTLS 密码（启用 AnyTLS 时必填）
          <input id="password" type="text" placeholder="留空则默认复用 UUID" />
        </label>
        <label class="field">端口
          <input id="port" type="number" value="443" min="1" max="65535" />
        </label>
        <label class="field">WS Path
          <input id="wsPath" type="text" value="/?ed=2560" />
        </label>
        <label class="field">XHTTP Path
          <input id="xhttpPath" type="text" value="/xhttp" />
        </label>
        <label class="field">XHTTP Mode
          <select id="xhttpMode">
            <option value="auto" selected>auto</option>
            <option value="packet-up">packet-up</option>
            <option value="stream-up">stream-up</option>
          </select>
        </label>
        <label class="field">gRPC ServiceName
          <input id="grpcService" type="text" value="grpc" />
        </label>
        <label class="field">VLESS Encryption（默认 none）
          <input id="encryption" type="text" value="none" placeholder="none 或 mlkem768x25519plus..." />
        </label>
        <label class="field">XHTTP Extra JSON（可选）
          <input id="extra" type="text" placeholder='{"mode":"auto","xPaddingBytes":"100-1000"}' />
        </label>
        <label class="field">ALPN（可选）
          <input id="alpn" type="text" placeholder="如 h2,http/1.1" />
        </label>
        <label class="field">TLS 指纹 (fp)
          <select id="fp">
            <option value="chrome" selected>chrome</option>
            <option value="firefox">firefox</option>
            <option value="safari">safari</option>
            <option value="randomized">randomized</option>
          </select>
        </label>
        <label class="field">运营商筛选
          <select id="isp">
            <option value="ALL" selected>三网全部</option>
            <option value="CT">仅电信 (CT)</option>
            <option value="CU">仅联通 (CU)</option>
            <option value="CM">仅移动 (CM)</option>
          </select>
        </label>
        <label class="field">最大延迟阈值 (ms)
          <input id="maxDelay" type="number" value="350" min="0" max="5000" />
        </label>
        <label class="field">最低测速阈值 (MB/s)
          <input id="minSpeed" type="number" value="0" min="0" step="0.5" />
        </label>
        <label class="field">输出节点上限
          <input id="limit" type="number" value="30" min="1" max="200" />
        </label>
        <label class="field">节点名称前缀（可选）
          <input id="prefix" type="text" placeholder="如 CF" />
        </label>
        <label class="field">自定义远程优选列表 URL（可选）
          <input id="customUrl" type="text" placeholder="https://.../ips.txt" />
        </label>
      </div>

      <div class="checks">
        <strong>协议：</strong>
        <label><input type="checkbox" class="proto" value="vless-ws" checked /> VLESS-WS</label>
        <label><input type="checkbox" class="proto" value="vless-xhttp" /> VLESS-XHTTP</label>
        <label><input type="checkbox" class="proto" value="vless-grpc" /> VLESS-gRPC</label>
        <label><input type="checkbox" class="proto" value="anytls" /> AnyTLS</label>
      </div>

      <div class="checks">
        <strong>优选源：</strong>
        <label><input id="tested" type="checkbox" checked /> 实测优选 IP</label>
        <label><input id="domains" type="checkbox" checked /> 存活优选域名</label>
        <label><input id="live" type="checkbox" checked /> 实时三网 IP (HostMonit)</label>
        <label><input id="ipv4" type="checkbox" checked /> IPv4</label>
        <label><input id="ipv6" type="checkbox" /> IPv6</label>
      </div>

      <div class="btn-row">
        <button class="btn-primary" id="btnGen">生成 Sub-Store 订阅链接</button>
        <button class="btn-green" id="btnCopy">复制订阅链接</button>
        <button class="btn-ghost" id="btnPreview">在线预览节点</button>
        <a href="/ips.txt" target="_blank"><button type="button" class="btn-ghost">查看 /ips.txt</button></a>
        <a href="/ips.json" target="_blank"><button type="button" class="btn-ghost">查看 /ips.json</button></a>
      </div>

      <div class="out-box">
        <div class="out-row">
          <input id="subUrl" type="text" readonly placeholder="点击“生成 Sub-Store 订阅链接”..." />
        </div>
      </div>
      <pre class="preview" id="previewBox"></pre>
    </section>

    <section class="card">
      <h2>存活优选域名（链路已复验）</h2>
      <div class="domains">${domainBadges || '<span class="muted">暂无数据</span>'}</div>
    </section>

    <section class="card">
      <h2>实测优选 IP 排行榜（测速源：${BEST_DATA.speedSource || 'speed.cloudflare.com'}）</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>#</th>
              <th>IP:Port</th>
              <th>运营商</th>
              <th>机房 Colo</th>
              <th>平均延迟</th>
              <th>丢包率</th>
              <th>下载速度</th>
            </tr>
          </thead>
          <tbody>${ipRows}</tbody>
        </table>
      </div>
    </section>
  </div>

  <div class="toast" id="toast"></div>

  <script>
    const ORIGIN = ${JSON.stringify(origin)};
    const $ = (id) => document.getElementById(id);

    function showToast(msg) {
      const t = $('toast');
      t.textContent = msg;
      t.classList.add('show');
      setTimeout(() => t.classList.remove('show'), 2200);
    }

    function buildSubUrl(format = 'base64') {
      const host = $('host').value.trim();
      const uuid = $('uuid').value.trim();
      const password = $('password').value.trim();
      const protos = Array.from(document.querySelectorAll('.proto:checked')).map((el) => el.value);
      if (!host) { showToast('请先填写节点域名 / SNI'); return ''; }
      if (protos.length === 0) { showToast('请至少选择一个协议'); return ''; }
      if (protos.some((p) => p.startsWith('vless-')) && !uuid) { showToast('启用 VLESS 协议需要填写 UUID'); return ''; }
      if (protos.includes('anytls') && !password && !uuid) { showToast('启用 AnyTLS 需要填写密码'); return ''; }

      const q = new URLSearchParams();
      q.set('host', host);
      if (uuid) q.set('uuid', uuid);
      if (password) q.set('password', password);
      q.set('protocols', protos.join(','));
      q.set('port', $('port').value || '443');
      if (protos.includes('vless-ws')) q.set('wsPath', $('wsPath').value.trim() || '/?ed=2560');
      if (protos.includes('vless-xhttp')) {
        q.set('xhttpPath', $('xhttpPath').value.trim() || '/xhttp');
        q.set('xhttpMode', $('xhttpMode').value);
        const extra = $('extra').value.trim();
        if (extra) q.set('extra', extra);
      }
      if (protos.includes('vless-grpc')) q.set('grpcService', $('grpcService').value.trim() || 'grpc');
      const encryption = $('encryption').value.trim();
      if (encryption && encryption !== 'none') q.set('encryption', encryption);
      const alpn = $('alpn').value.trim();
      if (alpn) q.set('alpn', alpn);
      q.set('fp', $('fp').value);
      q.set('isp', $('isp').value);
      q.set('maxDelay', $('maxDelay').value || '350');
      q.set('minSpeed', $('minSpeed').value || '0');
      q.set('limit', $('limit').value || '30');
      q.set('tested', $('tested').checked ? '1' : '0');
      q.set('domains', $('domains').checked ? '1' : '0');
      q.set('live', $('live').checked ? '1' : '0');
      q.set('ipv4', $('ipv4').checked ? '1' : '0');
      q.set('ipv6', $('ipv6').checked ? '1' : '0');
      const prefix = $('prefix').value.trim();
      if (prefix) q.set('prefix', prefix);
      const customUrl = $('customUrl').value.trim();
      if (customUrl) q.set('customUrl', customUrl);
      if (format !== 'base64') q.set('format', format);

      // 持久化常用输入到 localStorage
      try {
        localStorage.setItem('cf_bestip_cfg', JSON.stringify({
          host, uuid, password, port: $('port').value,
          wsPath: $('wsPath').value, xhttpPath: $('xhttpPath').value,
          xhttpMode: $('xhttpMode').value, grpcService: $('grpcService').value,
          encryption: $('encryption').value, extra: $('extra').value, alpn: $('alpn').value,
          fp: $('fp').value, prefix, customUrl, protos,
        }));
      } catch {}

      return ORIGIN + '/sub?' + q.toString();
    }

    function toBoolFlag(v, fallback) {
      if (v === null || v === undefined || v === '') return fallback;
      const s = String(v).toLowerCase();
      return s === '1' || s === 'true' || s === 'yes' || s === 'on';
    }

    function setSelectIfValid(el, val) {
      if (!el || !val) return;
      const exists = Array.from(el.options).some((o) => o.value === val);
      if (exists) el.value = val;
    }

    function parseAndFillLink(rawInput) {
      const text = String(rawInput || '').trim();
      if (!text) { showToast('请先粘贴订阅链接或节点链接'); return false; }

      try {
        // 1. 兼容单条节点 URI: vless://... 或 anytls://...
        if (/^(vless|anytls):\\/\\//i.test(text)) {
          const u = new URL(text);
          const scheme = u.protocol.replace(':', '').toLowerCase();
          const q = u.searchParams;
          const sni = (q.get('sni') || q.get('host') || u.hostname || '').trim();
          const cfHttpsPorts = new Set(['443', '2053', '2083', '2087', '2096', '8443']);
          const rawPort = u.port || '443';
          const port = cfHttpsPorts.has(rawPort) ? rawPort : '443';
          const cred = decodeURIComponent(u.username || '');
          if (sni) $('host').value = sni;
          $('port').value = port;
          setSelectIfValid($('fp'), q.get('fp'));
          $('alpn').value = q.get('alpn') || '';
          $('encryption').value = q.get('encryption') || 'none';
          $('extra').value = q.get('extra') || '';

          const detectedProtos = [];
          if (scheme === 'vless') {
            if (cred) $('uuid').value = cred;
            const netType = (q.get('type') || 'ws').toLowerCase();
            if (netType === 'xhttp' || netType === 'splithttp') {
              detectedProtos.push('vless-xhttp');
              if (q.get('path')) $('xhttpPath').value = q.get('path');
              setSelectIfValid($('xhttpMode'), q.get('mode'));
            } else if (netType === 'grpc') {
              detectedProtos.push('vless-grpc');
              if (q.get('serviceName')) $('grpcService').value = q.get('serviceName');
            } else {
              detectedProtos.push('vless-ws');
              if (q.get('path')) $('wsPath').value = q.get('path');
            }
          } else if (scheme === 'anytls') {
            if (cred) $('password').value = cred;
            detectedProtos.push('anytls');
          }

          if (detectedProtos.length) {
            document.querySelectorAll('.proto').forEach((el) => {
              el.checked = detectedProtos.includes(el.value);
            });
          }

          const newUrl = buildSubUrl('base64');
          if (newUrl) $('subUrl').value = newUrl;
          const portHint = rawPort !== port ? '（原回源端口 ' + rawPort + ' 已自动转为 CF 端口 443）' : '';
          showToast('已从单条节点识别并回填：' + detectedProtos.join(', ') + portHint);
          return true;
        }

        // 2. 解析 HTTP(S) 订阅链接（兼容本工具 /sub?... 与旧版 yx-auto /{UUID}/sub?...）
        const normalized = /^https?:\\/\\//i.test(text)
          ? text
          : text.startsWith('/') ? ORIGIN + text : ORIGIN + '/sub?' + text.replace(/^\\?/, '');
        const u = new URL(normalized);
        const q = u.searchParams;

        // 从路径提取旧版 /{UUID}/sub 中的 UUID
        const pathUuidMatch = u.pathname.match(/^\\/([0-9a-fA-F-]{36})\\/sub$/);
        const uuid = (q.get('uuid') || (pathUuidMatch ? pathUuidMatch[1] : '')).trim();
        const host = (q.get('host') || q.get('domain') || '').trim();
        const password = (q.get('password') || q.get('pwd') || '').trim();

        if (host) $('host').value = host;
        if (uuid) $('uuid').value = uuid;
        $('password').value = password;
        if (q.get('port')) $('port').value = q.get('port');
        if (q.get('wsPath') || q.get('path')) $('wsPath').value = q.get('wsPath') || q.get('path');
        if (q.get('xhttpPath')) $('xhttpPath').value = q.get('xhttpPath');
        setSelectIfValid($('xhttpMode'), q.get('xhttpMode'));
        if (q.get('grpcService')) $('grpcService').value = q.get('grpcService');
        $('encryption').value = q.get('encryption') || 'none';
        $('extra').value = q.get('extra') || '';
        $('alpn').value = q.get('alpn') || '';
        setSelectIfValid($('fp'), q.get('fp'));
        setSelectIfValid($('isp'), (q.get('isp') || '').toUpperCase());
        if (q.has('maxDelay')) $('maxDelay').value = q.get('maxDelay');
        if (q.has('minSpeed')) $('minSpeed').value = q.get('minSpeed');
        if (q.has('limit')) $('limit').value = q.get('limit');
        $('prefix').value = q.get('prefix') || '';
        $('customUrl').value = q.get('customUrl') || q.get('piu') || '';

        // 回填协议勾选
        if (q.has('protocols')) {
          const pList = q.get('protocols').toLowerCase().split(',').map((s) => s.trim()).filter(Boolean);
          document.querySelectorAll('.proto').forEach((el) => {
            el.checked = pList.includes(el.value);
          });
        } else if (pathUuidMatch || q.has('ev')) {
          document.querySelectorAll('.proto').forEach((el) => {
            el.checked = el.value === 'vless-ws';
          });
        }

        // 回填优选源与 IP 版本勾选
        if (q.has('tested')) $('tested').checked = toBoolFlag(q.get('tested'), true);
        if (q.has('domains') || q.has('epd')) $('domains').checked = toBoolFlag(q.get('domains') ?? q.get('epd'), true);
        if (q.has('live') || q.has('epi')) $('live').checked = toBoolFlag(q.get('live') ?? q.get('epi'), true);
        if (q.has('ipv4')) $('ipv4').checked = toBoolFlag(q.get('ipv4'), true);
        if (q.has('ipv6')) $('ipv6').checked = toBoolFlag(q.get('ipv6'), false);

        // 兼容旧版 yx-auto 运营商三选开关
        if (!q.has('isp') && (q.has('ispMobile') || q.has('ispUnicom') || q.has('ispTelecom'))) {
          const cm = toBoolFlag(q.get('ispMobile'), true);
          const cu = toBoolFlag(q.get('ispUnicom'), true);
          const ct = toBoolFlag(q.get('ispTelecom'), true);
          if (cm && !cu && !ct) $('isp').value = 'CM';
          else if (!cm && cu && !ct) $('isp').value = 'CU';
          else if (!cm && !cu && ct) $('isp').value = 'CT';
          else $('isp').value = 'ALL';
        }

        const newUrl = buildSubUrl('base64');
        if (newUrl) $('subUrl').value = newUrl;
        showToast('已识别订阅链接并回填全部参数，修改后会自动更新新链接');
        return true;
      } catch (err) {
        showToast('无法解析该链接，请检查格式是否正确');
        return false;
      }
    }

    $('btnParse').addEventListener('click', () => parseAndFillLink($('importUrl').value));
    $('importUrl').addEventListener('paste', (e) => {
      const pasted = (e.clipboardData || window.clipboardData)?.getData('text');
      if (pasted) {
        setTimeout(() => parseAndFillLink(pasted), 0);
      }
    });
    $('btnClearImport').addEventListener('click', () => {
      $('importUrl').value = '';
    });

    // 参数变更时，若已生成过链接则自动实时刷新新链接
    document.querySelectorAll('section.card input:not(#importUrl):not(#subUrl), section.card select').forEach((el) => {
      el.addEventListener('change', () => {
        if ($('subUrl').value) {
          const updated = buildSubUrl('base64');
          if (updated) $('subUrl').value = updated;
        }
      });
    });

    $('btnGen').addEventListener('click', () => {
      const url = buildSubUrl('base64');
      if (!url) return;
      $('subUrl').value = url;
      showToast('已生成 Sub-Store 订阅链接');
    });

    $('btnCopy').addEventListener('click', async () => {
      let url = $('subUrl').value;
      if (!url) {
        url = buildSubUrl('base64');
        if (!url) return;
        $('subUrl').value = url;
      }
      try {
        await navigator.clipboard.writeText(url);
        showToast('已复制到剪贴板，可直接粘贴到 Sub-Store');
      } catch {
        $('subUrl').select();
        document.execCommand('copy');
        showToast('已复制订阅链接');
      }
    });

    $('btnPreview').addEventListener('click', async () => {
      const rawUrl = buildSubUrl('raw');
      if (!rawUrl) return;
      $('subUrl').value = buildSubUrl('base64');
      const box = $('previewBox');
      box.style.display = 'block';
      box.textContent = '正在拉取并生成节点预览...';
      try {
        const res = await fetch(rawUrl);
        const text = await res.text();
        box.textContent = text || '无匹配节点';
      } catch (err) {
        box.textContent = '预览失败: ' + err.message;
      }
    });

    // 恢复本地保存的配置
    try {
      const saved = JSON.parse(localStorage.getItem('cf_bestip_cfg') || 'null');
      if (saved) {
        ['host', 'uuid', 'password', 'port', 'wsPath', 'xhttpPath', 'xhttpMode', 'grpcService', 'encryption', 'extra', 'alpn', 'fp', 'prefix', 'customUrl'].forEach((k) => {
          if (saved[k] !== undefined && $(k)) $(k).value = saved[k];
        });
        if (Array.isArray(saved.protos)) {
          document.querySelectorAll('.proto').forEach((el) => {
            el.checked = saved.protos.includes(el.value);
          });
        }
      }
    } catch {}
  </script>
</body>
</html>`;
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const pathname = url.pathname;

    if (request.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: {
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Methods': 'GET, HEAD, OPTIONS',
          'Access-Control-Allow-Headers': '*',
        },
      });
    }

    if (pathname === '/health') {
      return new Response(
        JSON.stringify({
          ok: true,
          updatedAt: BEST_DATA.updatedAt,
          ips: BEST_DATA.ips?.length || 0,
          domains: BEST_DATA.domains?.length || 0,
        }),
        { headers: { 'Content-Type': 'application/json; charset=utf-8' } }
      );
    }

    if (pathname === '/ips.txt') {
      return handleIpsTxt(url);
    }

    if (pathname === '/ips.json') {
      return handleIpsJson();
    }

    if (pathname === '/sub' || /^\/[^/]+\/sub$/.test(pathname)) {
      return handleSubRequest(request, url);
    }

    if (pathname === '/' || pathname === '/index.html') {
      return new Response(renderHtml(url.origin), {
        status: 200,
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
        },
      });
    }

    return new Response('Not Found', { status: 404 });
  },
};
