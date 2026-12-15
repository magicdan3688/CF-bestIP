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
  const limit = parseNumber(params.get('limit'), 10, 1, 30);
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

// 从上游面板（如 s-ui / 3x-ui）订阅链接轻量抓取 Subscription-Userinfo 汇总流量响应头
async function fetchSubscriptionUserinfo(rawUrl) {
  if (!rawUrl) return '';
  let targetUrl = '';
  try {
    const encoded = encodeURI(String(rawUrl).trim());
    const u = new URL(encoded);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return '';
    targetUrl = u.toString();
  } catch {
    return '';
  }

  const tryFetch = async (method) => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4000);
    try {
      const res = await fetch(targetUrl, {
        method,
        signal: controller.signal,
        headers: { 'User-Agent': 'clash-verge/v2.0.0' },
        redirect: 'follow',
      });
      const info = res.headers.get('subscription-userinfo') || '';
      if (res.body && typeof res.body.cancel === 'function') {
        res.body.cancel().catch(() => {});
      }
      return info.trim();
    } catch {
      return '';
    } finally {
      clearTimeout(timer);
    }
  };

  const headInfo = await tryFetch('HEAD');
  if (headInfo) return headInfo;
  return await tryFetch('GET');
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
  const userinfoUrl = (params.get('userinfoUrl') || '').trim();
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

  const [endpoints, userinfo] = await Promise.all([
    collectEndpoints(params),
    fetchSubscriptionUserinfo(userinfoUrl),
  ]);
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

  const headers = {
    'Content-Type': 'text/plain; charset=utf-8',
    'Cache-Control': 'no-store, max-age=0',
    'Profile-Update-Interval': '6',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Expose-Headers': 'Subscription-Userinfo, Profile-Update-Interval, X-CF-BestIP-Count, X-CF-BestIP-Updated',
    'X-CF-BestIP-Count': String(uris.length),
    'X-CF-BestIP-Updated': BEST_DATA.updatedAt || '',
  };
  if (userinfo) {
    headers['Subscription-Userinfo'] = userinfo;
  }

  return new Response(body, {
    status: 200,
    headers,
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
  <title>CF-bestIP · 通用优选订阅中心</title>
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
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 20px; margin-bottom: 18px; }
    .card.import-card { border-color: rgba(79,140,255,.5); background: linear-gradient(180deg, rgba(79,140,255,.08) 0%, var(--card) 100%); }
    .card h2 { margin: 0 0 12px; font-size: 17px; display: flex; align-items: center; gap: 8px; }
    .step-badge {
      display: inline-flex; align-items: center; justify-content: center;
      width: 22px; height: 22px; border-radius: 50%;
      background: var(--accent); color: #fff; font-size: 12px; font-weight: 700;
    }
    .section-title {
      font-size: 13px; font-weight: 700; color: #b7c8f3;
      margin: 18px 0 10px; padding-bottom: 6px;
      border-bottom: 1px solid rgba(38,51,94,.7);
      display: flex; align-items: center; justify-content: space-between; gap: 8px;
    }
    .section-title:first-of-type { margin-top: 6px; }
    .section-note { font-size: 12px; font-weight: 400; color: var(--muted); }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 14px; }
    label.field { display: flex; flex-direction: column; gap: 5px; font-size: 13px; color: #cdd9f8; transition: opacity .15s ease; }
    label.field.is-disabled { opacity: 0.42; }
    label.field .hint { font-size: 11px; color: var(--muted); line-height: 1.4; }
    input[type="text"], input[type="number"], select {
      background: var(--card-2); border: 1px solid var(--border); color: var(--text);
      padding: 9px 11px; border-radius: 8px; font-size: 13px; outline: none; width: 100%;
    }
    input:focus, select:focus { border-color: var(--accent); }
    input:disabled, select:disabled {
      background: #10162c; color: #64749a; border-color: #1e284b;
      cursor: not-allowed;
    }
    .proto-bar { display: flex; flex-wrap: wrap; gap: 10px; margin: 4px 0 6px; }
    .proto-pill {
      display: inline-flex; align-items: center; gap: 8px;
      padding: 8px 14px; border-radius: 10px; font-size: 13px; font-weight: 600;
      background: var(--card-2); border: 1px solid var(--border); cursor: pointer;
      transition: border-color .15s, background .15s;
    }
    .proto-pill:has(input:checked) {
      border-color: var(--accent); background: rgba(79,140,255,.18); color: #fff;
    }
    .checks { display: flex; flex-wrap: wrap; gap: 10px 18px; margin: 10px 0 4px; align-items: center; }
    .checks label { display: inline-flex; align-items: center; gap: 6px; font-size: 13px; cursor: pointer; }
    details.adv {
      margin-top: 16px; border: 1px solid var(--border); border-radius: 10px;
      background: rgba(8,13,26,.45); padding: 10px 14px;
    }
    details.adv summary {
      cursor: pointer; font-size: 13px; font-weight: 600; color: #b7c8f3;
      list-style: none; display: flex; align-items: center; justify-content: space-between;
    }
    details.adv summary::-webkit-details-marker { display: none; }
    details.adv[open] summary { margin-bottom: 14px; padding-bottom: 8px; border-bottom: 1px solid rgba(38,51,94,.7); }
    .adv-badge {
      display: none; font-size: 11px; font-weight: 600;
      padding: 2px 8px; border-radius: 999px;
      background: rgba(34,197,94,.18); color: #86efac; border: 1px solid rgba(34,197,94,.35);
    }
    .adv-badge.show { display: inline-block; }
    .import-row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    .import-row input { flex: 1; min-width: 240px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
    .import-tips { font-size: 12px; color: var(--muted); margin: 0 0 10px; }
    .parse-status {
      display: none; margin-top: 10px; padding: 8px 12px; border-radius: 8px;
      font-size: 12px; background: rgba(34,197,94,.12); border: 1px solid rgba(34,197,94,.35); color: #bbf7d0;
    }
    .parse-status.show { display: block; }
    .btn-row { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 12px; }
    button {
      border: none; border-radius: 8px; padding: 9px 16px; font-size: 13px; font-weight: 600;
      cursor: pointer; transition: transform .1s ease, opacity .15s ease;
    }
    button:active { transform: scale(.98); }
    .btn-primary { background: var(--accent); color: #fff; }
    .btn-green { background: var(--accent-2); color: #06210f; }
    .btn-ghost { background: var(--card-2); color: var(--text); border: 1px solid var(--border); }
    .out-row { display: flex; gap: 8px; align-items: center; }
    .out-row input { flex: 1; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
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
    .toast { position: fixed; right: 20px; bottom: 20px; background: #1e293b; border: 1px solid var(--accent); color: #fff; padding: 10px 16px; border-radius: 10px; font-size: 13px; opacity: 0; pointer-events: none; transition: opacity .2s; z-index: 99; }
    .toast.show { opacity: 1; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>CF-bestIP 通用优选订阅中心</h1>
        <div class="sub-title">标准 Base64 通用订阅 · 适用于 Sub-Store / Exclave / v2rayN / v2rayNG / Shadowrocket / Happ 等客户端</div>
      </div>
      <div class="pill">更新于：${BEST_DATA.updatedAt || '尚未同步'}</div>
    </header>

    <section class="stats">
      <div class="stat"><div class="k">实测优选 IP</div><div class="v">${ips.length}</div></div>
      <div class="stat"><div class="k">存活优选域名</div><div class="v">${domains.length}</div></div>
      <div class="stat"><div class="k">最低平均延迟</div><div class="v">${minLatency ? `${minLatency} ms` : '-'}</div></div>
      <div class="stat"><div class="k">最高下载速度</div><div class="v">${maxSpeed ? `${maxSpeed} MB/s` : '-'}</div></div>
    </section>

    <!-- 独立第一栏：快速导入 -->
    <section class="card import-card">
      <h2><span class="step-badge">1</span> 快速导入（旧订阅 / 未优选原始节点）</h2>
      <p class="import-tips">
        支持粘贴 <strong>3x-ui / s-ui 导出的原始节点</strong>（<code>vless://...</code> / <code>anytls://...</code>）或 <strong>已有的优选订阅链接</strong>（<code>/sub?...</code>），自动识别协议与全部参数并锁定无关输入框。
      </p>
      <div class="import-row">
        <input id="importUrl" type="text" placeholder="直接粘贴原始节点链接或旧订阅链接，松手自动识别回填..." />
        <button type="button" class="btn-primary" id="btnParse">识别并回填</button>
        <button type="button" class="btn-ghost" id="btnClearImport">清空并重置</button>
      </div>
      <div class="parse-status" id="parseStatus"></div>
    </section>

    <!-- 第二栏：参数配置 -->
    <section class="card" id="configCard">
      <h2><span class="step-badge">2</span> 参数配置</h2>

      <div class="section-title">
        <span>选择协议（可多选）</span>
        <span class="section-note">未勾选协议对应的参数框会自动变灰锁定，避免误填</span>
      </div>
      <div class="proto-bar">
        <label class="proto-pill"><input type="checkbox" class="proto" value="vless-ws" checked /> VLESS-WS</label>
        <label class="proto-pill"><input type="checkbox" class="proto" value="vless-xhttp" /> VLESS-XHTTP</label>
        <label class="proto-pill"><input type="checkbox" class="proto" value="vless-grpc" /> VLESS-gRPC</label>
        <label class="proto-pill"><input type="checkbox" class="proto" value="anytls" /> AnyTLS</label>
      </div>

      <div class="section-title">
        <span>基础必填信息</span>
        <span class="section-note">套 Cloudflare 橙色云朵的域名 + 对应协议凭据</span>
      </div>
      <div class="grid">
        <label class="field">优选域名 / SNI（必填）
          <input id="host" type="text" placeholder="如 cf-xxx.3688688.xyz" />
          <span class="hint">填写在 Cloudflare 开启橙色云朵的域名</span>
        </label>
        <label class="field" data-for="vless">VLESS UUID
          <input id="uuid" type="text" placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" />
          <span class="hint">勾选任意 VLESS 协议时必填，与服务端一致</span>
        </label>
        <label class="field" data-for="anytls">AnyTLS 密码
          <input id="password" type="text" placeholder="仅勾选 AnyTLS 时填写" />
          <span class="hint">勾选 AnyTLS 时必填，留空则默认复用 UUID</span>
        </label>
        <label class="field">连接端口（建议默认 443）
          <input id="port" type="number" value="443" min="1" max="65535" />
          <span class="hint">优选 IP 连 CF 的 HTTPS 端口，常用 443 / 2053 / 2083 / 8443</span>
        </label>
      </div>

      <div class="section-title">
        <span>协议专属参数</span>
        <span class="section-note">仅当前已勾选协议的参数框可编辑</span>
      </div>
      <div class="grid">
        <label class="field" data-for="vless-ws">WS Path
          <input id="wsPath" type="text" value="/?ed=2560" />
          <span class="hint">与服务端路径一致；未开 Early Data 时去掉 ?ed=2560</span>
        </label>
        <label class="field" data-for="vless-xhttp">XHTTP Path
          <input id="xhttpPath" type="text" value="/xhttp" />
          <span class="hint">与 3x-ui / Xray 服务端 XHTTP 路径一致</span>
        </label>
        <label class="field" data-for="vless-xhttp">XHTTP Mode（建议 auto）
          <select id="xhttpMode">
            <option value="auto" selected>auto（推荐）</option>
            <option value="packet-up">packet-up（CF 兼容性好）</option>
            <option value="stream-up">stream-up</option>
          </select>
          <span class="hint">走 Cloudflare 推荐选 auto 或 packet-up</span>
        </label>
        <label class="field" data-for="vless-grpc">gRPC ServiceName
          <input id="grpcService" type="text" value="grpc" />
          <span class="hint">与服务端 gRPC ServiceName 一致</span>
        </label>
      </div>

      <div class="section-title">
        <span>优选筛选策略</span>
        <span class="section-note">默认 10 个优选节点，最多 30 个</span>
      </div>
      <div class="grid">
        <label class="field">运营商筛选
          <select id="isp">
            <option value="ALL" selected>三网全部（推荐）</option>
            <option value="CT">仅电信 (CT)</option>
            <option value="CU">仅联通 (CU)</option>
            <option value="CM">仅移动 (CM)</option>
          </select>
          <span class="hint">按你当前宽带运营商筛选，或选三网全部</span>
        </label>
        <label class="field">输出节点数（默认 10，上限 30）
          <input id="limit" type="number" value="10" min="1" max="30" />
          <span class="hint">精简数量更利于客户端快速测速切换</span>
        </label>
        <label class="field">节点名称前缀（可选）
          <input id="prefix" type="text" placeholder="如 Mac1 或 USJ" />
          <span class="hint">方便在客户端里区分不同后端机器</span>
        </label>
        <label class="field">汇总流量来源链接（可选）
          <input id="userinfoUrl" type="text" placeholder="粘贴 s-ui / 3x-ui 订阅地址" />
          <span class="hint">自动透传该机器的实时汇总流量到 Sub-Store 与客户端（支持中文和空格）</span>
        </label>
      </div>
      <div class="checks">
        <strong>优选源：</strong>
        <label><input id="tested" type="checkbox" checked /> 实测优选 IP（推荐）</label>
        <label><input id="domains" type="checkbox" checked /> 存活优选域名</label>
        <label><input id="live" type="checkbox" checked /> 实时三网 IP (HostMonit)</label>
      </div>

      <details class="adv" id="advDetails">
        <summary>
          <span>高级参数（小白保持默认即可，点击展开）</span>
          <span class="adv-badge" id="advBadge"></span>
        </summary>
        <div class="grid">
          <label class="field" data-for="vless">VLESS Encryption（默认 none）
            <input id="encryption" type="text" value="none" placeholder="none 或 mlkem768x25519plus..." />
            <span class="hint">普通节点保持 none；3x-ui 端到端加密节点导入时自动填入</span>
          </label>
          <label class="field" data-for="vless-xhttp">XHTTP Extra JSON（可选）
            <input id="extra" type="text" placeholder='{"mode":"auto","xPaddingBytes":"100-1000"}' />
            <span class="hint">Xray 填充扩展参数，默认留空，导入节点时自动识别</span>
          </label>
          <label class="field">ALPN（可选）
            <input id="alpn" type="text" placeholder="默认留空，XHTTP 常用 h2,http/1.1" />
            <span class="hint">TLS 应用层协议协商，一般保持留空即可</span>
          </label>
          <label class="field">TLS 指纹 fp（建议 chrome）
            <select id="fp">
              <option value="chrome" selected>chrome（推荐）</option>
              <option value="firefox">firefox</option>
              <option value="safari">safari</option>
              <option value="randomized">randomized</option>
            </select>
            <span class="hint">模拟浏览器 TLS 握手特征，默认 chrome 兼容性最好</span>
          </label>
          <label class="field">最大延迟阈值 ms（建议 350）
            <input id="maxDelay" type="number" value="350" min="0" max="5000" />
            <span class="hint">过滤延迟高于该值的实测 IP，填 0 表示不限制</span>
          </label>
          <label class="field">最低测速阈值 MB/s（默认 0）
            <input id="minSpeed" type="number" value="0" min="0" step="0.5" />
            <span class="hint">过滤下载速度低于该值的实测 IP，填 0 表示不限制</span>
          </label>
          <label class="field">自定义远程优选列表 URL（可选）
            <input id="customUrl" type="text" placeholder="https://.../ips.txt" />
            <span class="hint">额外合并外部纯文本优选 IP 列表（每行 ip:port#备注）</span>
          </label>
        </div>
        <div class="checks" style="margin-top:12px;">
          <strong>IP 版本：</strong>
          <label><input id="ipv4" type="checkbox" checked /> IPv4（推荐）</label>
          <label><input id="ipv6" type="checkbox" /> IPv6（仅本地网络支持 IPv6 时勾选）</label>
        </div>
      </details>
    </section>

    <!-- 第三栏：生成与导出 -->
    <section class="card">
      <h2><span class="step-badge">3</span> 生成通用订阅链接</h2>
      <div class="out-row">
        <input id="subUrl" type="text" readonly placeholder="填好上方参数后点击“生成通用订阅链接”..." />
      </div>
      <div class="btn-row">
        <button class="btn-primary" id="btnGen">生成通用订阅链接</button>
        <button class="btn-green" id="btnCopy">复制订阅链接</button>
        <button class="btn-ghost" id="btnPreview">在线预览节点</button>
        <a href="/ips.txt" target="_blank"><button type="button" class="btn-ghost">查看 /ips.txt</button></a>
        <a href="/ips.json" target="_blank"><button type="button" class="btn-ghost">查看 /ips.json</button></a>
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
      setTimeout(() => t.classList.remove('show'), 2400);
    }

    function getSelectedProtos() {
      return Array.from(document.querySelectorAll('.proto:checked')).map((el) => el.value);
    }

    // 按当前勾选的协议，自动启用/禁用对应参数框（不隐藏、布局不跳动）
    function syncFieldStates() {
      const protos = getSelectedProtos();
      const hasVless = protos.some((p) => p.startsWith('vless-'));
      const activeSet = new Set(protos);
      if (hasVless) activeSet.add('vless');

      document.querySelectorAll('label.field[data-for]').forEach((label) => {
        const req = label.getAttribute('data-for');
        const enabled = activeSet.has(req);
        label.classList.toggle('is-disabled', !enabled);
        label.querySelectorAll('input, select').forEach((ctrl) => {
          ctrl.disabled = !enabled;
        });
      });

      // 更新高级参数徽标提示
      let advCount = 0;
      const enc = $('encryption').value.trim();
      if (hasVless && enc && enc !== 'none') advCount++;
      if (activeSet.has('vless-xhttp') && $('extra').value.trim()) advCount++;
      if ($('alpn').value.trim()) advCount++;
      if ($('customUrl').value.trim()) advCount++;
      const badge = $('advBadge');
      if (advCount > 0) {
        badge.textContent = '已配置 ' + advCount + ' 项高级参数';
        badge.classList.add('show');
      } else {
        badge.classList.remove('show');
      }
    }

    function clampLimit() {
      const n = Number($('limit').value);
      if (!Number.isFinite(n) || n < 1) $('limit').value = '10';
      else if (n > 30) $('limit').value = '30';
      return $('limit').value;
    }

    function buildSubUrl(format = 'base64', silent = false) {
      const host = $('host').value.trim();
      const uuid = $('uuid').value.trim();
      const password = $('password').value.trim();
      const protos = getSelectedProtos();
      if (!host) { if (!silent) showToast('请先填写优选域名 / SNI'); return ''; }
      if (protos.length === 0) { if (!silent) showToast('请至少选择一个协议'); return ''; }
      if (protos.some((p) => p.startsWith('vless-')) && !uuid) { if (!silent) showToast('启用 VLESS 协议需要填写 UUID'); return ''; }
      if (protos.includes('anytls') && !password && !uuid) { if (!silent) showToast('启用 AnyTLS 需要填写密码'); return ''; }

      const limitVal = clampLimit();
      const q = new URLSearchParams();
      q.set('host', host);
      if (protos.some((p) => p.startsWith('vless-')) && uuid) q.set('uuid', uuid);
      if (protos.includes('anytls') && password) q.set('password', password);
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
      if (protos.some((p) => p.startsWith('vless-')) && encryption && encryption !== 'none') q.set('encryption', encryption);
      const alpn = $('alpn').value.trim();
      if (alpn) q.set('alpn', alpn);
      q.set('fp', $('fp').value);
      q.set('isp', $('isp').value);
      q.set('maxDelay', $('maxDelay').value || '350');
      q.set('minSpeed', $('minSpeed').value || '0');
      q.set('limit', limitVal);
      q.set('tested', $('tested').checked ? '1' : '0');
      q.set('domains', $('domains').checked ? '1' : '0');
      q.set('live', $('live').checked ? '1' : '0');
      q.set('ipv4', $('ipv4').checked ? '1' : '0');
      q.set('ipv6', $('ipv6').checked ? '1' : '0');
      const prefix = $('prefix').value.trim();
      if (prefix) q.set('prefix', prefix);
      const userinfoUrl = $('userinfoUrl').value.trim();
      if (userinfoUrl) q.set('userinfoUrl', userinfoUrl);
      const customUrl = $('customUrl').value.trim();
      if (customUrl) q.set('customUrl', customUrl);
      if (format !== 'base64') q.set('format', format);

      try {
        localStorage.setItem('cf_bestip_cfg', JSON.stringify({
          host, uuid, password, port: $('port').value,
          wsPath: $('wsPath').value, xhttpPath: $('xhttpPath').value,
          xhttpMode: $('xhttpMode').value, grpcService: $('grpcService').value,
          encryption: $('encryption').value, extra: $('extra').value, alpn: $('alpn').value,
          fp: $('fp').value, isp: $('isp').value, limit: limitVal,
          maxDelay: $('maxDelay').value, minSpeed: $('minSpeed').value,
          prefix, userinfoUrl, customUrl, protos,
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

    function showParseStatus(msg) {
      const el = $('parseStatus');
      if (!msg) { el.classList.remove('show'); el.textContent = ''; return; }
      el.textContent = msg;
      el.classList.add('show');
    }

    function parseAndFillLink(rawInput) {
      const text = String(rawInput || '').trim();
      if (!text) { showToast('请先粘贴订阅链接或原始节点链接'); return false; }

      try {
        // 1. 兼容单条原始节点 URI: vless://... 或 anytls://...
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

          syncFieldStates();
          const newUrl = buildSubUrl('base64', true);
          if (newUrl) $('subUrl').value = newUrl;

          const notes = ['已识别原始节点：' + detectedProtos.join(', ')];
          if (rawPort !== port) notes.push('原回源端口 ' + rawPort + ' 已自动转为 CF 端口 443');
          if ($('encryption').value && $('encryption').value !== 'none') notes.push('已自动提取 VLESS Encryption');
          notes.push('如优选使用新域名，请修改下方「优选域名 / SNI」');
          showParseStatus(notes.join(' · '));
          showToast('原始节点识别成功，无关输入框已自动锁定');
          return true;
        }

        // 2. 解析 HTTP(S) 订阅链接（兼容本工具 /sub?... 与旧版 yx-auto /{UUID}/sub?...）
        const normalized = /^https?:\\/\\//i.test(text)
          ? text
          : text.startsWith('/') ? ORIGIN + text : ORIGIN + '/sub?' + text.replace(/^\\?/, '');
        const u = new URL(normalized);
        const q = u.searchParams;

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
        if (q.has('limit')) {
          $('limit').value = q.get('limit');
          clampLimit();
        }
        $('prefix').value = q.get('prefix') || '';
        $('userinfoUrl').value = q.get('userinfoUrl') || '';
        $('customUrl').value = q.get('customUrl') || q.get('piu') || '';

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

        if (q.has('tested')) $('tested').checked = toBoolFlag(q.get('tested'), true);
        if (q.has('domains') || q.has('epd')) $('domains').checked = toBoolFlag(q.get('domains') ?? q.get('epd'), true);
        if (q.has('live') || q.has('epi')) $('live').checked = toBoolFlag(q.get('live') ?? q.get('epi'), true);
        if (q.has('ipv4')) $('ipv4').checked = toBoolFlag(q.get('ipv4'), true);
        if (q.has('ipv6')) $('ipv6').checked = toBoolFlag(q.get('ipv6'), false);

        if (!q.has('isp') && (q.has('ispMobile') || q.has('ispUnicom') || q.has('ispTelecom'))) {
          const cm = toBoolFlag(q.get('ispMobile'), true);
          const cu = toBoolFlag(q.get('ispUnicom'), true);
          const ct = toBoolFlag(q.get('ispTelecom'), true);
          if (cm && !cu && !ct) $('isp').value = 'CM';
          else if (!cm && cu && !ct) $('isp').value = 'CU';
          else if (!cm && !cu && ct) $('isp').value = 'CT';
          else $('isp').value = 'ALL';
        }

        syncFieldStates();
        const newUrl = buildSubUrl('base64', true);
        if (newUrl) $('subUrl').value = newUrl;
        showParseStatus('已还原旧订阅配置（协议：' + getSelectedProtos().join(', ') + '）· 修改任意参数会自动刷新下方新链接');
        showToast('已识别订阅链接并回填全部参数');
        return true;
      } catch (err) {
        showParseStatus('');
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
    function resetAllConfig() {
      $('importUrl').value = '';
      showParseStatus('');
      const defaults = {
        host: '',
        uuid: '',
        password: '',
        port: '443',
        wsPath: '/?ed=2560',
        xhttpPath: '/xhttp',
        xhttpMode: 'auto',
        grpcService: 'grpc',
        encryption: 'none',
        extra: '',
        alpn: '',
        fp: 'chrome',
        isp: 'ALL',
        maxDelay: '350',
        minSpeed: '0',
        limit: '10',
        prefix: '',
        userinfoUrl: '',
        customUrl: '',
      };
      Object.entries(defaults).forEach(([id, val]) => {
        if ($(id)) $(id).value = val;
      });
      document.querySelectorAll('.proto').forEach((el) => {
        el.checked = el.value === 'vless-ws';
      });
      $('tested').checked = true;
      $('domains').checked = true;
      $('live').checked = true;
      $('ipv4').checked = true;
      $('ipv6').checked = false;
      $('subUrl').value = '';
      $('previewBox').style.display = 'none';
      $('previewBox').textContent = '';
      if ($('advDetails')) $('advDetails').open = false;
      try { localStorage.removeItem('cf_bestip_cfg'); } catch {}
      syncFieldStates();
      showToast('已清空并恢复默认配置');
    }

    $('btnClearImport').addEventListener('click', resetAllConfig);

    // 协议勾选变化时立刻联动锁定/解锁输入框，并自动刷新链接
    document.querySelectorAll('.proto').forEach((el) => {
      el.addEventListener('change', () => {
        syncFieldStates();
        if ($('subUrl').value) {
          const updated = buildSubUrl('base64', true);
          if (updated) $('subUrl').value = updated;
        }
      });
    });

    // 其他参数变更时，更新高级参数徽标并实时刷新链接
    document.querySelectorAll('#configCard input:not(.proto), #configCard select').forEach((el) => {
      el.addEventListener('change', () => {
        syncFieldStates();
        if ($('subUrl').value) {
          const updated = buildSubUrl('base64', true);
          if (updated) $('subUrl').value = updated;
        }
      });
    });

    $('btnGen').addEventListener('click', () => {
      const url = buildSubUrl('base64');
      if (!url) return;
      $('subUrl').value = url;
      showToast('已生成通用订阅链接');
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
        showToast('已复制到剪贴板，可直接导入任意主流客户端或 Sub-Store');
      } catch {
        $('subUrl').select();
        document.execCommand('copy');
        showToast('已复制订阅链接');
      }
    });

    $('btnPreview').addEventListener('click', async () => {
      const rawUrl = buildSubUrl('raw');
      if (!rawUrl) return;
      $('subUrl').value = buildSubUrl('base64', true);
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

    // 恢复本地保存的配置并初始化字段禁用状态
    try {
      const saved = JSON.parse(localStorage.getItem('cf_bestip_cfg') || 'null');
      if (saved) {
        ['host', 'uuid', 'password', 'port', 'wsPath', 'xhttpPath', 'xhttpMode', 'grpcService', 'encryption', 'extra', 'alpn', 'fp', 'isp', 'limit', 'maxDelay', 'minSpeed', 'prefix', 'userinfoUrl', 'customUrl'].forEach((k) => {
          if (saved[k] !== undefined && $(k)) $(k).value = saved[k];
        });
        clampLimit();
        if (Array.isArray(saved.protos)) {
          document.querySelectorAll('.proto').forEach((el) => {
            el.checked = saved.protos.includes(el.value);
          });
        }
      }
    } catch {}
    syncFieldStates();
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
