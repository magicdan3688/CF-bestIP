#!/usr/bin/env node
import dns from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';
import fs from 'node:fs';
import path from 'node:path';

// ======================== 配置项 ========================
const MAX_DELAY_MS = Number(process.env.MAX_DELAY_MS || 300);
const MIN_SPEED_MBPS = Number(process.env.MIN_SPEED_MBPS || 1);
const TOP_N = Number(process.env.TOP_N || 30);
const VERIFY_CONCURRENCY = Number(process.env.VERIFY_CONCURRENCY || 20);
const SPEED_CONCURRENCY = Number(process.env.SPEED_CONCURRENCY || 3);
const SPEED_TEST_CANDIDATES = Number(process.env.SPEED_TEST_CANDIDATES || 45);
const SPEED_BYTES = Number(process.env.SPEED_BYTES || 4_000_000);
const SPEED_TIMEOUT_MS = Number(process.env.SPEED_TIMEOUT_MS || 5000);

// 候选优选域名池（参考 yx-auto，优先三网分运营商）
const CANDIDATE_DOMAINS = [
  { name: '电信优选域名', domain: 'ct.090227.xyz', isp: 'CT' },
  { name: '联通优选域名', domain: 'cu.090227.xyz', isp: 'CU' },
  { name: '移动优选域名', domain: 'cmcc.090227.xyz', isp: 'CM' },
  { name: '三网优选-090227', domain: 'cf.090227.xyz', isp: 'ALL' },
  { name: '三网优选-877774', domain: 'cf.877774.xyz', isp: 'ALL' },
  { name: '三网优选-877771', domain: 'cf.877771.xyz', isp: 'ALL' },
  { name: '三网优选-182682', domain: 'cloudflare.182682.xyz', isp: 'ALL' },
  { name: '三网优选-0sm', domain: 'cf.0sm.com', isp: 'ALL' },
  { name: '三网优选-1323123', domain: 'cfip.1323123.xyz', isp: 'ALL' },
  { name: '三网优选-mofashi', domain: 'cloudflare-ip.mofashi.ltd', isp: 'ALL' },
  { name: '三网优选-visa', domain: 'visa.cn', isp: 'ALL' },
  { name: '三网优选-icook', domain: 'icook.hk', isp: 'ALL' },
];

// 测速源列表（参考 CFData-WEB speed_url.go）
const SPEED_SOURCES = [
  { label: 'Cloudflare', host: 'speed.cloudflare.com', path: `/__down?bytes=${SPEED_BYTES}`, probePath: '/__down?bytes=1024' },
  { label: 'CM提供', host: 'cf.090227.xyz', path: `/__down?bytes=${SPEED_BYTES}`, probePath: '/__down?bytes=1024' },
  { label: '备用源', host: 'speed.okl.abrdns.com', path: '/', probePath: '/' },
];

// 仅保留支持普通自定义域名代理的 Cloudflare 通用 Anycast IPv4 网段
// （排除 198.41.x.x、162.158.x.x、162.159.x.x 等易对普通域名返回 403 Forbidden 的专用段）
const CF_IPV4_CIDRS = [
  '173.245.48.0/20',
  '103.21.244.0/22',
  '103.22.200.0/22',
  '103.31.4.0/22',
  '141.101.64.0/18',
  '108.162.192.0/18',
  '190.93.240.0/20',
  '188.114.96.0/20',
  '197.234.240.0/22',
  '104.16.0.0/13',
  '104.24.0.0/14',
  '172.64.0.0/13',
  '131.0.72.0/22',
];

// 常用优质官方优选段（均实测支持普通自定义域名 WS/XHTTP/gRPC，无 403）
const SAMPLE_CIDRS = [
  '104.16.0.0/16',
  '104.17.0.0/16',
  '104.18.0.0/16',
  '104.19.0.0/16',
  '104.21.0.0/16',
  '104.22.0.0/16',
  '104.24.0.0/16',
  '104.26.0.0/16',
  '104.27.0.0/16',
  '172.64.0.0/16',
  '172.66.0.0/16',
  '172.67.0.0/16',
  '188.114.96.0/20',
];

// ======================== 工具函数 ========================
function ipToInt(ip) {
  return ip.split('.').reduce((acc, oct) => ((acc << 8) + Number(oct)) >>> 0, 0);
}

function intToIp(num) {
  return [(num >>> 24) & 255, (num >>> 16) & 255, (num >>> 8) & 255, num & 255].join('.');
}

const parsedCidrs = CF_IPV4_CIDRS.map((cidr) => {
  const [base, bits] = cidr.split('/');
  const mask = bits === '0' ? 0 : (~0 << (32 - Number(bits))) >>> 0;
  return { net: (ipToInt(base) & mask) >>> 0, mask };
});

function isCloudflareIPv4(ip) {
  if (!net.isIPv4(ip)) return false;
  const n = ipToInt(ip);
  return parsedCidrs.some(({ net: base, mask }) => ((n & mask) >>> 0) === base);
}

function sampleFromCidr(cidr, count) {
  const [base, bitsStr] = cidr.split('/');
  const bits = Number(bitsStr);
  const baseInt = ipToInt(base);
  const hostRange = Math.max(1, (1 << (32 - bits)) - 2);
  const picked = new Set();
  while (picked.size < count) {
    const offset = 1 + Math.floor(Math.random() * hostRange);
    const ip = intToIp((baseInt + offset) >>> 0);
    if (!ip.endsWith('.0') && !ip.endsWith('.255')) {
      picked.add(ip);
    }
  }
  return Array.from(picked);
}

async function runPool(items, concurrency, worker) {
  const results = new Array(items.length);
  let cursor = 0;
  const runners = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (cursor < items.length) {
      const idx = cursor++;
      results[idx] = await worker(items[idx], idx);
    }
  });
  await Promise.all(runners);
  return results;
}

// ======================== 测速源可用性预检 ========================
async function pickSpeedSource() {
  const checks = await Promise.all(
    SPEED_SOURCES.map(async (src) => {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5000);
      try {
        const res = await fetch(`https://${src.host}${src.probePath}`, {
          signal: controller.signal,
          headers: { 'User-Agent': 'CF-bestIP/1.0' },
        });
        if (!res.ok) return { src, ok: false };
        const buf = await res.arrayBuffer();
        return { src, ok: buf.byteLength > 0 };
      } catch {
        return { src, ok: false };
      } finally {
        clearTimeout(timer);
      }
    })
  );

  for (const c of checks) {
    console.log(`[测速源预检] ${c.src.label} (${c.src.host}): ${c.ok ? '可用' : '不可用'}`);
  }
  const available = checks.find((c) => c.ok);
  return available ? available.src : SPEED_SOURCES[0];
}

// ======================== 候选 IP 收集 ========================
async function fetchHostMonitIPs() {
  const lineMap = { CM: 'CM', CU: 'CU', CT: 'CT' };
  const list = [];
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    const res = await fetch('https://api.hostmonit.com/get_optimization_ip', {
      method: 'POST',
      signal: controller.signal,
      headers: { 'Content-Type': 'application/json', 'User-Agent': 'Mozilla/5.0' },
      body: JSON.stringify({ key: 'iDetkOys' }),
    });
    clearTimeout(timer);
    if (!res.ok) return list;
    const data = await res.json();
    if (data && data.code === 200 && Array.isArray(data.info)) {
      for (const entry of data.info) {
        const ip = String(entry?.ip || '').trim();
        const isp = lineMap[String(entry?.line || '').toUpperCase()] || 'ALL';
        if (isCloudflareIPv4(ip)) {
          list.push({ ip, port: 443, isp, source: 'HostMonit' });
        }
      }
    }
  } catch (err) {
    console.log(`[WARN] 拉取 HostMonit 失败: ${err.message}`);
  }
  return list;
}

// ======================== 真实链路复验（TCP + TLS + HTTP /cdn-cgi/trace） ========================
function probeOnce(ip, port = 443, timeoutMs = 2500) {
  return new Promise((resolve) => {
    const start = performance.now();
    let settled = false;
    let raw = '';

    const finish = (result) => {
      if (settled) return;
      settled = true;
      try {
        socket.destroy();
      } catch {}
      resolve(result);
    };

    const socket = tls.connect(
      {
        host: ip,
        port,
        servername: 'speed.cloudflare.com',
        rejectUnauthorized: true,
        timeout: timeoutMs,
      },
      () => {
        socket.write(
          'GET /cdn-cgi/trace HTTP/1.1\r\n' +
            'Host: speed.cloudflare.com\r\n' +
            'User-Agent: CF-bestIP/1.0\r\n' +
            'Connection: close\r\n\r\n'
        );
      }
    );

    socket.setTimeout(timeoutMs);
    socket.on('data', (chunk) => {
      raw += chunk.toString('utf8');
      if (raw.includes('colo=') && raw.length > 120) {
        const elapsed = Math.round(performance.now() - start);
        const statusOk = /^HTTP\/1\.[01]\s+200\b/.test(raw);
        const coloMatch = raw.match(/colo=([A-Z0-9-]+)/);
        if (statusOk && coloMatch) {
          finish({ ok: true, latencyMs: elapsed, colo: coloMatch[1] });
        } else {
          finish({ ok: false });
        }
      }
    });
    socket.on('end', () => {
      const elapsed = Math.round(performance.now() - start);
      const statusOk = /^HTTP\/1\.[01]\s+200\b/.test(raw);
      const coloMatch = raw.match(/colo=([A-Z0-9-]+)/);
      if (statusOk && coloMatch) {
        finish({ ok: true, latencyMs: elapsed, colo: coloMatch[1] });
      } else {
        finish({ ok: false });
      }
    });
    socket.on('timeout', () => finish({ ok: false }));
    socket.on('error', () => finish({ ok: false }));
  });
}

async function verifyIP(candidate, rounds = 3) {
  const latencies = [];
  let colo = '';
  for (let i = 0; i < rounds; i++) {
    const r = await probeOnce(candidate.ip, candidate.port || 443, 2500);
    if (r.ok) {
      latencies.push(r.latencyMs);
      if (!colo) colo = r.colo;
    }
  }
  if (latencies.length === 0) return null;
  const avgLatency = Math.round(latencies.reduce((a, b) => a + b, 0) / latencies.length);
  const lossRate = Math.round(((rounds - latencies.length) / rounds) * 100);
  return {
    ip: candidate.ip,
    port: candidate.port || 443,
    isp: candidate.isp || 'ALL',
    source: candidate.source || 'Official',
    colo: colo || 'CF',
    latencyMs: avgLatency,
    lossRate,
    speedMbps: 0,
  };
}

// ======================== 下载测速（直接绑定 IP:443 测速） ========================
function speedTestIP(ip, port, speedSource) {
  return new Promise((resolve) => {
    let settled = false;
    let headerParsed = false;
    let headerBuf = '';
    let bodyBytes = 0;
    let dataStart = 0;

    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(hardTimer);
      try {
        socket.destroy();
      } catch {}
      if (!dataStart || bodyBytes <= 0) {
        resolve(0);
        return;
      }
      const sec = Math.max(0.05, (performance.now() - dataStart) / 1000);
      const mbps = Number((bodyBytes / (1024 * 1024) / sec).toFixed(2));
      resolve(mbps);
    };

    const socket = tls.connect(
      {
        host: ip,
        port,
        servername: speedSource.host,
        rejectUnauthorized: true,
        timeout: SPEED_TIMEOUT_MS,
      },
      () => {
        socket.write(
          `GET ${speedSource.path} HTTP/1.1\r\n` +
            `Host: ${speedSource.host}\r\n` +
            `User-Agent: CF-bestIP/1.0\r\n` +
            `Connection: close\r\n\r\n`
        );
      }
    );

    const hardTimer = setTimeout(finish, SPEED_TIMEOUT_MS);
    socket.setTimeout(SPEED_TIMEOUT_MS);

    socket.on('data', (chunk) => {
      if (!headerParsed) {
        headerBuf += chunk.toString('latin1');
        const idx = headerBuf.indexOf('\r\n\r\n');
        if (idx !== -1) {
          const head = headerBuf.slice(0, idx);
          if (!/^HTTP\/1\.[01]\s+200\b/.test(head)) {
            finish();
            return;
          }
          headerParsed = true;
          dataStart = performance.now();
          bodyBytes += Buffer.byteLength(headerBuf.slice(idx + 4), 'latin1');
        }
      } else {
        bodyBytes += chunk.length;
      }
      if (bodyBytes >= SPEED_BYTES) {
        finish();
      }
    });

    socket.on('end', finish);
    socket.on('timeout', finish);
    socket.on('error', finish);
  });
}

// ======================== 优选域名复验 ========================
async function verifyDomain(item) {
  try {
    const ips = await dns.resolve4(item.domain);
    const cfIps = ips.filter(isCloudflareIPv4);
    if (cfIps.length === 0) {
      console.log(`[SKIP - 非CF IP] ${item.domain} -> ${ips.join(', ')}`);
      return null;
    }
    const probe = await probeOnce(cfIps[0], 443, 2500);
    if (!probe.ok) {
      console.log(`[SKIP - 链路复验失败] ${item.domain} (${cfIps[0]})`);
      return null;
    }
    console.log(`[OK 域名] ${item.name} (${item.domain}) -> ${cfIps[0]} | ${probe.colo} | ${probe.latencyMs}ms`);
    return {
      name: item.name,
      domain: item.domain,
      isp: item.isp,
      resolvedIp: cfIps[0],
      colo: probe.colo,
      latencyMs: probe.latencyMs,
    };
  } catch (err) {
    console.log(`[SKIP - 解析失败] ${item.domain}: ${err.code || err.message}`);
    return null;
  }
}

// ======================== 主流程 ========================
async function main() {
  console.log('=== CF-bestIP 自动链路复验与测速任务启动 ===');
  const speedSource = await pickSpeedSource();
  console.log(`[选定测速源] ${speedSource.label} (${speedSource.host})`);

  // 1. 复验优选域名
  const verifiedDomainsRaw = await runPool(CANDIDATE_DOMAINS, 6, verifyDomain);
  const verifiedDomains = verifiedDomainsRaw
    .filter(Boolean)
    .sort((a, b) => a.latencyMs - b.latencyMs);
  console.log(`存活优选域名: ${verifiedDomains.length}/${CANDIDATE_DOMAINS.length}`);

  // 2. 收集候选 IP（HostMonit + 优选域名解析出的 IP + 官方 CIDR 采样）
  const candidateMap = new Map();
  const addCandidate = (entry) => {
    if (!isCloudflareIPv4(entry.ip)) return;
    if (!candidateMap.has(entry.ip)) {
      candidateMap.set(entry.ip, entry);
    }
  };

  const hostMonitIPs = await fetchHostMonitIPs();
  console.log(`HostMonit 候选 IP: ${hostMonitIPs.length} 个`);
  hostMonitIPs.forEach(addCandidate);

  for (const d of verifiedDomains) {
    addCandidate({ ip: d.resolvedIp, port: 443, isp: d.isp, source: `Domain:${d.domain}` });
  }

  for (const cidr of SAMPLE_CIDRS) {
    const sampled = sampleFromCidr(cidr, 5);
    sampled.forEach((ip) => addCandidate({ ip, port: 443, isp: 'ALL', source: 'OfficialCIDR' }));
  }

  const allCandidates = Array.from(candidateMap.values());
  console.log(`去重后待复验候选 IP 总数: ${allCandidates.length}`);

  // 3. 批量真实链路复验 + 延迟/丢包测试
  const verifiedRaw = await runPool(allCandidates, VERIFY_CONCURRENCY, (item) => verifyIP(item, 3));
  const verified = verifiedRaw
    .filter(Boolean)
    .filter((item) => item.lossRate <= 34)
    .sort((a, b) => a.lossRate - b.lossRate || a.latencyMs - b.latencyMs);

  console.log(`通过 TCP+TLS+HTTP 链路复验的 IP: ${verified.length} 个`);
  if (verified.length < 3) {
    console.error(`通过复验的 IP 仅 ${verified.length} 个（低于安全阈值 3），放弃本次更新。`);
    process.exit(1);
  }

  // 4. 对延迟最优的候选进行低并发下载测速
  const speedTargets = verified.slice(0, SPEED_TEST_CANDIDATES);
  console.log(`开始对前 ${speedTargets.length} 个低延迟 IP 进行下载测速（并发 ${SPEED_CONCURRENCY}）...`);
  await runPool(speedTargets, SPEED_CONCURRENCY, async (item) => {
    item.speedMbps = await speedTestIP(item.ip, item.port, speedSource);
    console.log(
      `[测速] ${item.ip.padEnd(15)} | ${item.isp.padEnd(3)} | ${item.colo.padEnd(4)} | ${String(item.latencyMs).padStart(3)}ms | 丢包 ${item.lossRate}% | ${item.speedMbps} MB/s`
    );
  });

  // 5. 按延迟、丢包、速度综合过滤与排序
  let qualified = speedTargets.filter(
    (item) => item.latencyMs <= MAX_DELAY_MS && item.speedMbps >= MIN_SPEED_MBPS
  );
  if (qualified.length < 5) {
    console.log(`[提示] 严格阈值下仅 ${qualified.length} 个合格，放宽速度阈值保底排序`);
    qualified = speedTargets.filter((item) => item.speedMbps > 0);
  }
  if (qualified.length < 5) {
    qualified = speedTargets;
  }

  // 综合排序：0 丢包优先，按 (速度 * 10 - 延迟 * 0.15) 综合打分
  qualified.sort((a, b) => {
    if (a.lossRate !== b.lossRate) return a.lossRate - b.lossRate;
    const scoreA = a.speedMbps * 10 - a.latencyMs * 0.15;
    const scoreB = b.speedMbps * 10 - b.latencyMs * 0.15;
    return scoreB - scoreA;
  });

  const bestIps = qualified.slice(0, TOP_N);
  const updatedAt = new Date().toISOString();

  const payload = {
    updatedAt,
    speedSource: speedSource.host,
    thresholds: {
      maxDelayMs: MAX_DELAY_MS,
      minSpeedMbps: MIN_SPEED_MBPS,
      topN: TOP_N,
    },
    stats: {
      candidatesTotal: allCandidates.length,
      verifiedCount: verified.length,
      selectedIpCount: bestIps.length,
      selectedDomainCount: verifiedDomains.length,
    },
    domains: verifiedDomains,
    ips: bestIps,
  };

  // 6. 写入产物文件
  const rootDir = process.cwd();
  const dataDir = path.join(rootDir, 'data');
  const srcDir = path.join(rootDir, 'src');
  fs.mkdirSync(dataDir, { recursive: true });
  fs.mkdirSync(srcDir, { recursive: true });

  fs.writeFileSync(path.join(dataDir, 'best-ips.json'), JSON.stringify(payload, null, 2) + '\n', 'utf8');

  const ispLabel = { CM: '移动', CU: '联通', CT: '电信', ALL: '优选' };
  const txtLines = [
    `# CF-bestIP Auto-Verified List | Updated: ${updatedAt}`,
    ...bestIps.map(
      (item) =>
        `${item.ip}:${item.port}#${ispLabel[item.isp] || '优选'}-${item.colo}-${item.latencyMs}ms-${item.speedMbps}MB/s`
    ),
  ];
  fs.writeFileSync(path.join(dataDir, 'best-ips.txt'), txtLines.join('\n') + '\n', 'utf8');

  const moduleSource =
    `// Auto-generated by scripts/update-best-ip.mjs at ${updatedAt}\n` +
    `export const BEST_DATA = ${JSON.stringify(payload, null, 2)};\n`;
  fs.writeFileSync(path.join(srcDir, 'best-data.js'), moduleSource, 'utf8');

  console.log(`=== 完成！已写入 ${bestIps.length} 个精选 IP 与 ${verifiedDomains.length} 个存活优选域名 ===`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
