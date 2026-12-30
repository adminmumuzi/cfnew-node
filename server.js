// 个人用 VLESS over WebSocket 代理，纯 Node 实现，不下载任何外部程序。
// 环境变量：
//   u / UUID       必填，你的 UUID
//   WS_PATH        默认 /
//   SUB_HOST       订阅里用的域名，默认取请求的 Host
//   EXTRA_LINKS    聚合的其他 vless:// 链接，换行或逗号分隔，并入订阅
//   MAX_CONN       最大并发连接，默认 256
//   IDLE_TIMEOUT_MS 连接空闲超时，默认 600000（10 分钟）
//   UDP_IDLE_MS    UDP 空闲超时，默认 120000
//   MAX_BUFFER     单连接缓冲上限字节，默认 4194304
//   ALLOW_PRIVATE  =1 时允许连接内网地址（默认拦截）
//   PROBE          =0 关闭优选节点探活排序（默认开）
//   ALT_PORTS      逗号分隔的非标 TLS 端口（如 2053），优选节点额外生成该端口变体
//   优选相关沿用 CFnew 变量名，见 preferred.js
// 订阅：https://<域名>/<UUID>/sub ，加 ?target=clash 或 ?target=singbox 换格式。
const http = require('http');
const net = require('net');
const dns = require('dns').promises;
const dgram = require('dgram');
const { WebSocketServer, createWebSocketStream } = require('ws');
const { buildNodes } = require('./preferred');

const UUID = (process.env.u || process.env.U || process.env.UUID || '').trim().toLowerCase();
const UUID_BYTES = /^[0-9a-f-]{36}$/.test(UUID) ? Buffer.from(UUID.replace(/-/g, ''), 'hex') : Buffer.alloc(16);
const PORT = Number(process.env.PORT || 3000);
const WS_PATH = process.env.WS_PATH || '/';
const EARLY_DATA = 2048;
const MAX_CONN = Math.max(1, Number(process.env.MAX_CONN || 256));
const IDLE_TIMEOUT_MS = Math.max(1000, Number(process.env.IDLE_TIMEOUT_MS || 600000));
const UDP_IDLE_MS = Math.max(1000, Number(process.env.UDP_IDLE_MS || 120000));
const MAX_BUFFER = Math.max(65536, Number(process.env.MAX_BUFFER || 4194304));
const ALLOW_PRIVATE = process.env.ALLOW_PRIVATE === '1';
const PROBE = process.env.PROBE !== '0';
const PROBE_TIMEOUT_MS = Math.max(100, Number(process.env.PROBE_TIMEOUT_MS || 1500));
const PROBE_CACHE_MS = 10 * 60 * 1000;
const startedAt = Date.now();
let dgramFactory = (t) => dgram.createSocket(t); // 测试可注入（沙箱禁 UDP 时用假 socket 验证转发逻辑）
const stats = { activeConns: 0, totalConns: 0, bytesIn: 0, bytesOut: 0 };

// ---------- 安全：内网判定 ----------
function isPrivateIP(ip) {
  const v = net.isIP(ip);
  if (v === 4) {
    const [a, b] = ip.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254)
      || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)
      || (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19))
      || a >= 224;
  }
  if (v === 6) {
    const s = ip.toLowerCase();
    if (s.startsWith('::ffff:')) return isPrivateIP(s.slice(7));
    return s === '::1' || s === '::' || s.startsWith('fe8') || s.startsWith('fe9')
      || s.startsWith('fea') || s.startsWith('feb') || s.startsWith('fc') || s.startsWith('fd')
      || s.startsWith('ff') || s.startsWith('2001:db8');
  }
  return true; // 不是 IP 就按不安全处理（调用方先解析）
}

// 解析目标并校验，返回可直连的 IP，防 DNS rebinding：校验与连接用同一个 IP
async function resolveTarget(host) {
  if (net.isIP(host)) {
    if (!ALLOW_PRIVATE && isPrivateIP(host)) throw new Error('private');
    return host;
  }
  const list = await dns.lookup(host, { all: true, verbatim: true });
  if (!list.length) throw new Error('dns');
  const ok = ALLOW_PRIVATE ? list : list.filter((r) => !isPrivateIP(r.address));
  if (!ok.length) throw new Error('private');
  return ok[0].address;
}

// ---------- 订阅格式 ----------
function vlessLink(n, host) {
  if (n.rawLink) return n.rawLink;
  const q = n.tls
    ? { encryption: 'none', security: 'tls', sni: host, fp: 'chrome', type: 'ws', host, path: `${WS_PATH}?ed=${EARLY_DATA}` }
    : { encryption: 'none', security: 'none', type: 'ws', host, path: `${WS_PATH}?ed=${EARLY_DATA}` };
  const server = net.isIPv6(n.server) ? `[${n.server}]` : n.server;
  return `vless://${UUID}@${server}:${n.port}?${new URLSearchParams(q)}#${encodeURIComponent(n.name)}`;
}

function clashConfig(nodes, host) {
  const j = JSON.stringify;
  const proxies = nodes.map((n) => `  - ${j({
    name: n.name, type: 'vless', server: n.server, port: n.port, uuid: n.uuid || UUID, udp: true,
    ...(n.flow ? { flow: n.flow } : {}),
    ...(n.tls ? { tls: true, servername: n.sni || host, 'client-fingerprint': n.fp || 'chrome' } : { tls: false }),
    ...(n.reality ? { 'reality-opts': { 'public-key': n.reality.pbk, ...(n.reality.sid ? { 'short-id': n.reality.sid } : {}) } } : {}),
    network: n.network || 'ws',
    ...(n.network === 'tcp' ? {} : { 'ws-opts': { path: n.path || WS_PATH, headers: { Host: n.wsHost || host }, 'max-early-data': EARLY_DATA, 'early-data-header-name': 'Sec-WebSocket-Protocol' } }),
  })}`).join('\n');
  const names = nodes.map((n) => j(n.name)).join(', ');
  return `mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
ipv6: false
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  default-nameserver: [223.5.5.5, 119.29.29.29]
  nameserver: ['https://223.5.5.5/dns-query', 'https://doh.pub/dns-query']
proxies:
${proxies}
proxy-groups:
  - {name: 节点选择, type: select, proxies: [自动选择, ${names}]}
  - {name: 自动选择, type: url-test, url: 'https://www.gstatic.com/generate_204', interval: 300, tolerance: 50, proxies: [${names}]}
rules:
  - GEOIP,LAN,DIRECT,no-resolve
  - GEOSITE,cn,DIRECT
  - GEOIP,CN,DIRECT
  - MATCH,节点选择
`;
}

function singboxConfig(nodes, host) {
  const outbounds = nodes.map((n) => ({
    type: 'vless', tag: n.name, server: n.server, server_port: n.port, uuid: n.uuid || UUID,
    ...(n.flow ? { flow: n.flow } : {}),
    ...(n.tls ? { tls: { enabled: true, server_name: n.sni || host, utls: { enabled: true, fingerprint: n.fp || 'chrome' }, ...(n.reality ? { reality: { enabled: true, public_key: n.reality.pbk, ...(n.reality.sid ? { short_id: n.reality.sid } : {}) } } : {}) } } : {}),
    ...(n.network === 'tcp' ? {} : { transport: { type: 'ws', path: n.path || WS_PATH, headers: { Host: n.wsHost || host }, max_early_data: EARLY_DATA, early_data_header_name: 'Sec-WebSocket-Protocol' } }),
  }));
  const tags = nodes.map((n) => n.name);
  const rs = (tag, repo) => ({ tag, type: 'remote', format: 'binary', url: `https://raw.githubusercontent.com/SagerNet/${repo}/rule-set/${tag}.srs`, download_detour: '节点选择' });
  return JSON.stringify({
    log: { level: 'warn' },
    dns: {
      servers: [
        { type: 'https', tag: 'remote', server: '1.1.1.1', detour: '节点选择' },
        { type: 'https', tag: 'local', server: '223.5.5.5' },
      ],
      rules: [{ rule_set: 'geosite-cn', server: 'local' }],
      final: 'remote', strategy: 'ipv4_only',
    },
    inbounds: [
      { type: 'tun', tag: 'tun-in', address: ['172.19.0.1/30'], auto_route: true, strict_route: true },
      { type: 'mixed', tag: 'mixed-in', listen: '127.0.0.1', listen_port: 2080 },
    ],
    outbounds: [
      { type: 'selector', tag: '节点选择', outbounds: ['自动选择', ...tags] },
      { type: 'urltest', tag: '自动选择', outbounds: tags, url: 'https://www.gstatic.com/generate_204', interval: '5m', tolerance: 50 },
      ...outbounds,
      { type: 'direct', tag: 'direct' },
    ],
    route: {
      rule_set: [rs('geosite-cn', 'sing-geosite'), rs('geoip-cn', 'sing-geoip')],
      rules: [
        { action: 'sniff' }, { protocol: 'dns', action: 'hijack-dns' },
        { ip_is_private: true, outbound: 'direct' },
        { rule_set: ['geosite-cn', 'geoip-cn'], outbound: 'direct' },
      ],
      final: '节点选择', auto_detect_interface: true, default_domain_resolver: 'local',
    },
  }, null, 2);
}

function pickFormat(url) {
  const t = (url.searchParams.get('target') || 'base64').toLowerCase();
  if (['clash', 'clashr', 'stash', 'meta', 'clashmeta', 'mihomo'].includes(t)) return 'clash';
  if (['singbox', 'sing-box'].includes(t)) return 'singbox';
  if (t === 'raw') return 'raw';
  return 'base64';
}

// ---------- 聚合：EXTRA_LINKS ----------
function parseExtraLinks(text) {
  const out = [];
  for (const raw of String(text || '').split(/[\r\n,]+/).map((s) => s.trim()).filter(Boolean)) {
    try {
      const u = new URL(raw);
      if (u.protocol !== 'vless:' || !u.username || !u.hostname) continue;
      const p = u.searchParams;
      const security = (p.get('security') || 'none').toLowerCase();
      const type = (p.get('type') || 'tcp').toLowerCase();
      out.push({
        name: decodeURIComponent(u.hash.slice(1)) || `聚合-${out.length + 1}`,
        server: u.hostname.replace(/^\[|\]$/g, ''),
        port: Number(u.port || 443),
        uuid: decodeURIComponent(u.username),
        tls: security === 'tls' || security === 'reality',
        sni: p.get('sni') || p.get('host') || u.hostname,
        wsHost: p.get('host') || p.get('sni') || u.hostname,
        path: (p.get('path') || '/').split('?')[0],
        fp: p.get('fp') || 'chrome',
        flow: p.get('flow') || '',
        network: type === 'ws' ? 'ws' : 'tcp',
        reality: security === 'reality' && p.get('pbk') ? { pbk: p.get('pbk'), sid: p.get('sid') || '' } : null,
        rawLink: raw,
      });
    } catch { /* 解析失败跳过 */ }
  }
  return out;
}

// ---------- 优选探活排序 ----------
const probeCache = new Map();
function probeOne(node) {
  const key = `${node.server}:${node.port}`;
  const hit = probeCache.get(key);
  if (hit && hit.exp > Date.now()) return Promise.resolve(hit);
  return new Promise((resolve) => {
    const t0 = Date.now();
    const sock = net.connect({ host: node.server, port: node.port });
    const done = (ok) => {
      sock.destroy();
      const r = { ok, latency: ok ? Date.now() - t0 : Infinity, exp: Date.now() + PROBE_CACHE_MS };
      probeCache.set(key, r);
      resolve(r);
    };
    sock.setTimeout(PROBE_TIMEOUT_MS, () => done(false));
    sock.once('connect', () => done(true));
    sock.once('error', () => done(false));
  });
}
async function probeNodes(nodes) {
  if (!PROBE || nodes.length < 2) return nodes;
  const results = new Array(nodes.length);
  let i = 0;
  await Promise.all(Array.from({ length: Math.min(20, nodes.length) }, async () => {
    while (i < nodes.length) { const k = i++; results[k] = await probeOne(nodes[k]); }
  }));
  const alive = nodes.map((n, k) => ({ n, r: results[k] })).filter((x) => x.r.ok)
    .sort((a, b) => a.r.latency - b.r.latency).map((x) => x.n);
  return alive.length ? alive : nodes; // 全挂保留原样
}

// ---------- ALT_PORTS：优选节点非标端口变体 ----------
// 电信 2053 / 移动 2096 / 联通 8443 等非标端口晚高峰往往比 443 稳。
// 只对优选的 443 TLS 节点生成；原生地址与 EXTRA_LINKS 聚合节点不加。
function parseAltPorts(text) {
  const ports = [];
  for (const s of String(text || '').split(/[,\s]+/)) {
    const p = Number(s);
    if (Number.isInteger(p) && p > 0 && p < 65536 && p !== 443 && !ports.includes(p)) ports.push(p);
  }
  return ports;
}
function expandAltPorts(nodes, ports) {
  if (!ports.length) return nodes;
  const out = [];
  for (const n of nodes) {
    out.push(n);
    if (n.native || n.rawLink || n.port !== 443 || !n.tls) continue;
    for (const p of ports) out.push({ ...n, name: `${n.name}-${p}`, port: p, tls: true });
  }
  return out;
}

// ---------- HTTP ----------
function requestHost(req) {
  if (process.env.SUB_HOST) return process.env.SUB_HOST.trim();
  const fwd = (req.headers.forwarded || '').match(/host="?([^;,"]+)/i);
  const candidates = [req.headers['x-forwarded-host'], req.headers['x-original-host'], fwd && fwd[1], req.headers[':authority'], req.headers.host];
  for (const c of candidates) {
    const h = String(c || '').split(',')[0].trim().replace(/:\d+$/, '');
    if (h && !net.isIP(h) && h !== 'localhost') return h;
  }
  return String(req.headers.host || '').replace(/:\d+$/, '');
}

const rateMap = new Map();
function rateLimited(ip) {
  const now = Date.now();
  const arr = (rateMap.get(ip) || []).filter((t) => now - t < 60000);
  arr.push(now);
  rateMap.set(ip, arr);
  if (rateMap.size > 10000) rateMap.clear();
  return arr.length > 60;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const host = requestHost(req);
  if (url.pathname === '/healthz') {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true, uptime: Math.floor((Date.now() - startedAt) / 1000), ...stats }));
    return;
  }
  if (url.pathname === `/${UUID}` || url.pathname === `/${UUID}/sub`) {
    if (rateLimited(req.socket.remoteAddress || '?')) { res.writeHead(429); res.end('too many'); return; }
  }
  if (url.pathname === `/${UUID}`) {
    const base = `https://${host}/${UUID}/sub`;
    res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
    res.end(`通用订阅（v2rayN、Shadowrocket 等）\n${base}\n\nClash / mihomo\n${base}?target=clash\n\nsing-box\n${base}?target=singbox\n`);
    return;
  }
  if (url.pathname === `/${UUID}/sub`) {
    let nodes = await probeNodes(await buildNodes(host));
    nodes = expandAltPorts(nodes, parseAltPorts(process.env.ALT_PORTS));
    nodes = [...nodes, ...parseExtraLinks(process.env.EXTRA_LINKS)];
    // 名字去重，避免分组引用冲突
    const seen = new Set();
    for (const n of nodes) { let name = n.name, k = 2; while (seen.has(name)) name = `${n.name}-${k++}`; n.name = name; seen.add(name); }
    if (!nodes.length) nodes.push({ name: '所有节点获取失败', server: '127.0.0.1', port: 80, tls: false });
    const fmt = pickFormat(url);
    const headers = { 'cache-control': 'no-store, no-cache, must-revalidate, max-age=0', 'profile-update-interval': '6' };
    let body;
    if (fmt === 'clash') { headers['content-type'] = 'text/yaml; charset=utf-8'; body = clashConfig(nodes, host); }
    else if (fmt === 'singbox') { headers['content-type'] = 'application/json; charset=utf-8'; body = singboxConfig(nodes, host); }
    else {
      const links = nodes.map((n) => vlessLink(n, host)).join('\n');
      headers['content-type'] = 'text/plain; charset=utf-8';
      body = fmt === 'raw' ? links + '\n' : Buffer.from(links).toString('base64');
    }
    res.writeHead(200, headers);
    res.end(body);
    return;
  }
  res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
  res.end('running\n');
});

// ---------- VLESS ----------
const wss = new WebSocketServer({
  noServer: true, perMessageDeflate: false,
  handleProtocols: (protocols) => protocols.values().next().value || false,
});
server.on('upgrade', (req, socket, head) => {
  const url = new URL(req.url, 'http://x');
  if (url.pathname !== WS_PATH || stats.activeConns >= MAX_CONN) { socket.destroy(); return; }
  socket.setNoDelay(true);
  let early = null;
  const proto = req.headers['sec-websocket-protocol'];
  if (proto) {
    try {
      const b = Buffer.from(proto.split(',')[0].trim(), 'base64url');
      if (b.length >= 24 && b.subarray(1, 17).equals(UUID_BYTES)) early = b;
    } catch {}
  }
  wss.handleUpgrade(req, socket, head, (ws) => handleVless(ws, early));
});

function parseHeader(buf) {
  if (buf.length < 24) return null;
  if (!buf.subarray(1, 17).equals(UUID_BYTES)) return { error: 'uuid' };
  let i = 17;
  i += 1 + buf[i];
  if (i + 4 > buf.length) return null;
  const cmd = buf[i++];
  const port = buf.readUInt16BE(i); i += 2;
  const atyp = buf[i++];
  let host;
  if (atyp === 1) { host = Array.from(buf.subarray(i, i + 4)).join('.'); i += 4; }
  else if (atyp === 2) { const len = buf[i++]; host = buf.subarray(i, i + len).toString(); i += len; }
  else if (atyp === 3) {
    const parts = [];
    for (let k = 0; k < 8; k++) parts.push(buf.readUInt16BE(i + k * 2).toString(16));
    host = parts.join(':'); i += 16;
  } else return { error: 'atyp' };
  if (i > buf.length) return null;
  return { version: buf[0], cmd, port, host, rest: buf.subarray(i) };
}

function handleVless(ws, early) {
  stats.activeConns++; stats.totalConns++;
  let closed = false;
  let idleTimer;
  const cleanup = () => { if (!closed) { closed = true; stats.activeConns--; clearTimeout(idleTimer); } };
  const touch = () => { clearTimeout(idleTimer); idleTimer = setTimeout(() => ws.terminate(), IDLE_TIMEOUT_MS); };
  touch();
  ws.on('error', () => {});
  ws.on('close', cleanup);

  const start = async (buf) => {
    const h = parseHeader(buf);
    if (!h || h.error) { ws.close(); return; }
    const resp = Buffer.from([h.version, 0]);
    let target;
    try { target = await resolveTarget(h.host); } catch { ws.close(); return; }
    if (ws.readyState !== 1) return;

    if (h.cmd === 1) { // TCP
      const duplex = createWebSocketStream(ws);
      duplex.pause();
      const remote = net.connect({ host: target, port: h.port });
      remote.setNoDelay(true);
      const kill = () => { remote.destroy(); duplex.destroy(); };
      duplex.on('error', kill);
      remote.on('error', kill);
      ws.on('close', () => remote.destroy());
      remote.once('connect', () => {
        if (h.rest.length) { stats.bytesIn += h.rest.length; remote.write(h.rest); }
        let first = true;
        remote.on('data', (d) => {
          touch(); stats.bytesOut += d.length;
          const out = first ? Buffer.concat([resp, d]) : d; first = false;
          if (!duplex.write(out)) remote.pause();
          if (duplex.writableLength > MAX_BUFFER) kill();
        });
        duplex.on('drain', () => remote.resume());
        duplex.on('data', (d) => {
          touch(); stats.bytesIn += d.length;
          if (!remote.write(d)) duplex.pause();
          if (remote.writableLength > MAX_BUFFER) kill();
        });
        remote.on('drain', () => duplex.resume());
        remote.on('end', () => duplex.end());
        duplex.on('end', () => remote.end());
        duplex.resume();
      });
      return;
    }

    if (h.cmd === 2) { // UDP 全转发
      const sock = dgramFactory(net.isIPv6(target) ? 'udp6' : 'udp4');
      let sentResp = false;
      let pending = Buffer.alloc(0);
      let udpTimer;
      const udpTouch = () => { clearTimeout(udpTimer); udpTimer = setTimeout(() => { try { sock.close(); } catch {} ws.close(); }, UDP_IDLE_MS); };
      udpTouch();
      const sendPackets = (data) => {
        pending = Buffer.concat([pending, data]);
        if (pending.length > MAX_BUFFER) { ws.close(); return; }
        while (pending.length >= 2) {
          const len = pending.readUInt16BE(0);
          if (pending.length < 2 + len) break;
          stats.bytesIn += len;
          sock.send(pending.subarray(2, 2 + len), h.port, target);
          pending = pending.subarray(2 + len);
        }
      };
      sock.on('message', (d) => {
        touch(); udpTouch(); stats.bytesOut += d.length;
        const lenBuf = Buffer.alloc(2); lenBuf.writeUInt16BE(d.length);
        const out = sentResp ? Buffer.concat([lenBuf, d]) : Buffer.concat([resp, lenBuf, d]);
        sentResp = true;
        if (ws.readyState === 1) {
          if (ws.bufferedAmount > MAX_BUFFER) { ws.close(); return; }
          ws.send(out);
        }
      });
      sock.on('error', () => ws.close());
      ws.on('message', (m) => { touch(); udpTouch(); sendPackets(Buffer.from(m)); });
      ws.on('close', () => { clearTimeout(udpTimer); try { sock.close(); } catch {} });
      if (h.rest.length) sendPackets(h.rest);
      return;
    }
    ws.close();
  };
  if (early) start(early);
  else ws.once('message', (m) => start(Buffer.from(m)));
}

if (require.main === module) {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(UUID)) {
    console.error('环境变量 u（或 UUID）缺失或格式不对');
    process.exit(1);
  }
  server.listen(PORT, '0.0.0.0', () => console.log(`listening on ${PORT}, ws ${WS_PATH}`));
}

module.exports = { parseHeader, isPrivateIP, parseExtraLinks, parseAltPorts, expandAltPorts, clashConfig, singboxConfig, vlessLink, probeNodes, server, stats, _setDgramFactory: (f) => { dgramFactory = f; } };
