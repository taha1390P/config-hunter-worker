import http from "node:http";
import { spawn } from "node:child_process";
import { randomInt } from "node:crypto";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { SocksProxyAgent } from "socks-proxy-agent";

const PORT = Number(process.env.PORT || 8080);
const TOKEN = process.env.WORKER_TOKEN || "";
const MAX = Math.min(500, Math.max(1, Number(process.env.MAX_CONFIGS || 100)));
const sleep = ms => new Promise(r => setTimeout(r, ms));

function decodeB64(s) {
  const clean = s.replace(/-/g, "+").replace(/_/g, "/");
  return Buffer.from(clean, "base64").toString("utf8");
}
function parseConfig(uri) {
  const raw = uri.trim();
  if (raw.startsWith("vless://") || raw.startsWith("trojan://")) {
    const u = new URL(raw);
    const q = u.searchParams;
    const tls = q.get("security") === "tls" || q.get("security") === "reality" || q.has("sni");
    const outbound = {
      type: raw.startsWith("vless://") ? "vless" : "trojan",
      tag: "proxy", server: u.hostname, server_port: Number(u.port || 443),
      ...(raw.startsWith("vless://") ? { uuid: decodeURIComponent(u.username), flow: q.get("flow") || undefined } : { password: decodeURIComponent(u.username) }),
      ...(tls ? { tls: { enabled: true, server_name: q.get("sni") || q.get("serverName") || u.hostname, ...(q.get("fp") ? { utls: { enabled: true, fingerprint: q.get("fp") } } : {}), ...(q.get("security") === "reality" ? { reality: { enabled: true, public_key: q.get("pbk") || "", short_id: q.get("sid") || "" } } : {}) } } : {}),
      ...(q.get("type") === "ws" ? { transport: { type: "ws", path: q.get("path") || "/", ...(q.get("host") ? { headers: { Host: q.get("host") } } : {}) } } : {}),
      ...(q.get("type") === "grpc" ? { transport: { type: "grpc", service_name: q.get("serviceName") || "" } } : {})
    };
    return outbound;
  }
  if (raw.startsWith("vmess://")) {
    const data = JSON.parse(decodeB64(raw.slice(8).split("#")[0]));
    const security = data.tls === "tls";
    return {
      type: "vmess", tag: "proxy", server: data.add, server_port: Number(data.port),
      uuid: data.id, security: data.scy || "auto", alter_id: Number(data.aid || 0),
      ...(security ? { tls: { enabled: true, server_name: data.sni || data.host || data.add } } : {}),
      ...(data.net === "ws" ? { transport: { type: "ws", path: data.path || "/", ...(data.host ? { headers: { Host: data.host } } : {}) } } : {}),
      ...(data.net === "grpc" ? { transport: { type: "grpc", service_name: data.path || "" } } : {})
    };
  }
  if (raw.startsWith("ss://") || raw.startsWith("shadowsocks://")) {
    const body = raw.slice(raw.indexOf("://") + 3).split("#")[0].split("?")[0];
    let methodPassword, server, port;
    if (body.includes("@")) {
      const [encoded, hostPort] = body.split("@");
      methodPassword = encoded.includes(":") ? decodeURIComponent(encoded) : decodeB64(encoded);
      [server, port] = hostPort.replace(/\/$/, "").split(":");
    } else {
      const decoded = decodeB64(body);
      const at = decoded.lastIndexOf("@");
      methodPassword = decoded.slice(0, at);
      [server, port] = decoded.slice(at + 1).split(":");
    }
    const colon = methodPassword.indexOf(":");
    if (colon < 1) throw new Error("فرمت Shadowsocks پشتیبانی‌نشده است");
    return { type: "shadowsocks", tag: "proxy", server, server_port: Number(port), method: methodPassword.slice(0, colon), password: methodPassword.slice(colon + 1) };
  }
  throw new Error("پروتکل پشتیبانی نمی‌شود");
}
async function requestThroughSocks(url, agent, method = "GET", body) {
  const { default: https } = await import("node:https");
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const req = https.request(u, { method, agent, headers: body ? { "content-length": Buffer.byteLength(body) } : {} }, res => {
      const chunks = [];
      res.on("data", c => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode, bytes: Buffer.concat(chunks).length }));
    });
    req.setTimeout(15000, () => req.destroy(new Error("timeout")));
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}
async function testOne(item) {
  const dir = await mkdtemp(join(tmpdir(), "ch-"));
  const port = randomInt(20000, 50000);
  let child;
  try {
    const outbound = parseConfig(item.uri);
    const config = {
      log: { level: "error" },
      inbounds: [{ type: "socks", tag: "local", listen: "127.0.0.1", listen_port: port }],
      outbounds: [outbound, { type: "direct", tag: "direct" }],
      route: { final: "proxy" }
    };
    const path = join(dir, "config.json");
    await writeFile(path, JSON.stringify(config));
    child = spawn("sing-box", ["run", "-c", path], { stdio: "ignore" });
    await sleep(900);
    if (child.exitCode !== null) throw new Error("sing-box نتوانست کانفیگ را اجرا کند");
    const agent = new SocksProxyAgent(`socks5h://127.0.0.1:${port}`);
    const probes = [];
    let lastError;
    for (let i = 0; i < 3; i++) {
      const start = Date.now();
      try {
        await requestThroughSocks("https://www.gstatic.com/generate_204", agent);
        probes.push(Date.now() - start);
      } catch (e) { lastError = e; }
      if (i < 2) await sleep(250);
    }
    if (!probes.length) throw lastError || new Error("اتصال ناموفق");
    const pingMs = Math.round(probes.reduce((a,b)=>a+b,0)/probes.length);
    let downloadMbps = null, uploadMbps = null;
    try {
      const start = Date.now();
      const d = await requestThroughSocks("https://speed.cloudflare.com/__down?bytes=1000000", agent);
      if (d.status >= 200 && d.status < 400) downloadMbps = Math.round((d.bytes * 8 / 1e6) / ((Date.now()-start)/1000) * 100) / 100;
    } catch {}
    try {
      const body = "x".repeat(256 * 1024);
      const start = Date.now();
      const u = await requestThroughSocks("https://speed.cloudflare.com/__up", agent, "POST", body);
      if (u.status >= 200 && u.status < 400) uploadMbps = Math.round((Buffer.byteLength(body)*8/1e6)/((Date.now()-start)/1000)*100)/100;
    } catch {}
    return { id: item.id, status: "online", pingMs, downloadMbps, uploadMbps, packetLossPct: Math.round((3-probes.length)/3*100), dnsOk: true, stabilityPct: Math.round(probes.length/3*100) };
  } catch (e) {
    return { id: item.id, status: "offline", pingMs: null, downloadMbps: null, uploadMbps: null, packetLossPct: 100, dnsOk: false, stabilityPct: 0, error: String(e?.message || e).slice(0, 180) };
  } finally {
    if (child && child.exitCode === null) child.kill("SIGTERM");
    await rm(dir, { recursive: true, force: true });
  }
}
const server = http.createServer(async (req, res) => {
  const send = (code, data) => { res.writeHead(code, { "content-type": "application/json; charset=utf-8" }); res.end(JSON.stringify(data)); };
  if (req.method === "GET" && req.url === "/health") return send(200, { ok: true, service: "config-hunter-worker" });
  if (req.method !== "POST" || req.url !== "/v1/test") return send(404, { error: "not_found" });
  if (!TOKEN || req.headers.authorization !== `Bearer ${TOKEN}`) return send(401, { error: "unauthorized" });
  let raw = "";
  for await (const chunk of req) { raw += chunk; if (raw.length > 5_000_000) return send(413, { error: "payload_too_large" }); }
  try {
    const body = JSON.parse(raw);
    if (!Array.isArray(body.configs) || body.configs.length > MAX) return send(400, { error: `configs must be an array of at most ${MAX}` });
    const results = [];
    for (const item of body.configs) {
      if (!item || typeof item.id !== "string" || typeof item.uri !== "string") continue;
      results.push(await testOne(item));
    }
    return send(200, { results });
  } catch (e) { return send(400, { error: String(e?.message || e) }); }
});
server.listen(PORT, "0.0.0.0", () => console.log(`Config Hunter Worker listening on ${PORT}`));
