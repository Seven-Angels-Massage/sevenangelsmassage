"use strict";

const http = require("node:http");
const dns = require("node:dns").promises;
const { isIP } = require("node:net");
const { execFile } = require("node:child_process");
const { randomUUID } = require("node:crypto");
const { performance } = require("node:perf_hooks");

const DOMAIN = "sevenangelsmassage.com";
const SOURCES = Object.freeze({
  cloudflare: "www." + DOMAIN,
  bunny: "sam-apex-redirect.b-cdn.net",
});
const CONTROLS = Object.freeze([
  ["google-v6", "dns.google", "2001:4860:4860::8888", false],
  ["cloudflare-v6", "cloudflare-dns.com", "2606:4700:4700::1111", false],
]);
const instance = randomUUID();
const boot = performance.now();
const MAX_SOURCE_ANSWERS = 8; // diagnostic resource bound, not controller policy
let seq = 0;

function publicV6(value) {
  return typeof value === "string" && isIP(value) === 6 &&
    /^[23][0-9a-f]{3}:/i.test(value) &&
    !/^2001:db8:/i.test(value);
}

function canonicalIP(value) {
  return new URL("http://[" + value + "]/").hostname;
}

function parseHeaders(raw, requireRedirect, forcedHttp = false) {
  const blocks = raw.trim().split(/\r?\n\r?\n/);
  if (blocks.length !== 1) return { valid: false, reason: "header-block-count" };
  const lines = blocks[0].split(/\r?\n/);
  const code = /^HTTP\/\S+\s+(\d{3})(?:\s.*)?$/.exec(lines.shift());
  if (!code) return { valid: false, reason: "invalid-http-status" };
  const fields = new Map();
  for (const line of lines) {
    const i = line.indexOf(":");
    if (i < 1 || /^\s/.test(line)) return { valid: false, reason: "invalid-header" };
    const key = line.slice(0, i).toLowerCase();
    fields.set(key, [...(fields.get(key) || []), line.slice(i + 1).trim()]);
  }
  if (!requireRedirect) return { valid: true, status: Number(code[1]) };
  const loc = fields.get("location") || [];
  if (forcedHttp) {
    return { valid: ["301", "308"].includes(code[1]) && loc.length === 1 &&
      ["https://" + DOMAIN + "/", "https://www." + DOMAIN + "/"].includes(loc[0]),
      status: Number(code[1]), location: loc.length === 1 ? loc[0] : null };
  }
  const sts = fields.get("strict-transport-security") || [];
  const directives = sts.length === 1 ? sts[0].split(";").map(x => x.trim().toLowerCase()) : [];
  const age = directives.filter(x => /^max-age\s*=\s*\d{1,12}$/.test(x));
  const valid = code[1] === "301" && loc.length === 1 &&
    loc[0] === "https://www." + DOMAIN + "/" && sts.length === 1 &&
    age.length === 1 && directives.filter(x => x.startsWith("max-age")).length === 1 &&
    Number(age[0].split("=")[1]) >= 31536000 &&
    directives.filter(x => x === "includesubdomains").length === 1 &&
    directives.filter(x => x === "preload").length === 1;
  return { valid, status: Number(code[1]), location: loc.length === 1 ? loc[0] : null,
    hsts: sts.length === 1 ? sts[0] : null };
}

function probe(label, host, ip, requireRedirect, run = execFile, forcedHttp = false) {
  if (!publicV6(ip)) return Promise.resolve({ label, ip, passed: false, reason: "not-global-ipv6" });
  if ((requireRedirect && host !== DOMAIN) ||
      (!requireRedirect && !CONTROLS.some(x => x[0] === label && x[1] === host && x[2] === ip))) {
    return Promise.resolve({ label, ip, passed: false, reason: "not-allowlisted" });
  }
  if (forcedHttp && !requireRedirect)
    return Promise.resolve({ label, ip, passed: false, reason: "not-allowlisted" });
  const scheme = forcedHttp ? "http" : "https", port = forcedHttp ? 80 : 443;
  const args = ["--disable", "--noproxy", "*", "--proto", "=" + scheme, ...(!forcedHttp ? ["--tlsv1.2"] : []),
    "-6", "--silent", "--show-error", "--head", "--connect-timeout", "3",
    "--max-time", "5", "--resolve", host + ":" + port + ":[" + ip + "]",
    "--dump-header", "-", "--output", "/dev/null", "--write-out",
    "\nSAM_METRICS:%{http_code}|%{ssl_verify_result}|%{remote_ip}|%{time_total}\n",
    scheme + "://" + host + "/"];
  return new Promise(resolve => run("curl", args, { timeout: 6000, maxBuffer: 65536 }, (err, out) => {
    const parts = out.split("\nSAM_METRICS:");
    const metrics = (parts[1] || "").trim().split("|");
    const remote = metrics[2] || "";
    const tls = metrics[1] === "0";
    const peer = publicV6(remote) && canonicalIP(remote) === canonicalIP(ip);
    const elapsed = Number(metrics[3]) * 1000;
    const headers = parseHeaders(parts[0], requireRedirect, forcedHttp);
    const passed = !err && parts.length === 2 && metrics.length === 4 && (forcedHttp || tls) &&
      peer && headers.valid && String(headers.status) === metrics[0] &&
      Number.isFinite(elapsed);
    resolve({ label, ip, remote, passed, tls: forcedHttp ? null : tls, peer, curl_exit: err ? err.code || "terminated" : 0,
      curl_ms: Number.isFinite(elapsed) ? elapsed : null, http: Number(metrics[0]) || null,
      ...(requireRedirect ? { location: headers.location || null, hsts: headers.hsts || null } : {}) });
  }));
}

async function managedProbe(label, host, ip, requireRedirect, run = execFile) {
  if (!requireRedirect) return probe(label, host, ip, false, run);
  const [secure, clear] = await Promise.all([
    probe(label, host, ip, true, run), probe(label, host, ip, true, run, true)
  ]);
  return { ...secure, passed: secure.passed && clear.passed, forced_http: clear };
}

async function discover() {
  const resolver = new dns.Resolver({ timeout: 1500, tries: 1 });
  return Promise.all(Object.entries(SOURCES).map(async ([label, host]) => {
    try {
      const values = [...new Set(await resolver.resolve6(host))].sort();
      if (!values.length || values.length > MAX_SOURCE_ANSWERS || values.some(x => !publicV6(x))) {
        return { label, host, values: [], error: "empty, non-global or exceeds diagnostic bound" };
      }
      return { label, host, values };
    } catch (e) {
      return { label, host, values: [], error: String(e.code || "DNS error") };
    }
  }));
}

function handler(probeFn = managedProbe, discoverFn = discover) {
  return async (req, res) => {
    const started = performance.now();
    if (req.method !== "GET" || !["/", "/probe", "/health"].includes(req.url)) {
      res.writeHead(404, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      return res.end('{"error":"not found"}');
    }
    res.setHeader("Content-Type", "application/json");
    res.setHeader("Cache-Control", "no-store");
    if (req.url === "/health") return res.end(JSON.stringify({ instance, age_ms: Math.round(started-boot) }));
    const request = ++seq;
    try {
      const discovery = await discoverFn();
      const plan = [...CONTROLS, ...discovery.flatMap(s => s.values.map(ip => [s.label, DOMAIN, ip, true]))];
      const results = await Promise.all(plan.map(p => probeFn(...p)));
      const passed = discovery.every(s => !s.error && s.values.length > 0) && results.every(x => x.passed);
      res.end(JSON.stringify({ instance, request, age_ms: Math.round(started-boot),
        server_ms: Math.round(performance.now()-started), passed, discovery, results }));
    } catch {
      res.statusCode = 500;
      res.end(JSON.stringify({ error: "diagnostic failed", instance, request }));
    }
  };
}

if (require.main === module || process.env.SAM_PROBE_SOURCE) {
  http.createServer(handler()).listen(Number(process.env.PORT || "8080"), "0.0.0.0");
}

module.exports = { publicV6, parseHeaders, probe, managedProbe, handler };
