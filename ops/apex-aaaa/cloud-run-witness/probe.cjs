"use strict";

const http = require("node:http");
const dns = require("node:dns").promises;
const { isIP } = require("node:net");
const { execFile } = require("node:child_process");
const { randomUUID } = require("node:crypto");
const { performance } = require("node:perf_hooks");

const DOMAIN = "sevenangelsmassage.com";
const SOURCES = Object.freeze({
  cloudflare: "cloudflare." + DOMAIN,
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
  return publicV4(value) ? value : new URL("http://[" + value + "]/").hostname;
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
    return { valid: code[1] === "301" && loc.length === 1 &&
      loc[0] === "https://" + DOMAIN + "/",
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
  const ipv4 = publicV4(ip) && label === "cloudflare" && requireRedirect === true;
  if (!ipv4 && !publicV6(ip)) return Promise.resolve({ label, ip, passed: false, reason: "not-global-ipv6" });
  if ((requireRedirect && host !== DOMAIN) ||
      (!requireRedirect && !CONTROLS.some(x => x[0] === label && x[1] === host && x[2] === ip))) {
    return Promise.resolve({ label, ip, passed: false, reason: "not-allowlisted" });
  }
  if (forcedHttp && !requireRedirect)
    return Promise.resolve({ label, ip, passed: false, reason: "not-allowlisted" });
  const scheme = forcedHttp ? "http" : "https", port = forcedHttp ? 80 : 443;
  const args = ["--disable", "--noproxy", "*", "--proto", "=" + scheme, ...(!forcedHttp ? ["--tlsv1.2"] : []),
    ipv4 ? "-4" : "-6", "--silent", "--show-error", "--head", "--connect-timeout", "3",
    "--max-time", "5", "--resolve", host + ":" + port + ":" + (ipv4 ? ip : "[" + ip + "]"),
    "--dump-header", "-", "--output", "/dev/null", "--write-out",
    "\nSAM_METRICS:%{http_code}|%{ssl_verify_result}|%{remote_ip}|%{time_total}\n",
    scheme + "://" + host + "/"];
  return new Promise(resolve => run("curl", args, { timeout: 6000, maxBuffer: 65536, env: {PATH:"/usr/bin:/bin",LANG:"C"} }, (err, out) => {
    const parts = out.split("\nSAM_METRICS:");
    const metrics = (parts[1] || "").trim().split("|");
    const remote = metrics[2] || "";
    const tls = metrics[1] === "0";
    const peer = (ipv4 ? publicV4(remote) : publicV6(remote)) && canonicalIP(remote) === canonicalIP(ip);
    const elapsed = /^\d+(?:\.\d+)?$/.test(metrics[3] || "") ? Number(metrics[3]) * 1000 : NaN;
    const headers = parseHeaders(parts[0], requireRedirect, forcedHttp);
    const passed = !err && parts.length === 2 && metrics.length === 4 && (forcedHttp || tls) &&
      peer && headers.valid && String(headers.status) === metrics[0] &&
      Number.isFinite(elapsed) && elapsed >= 0;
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
      // The legacy IPv6 fallback must also cover the direct Cloudflare set.
      const values = label === "cloudflare" ? (await authorityLookup("start")).AAAA :
        [...new Set(await resolver.resolve6(host))].sort();
      if (!values.length || values.length > MAX_SOURCE_ANSWERS || values.some(x => !publicV6(x))) {
        return { label, host, values: [], error: "empty, non-global or exceeds diagnostic bound" };
      }
      return { label, host, values };
    } catch (e) {
      return { label, host, values: [], error: String(e.code || "DNS error") };
    }
  }));
}

// Optional second route on the same IAM-protected service. Only the observer
// signs requests. No address, hostname, credential or callback in the body.
function publicV4(value) {
  if (typeof value !== "string" || isIP(value) !== 4) return false;
  const [a,b,c] = value.split(".").map(Number);
  return a > 0 && a < 224 && a !== 10 && a !== 127 &&
    !(a === 100 && b >= 64 && b <= 127) && !(a === 169 && b === 254) &&
    !(a === 172 && b >= 16 && b <= 31) &&
    !(a === 192 && (b === 168 || b === 0 && [0,2].includes(c) || b === 88 && c === 99)) &&
    !(a === 198 && ([18,19].includes(b) || b === 51 && c === 100)) &&
    !(a === 203 && b === 0 && c === 113);
}
function ensure(ok) {
  if (!ok) throw Error("witness held");
}
function fixedAddresses(k, rows) {
  ensure(Array.isArray(rows) && rows.length > 0 && rows.length <= MAX_SOURCE_ANSWERS);
  const ips = rows.map(ip => {
    if (k === "A") { ensure(publicV4(ip)); return ip; }
    ensure(publicV6(ip) && !/^(2002:|3fff:0?:|2001:0*:)/i.test(ip) && !ip.includes("%"));
    return canonicalIP(ip).slice(1,-1);
  });
  ensure(new Set(ips).size === ips.length);
  return ips.sort();
}

async function bothFamilies() {
  const resolver = new dns.Resolver({timeout:1500, tries:1});
  const [A,AAAA] = await Promise.all([resolver.resolve4(SOURCES.cloudflare),resolver.resolve6(SOURCES.cloudflare)]);
  return {A,AAAA};
}

// Only DNS targets discovered for fixed names can reach this TCP transport.
function directDNS(ip,packet,signal) {
  ensure(publicV4(ip) && packet.length <= 512);
  return new Promise((resolve,reject)=>{
    const socket=require("node:net").connect({host:ip,port:53,family:4,signal});
    let data=Buffer.alloc(0);
    const timeout=setTimeout(()=>socket.destroy(Error("DNS timeout")),1800);
    socket.once("connect",()=>{
      const size=Buffer.alloc(2);
      size.writeUInt16BE(packet.length);
      socket.write(Buffer.concat([size,packet]));
    });
    socket.on("data",chunk=>{
      data=Buffer.concat([data,chunk]);
      if(data.length<2)return;
      const n=data.readUInt16BE(0);
      if(n<12||n>16384||data.length>n+2)socket.destroy(Error("DNS framing"));
      else if(data.length===n+2){resolve(data.subarray(2));socket.destroy();}
    });
    socket.once("error",reject);
    socket.once("close",()=>{clearTimeout(timeout);reject(Error("DNS closed"));});
  });
}
function authorityReaders() {
  const {dnsReaders}=require("../apex-coordinator/authority_dns.mjs");
  return dnsReaders();
}
function authorityLookup(mode) {
  return authorityReaders().observe(mode,AbortSignal.timeout(9500),directDNS);
}

function signedWitness({observer, signer, pin, deployment, authoritative, lookup=bothFamilies, run=execFile, now=Date.now}) {
  const crypto = require("node:crypto");
  ensure(/^[0-9a-f]{64}$/.test(observer) && /^[0-9a-f]{64}$/.test(pin) && observer !== pin);
  const peer = crypto.createPublicKey({key:{kty:"OKP",crv:"Ed25519",x:Buffer.from(observer,"hex").toString("base64url")},format:"jwk"});
  ensure(signer.type === "private" && signer.asymmetricKeyType === "ed25519" &&
    crypto.createPublicKey(signer).export({format:"jwk"}).x === Buffer.from(pin,"hex").toString("base64url"));
  // Per-instance duplicate suppression only. The observer's durable claim
  // remains authoritative across instance restarts.
  const replica=deployment?{release:deployment.release,version:deployment.version,instance}:undefined;
  const seen = new Map();
  return async envelope => {
    const {body,signature} = envelope;
    ensure(typeof body === "string" && body.length <= 256 && typeof signature === "string" &&
      /^[a-f0-9]{128}$/.test(signature) && Object.keys(envelope).length === 2);
    ensure(crypto.verify(null,Buffer.from("sam-apex-witness-request-v1\n"+body),peer,Buffer.from(signature,"hex")));
    const {request,at,mode} = JSON.parse(body);
    ensure((!replica&&mode===undefined) || (authoritative && ["start","source","publication"].includes(mode)));
    ensure(typeof request === "string" && /^[a-f0-9]{64}$/.test(request) && Number.isSafeInteger(at) &&
      body === JSON.stringify({request,at,mode}));
    const started=now();
    ensure(at <= started && started-at < 30000);
    for (const [id,expiry] of seen) if (expiry <= started) seen.delete(id);
    ensure(seen.size < 256 && !seen.has(request));
    seen.set(request,at+30000);
    const rows = mode ? await authoritative(mode) : await lookup();
    const publication=mode==="publication";
    const A = publication?rows.A:fixedAddresses("A",rows.A), AAAA = publication?rows.AAAA:fixedAddresses("AAAA",rows.AAAA);
    const results = publication||mode==="source"?[]:await Promise.all([...A,...AAAA].map(ip=>managedProbe("cloudflare",DOMAIN,ip,true,run)));
    const finished=now();
    ensure(finished >= started && finished-started < 12000 && finished-at < 30000);
    // Failure messages contain only bounded categories. Never return raw curl
    // errors or a partial candidate set that could be mistaken for authority.
    const failures = [...new Set(results.filter(r=>!r.passed).map(r=>{
      const prefix = publicV4(r.ip) ? "A_" : "AAAA_";
      const clear = r.forced_http;
      if (clear.curl_exit !== 0) return prefix+"HTTP_TRANSPORT";
      if (!clear.peer) return prefix+"HTTP_PEER";
      if (!clear.passed) return prefix+"HTTP_UPGRADE";
      if ([35,51,58,59,60,77,83,90,91].includes(r.curl_exit)) return prefix+"TLS";
      if (r.curl_exit !== 0) return prefix+"HTTPS_TRANSPORT";
      if (!r.peer) return prefix+"HTTPS_PEER";
      if (!r.tls) return prefix+"TLS";
      if (r.http !== 301 || r.location !== "https://www."+DOMAIN+"/") return prefix+"HTTPS_301";
      return prefix+(parseHeaders("HTTP/2 301\r\nLocation: "+r.location+"\r\nStrict-Transport-Security: "+(r.hsts||""),true).valid ?
        "HTTPS_METRICS" : "HSTS");
    }))].sort();
    const answer=JSON.stringify(failures.length ?
      {request,at,started,finished,failures,replica} :
      {request,at,started,finished,A,AAAA,results,replica,...(mode?{authority:rows.authority}:{})});
    ensure(Buffer.byteLength(answer) <= 32768);
    return {body:answer,signature:crypto.sign(null,Buffer.from("sam-apex-witness-result-v1\n"+answer),signer).toString("hex")};
  };
}

// A numeric secret mount and its public pin belong only to this service.
// Read once per process. Never resolve a moving alias or fall back to an
// environment key when the volume is missing or the version is wrong.
function mountedWitness(env,read=require("node:fs").readFileSync) {
  const allowed=["SAM_DUAL_WITNESS","SAM_AUTHORITY_DNS","SAM_OBSERVER_PIN","SAM_WITNESS_PIN",
    "SAM_WITNESS_VERSION","SAM_PROBE_SOURCE","K_SERVICE","K_CONFIGURATION","K_REVISION","PORT",
    "PATH","HOME","HOSTNAME","PWD","LANG","NODE_VERSION","YARN_VERSION","TZ","SHLVL","_"];
  let der;
  try {
    ensure(Object.keys(env).every(k=>allowed.includes(k)));
    const version=Number(env.SAM_WITNESS_VERSION),release=env.K_REVISION;
    ensure(env.SAM_DUAL_WITNESS==="enabled"&&env.SAM_AUTHORITY_DNS==="enabled"&&
      Number.isSafeInteger(version)&&version>0&&String(version)===env.SAM_WITNESS_VERSION&&
      env.K_SERVICE==="sam-apex-ipv6-witness"&&typeof release==="string"&&/^sam-apex-ipv6-witness-[a-z0-9-]{1,40}[a-z0-9]$/.test(release));
    der=read("/var/run/sam-witness/"+version);
    ensure(Buffer.isBuffer(der)&&der.length===48&&der.subarray(0,16).toString("hex")==="302e020100300506032b657004220420");
    const signer=require("node:crypto").createPrivateKey({key:der,format:"der",type:"pkcs8"});
    return signedWitness({authoritative:authorityLookup,observer:env.SAM_OBSERVER_PIN,pin:env.SAM_WITNESS_PIN,
      signer,deployment:{release,version}});
  } catch {throw Error("witness configuration held");}
  finally {if(Buffer.isBuffer(der))der.fill(0);}
}
function provision(env) {
  if (env.SAM_WITNESS_VERSION!==undefined) return mountedWitness(env);
  if (env.SAM_DUAL_WITNESS !== "enabled") return null;
  const {createPrivateKey} = require("node:crypto");
  const der = Buffer.from(env.SAM_WITNESS_PKCS8,"base64");
  try {
    return signedWitness({authoritative:env.SAM_AUTHORITY_DNS==="enabled"?authorityLookup:undefined,observer:env.SAM_OBSERVER_PIN,pin:env.SAM_WITNESS_PIN,
      signer:createPrivateKey({key:der,format:"der",type:"pkcs8"})});
  } finally {der.fill(0);}
}

async function signedRoute(req,res,witness) {
  res.setHeader("Content-Type","application/json");
  res.setHeader("Cache-Control","no-store");
  try {
    const length=req.headers["content-length"]===undefined?null:Number(req.headers["content-length"]);
    ensure(req.headers["content-type"] === "application/json" && (length===null ||
      Number.isInteger(length) && length > 0 && length <= 1024) && !req.headers["content-encoding"]);
    let raw="";
    for await (const chunk of req) {raw+=chunk; ensure(raw.length<=1024);}
    const message=JSON.parse(raw);
    ensure(JSON.stringify(message)===raw && (length===null || Buffer.byteLength(raw)===length));
    res.end(JSON.stringify(await witness(message)));
  } catch {
    res.statusCode=403;
    res.end('{"error":"held"}');
  }
}

function handler(probeFn = managedProbe, discoverFn = discover, witness = null) {
  return async (req, res) => {
    if (witness && req.method === "POST" && req.url === "/v1/cloudflare")
      return signedRoute(req,res,witness);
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

if ((require.main === module && process.argv[2] !== "--dns-only") || process.env.SAM_PROBE_SOURCE) {
  // The managed runtime also supplies unrelated platform variables.
  // Keep every SAM_ field so the mounted loader still rejects extra credentials.
  const inputs=Object.fromEntries(Object.entries(process.env).filter(([k])=>
    k.startsWith("SAM_")||["K_SERVICE","K_CONFIGURATION","K_REVISION","PORT"].includes(k)));
  http.createServer(handler(managedProbe,discover,provision(inputs))).listen(Number(process.env.PORT || "8080"), "0.0.0.0");
}

module.exports = { publicV4, signedWitness, mountedWitness, provision, publicV6, parseHeaders, probe, managedProbe, handler };

// Explicit operator diagnostic. No account access, HTTP handler or writer.
// Exercise only fixed public DNS questions, without invoking the live service.
if (require.main === module && process.argv[2] === "--dns-only") {
  (async()=>{
    const answer=await authorityLookup("start");
    console.log("SOURCE_MATCH",answer.authority.rounds,answer.A.length,answer.AAAA.length);
    const pub=await authorityLookup("publication");
    console.log("PUBLICATION_MATCH",pub.authority.names.length,pub.A.length,pub.AAAA.length);
  })().catch(e=>{console.error("DNS_HELD",e.code||e.message);process.exitCode=1;});
}

