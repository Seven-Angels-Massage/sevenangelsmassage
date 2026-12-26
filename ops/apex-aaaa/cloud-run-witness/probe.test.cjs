"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const {publicV6, parseHeaders, probe, managedProbe, handler} = require("./probe.cjs");
const good = "HTTP/2 301\r\nlocation: https://www.sevenangelsmassage.com/\r\nstrict-transport-security: max-age=31536000; includeSubDomains; preload\r\n\r\n";
const ip = "2606:4700:3034::6815:4157";
const run = (raw, metrics, err = null) => (_name, args, options, cb) => {
  assert.ok(args.includes("--noproxy"));
  assert.ok(args.includes("--resolve"));
  assert.ok(args.includes("-6"));
  assert.ok(!args.includes("-k") && !args.includes("--insecure") && !args.includes("-L"));
  assert.equal(options.timeout, 6000);
  cb(err, raw + "\nSAM_METRICS:" + metrics + "\n");
};
test("valid global IPv6 only", () => {
  assert.equal(publicV6(ip), true);
  for (const x of ["::1", "fc00::1", "fe80::1", "::ffff:192.0.2.1", "2001:db8::1", "127.0.0.1", "example.com"]) assert.equal(publicV6(x), false);
});
test("strict HTTPS gate rejects ambiguous or invalid redirects/HSTS", () => {
  assert.equal(parseHeaders(good, true).valid, true);
  for (const x of [good.replace("301","302"), good.replace("https://www.","http://www."),good.replace("31536000","1"),good.replace("; preload",""),good.replace("; includeSubDomains",""),good.replace("\r\n\r\n","\r\nlocation: https://www.sevenangelsmassage.com/\r\n\r\n"),good+good]) assert.equal(parseHeaders(x,true).valid,false);
});
test("pinned exact peer, TLS, curl exit and status all required", async () => {
  const f = (r,m,e) => probe("cloudflare","sevenangelsmassage.com",ip,true,run(r,m,e));
  assert.equal((await f(good,"301|0|"+ip+"|0.010")).passed,true);
  for (const m of ["301|1|"+ip+"|0.010","301|0|2606:4700:3034::1|0.010","302|0|"+ip+"|0.010","301|0||0.010"]) assert.equal((await f(good,m)).passed,false);
  assert.equal((await f(good,"301|0|"+ip+"|0.01",{code:7})).passed,false);
});
test("no caller-controlled endpoint or arbitrary probe target", async () => {
  const reject = () => assert.fail("unexpected curl");
  assert.equal((await probe("x","evil.example",ip,true,reject)).passed,false);
  assert.equal((await probe("x","sevenangelsmassage.com","::1",true,reject)).passed,false);
  assert.equal((await probe("x","dns.google",ip,false,reject)).passed,false);
});
test("HTTP routes only allow fixed GET, missing source fails closed", async () => {
  let calls = 0;
  const srv = http.createServer(handler(async () => { calls++; return {passed:true}; }, async()=>[{label:"cloudflare",values:[ip]},{label:"bunny",values:[],error:"missing"}]));
  await new Promise(r=>srv.listen(0,"127.0.0.1",r));
  try {
    const base="http://127.0.0.1:"+srv.address().port;
    for (const [path, method] of [["/probe?ip=::1","GET"],["/probe","POST"],["/anything","GET"]]) assert.equal((await fetch(base+path,{method})).status,404);
    assert.equal(calls,0);
    assert.equal((await fetch(base+"/health")).status,200);
    assert.equal(calls,0);
    const a=await (await fetch(base+"/probe")).json(), b=await (await fetch(base+"/")).json();
    assert.equal(a.passed,false); assert.equal(a.instance,b.instance);
    assert.equal(b.request,a.request+1); assert.equal(calls,6);
  } finally {await new Promise(r=>srv.close(r));}
});

test("managed witness requires separate port 80 forced HTTPS proof", async () => {
  for (const [code, location, expected] of [
    [301, "https://sevenangelsmassage.com/", true],
    [308, "https://www.sevenangelsmassage.com/", false],
    [301, "https://www.sevenangelsmassage.com/", false],
    [308, "https://sevenangelsmassage.com/", false],
    [200, "https://www.sevenangelsmassage.com/", false],
    [301, "http://sevenangelsmassage.com/", false]
  ]) {
    const seen = [];
    const result = await managedProbe("cloudflare", "sevenangelsmassage.com", ip, true,
      (name, args, options, cb) => {
        const clear = args.at(-1).startsWith("http://");
        seen.push(clear);
        assert.ok(args.includes("sevenangelsmassage.com:" + (clear ? "80" : "443") + ":[" + ip + "]"));
        const raw = clear ? "HTTP/1.1 " + code + "\r\nlocation: " + location + "\r\n\r\n" : good;
        return run(raw, (clear ? code : 301) + "|0|" + ip + "|0.010")(name,args,options,cb);
      });
    assert.equal(result.passed, expected);
    assert.equal(result.forced_http.passed, expected);
    assert.deepEqual(seen.sort(), [false,true]);
  }
});

test('standalone witness launcher contains the reviewed DNS codec',()=>{
  const code=require('./pack.cjs').bundle();
  assert.ok(code.includes('function dnsReaders()')&&!code.includes('../apex-coordinator/'));
  const sandbox={exports:{},require,module:{exports:{}},process:{env:{}}};
  new (require('node:vm').Script)(code).runInNewContext(sandbox);
  assert.equal(typeof sandbox.module.exports.signedWitness,'function');
  assert.equal(sandbox.module.exports.provision({}),null);
});

require("./replay.test.cjs");

test("RC2 payload and persistent replay adapter match separate offline release pins",()=>{
  const fs=require("node:fs"), crypto=require("node:crypto"), path=require("node:path");
  for(const [file,digest] of [
    ["rc2.cjs","f13fa0248dce2006a4136b534cb0a26fba41025d2ba5c25a70cc091394ac937d"],
    ["replay.cjs","a9232309902ebcf360a3e6cbc05723f1823e38919e849b99a73b93c98c5ffe82"]
  ]){
    assert.equal(crypto.createHash("sha256").update(fs.readFileSync(path.join(__dirname,file))).digest("hex"),digest);
  }
});
