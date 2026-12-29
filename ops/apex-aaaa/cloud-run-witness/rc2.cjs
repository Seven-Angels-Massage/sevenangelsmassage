"use strict";
// Private application boundary behind Google IAM. No listener, key loading,
// managed authority, caller-defined host or automatic route registration.
const rcCrypto = require("node:crypto");
function rcRequire(ok) { if (!ok) throw Error("RC2 held"); }
function canonical(value) {
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (value !== null && typeof value === "object")
    return "{" + Object.keys(value).sort().map(k => JSON.stringify(k)+":"+canonical(value[k])).join(",") + "}";
  rcRequire(typeof value==="boolean" || Number.isSafeInteger(value) ||
    (typeof value==="string" && /^[!-~]+$/.test(value)));
  return JSON.stringify(value);
}
function rcFields(o, keys) {
  rcRequire(o && Object.getPrototypeOf(o)===Object.prototype &&
    Object.keys(o).sort().join(" ")===keys);
}
function rc2Run({deployment, caller, signer, authorize, consume, probe, clock=Date.now}) {
  rcRequire(/^[a-zA-Z0-9._-]{1,160}$/.test(deployment) && caller.type==="public" &&
    signer.type==="private" && [caller,signer].every(k=>k.asymmetricKeyType==="ed25519") &&
    !rcCrypto.createPublicKey(signer).equals(caller));
  return async raw=>{
    rcRequire(typeof raw==="string" && Buffer.byteLength(raw)<=9000);
    const envelope=JSON.parse(raw);
    rcFields(envelope,"body signature");
    const {body,signature}=envelope;
    rcFields(body,"batches deployment expires issued");
    const {batches,issued,expires}=body;
    rcRequire(canonical(envelope)===raw && Array.isArray(batches) && batches.length===1 &&
      body.deployment===deployment && Number.isSafeInteger(issued) && Number.isSafeInteger(expires) &&
      expires>issued && expires-issued<=30000 && typeof signature==="string" && /^[a-f0-9]{128}$/.test(signature));
    const bytes=Buffer.from(canonical(body));
    rcRequire(bytes.length<=8192 && rcCrypto.verify(null,Buffer.concat([
      Buffer.from("sam-apex-rc2-request-v1\n"),bytes]),caller,Buffer.from(signature,"hex")));
    const [batch]=batches;
    rcFields(batch,"addresses family grant request route");
    const {grant:g,addresses}=batch;
    rcFields(g,"emergency epoch grant_id issue owner revision");
    rcRequire(typeof batch.request==="string" && /^[a-f0-9]{48}$/.test(batch.request) &&
      batch.route==="cloud-run6" && batch.family==="AAAA" && g.emergency===false &&
      ["northflank","actions"].includes(g.owner) && [4,25].includes(g.issue) &&
      Number.isSafeInteger(g.epoch) && g.epoch>0 && [g.grant_id,g.revision].every(x=>typeof x==="string" && x.length<=160) &&
      Array.isArray(addresses) && addresses.length>0 && addresses.length<=64 &&
      new Set(addresses).size===addresses.length && addresses.every(ip=>
        typeof ip==="string" && require("node:net").isIP(ip)===6 && /^[23][a-f0-9]{3}:/.test(ip) &&
        !/^(?:2001:(?:db8|0):|2002:|3fff:)/.test(ip) && !ip.includes("%") &&
        new URL("http://["+ip+"]/").hostname==="["+ip+"]"));
    Object.freeze(g); Object.freeze(addresses); Object.freeze(batch);
    const live=()=>{const at=clock();rcRequire(issued<=at && at<expires);};
    // authorize must independently match the live owner, reserved budget and
    // exact reviewed discovery set. consume is a durable single-use claim.
    async function guard() {live();rcRequire(await authorize(batch)===true);live();}
    await guard();
    rcRequire(await consume(batch)===true);
    await guard();
    const results=await Promise.all(addresses.map(async ip=>{
      live();
      const row=await probe(g.issue===4?"cloudflare":"bunny","sevenangelsmassage.com",ip,true);
      rcRequire(row.ip===ip && row.passed===true && row.forced_http?.passed===true);
      return [ip,"pass"];
    }));
    await guard();
    const msg="sam-apex-rc2-witness-v1\n"+canonical({batch,deployment,results});
    const sig=rcCrypto.sign(null,Buffer.from(msg),signer).toString("hex");
    live();
    return canonical({results,signature:sig});
  };
}
module.exports={rc2Run,canonical};
