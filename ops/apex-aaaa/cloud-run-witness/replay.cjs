"use strict";
// Both markers must be newly created before any endpoint check. A partial
// write is spent. Never delete or retry it on a timeout. Grant IDs are per
// reservation, not reused across ticks. All revisions use the same bucket.
const {createHash} = require("node:crypto");
function storageClaim({bucket, token, send=fetch}) {
  if (!/^sam-apex-rc2-[a-z0-9-]{6,40}$/.test(bucket) || typeof token!=="function")
    throw Error("replay configuration held");
  return async batch => {
    const grant=batch.grant.grant_id, nonce=batch.request;
    if (batch.route!=="cloud-run6" || typeof grant!=="string" ||
        !/^[!-~]{1,160}$/.test(grant) || typeof nonce!=="string" ||
        !/^[0-9a-f]{48}$/.test(nonce)) return false;
    try {
      const signal=AbortSignal.timeout(4000);
      const auth=await token(signal);
      if(typeof auth!=="string" || !/^[A-Za-z0-9._~-]{20,8192}$/.test(auth))return false;
      for (const [kind,value] of [["reservation",grant],["request",nonce]]) {
        const name="rc2/"+kind+"/"+createHash("sha256").update(value).digest("hex");
        const url=new URL("https://storage.googleapis.com/upload/storage/v1/b/"+bucket+"/o");
        url.search=new URLSearchParams({name,uploadType:"media",ifGenerationMatch:"0",fields:"name,generation"});
        const reply=await send(url,{method:"POST",signal,redirect:"error",body:"1",
          headers:{"Authorization":"Bearer "+auth,"Content-Type":"application/octet-stream"}});
        if(reply.status!==200 || reply.redirected || signal.aborted)return false;
        const row=await reply.json();
        if(row.name!==name || typeof row.generation!=="string" ||
            !/^[1-9][0-9]*$/.test(row.generation) || signal.aborted)return false;
      }
      return true;
    } catch {return false;}
  };
}
module.exports={storageClaim};
