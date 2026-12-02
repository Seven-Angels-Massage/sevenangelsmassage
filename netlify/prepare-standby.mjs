import {readFile,readdir,mkdir,copyFile,appendFile,writeFile} from "node:fs/promises";
import {resolve} from "node:path";
import {createHash} from "node:crypto";
import {execFileSync} from "node:child_process";
import {STANDBY_RELEASE} from "./lib/standby-release.mjs";

const root=resolve("netlify/standby-assets");
const manifest=JSON.parse(await readFile(resolve(root,"manifest.json"),"utf8"));
const allowed=new Set(["AI-chat-bot.jpg","Seven Angels Massage (120x120).ico","Seven Angels Massage (120x120).png","Seven Angels Massage (120x120).svg","Seven Angels Massage (120x120).webp"]);
if(manifest.length!==allowed.size||new Set(manifest.map(x=>x.name)).size!==allowed.size||manifest.some(x=>!allowed.has(x.name)))throw Error("Invalid standby allowlist");
const files=resolve(root,"r2");
const names=await readdir(files);
if(names.length!==allowed.size||names.some(n=>!allowed.has(n)))throw Error("Unexpected standby asset");
const target=resolve("public/r2");
await mkdir(target,{recursive:true});
for(const n of await readdir(target))if(!allowed.has(n))throw Error("Unexpected public/r2 file");
for(const item of manifest){
  const bytes=await readFile(resolve(files,item.name));
  if(bytes.length!==item.bytes||createHash("sha256").update(bytes).digest("hex")!==item.sha256)throw Error("Standby asset integrity mismatch: "+item.name);
  await copyFile(resolve(files,item.name),resolve(target,item.name));
}
const hdr=resolve("public/_headers");
const existing=await readFile(hdr,"utf8");
if(!existing.includes("# Netlify-only R2 backup headers")){
  await appendFile(hdr,"\n\n# Netlify-only R2 backup headers\n/r2/*\n  Cache-Control: public, max-age=31536000, immutable\n  X-SAM-Handler: netlify-static\n  X-SAM-Upstream: local-backup\n  X-Content-Type-Options: nosniff\n  Strict-Transport-Security: max-age=31536000; includeSubDomains; preload\n");
}
console.log("Verified and staged "+manifest.length+" public R2 assets ("+manifest.reduce((n,x)=>n+x.bytes,0)+" bytes)");

// Verify the actual checkout and publish a small, Netlify-only release marker.
const checkedOut=execFileSync("git",["rev-parse","HEAD"],{encoding:"utf8"}).trim();
if(!/^[0-9a-f]{40}$/.test(checkedOut))throw Error("Unrecognized build commit");
await writeFile(resolve("public/standby-release.json"),JSON.stringify({release:STANDBY_RELEASE,commit:checkedOut,assets:manifest.length,bytes:manifest.reduce((n,x)=>n+x.bytes,0)})+"\n");
const mark=await readFile(hdr,"utf8");
if(!mark.includes("# Netlify standby release marker"))await appendFile(hdr,"\n\n# Netlify standby release marker\n/standby-release.json\n  Cache-Control: no-store\n  X-Content-Type-Options: nosniff\n");
console.log("Standby release "+STANDBY_RELEASE+" at "+checkedOut);
