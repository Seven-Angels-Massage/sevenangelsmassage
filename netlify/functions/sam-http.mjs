import {readFile} from "node:fs/promises";
import {resolve} from "node:path";
import {classify,localResponse,methodAllowed,methodNotAllowed,siteHeaders,unavailable} from "../lib/sam-http.mjs";
import {tracking,reviews} from "../lib/standby.mjs";
import {standbyHeaders} from "../lib/standby-release.mjs";

function respond(response,request){return standbyHeaders(siteHeaders(response,request,"netlify"));}

// R2 public snapshots are ordinary Netlify CDN assets, NOT function payloads.
export const config={
  path:["/chat","/chat*","/api/fresha-reviews","/api/fresha-reviews/","/yandex_e114cbb8763a0424","/yandex_e114cbb8763a0424.html"]
};
export default async function handler(request){
  const url=new URL(request.url);
  const kind=classify(url);
  const local=localResponse(kind,request,url);
  if(local)return respond(local,request);
  if(kind==="static"||kind==="r2")return respond(new Response("Not Found",{status:404}),request);
  if(!methodAllowed(kind,request.method))return respond(methodNotAllowed(kind),request);
  if(kind==="fallback"){
    try{
      const body=request.method==="HEAD"?null:await readFile(resolve(process.cwd(),"public/chat/fallback.html"));
      return respond(new Response(body,{headers:{"content-type":"text/html; charset=utf-8","cache-control":"public, max-age=0, must-revalidate"}}),request);
    }catch{return respond(unavailable(),request);}
  }
  if(kind==="track")return respond(await tracking(request,url),request);
  if(kind==="reviews")return respond(await reviews(request),request);
  return respond(unavailable(),request);
}
