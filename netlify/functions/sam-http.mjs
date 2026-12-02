import {readFile} from "node:fs/promises";
import {resolve} from "node:path";
import {classify,localResponse,methodAllowed,methodNotAllowed,siteHeaders,unavailable} from "../lib/sam-http.mjs";
import {tracking,reviews} from "../lib/standby.mjs";

// R2 public snapshots are ordinary Netlify CDN assets, NOT function payloads.
export const config={
  path:["/chat","/chat*","/api/fresha-reviews","/api/fresha-reviews/","/yandex_e114cbb8763a0424","/yandex_e114cbb8763a0424.html"]
};
export default async function handler(request){
  const url=new URL(request.url);
  const kind=classify(url);
  const local=localResponse(kind,request,url);
  if(local)return siteHeaders(local,request,"netlify");
  if(kind==="static"||kind==="r2")return siteHeaders(new Response("Not Found",{status:404}),request,"netlify");
  if(!methodAllowed(kind,request.method))return siteHeaders(methodNotAllowed(kind),request,"netlify");
  if(kind==="fallback"){
    try{
      const body=request.method==="HEAD"?null:await readFile(resolve(process.cwd(),"public/chat/fallback.html"));
      return siteHeaders(new Response(body,{headers:{"content-type":"text/html; charset=utf-8","cache-control":"public, max-age=0, must-revalidate"}}),request,"netlify");
    }catch{return siteHeaders(unavailable(),request,"netlify");}
  }
  if(kind==="track")return siteHeaders(await tracking(request,url),request,"netlify");
  if(kind==="reviews")return siteHeaders(await reviews(request),request,"netlify");
  return siteHeaders(unavailable(),request,"netlify");
}
