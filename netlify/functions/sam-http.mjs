import {readFile} from "node:fs/promises";
import {resolve} from "node:path";
import {classify,localResponse,methodAllowed,methodNotAllowed,siteHeaders,unavailable} from "../lib/sam-http.mjs";

// Never use www here: during failover that hostname can point back to Netlify.
const ORIGIN = "https://sevenangelsmassage.pages.dev";

export const config = {
  path:["/chat","/chat*","/api/fresha-reviews","/api/fresha-reviews/","/r2/*","/yandex_e114cbb8763a0424","/yandex_e114cbb8763a0424.html"]
};

export default async function handler(request) {
  const url = new URL(request.url);
  const kind = classify(url);
  const local = localResponse(kind,request,url);
  if (local) return siteHeaders(local,request,"netlify");
  if (kind === "static") return siteHeaders(new Response("Not Found",{status:404}),request,"netlify");
  if (!methodAllowed(kind,request.method)) return siteHeaders(methodNotAllowed(kind),request,"netlify");
  if (kind === "fallback") {
    try {
      const body = request.method === "HEAD" ? null : await readFile(resolve(process.cwd(),"public/chat/fallback.html"));
      return siteHeaders(new Response(body,{headers:{"content-type":"text/html; charset=utf-8","cache-control":"public, max-age=0, must-revalidate"}}),request,"netlify");
    } catch { return siteHeaders(unavailable(),request,"netlify"); }
  }

  // Fixed, allowlisted origin/path. Do not forward credentials, cookies,
  // spoofable Cloudflare headers, or R2's internal admin header.
  const upstream = new URL(ORIGIN);
  upstream.pathname = url.pathname;
  upstream.search = url.search;
  const headers = new Headers();
  for (const name of ["accept","origin","referer","user-agent","range","if-none-match","if-modified-since","access-control-request-method","access-control-request-headers"]) {
    const value = request.headers.get(name);
    if (value) headers.set(name,value);
  }
  try {
    // Tracking accepts POST beacons; the backend does not use their body.
    const response = await fetch(upstream,{method:request.method,headers,redirect:"manual",signal:AbortSignal.timeout(12000)});
    // Refuse unexpected redirects (especially canonical www redirects) to avoid
    // recursion during a Netlify failover. Require proof of Pages routing.
    if (response.headers.get("x-sam-handler") !== "pages" || (response.status >= 300 && response.status < 400 && response.status !== 304)) {
      await response.body?.cancel();
      return siteHeaders(unavailable(),request,"netlify");
    }
    const out = new Headers(response.headers);
    // Node fetch decodes transfer encodings; the runtime will reframe the body.
    for (const name of ["content-encoding","content-length","transfer-encoding","connection","set-cookie","cf-ray","server"]) out.delete(name);
    const noBody = request.method === "HEAD" || [204,205,304].includes(response.status);
    return siteHeaders(new Response(noBody ? null : response.body,{status:response.status,headers:out}),request,"netlify");
  } catch {
    return siteHeaders(unavailable(),request,"netlify");
  }
}
