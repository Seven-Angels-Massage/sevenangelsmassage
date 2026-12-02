// Shared routing policy for Pages and Netlify. Mirror the existing zone chat
// redirect rules before dispatching to Workers; keep the public URLs unchanged.
const TRACK = new Set(["wechat","wechat-qr","whatsapp","viber","telegram","messenger","signal","line","kakaotalk","kakao","sms-globe","sms-smart","email","vcard","fresha"]);
const FALLBACK = new Set(["wechat-qr","whatsapp","viber","telegram","messenger","signal","line","kakaotalk","kakao","sms-globe","sms-smart","email","vcard"]);
const VERIFY = "/yandex_e114cbb8763a0424";
const HSTS = "max-age=31536000; includeSubDomains; preload";

export function classify(url) {
  const path = url.pathname;
  const clean = path.replace(/\/+$/, "");
  const lower = clean.toLowerCase();
  if (path === VERIFY || path === VERIFY + ".html") return "verify";
  if (path.startsWith("/chat/") && (lower === "/chat/track" || path.toLowerCase().startsWith("/chat/track/"))) {
    const m = lower.match(/^\/chat\/track\/([^/]+)$/);
    return m && TRACK.has(m[1]) ? "track" : "contact";
  }
  if (clean === "/chat/fallback") {
    return FALLBACK.has((url.searchParams.get("app") || "").toLowerCase()) ? "fallback" : "contact";
  }
  if (path.startsWith("/chat")) return "contact";
  if (path === "/api/fresha-reviews" || path === "/api/fresha-reviews/") return "reviews";
  if (path.startsWith("/r2/")) return "r2";
  return "static";
}

export function redirectToContact(url) {
  return new Response(null, {status:302,headers:{location:"/contact-us" + url.search,"cache-control":"no-store"}});
}

export function verification(request, url) {
  if (!["GET","HEAD"].includes(request.method)) return new Response(null,{status:405,headers:{allow:"GET, HEAD"}});
  if (url.pathname === VERIFY) return new Response(null,{status:301,headers:{location:VERIFY+".html"+url.search}});
  const body = '<!doctype html>\n<html>\n<head>\n<meta http-equiv="Content-Type" content="text/html; charset=UTF-8">\n</head>\n<body>Verification: e114cbb8763a0424</body>\n</html>\n';
  return new Response(request.method === "HEAD" ? null : body,{
    headers:{"content-type":"text/plain; charset=UTF-8","cache-control":"no-store, no-cache, must-revalidate, no-transform",pragma:"no-cache",expires:"0","x-robots-tag":"noindex, nofollow"}
  });
}

export function unavailable() {
  return new Response("Service temporarily unavailable",{status:503,headers:{"content-type":"text/plain; charset=utf-8","cache-control":"no-store","retry-after":"60"}});
}

export function methodAllowed(kind, method) {
  if (kind === "track") return ["GET","HEAD","POST","OPTIONS"].includes(method);
  if (kind === "reviews") return ["GET","HEAD","OPTIONS"].includes(method);
  return ["GET","HEAD"].includes(method);
}

export function methodNotAllowed(kind) {
  const allow = kind === "track" ? "GET, HEAD, POST, OPTIONS" : kind === "reviews" ? "GET, HEAD, OPTIONS" : "GET, HEAD";
  return new Response(null,{status:405,headers:{allow,"cache-control":"no-store"}});
}

export function siteHeaders(response, request, platform) {
  const headers = new Headers(response.headers);
  headers.set("strict-transport-security",HSTS);
  headers.set("x-content-type-options","nosniff");
  headers.set("x-sam-handler",platform);
  // Existing Worker responses and cache semantics are preserved.
  if (response.status >= 500) headers.set("cache-control","no-store");
  const noBody = request.method === "HEAD" || [204,205,304].includes(response.status);
  return new Response(noBody ? null : response.body,{status:response.status,headers});
}

// The local-only routes don't depend on any Worker or upstream service.
export function localResponse(kind, request, url) {
  if (kind === "contact") return redirectToContact(url);
  if (kind === "verify") return verification(request,url);
  return null;
}
