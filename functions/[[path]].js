import {classify, localResponse, methodAllowed, methodNotAllowed, siteHeaders, unavailable} from "../netlify/lib/sam-http.mjs";

export async function onRequest(context) {
  const {request,env} = context;
  const url = new URL(request.url);
  const kind = classify(url);
  if (kind === "static") return context.next();
  const local = localResponse(kind,request,url);
  if (local) return siteHeaders(local,request,"pages");
  if (!methodAllowed(kind,request.method)) return siteHeaders(methodNotAllowed(kind),request,"pages");
  if (kind === "fallback") {
    // Serve the existing Pages asset, never send the valid fallback to chat-router.
    return siteHeaders(await context.next(),request,"pages");
  }
  const name = {track:"CHAT_ROUTER",reviews:"FRESHA_REVIEWS",r2:"R2_BUCKET"}[kind];
  try {
    if (!env[name] || typeof env[name].fetch !== "function") return siteHeaders(unavailable(),request,"pages");
    // Use the original request and the internal binding, not a public hostname.
    const response = await env[name].fetch(request);
    return siteHeaders(response,request,"pages");
  } catch {
    // Never expose backend exceptions, storage credentials or upstream URLs.
    return siteHeaders(unavailable(),request,"pages");
  }
}
