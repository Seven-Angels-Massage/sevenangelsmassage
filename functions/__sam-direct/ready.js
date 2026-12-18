// Deploy only in the intended Pages project, never on the standby site.
// This is a host-specific, non-cacheable challenge. No cookies or identifiers are needed.
export function onRequestGet({request}) {
  const u = new URL(request.url);
  const nonce = u.searchParams.get('nonce');
  const h = {'Cache-Control':'private, no-store', 'X-Robots-Tag':'noindex, nofollow',
    'Content-Security-Policy':"default-src 'none'", 'X-Content-Type-Options':'nosniff'};
  if (u.origin !== 'https://www.sevenangelsmassage.com' || u.pathname !== '/__sam-direct/ready' ||
      !/^[0-9a-f-]{36}$/.test(nonce || '')) return new Response(null,{status:404,headers:h});
  return Response.json({origin:'sevenangelsmassage.pages.dev', host:u.hostname, nonce},
    {headers:{...h, 'X-Origin-Proof':'sam-pages-direct-v1'}});
}
