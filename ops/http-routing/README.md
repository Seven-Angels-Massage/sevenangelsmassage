# DNS-only-compatible website routes

Pages forwards only valid chat tracking, Fresha reviews and R2 requests via existing service bindings: CHAT_ROUTER -> chat-router, FRESHA_REVIEWS -> fresha-reviews, R2_BUCKET -> r2bucket. All other chat paths follow the existing zone redirect policy (including ordinary /chat/<app> to /contact-us); valid fallback queries serve the existing local asset. Yandex verification preserves its .html URL. HSTS and nosniff apply to new function responses. Existing /api/comments and /_hcms functions are retained. _routes.json limits invocations to dynamic paths.

Netlify handles the chat redirects, local fallback asset, and verification independently. Other requests forward only to the fixed Pages hostname sevenangelsmassage.pages.dev, with no redirect-following and a 12-second HTTP timeout. A Cloudflare outage or missing Pages route returns 503; static hosting remains independent. Netlify function request limits and binary response sizes still apply.

Preview validation: add the three service bindings to Pages Preview; deploy branch, run route tests (including actual 204 tracking, 302 query preservation, reviews JSON, R2 proof header, Yandex canonical 200, HSTS, and static assets). Verify Netlify preview locally or from deploy URL. Then add production bindings, deploy main, repeat using pages.dev and production. Existing zone routes remain as rollback while proxied. Do not switch www permanently or alter deSEC mirroring until production and VM failover compatibility are verified. DNS-only bypasses zone-level WAF, redirect/config rules; no claim of identical security protection is made.

Test: node --experimental-default-type=module --test ops/http-routing/routes.test.mjs
