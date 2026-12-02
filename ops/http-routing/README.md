# DNS-only-compatible website routes and independent Netlify standby

## Primary Cloudflare Pages

Pages forwards valid chat tracking, Fresha reviews and R2 requests via existing service bindings: CHAT_ROUTER -> chat-router, FRESHA_REVIEWS -> fresha-reviews, R2_BUCKET -> r2bucket. Other chat paths follow existing zone redirect policy; valid fallback queries serve the local asset. Yandex verification preserves its .html URL. HSTS and nosniff apply. Existing /api/comments and /_hcms functions are retained. _routes.json limits invocations to dynamic paths. No change to the CF production Workers, DNS or DNSSEC.

## Independent Netlify standby (default)

- Static hosting, chat redirect and fallback, Yandex verification: local, no Cloudflare calls.
- Chat tracking: local 204 beacon, bounded campaign tags only, minimal log; no database, no background task, no customer booking content, IP or user-agent logging in our code. Netlify log retention differs from CF; no central analytics guarantee.
- Ratings: direct public Fresha page, identical aggregate rating/count/timestamp schema, 5-second bounded fetch and 8 MiB maximum parsed response. Valid responses get 1800-second durable CDN caching and warm-process reuse; a failed fetch returns the last-known valid in-memory data or deployment seed, marked stale with its original timestamp. No scheduled refresh, no paid persistent store, no fake ratings. The seed was retrieved from production CF on 2026-12-02T15:41:40.778Z (4.9, 18 reviews). Refresh the seed as part of an ordinary future release, not repeated builds just for reviews.
- R2: five explicitly approved public root branding assets are mirrored by exact bytes and SHA-256. Netlify build checks the allowlist and copies only those assets into public/r2, then adds immutable static cache headers. Actual files bypass functions (preferStatic). Unknown keys return 404. No private archive files, MIME control files, or full-bucket replication; future public asset changes require an explicit mirror update. No copied R2 object content is fetched at runtime. Cloudflare continues using its original R2 Worker.
- Original HubSpot comments Function remains external-upstream dependent.

## Optional direct Worker gateway

sam-netlify-gateway.sevenangelsmassage.workers.dev has three service bindings and requires a server-side 256-bit lowercase-hex authentication secret. Its source is worker-gateway.mjs; no Pages dependency. It is NOT required for standby operation. Only enable optional centralized chat tracking/ratings by setting both SAM_WORKER_GATEWAY_MODE=primary and SAM_WORKER_GATEWAY_TOKEN in Netlify production Functions, and the matching token in the CF gateway secret. No credentials are stored in GitHub or sent to browsers/target Workers. A failed gateway request falls back to the native implementations; R2 remains local static on Netlify. No secret provisioning or gateway traffic in default mode. Gateway unauthorized requests return 401. Existing original Worker endpoints stay unchanged.

## Usage and deployment

No cron, new subscriptions or continuous external monitoring from Netlify. CDN caching reduces invocations, not all web bandwidth. All real traffic, including static assets and Function responses, still consumes applicable plan allowances. Usage cannot be guaranteed under prolonged outages or abuse. Verify Billing > Account usage before publishing and preserve existing production deployment lock. Preview tests should validate static mirror assets, chat 204, reviews 200 (live or explicitly stale), verification, HSTS, and expected missing object response; no full CF outage is required or induced.

Run: node --experimental-default-type=module --test ops/http-routing/routes.test.mjs
Build locally: node netlify/prepare-standby.mjs (produces public/r2 and appends Netlify-only headers; do not commit generated public files).

No changes to the apex AAAA controller, CF-to-deSEC synchronization or separate VM failover project.

## Consolidated release verification

The Netlify build emits `/standby-release.json` with its actual Git checkout SHA, public mirror count and byte total. Native Functions return `x-sam-standby-release: sam-independent-standby-v1`. Verify both markers against the intended commit before publishing, along with actual responses and asset hashes. The review widget and tracking beacon use same-origin URLs, so a Netlify direct-host or custom-domain failover does not send those requests to CF Pages. Keep the current production deploy locked during previews and the single production candidate build; publish only that verified candidate. Do not repeatedly rebuild production just to refresh the review snapshot.
