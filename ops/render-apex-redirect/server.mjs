import { createServer } from "node:http";

const rewritePrefix = "/__sam_render_apex";

const headers = {
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
  "Cache-Control": "no-store",
  "X-SAM-Redirect-Service": "render-apex-redirect",
};

const server = createServer((request, response) => {
  if (request.url === "/healthz") {
    response.writeHead(200, { ...headers, "Content-Type": "text/plain" });
    response.end("ok\n");
    return;
  }

  const requestPath = request.url?.startsWith("/") ? request.url : "/";
  // The Static Site adds this prefix so its /healthz request is redirected too.
  const path = requestPath.startsWith(`${rewritePrefix}/`)
    ? requestPath.slice(rewritePrefix.length)
    : requestPath;
  const hostname = request.headers.host?.split(":")[0].toLowerCase();
  if (hostname === "www.sevenangelsmassage.art") {
    response.writeHead(200, {
      ...headers,
      "Content-Type": "text/plain; charset=utf-8",
      "X-Robots-Tag": "noindex, nofollow",
    });
    response.end("SAM .art redirect chain test complete\n");
    return;
  }

  const destination = hostname === "sevenangelsmassage.art"
    ? "https://www.sevenangelsmassage.art"
    : "https://www.sevenangelsmassage.com";
  response.writeHead(301, { ...headers, Location: destination + path });
  response.end();
});

server.listen(Number(process.env.PORT ?? 10000), "0.0.0.0");
