import { createServer } from "node:http";

const destination = "https://www.sevenangelsmassage.com";
const headers = {
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
  "Cache-Control": "no-store",
  "X-SAM-Redirect-Service": "render-apex-hsts-test",
};

const server = createServer((request, response) => {
  if (request.url === "/healthz") {
    response.writeHead(200, { ...headers, "Content-Type": "text/plain" });
    response.end("ok\n");
    return;
  }

  const path = request.url?.startsWith("/") ? request.url : "/";
  response.writeHead(301, { ...headers, Location: destination + path });
  response.end();
});

server.listen(Number(process.env.PORT ?? 10000), "0.0.0.0");
