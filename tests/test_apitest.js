// Tests for src/apitest.ts against a local API fixture.
const http = require("node:http");
const api = require("../dist/apitest.js");

function mk() {
  let pass = 0, fail = 0;
  const check = (name, cond, extra = "") => {
    console.log(`${cond ? "PASS" : "FAIL"}  ${name}${extra ? "  — " + extra : ""}`);
    cond ? pass++ : fail++;
  };
  return { check, tally: () => ({ pass, fail }) };
}

const JWT = "eyJhbGciOiJub25lIn0.eyJ1c2VyIjoidGVzdCJ9.";

function startFixture() {
  const server = http.createServer((req, res) => {
    const u = new URL(req.url, "http://x");
    const send = (code, body, headers = {}) => {
      res.writeHead(code, { "content-type": "application/json", ...headers });
      res.end(body);
    };
    if (u.pathname === "/openapi.json") {
      return send(200, JSON.stringify({ swagger: "2.0", paths: { "/api/user": {}, "/api/orders": {}, "/a": {}, "/b": {}, "/c": {}, "/d": {}, "/e": {}, "/f": {}, "/g": {} } }));
    }
    if (u.pathname === "/graphql") {
      let body = "";
      req.on("data", (d) => (body += d));
      req.on("end", () => {
        if (/__schema/.test(body)) return send(200, '{"data":{"__schema":{"types":[{"name":"Query","fields":[{"name":"user"}]}]}}}');
        if (/nosuchfield/.test(body)) return send(200, '{"errors":[{"message":"Cannot query field \\"nosuchfield\\". Did you mean \\"user\\"?"}]}');
        return send(200, '{"data":{"__typename":"Query"}}');
      });
      return;
    }
    if (u.pathname === "/.well-known/openid-configuration") {
      return send(200, JSON.stringify({ authorization_endpoint: "https://x/authorize", redirect_uri_signing_values_supported: ["https://*"] }));
    }
    if (u.pathname === "/") {
      res.writeHead(200, { "content-type": "text/html" });
      return res.end(`<html><a href="/authorize?response_type=code&client_id=1">login</a><script>var t="${JWT}"</script></html>`);
    }
    if (u.pathname === "/api/register" && req.method === "POST") {
      let body = "";
      req.on("data", (d) => (body += d));
      req.on("end", () => send(200, body));
      return;
    }
    if (/^\/api\/user\/\d+$/.test(u.pathname)) {
      return send(200, JSON.stringify({ id: u.pathname.split("/").pop(), email: "u" + u.pathname.split("/").pop() + "@lab.test" }));
    }
    if (u.pathname === "/api/items") {
      if (u.searchParams.get("role") === "admin") return send(200, '{"items":[],"role":"admin"}');
      return send(403, '{"error":"forbidden"}');
    }
    if (u.pathname === "/api/lookup" && req.method === "POST") {
      let body = "";
      req.on("data", (d) => (body += d));
      req.on("end", () => {
        try {
          const j = JSON.parse(body);
          if (typeof j.id === "number" && j.id > 1000) throw new TypeError("Cannot read property 'x' of undefined");
          return send(200, '{"ok":true}');
        } catch (e) {
          return send(500, "TypeError: Cannot read property 'x' of undefined\n    at lookup (src/api.js:10:5)");
        }
      });
      return;
    }
    if (u.pathname === "/login" && req.method === "POST") {
      return send(401, '{"ok":false}'); // no 429 ever -> missing rate limit
    }
    send(404, "{}");
  });
  server.on("upgrade", (req, socket) => {
    socket.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n");
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve({ server, port: server.address().port }));
  });
}

module.exports = async function run() {
  const { check, tally } = mk();
  const { server, port } = await startFixture();
  const base = `http://127.0.0.1:${port}/`;
  const ctx = { baseUrl: base, target: base, authorised: true, effort: 3 };

  // discovery unit
  const apis = await api.discoverApis(base);
  check("discoverApis finds OpenAPI", apis.some((a) => a.kind === "openapi" && a.paths.length >= 7));
  check("discoverApis finds GraphQL", apis.some((a) => a.kind === "graphql"));

  const out = await api.runApiTests(ctx);
  const byId = (id) => out.results.filter((r) => r.checkId === id);
  check("discovery reports openapi routes", byId("api.discovery").some((r) => /documented route/.test(r.detail)));
  check("mass assignment flagged", byId("api.rest").some((r) => /mass assignment/i.test(r.title)));
  check("graphql introspection flagged", byId("api.graphql").some((r) => /introspection/.test(r.title)));
  check("graphql suggestions noted", byId("api.graphql").some((r) => /suggestions/.test(r.title)));
  check("websocket open upgrade flagged", byId("api.websocket").some((r) => /upgrade accepted/.test(r.title)), byId("api.websocket").map((r) => r.title).join("|"));
  check("JWT alg=none flagged", byId("api.jwt").some((r) => /alg=none/.test(r.title)));
  check("JWT missing exp flagged", byId("api.jwt").some((r) => /without expiry/.test(r.title)));
  check("OAuth wildcard redirect flagged", byId("api.oauth").some((r) => /wildcard redirect/.test(r.title)));
  check("OAuth state-less authorize flagged", byId("api.oauth").some((r) => /without state/.test(r.title)));
  check("BOLA objects flagged", byId("api.bola").some((r) => /BOLA/.test(r.title)));
  check("param manipulation flagged", byId("api.params").some((r) => /honoured|stack trace/.test(r.title)));
  check("fuzz stack trace flagged", byId("api.fuzz").some((r) => /stack trace|verbose 500/i.test(r.title)));
  check("missing rate limit flagged", byId("api.ratelimit").some((r) => /No rate limiting/.test(r.title)));
  check("all 10 checks ran", out.ran === 10, `ran=${out.ran}`);

  server.close();
  return tally();
};
