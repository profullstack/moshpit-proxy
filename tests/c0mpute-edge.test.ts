// The c0mpute edge, end to end against real sockets: a fake registry that
// signs with a real (openssl) CA, fake c0mpute gateways, and an https client
// that trusts only that CA, the way a browser with the Moshpit root does.

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createServer } from "node:http";
import type { IncomingMessage, Server, ServerResponse } from "node:http";
import { request as httpsRequest } from "node:https";
import { request as httpRequest } from "node:http";
import type { AddressInfo } from "node:net";
import { readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { promisify } from "node:util";

import {
  CertStore,
  GatewayPool,
  SiteLookup,
  createEdgeHandler,
  fibonacciDelay,
  fibonacciDelays,
  LastGood,
  gatewaysFromNodes,
  normalizeGateway,
  normalizeHost,
  startEdge,
  upstreamUrl,
} from "../lib/c0mpute-edge.ts";
import { edgeConfig, hostPort } from "../bin/moshpit-c0mpute-edge.ts";
import { clientHelloSni, proxyHeaderLength } from "../lib/sni-front.ts";
import { connect as netConnect, createServer as createNetServer } from "node:net";
import { connect as tlsConnect } from "node:tls";
import { tempDir } from "./helpers.ts";

const run = promisify(execFile);
const SITE = "0123456789abcdef0123";

function listen(handler: (req: IncomingMessage, res: ServerResponse) => void): Promise<{ server: Server; url: string }> {
  const server = createServer(handler);
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => {
    resolve({ server, url: `http://127.0.0.1:${(server.address() as AddressInfo).port}` });
  }));
}

function body(req: IncomingMessage): Promise<string> {
  return new Promise((resolve) => { let s = ""; req.on("data", (d) => { s += d; }); req.on("end", () => resolve(s)); });
}

function fakeFetch(routes: Record<string, () => Response | Promise<Response>>): typeof fetch {
  return (async (input: string | URL | Request) => {
    const url = String(input);
    const route = routes[url];
    if (!route) throw new Error(`connect ECONNREFUSED ${url}`);
    return route();
  }) as typeof fetch;
}

/* ------------------------------------------------------------- pure */

test("names, gateways and upstream paths", () => {
  assert.equal(normalizeHost("Blue.Eggs"), "blue.eggs");
  assert.equal(normalizeHost("blue.eggs:443"), "blue.eggs");
  assert.equal(normalizeHost("blue.eggs."), "blue.eggs");
  assert.equal(normalizeHost("www.blue.eggs"), null, "the registry holds label.tld only");
  assert.equal(normalizeHost("127.0.0.1"), null);
  assert.equal(normalizeHost(undefined), null);

  assert.equal(normalizeGateway("http://1.2.3.4:7777/"), "http://1.2.3.4:7777");
  assert.equal(normalizeGateway("https://gw.example.org/x"), "https://gw.example.org");
  assert.equal(normalizeGateway("ftp://gw.example.org"), null);
  assert.equal(normalizeGateway("http://u:p@gw.example.org"), null);
  assert.equal(normalizeGateway(42), null);

  assert.deepEqual(gatewaysFromNodes({ nodes: [
    { id: "a", gateway: "http://1.2.3.4:7777" },
    { id: "b" },
    { id: "c", gateway: "javascript:alert(1)" },
    { id: "d", gateway: "http://1.2.3.4:7777/" },
  ] }), ["http://1.2.3.4:7777"]);
  assert.deepEqual(gatewaysFromNodes(null), []);

  assert.equal(upstreamUrl("http://g:7777", SITE, "/about?x=1"), `http://g:7777/s/${SITE}/about?x=1`);
  assert.equal(upstreamUrl("http://g:7777", SITE, "/"), `http://g:7777/s/${SITE}/`);
});

test("edge config reads the environment", () => {
  const c = edgeConfig({ C0MPUTE_GATEWAYS: "http://a:7777, http://b:7777", C0MPUTE_NODES_URL: "", EDGE_HTTP_PORT: "0" });
  assert.deepEqual(c.seeds, ["http://a:7777", "http://b:7777"]);
  assert.equal(c.nodesUrl, null, "empty disables discovery");
  assert.equal(c.httpPort, 0);
  assert.equal(edgeConfig({}).nodesUrl, "https://c0mpute.com/api/nodes");
  assert.equal(edgeConfig({}).httpsPort, 443);
  assert.equal(edgeConfig({}).proxyProtocol, false);
  assert.equal(edgeConfig({}).fallback, null);
  assert.equal(edgeConfig({}).refreshMs, 30_000, "probe every 30 s by default");
  assert.equal(edgeConfig({}).headersTimeoutMs, 4_500);
  assert.equal(edgeConfig({}).appWaitMs, 700);
  assert.equal(edgeConfig({ C0MPUTE_APP_WAIT_MS: "250" }).appWaitMs, 250);
  assert.equal(edgeConfig({}).probeTimeoutMs, 4_000);
  const behind = edgeConfig({ EDGE_PROXY_PROTOCOL: "1", EDGE_FALLBACK: "127.0.0.1:8444" });
  assert.equal(behind.proxyProtocol, true);
  assert.deepEqual(behind.fallback, { host: "127.0.0.1", port: 8444 });
  assert.deepEqual(hostPort("[::1]:443"), { host: "::1", port: 443 });
  assert.equal(hostPort("127.0.0.1"), null);
  assert.equal(hostPort("x:70000"), null);
});

/* ------------------------------------------------------- behind a router */

/** The first bytes a real TLS client sends for `servername`. */
function captureClientHello(servername?: string): Promise<Buffer> {
  return new Promise((resolve) => {
    const srv = createNetServer((sock) => {
      sock.once("data", (d: Buffer) => { resolve(d); sock.destroy(); srv.close(); });
    });
    srv.listen(0, "127.0.0.1", () => {
      const port = (srv.address() as AddressInfo).port;
      const c = tlsConnect({ host: "127.0.0.1", port, ...(servername ? { servername } : {}), rejectUnauthorized: false });
      c.on("error", () => {});
    });
  });
}

test("PROXY headers and the SNI are read off the front of a connection", async () => {
  const v1 = Buffer.from("PROXY TCP4 1.2.3.4 5.6.7.8 1111 443\r\nrest");
  assert.equal(proxyHeaderLength(v1), v1.indexOf("rest"));
  assert.equal(proxyHeaderLength(Buffer.from("PROXY TCP4 1.2")), -1, "need more");
  assert.equal(proxyHeaderLength(Buffer.from([0x16, 3, 1])), 0, "no header");
  const v2 = Buffer.concat([Buffer.from([0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a, 0x21, 0x11, 0, 12]), Buffer.alloc(12), Buffer.from("x")]);
  assert.equal(proxyHeaderLength(v2), 28);
  assert.equal(proxyHeaderLength(v2.subarray(0, 20)), -1);

  const hello = await captureClientHello("alt.2600");
  assert.equal(clientHelloSni(hello), "alt.2600");
  assert.equal(clientHelloSni(hello.subarray(0, 40)), undefined, "need more");
  assert.equal(clientHelloSni(await captureClientHello()), null, "no SNI");
  assert.equal(clientHelloSni(Buffer.from("GET / HTTP/1.1\r\n\r\n")), null, "not TLS");
});

test("behind an SNI router: c0mpute names terminate here, every other name is spliced to the fallback", async (t) => {
  const dir = await tempDir("moshpit-edge-front-");
  const ca = await makeCa(dir);
  const good = await listen((req, res) => {
    if (req.url === "/healthz") { res.writeHead(200); return res.end("ok"); }
    res.writeHead(200, { "content-type": "text/plain" });
    res.end(`gateway ${req.url}`);
  });
  const registry = await listen(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://x");
    if (url.pathname === "/api/moshpit/resolve") {
      const name = url.searchParams.get("name");
      return res.end(JSON.stringify({ name, c0mpute: name === "blue.eggs" ? SITE : null }));
    }
    if (req.method === "POST" && url.pathname === "/api/moshpit/tlds/eggs/certs") {
      const { label, csr } = JSON.parse(await body(req));
      res.writeHead(201, { "content-type": "application/json" });
      return res.end(JSON.stringify({ chain: await sign(dir, ca, `${label}.eggs`, csr) }));
    }
    res.writeHead(404); res.end("{}");
  });
  // The fallback records exactly what it was sent, then answers.
  const seen: Buffer[] = [];
  const fallback = createNetServer((sock) => {
    sock.once("data", (d: Buffer) => { seen.push(d); sock.end("FALLBACK"); });
  });
  await new Promise<void>((r) => fallback.listen(0, "127.0.0.1", () => r()));
  const fbPort = (fallback.address() as AddressInfo).port;

  const gateways = new GatewayPool({ seeds: [good.url] });
  await gateways.refresh();
  const sites = new SiteLookup({ registryBase: registry.url });
  const certs = new CertStore({ dir: join(dir, "certs"), registryBase: registry.url, apiKey: "k" });
  const edge = await startEdge({ sites, gateways, certs, host: "127.0.0.1", httpsPort: 0, httpPort: 0,
    proxyProtocol: true, fallback: { host: "127.0.0.1", port: fbPort } });
  const port = (edge.https.address() as AddressInfo).port;
  t.after(async () => {
    await edge.close();
    for (const s of [good.server, registry.server, fallback]) s.close();
  });
  const PROXY = "PROXY TCP4 203.0.113.9 127.0.0.1 40000 443\r\n";

  await t.test("a c0mpute name, after a PROXY header, gets its leaf and its site", async () => {
    const text = await new Promise<string>((resolve, reject) => {
      const raw = netConnect(port, "127.0.0.1", () => {
        raw.write(PROXY);
        const tls = tlsConnect({ socket: raw, servername: "blue.eggs", ca: ca.pem }, () => {
          tls.write("GET /x HTTP/1.1\r\nHost: blue.eggs\r\nConnection: close\r\n\r\n");
        });
        let out = "";
        tls.on("data", (d) => { out += d; });
        tls.on("end", () => resolve(out));
        tls.on("error", reject);
      });
    });
    assert.match(text, /^HTTP\/1\.1 200/);
    assert.match(text, new RegExp(`gateway /s/${SITE}/x`));
  });

  await t.test("any other name reaches the fallback byte for byte, PROXY header first", async () => {
    const hello = await captureClientHello("red.eggs");
    const reply = await new Promise<string>((resolve, reject) => {
      const raw = netConnect(port, "127.0.0.1", () => { raw.write(Buffer.concat([Buffer.from(PROXY), hello])); });
      let out = "";
      raw.on("data", (d) => { out += d; });
      raw.on("end", () => resolve(out));
      raw.on("error", reject);
    });
    assert.equal(reply, "FALLBACK");
    assert.equal(seen.length, 1);
    assert.ok(seen[0].equals(Buffer.concat([Buffer.from(PROXY), hello])), "PROXY header and ClientHello untouched");
  });
});

/* ------------------------------------------------------------ gateways */

test("the pool discovers, health-checks, and orders gateways", async () => {
  let clock = 1_000_000;
  const ok = () => new Response("{}", { status: 200 });
  const pool = new GatewayPool({
    seeds: ["http://seed:7777"],
    nodesUrl: "https://c0mpute.example/api/nodes",
    now: () => clock,
    fetchImpl: fakeFetch({
      "https://c0mpute.example/api/nodes": () => Response.json({ nodes: [{ gateway: "http://found:7777" }, { gateway: "http://dead:7777" }] }),
      "http://seed:7777/healthz": ok,
      "http://found:7777/healthz": ok,
      // dead has no route: connection refused
    }),
  });
  await pool.refresh();
  assert.equal(pool.size, 3);
  const picked = pool.pick(3);
  assert.equal(picked.length, 3);
  assert.equal(picked[2], "http://dead:7777", "a failing gateway goes last, not away");
  assert.deepEqual(new Set(picked.slice(0, 2)), new Set(["http://seed:7777", "http://found:7777"]));

  // Equally fast gateways take turns at the front.
  const fronts = new Set([pool.pick(1)[0], pool.pick(1)[0]]);
  assert.equal(fronts.size, 2, "rotates among the fastest");

  // A failure sends a gateway to the back until its back-off runs out.
  pool.failed("http://seed:7777");
  assert.notEqual(pool.pick(1)[0], "http://seed:7777");
  clock += 11_000;
  assert.ok(pool.pick(2).includes("http://seed:7777"), "back after its back-off");
  pool.succeeded("http://seed:7777");
});

test("a failed discovery keeps the gateways already known", async () => {
  const pool = new GatewayPool({
    seeds: ["http://seed:7777"],
    nodesUrl: "https://c0mpute.example/api/nodes",
    fetchImpl: fakeFetch({ "http://seed:7777/healthz": () => new Response("ok") }),
  });
  await pool.refresh();
  assert.deepEqual(pool.pick(), ["http://seed:7777"]);
});

/* ----------------------------------------------- per gateway and app health */

const APP_A = "aaaaaaaaaaaaaaaaaaaa";
const APP_B = "bbbbbbbbbbbbbbbbbbbb";

/** A fetch for pools: `routes(url, method)` returns a status, or null for a refused connection. */
function poolFetch(routes: (url: string, method: string) => number | null, seen?: Array<{ url: string; method: string }>): typeof fetch {
  return (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    seen?.push({ url, method });
    const status = routes(url, method);
    if (status === null) throw new Error(`connect ECONNREFUSED ${url}`);
    return new Response(method === "HEAD" ? null : "x", { status });
  }) as typeof fetch;
}

test("a failure benches the gateway for that app only, not for the others", () => {
  let clock = 1_000_000;
  const pool = new GatewayPool({ seeds: ["http://g1:7777", "http://g2:7777"], now: () => clock });
  pool.failed("http://g1:7777", APP_A, "503");
  for (let i = 0; i < 4; i++) assert.deepEqual(pool.pick(2, APP_A), ["http://g2:7777", "http://g1:7777"], "g1 last for A, still there as a last resort");
  const fronts = new Set([pool.pick(1, APP_B)[0], pool.pick(1, APP_B)[0]]);
  assert.equal(fronts.size, 2, "both gateways still rotate for B");
  assert.equal(pool.isUp("http://g1:7777"), true, "the gateway itself is up");
  assert.equal(pool.isUp("http://g1:7777", APP_A), false);
  assert.equal(pool.isUp("http://g1:7777", APP_B), true);
  // Without probes, a benched pair is tried again once its back-off runs out.
  clock += 6_000;
  assert.equal(pool.isUp("http://g1:7777", APP_A), true);
  pool.succeeded("http://g1:7777", APP_A);
  assert.equal(pool.isUp("http://g1:7777", APP_A), true);
});

test("probes HEAD every watched app through every gateway; a dead one sits out until a probe brings it back", async () => {
  let clock = 1_000_000;
  const logs: string[] = [];
  let g1CanReachA = true;
  const seen: Array<{ url: string; method: string }> = [];
  const pool = new GatewayPool({
    seeds: ["http://g1:7777", "http://g2:7777"],
    now: () => clock,
    log: (l) => logs.push(l),
    fetchImpl: poolFetch((url) => {
      if (url.endsWith("/healthz")) return 200;
      if (url === `http://g1:7777/a/${APP_A}/`) return g1CanReachA ? 200 : 503;
      if (url.includes(`/a/${APP_B}/`) || url.includes(`/a/${APP_A}/`)) return 200;
      if (url.includes(`/s/${SITE}/`)) return 200;
      return null;
    }, seen),
  });
  await pool.start(3_600_000);
  try {
    pool.watch(APP_A, "blue.eggs", "app");
    pool.watch(APP_B, "red.eggs", "app");
    pool.watch(SITE, "site.eggs", "site");
    seen.length = 0;
    await pool.probeAll();
    const probes = seen.filter((r) => !r.url.endsWith("/healthz"));
    assert.equal(probes.length, 6, "3 ids x 2 gateways");
    assert.ok(probes.every((r) => r.method === "HEAD"), "HEAD, not GET");
    assert.ok(probes.some((r) => r.url === `http://g2:7777/s/${SITE}/`), "a static site is probed under /s/");

    g1CanReachA = false;
    await pool.probeAll();
    assert.equal(pool.isUp("http://g1:7777", APP_A), false, "g1 cannot reach A: out for A");
    assert.equal(pool.isUp("http://g1:7777", APP_B), true, "still in for B");
    assert.ok(logs.some((l) => /blue\.eggs .* via http:\/\/g1:7777: DOWN \(probe: HEAD 503\)/.test(l)), logs.join("\n"));

    // Once probes run, a benched gateway is NOT retried with visitors' requests
    // when its back-off runs out: only a probe brings it back.
    clock += 10 * 60_000;
    for (let i = 0; i < 4; i++) assert.deepEqual(pool.pick(1, APP_A), ["http://g2:7777"]);

    g1CanReachA = true;
    await pool.probeAll();
    assert.equal(pool.isUp("http://g1:7777", APP_A), true, "auto-vivified by the next probe");
    assert.ok(logs.some((l) => /blue\.eggs .* via http:\/\/g1:7777: up again/.test(l)));
    assert.equal(new Set([pool.pick(1, APP_A)[0], pool.pick(1, APP_A)[0]]).size, 2, "and rotates again");
  } finally {
    pool.stop();
  }
});

test("every gateway down for an app: still picked as a last resort, and said loudly", async () => {
  const logs: string[] = [];
  const pool = new GatewayPool({
    seeds: ["http://g1:7777", "http://g2:7777"],
    log: (l) => logs.push(l),
    fetchImpl: poolFetch((url) => (url.endsWith("/healthz") ? 200 : 502)),
  });
  await pool.start(3_600_000);
  try {
    pool.watch(APP_A, "blue.eggs", "app");
    await pool.probeAll();
    assert.equal(pool.pick(2, APP_A).length, 2, "somewhere to go even so");
    assert.equal(logs.filter((l) => l.includes("EVERY gateway is down") && l.includes("blue.eggs")).length, 1, logs.join("\n"));
    const snap = pool.snapshot();
    assert.equal(snap.apps[0].everyGatewayDown, true);
    assert.deepEqual(snap.apps[0].gateways.map((g) => g.up), [false, false]);
  } finally {
    pool.stop();
  }
});

test("a gateway that fails /healthz is out for every app until it answers again", async () => {
  let g2Alive = true;
  const pool = new GatewayPool({
    seeds: ["http://g1:7777", "http://g2:7777"],
    fetchImpl: poolFetch((url) => (url.startsWith("http://g2") && !g2Alive ? null : 200)),
  });
  await pool.start(3_600_000);
  try {
    g2Alive = false;
    await pool.refresh();
    for (let i = 0; i < 3; i++) assert.deepEqual(pool.pick(1, APP_A), ["http://g1:7777"]);
    g2Alive = true;
    await pool.refresh();
    assert.equal(new Set([pool.pick(1, APP_A)[0], pool.pick(1, APP_A)[0]]).size, 2);
  } finally {
    pool.stop();
  }
});

test("a gateway down at /healthz is not probed per app, so a blackholed gateway does not slow the round", async () => {
  let g2Alive = true;
  const seen: Array<{ url: string; method: string }> = [];
  const pool = new GatewayPool({
    seeds: ["http://g1:7777", "http://g2:7777"],
    fetchImpl: poolFetch((url) => (url.startsWith("http://g2") && !g2Alive ? null : 200), seen),
  });
  await pool.start(3_600_000);
  try {
    pool.watch(APP_A, "blue.eggs", "app");
    g2Alive = false;
    await pool.refresh();
    seen.length = 0;
    await pool.probeAll();
    assert.deepEqual(seen.map((r) => r.url), [`http://g1:7777/a/${APP_A}/`]);
    g2Alive = true;
    await pool.refresh();
    await pool.probeAll();
    assert.ok(pool.isUp("http://g2:7777", APP_A), "back once /healthz answers");
  } finally {
    pool.stop();
  }
});

test("a request that gets no answer at all re-checks the gateway, which then leaves the rotation for every app", async () => {
  let g2Alive = true;
  const pool = new GatewayPool({
    seeds: ["http://g1:7777", "http://g2:7777"],
    fetchImpl: poolFetch((url) => (url.startsWith("http://g2") && !g2Alive ? null : 200)),
  });
  await pool.start(3_600_000);
  try {
    g2Alive = false;
    pool.failed("http://g2:7777", APP_A, "503");
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(pool.isUp("http://g2:7777", APP_B), true, "an HTTP status is the app's trouble, not the gateway's");
    pool.failed("http://g2:7777", APP_A, "no answer in 4500 ms");
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(pool.isUp("http://g2:7777", APP_B), false, "no answer: /healthz checked at once, and it is down for B too");
  } finally {
    pool.stop();
  }
});

test("per-app probe times order the gateways for that app", async () => {
  let clock = 0;
  const pool = new GatewayPool({
    seeds: ["http://near:7777", "http://far:7777"],
    now: () => clock,
    fetchImpl: (async (input: string | URL | Request) => {
      const url = String(input);
      // far reaches app A's primary slowly; both reach B quickly.
      if (url === `http://far:7777/a/${APP_A}/`) clock += 900;
      else clock += 10;
      return new Response(null, { status: 200 });
    }) as typeof fetch,
  });
  pool.watch(APP_A, "blue.eggs", "app");
  pool.watch(APP_B, "red.eggs", "app");
  for (const id of [APP_A, APP_B]) for (const g of ["http://near:7777", "http://far:7777"]) await pool.probePair(g, id);
  for (let i = 0; i < 3; i++) assert.equal(pool.pick(1, APP_A)[0], "http://near:7777");
  assert.equal(new Set([pool.pick(1, APP_B)[0], pool.pick(1, APP_B)[0]]).size, 2);
});

test("watched ids are bounded and forgotten a day after their last visit", () => {
  let clock = 0;
  const pool = new GatewayPool({ seeds: ["http://g1:7777"], now: () => clock, watchMax: 3 });
  for (const id of ["a", "b", "c", "d"]) pool.watch(id.repeat(20), `${id}.eggs`, "app");
  assert.deepEqual(pool.watching(), ["b", "c", "d"].map((x) => x.repeat(20)), "least recently served out first");
  clock += 23 * 3600_000;
  pool.watch("b".repeat(20), "b.eggs", "app");
  clock += 2 * 3600_000;
  pool.watch("e".repeat(20), "e.eggs", "app");
  assert.deepEqual(pool.watching(), ["b".repeat(20), "e".repeat(20)]);
});

test("probes keep to the concurrency cap", async () => {
  let inFlight = 0, most = 0;
  const pool = new GatewayPool({
    seeds: ["http://g1:7777", "http://g2:7777"],
    probeConcurrency: 3,
    fetchImpl: (async () => {
      inFlight++; most = Math.max(most, inFlight);
      await new Promise((r) => setTimeout(r, 5));
      inFlight--;
      return new Response(null, { status: 200 });
    }) as typeof fetch,
  });
  for (let i = 0; i < 10; i++) pool.watch(String(i).padStart(20, "0"), `n${i}.eggs`, "app");
  await pool.probeAll();
  assert.equal(most, 3);
});

test("an app request that a gateway cannot serve benches that gateway for that app, and the visitor gets the next one", async (t) => {
  const APP = APP_A;
  const routes = (url: string) => {
    if (url.endsWith("/healthz")) return 200;
    if (url.includes("/apps/v1/apps/")) return 200;
    if (url.startsWith(`http://g1:7777/a/${APP}`)) return 503;
    return 200;
  };
  const asked: string[] = [];
  const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    asked.push(url);
    if (url.includes("/apps/v1/apps/")) return Response.json({ app: { app_id: url.split("/").pop() } });
    return new Response("ok", { status: routes(url) ?? 500 });
  }) as typeof fetch;
  const pool = new GatewayPool({ seeds: ["http://g1:7777", "http://g2:7777"], fetchImpl });
  const handler = createEdgeHandler({ sites: { site: async () => APP }, gateways: pool, fetchImpl });
  const srv = await listen((req, res) => { void handler(req, res); });
  t.after(() => srv.server.close());
  const port = Number(new URL(srv.url).port);
  const get = (path = "/") => new Promise<{ status: number; gw: string }>((resolve, reject) => {
    const req = httpRequest({ host: "127.0.0.1", port, path, headers: { host: "blue.eggs" } }, (res) => {
      res.resume(); res.on("end", () => resolve({ status: res.statusCode ?? 0, gw: String(res.headers["x-c0mpute-gateway"]) }));
    });
    req.on("error", reject); req.end();
  });
  for (let i = 0; i < 4; i++) assert.deepEqual(await get(), { status: 200, gw: "g2:7777" });
  assert.equal(asked.filter((u) => u.startsWith(`http://g1:7777/a/${APP}`)).length, 1, "g1 asked once, then benched for this app");
  assert.equal(pool.isUp("http://g1:7777"), true, "and only for this app");
  assert.deepEqual(pool.watching(), [APP], "the app is now probed");
});

test("a gateway that does not start answering is left after the headers timeout", async (t) => {
  const hang = await listen(() => { /* never answers */ });
  const good = await listen((_req, res) => { res.writeHead(200); res.end("ok"); });
  t.after(() => { hang.server.closeAllConnections?.(); hang.server.close(); good.server.close(); });
  const handler = createEdgeHandler({
    sites: { site: async () => SITE },
    gateways: { pick: () => [hang.url, good.url], succeeded: () => {}, failed: () => {} },
    headersTimeoutMs: 300,
    timeoutMs: 10_000,
  });
  const srv = await listen((req, res) => { void handler(req, res); });
  t.after(() => srv.server.close());
  const port = Number(new URL(srv.url).port);
  const started = Date.now();
  const status = await new Promise<number>((resolve, reject) => {
    const req = httpRequest({ host: "127.0.0.1", port, path: "/", headers: { host: "blue.eggs" } }, (res) => { res.resume(); res.on("end", () => resolve(res.statusCode ?? 0)); });
    req.on("error", reject); req.end();
  });
  const took = Date.now() - started;
  assert.equal(status, 200);
  assert.ok(took >= 250 && took < 3_000, `failed over in ${took} ms`);
});

test("/.edge/health answers a local caller by address with gateway-by-app state", async (t) => {
  const pool = new GatewayPool({ seeds: ["http://g1:7777"] });
  pool.watch(APP_A, "blue.eggs", "app");
  pool.failed("http://g1:7777", APP_A, "503");
  const handler = createEdgeHandler({ sites: { site: async () => null }, gateways: pool });
  const srv = await listen((req, res) => { void handler(req, res); });
  t.after(() => srv.server.close());
  const port = Number(new URL(srv.url).port);
  const get = (headers: Record<string, string>) => new Promise<{ status: number; text: string }>((resolve, reject) => {
    const req = httpRequest({ host: "127.0.0.1", port, path: "/.edge/health", headers }, (res) => {
      let text = ""; res.on("data", (d) => { text += d; }); res.on("end", () => resolve({ status: res.statusCode ?? 0, text }));
    });
    req.on("error", reject); req.end();
  });
  const ok = await get({ host: `127.0.0.1:${port}` });
  assert.equal(ok.status, 200);
  const json = JSON.parse(ok.text);
  assert.equal(json.apps[0].host, "blue.eggs");
  const g = json.apps[0].gateways[0];
  assert.deepEqual([g.url, g.up, g.healthy, g.lastError], ["http://g1:7777", false, false, "503"]);
  assert.equal((await get({ host: `127.0.0.1:${port}`, "x-forwarded-for": "1.2.3.4" })).status, 400, "not through a front proxy");
  assert.equal((await get({ host: "blue.eggs" })).status, 421, "not on a Moshpit name");
});

/* --------------------------------------------------------------- sites */

test("site lookups come from the registry, cached, and survive an outage", async () => {
  let calls = 0;
  let down = false;
  let clock = 0;
  const lookup = new SiteLookup({
    registryBase: "https://pit.example",
    now: () => clock,
    fetchImpl: (async (input: string | URL | Request) => {
      calls++;
      if (down) throw new Error("ECONNREFUSED");
      const name = new URL(String(input)).searchParams.get("name");
      if (name === "blue.eggs") return Response.json({ name, c0mpute: SITE, target: "edge.example" });
      if (name === "evil.eggs") return Response.json({ name, c0mpute: "../../x" });
      return Response.json({ name, c0mpute: null });
    }) as typeof fetch,
  });
  assert.equal(await lookup.site("blue.eggs"), SITE);
  assert.equal(await lookup.site("BLUE.eggs"), SITE);
  assert.equal(calls, 1, "cached");
  assert.equal(await lookup.site("red.eggs"), null);
  assert.equal(await lookup.site("evil.eggs"), null, "only a real site id is believed");
  assert.equal(await lookup.site("not a name"), null);
  clock += 120_000;
  down = true;
  assert.equal(await lookup.site("blue.eggs"), SITE, "an outage keeps the last answer");
});

/* ------------------------------------------------------------- serving */

async function makeCa(dir: string) {
  const key = join(dir, "ca.key");
  const crt = join(dir, "ca.crt");
  await run("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
    "-keyout", key, "-out", crt, "-days", "2", "-subj", "/CN=Test Moshpit Root",
    "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"]);
  return { key, crt, pem: await readFile(crt, "utf8") };
}

async function sign(dir: string, ca: { key: string; crt: string; pem: string }, name: string, csr: string, days = 30) {
  const csrPath = join(dir, `${name}.${Date.now()}.csr`);
  const ext = join(dir, `${name}.ext`);
  const out = join(dir, `${name}.${Date.now()}.crt`);
  await writeFile(csrPath, csr);
  await writeFile(ext, `basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:${name},DNS:*.${name}\n`);
  await run("openssl", ["x509", "-req", "-in", csrPath, "-CA", ca.crt, "-CAkey", ca.key, "-CAcreateserial",
    "-out", out, "-days", String(days), "-extfile", ext]);
  return (await readFile(out, "utf8")) + ca.pem;
}

function get(port: number, name: string, path = "/", { ca, host = name, servername = name }: { ca: string; host?: string; servername?: string }) {
  return new Promise<{ status: number; headers: Record<string, unknown>; text: string }>((resolve, reject) => {
    const req = httpsRequest({ host: "127.0.0.1", port, path, servername, ca, headers: { host } }, (res) => {
      let text = "";
      res.on("data", (d) => { text += d; });
      res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, text }));
    });
    req.on("error", reject);
    req.end();
  });
}

test("https://<name> is served from a healthy gateway with a registry-signed leaf", async (t) => {
  const dir = await tempDir("moshpit-edge-");
  const ca = await makeCa(dir);

  // Two gateways: one broken (503 on everything), one serving the site.
  const broken = await listen((_req, res) => { res.writeHead(503); res.end("down"); });
  const good = await listen((req, res) => {
    if (req.url === "/healthz") { res.writeHead(200); return res.end("ok"); }
    const prefix = `/s/${SITE}`;
    if (!req.url?.startsWith(prefix)) { res.writeHead(404); return res.end("no such site"); }
    const path = req.url.slice(prefix.length);
    res.writeHead(200, { "content-type": "text/html", etag: '"v1"', "set-cookie": "leak=1" });
    res.end(`<h1>site ${SITE} at ${path}</h1>`);
  });

  // The registry: resolves blue.eggs to the site; signs only names with a site.
  const issued: string[] = [];
  const registry = await listen(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://x");
    if (url.pathname === "/api/moshpit/resolve") {
      const name = url.searchParams.get("name");
      return res.end(JSON.stringify({ name, c0mpute: name === "blue.eggs" ? SITE : null }));
    }
    if (req.method === "POST" && url.pathname === "/api/moshpit/tlds/eggs/certs") {
      if (req.headers.authorization !== "Bearer edge-key") { res.writeHead(401); return res.end("{}"); }
      const { label, csr } = JSON.parse(await body(req));
      if (label !== "blue") { res.writeHead(403); return res.end(JSON.stringify({ error: "not yours" })); }
      issued.push(label);
      const chain = await sign(dir, ca, `${label}.eggs`, csr);
      res.writeHead(201, { "content-type": "application/json" });
      return res.end(JSON.stringify({ chain }));
    }
    res.writeHead(404); res.end("{}");
  });

  const gateways = new GatewayPool({ seeds: [broken.url, good.url] });
  await gateways.refresh();
  const sites = new SiteLookup({ registryBase: registry.url });
  const certs = new CertStore({ dir: join(dir, "certs"), registryBase: registry.url, apiKey: "edge-key" });
  const edge = await startEdge({ sites, gateways, certs, host: "127.0.0.1", httpsPort: 0, httpPort: 0 });
  const port = (edge.https.address() as AddressInfo).port;
  t.after(async () => {
    await edge.close();
    for (const s of [broken.server, good.server, registry.server]) s.close();
  });

  await t.test("serves the site, mapping the path under /s/<site>/", async () => {
    const r = await get(port, "blue.eggs", "/about.html", { ca: ca.pem });
    assert.equal(r.status, 200);
    assert.equal(r.text, `<h1>site ${SITE} at /about.html</h1>`);
    assert.equal(r.headers.etag, '"v1"');
    assert.equal(r.headers["set-cookie"], undefined, "only static-site headers pass through");
    assert.equal(r.headers["x-c0mpute-gateway"], new URL(good.url).host);
  });

  await t.test("asks the CA once, then serves the leaf from disk and memory", async () => {
    await get(port, "blue.eggs", "/", { ca: ca.pem });
    await get(port, "blue.eggs", "/x", { ca: ca.pem });
    assert.deepEqual(issued, ["blue"]);
    const onDisk = await readFile(join(dir, "certs", "blue.eggs.crt"), "utf8");
    assert.match(onDisk, /BEGIN CERTIFICATE/);
  });

  await t.test("fails over past a broken gateway every time", async () => {
    for (let i = 0; i < 4; i++) {
      const r = await get(port, "blue.eggs", `/p${i}`, { ca: ca.pem });
      assert.equal(r.status, 200, `request ${i}`);
    }
  });

  await t.test("a name that is not a c0mpute site gets no certificate at all", async () => {
    await assert.rejects(get(port, "red.eggs", "/", { ca: ca.pem }));
    assert.deepEqual(issued, ["blue"], "and the CA was never asked");
  });

  await t.test("a Host that disagrees with the SNI is refused", async () => {
    const r = await get(port, "blue.eggs", "/", { ca: ca.pem, host: "red.eggs" });
    assert.equal(r.status, 421);
  });
});

test("plain http serves the same sites, GET and HEAD only, stale then 503 when no gateway answers", async (t) => {
  const sites = { site: async (name: string) => (name === "blue.eggs" ? SITE : null) };
  let failures = 0;
  const gateways = { pick: () => ["http://g1:7777", "http://g2:7777"], succeeded: () => {}, failed: () => { failures++; } };
  let up = true;
  const slept: number[] = [];
  const handler = createEdgeHandler({
    sites,
    gateways,
    sleep: async (ms) => { slept.push(ms); },
    fetchImpl: (async (input: string | URL | Request) => {
      if (!up) throw new Error("ECONNREFUSED");
      if (String(input).startsWith("http://g1")) return new Response("bad", { status: 502 });
      return new Response("hello", { status: 200, headers: { "content-type": "text/plain" } });
    }) as typeof fetch,
  });
  const srv = await listen((req, res) => { void handler(req, res); });
  t.after(() => srv.server.close());
  const port = Number(new URL(srv.url).port);
  const call = (method: string, host: string, path = "/") => new Promise<{ status: number; text: string; stale?: string }>((resolve, reject) => {
    const req = httpRequest({ host: "127.0.0.1", port, method, path, headers: { host } }, (res) => {
      let text = ""; res.on("data", (d) => { text += d; }); res.on("end", () => resolve({ status: res.statusCode ?? 0, text, ...(res.headers["x-c0mpute-stale"] ? { stale: String(res.headers["x-c0mpute-stale"]) } : {}) }));
    });
    req.on("error", reject); req.end();
  });

  assert.deepEqual(await call("GET", "blue.eggs"), { status: 200, text: "hello" });
  assert.equal(failures, 1, "g1's 502 counted against it");
  assert.equal((await call("HEAD", "blue.eggs")).text, "");
  assert.equal((await call("POST", "blue.eggs")).status, 405);
  assert.equal((await call("GET", "red.eggs")).status, 421, "not a c0mpute name: misdirected, not a missing page");
  assert.equal((await call("GET", "127.0.0.1")).status, 400);
  up = false;
  assert.deepEqual(await call("GET", "blue.eggs"), { status: 200, text: "hello", stale: "1" }, "the last good copy, marked stale");
  assert.deepEqual(slept, [500, 500, 1000, 1500, 2500, 4000], "retried on a Fibonacci schedule first");
  const miss = await call("GET", "blue.eggs", "/never-seen");
  assert.equal(miss.status, 503, "nothing kept: a graceful 503, not a bare 502");
  assert.match(miss.text, /back in a moment/);
});

test("a name pointed at a c0mpute app serves the app, every method, body and all", async (t) => {
  const APP = "a4188f880e3f3b5383b5";
  const sites = { site: async (name: string) => (name === "demo.killer" ? APP : name === "blue.eggs" ? SITE : null) };
  const asked: Array<{ url: string; method: string; body: string; host: string | null }> = [];
  const handler = createEdgeHandler({
    sites,
    gateways: { pick: () => ["http://g1:7777"], succeeded: () => {}, failed: () => {} },
    fetchImpl: (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      const headers = new Headers(init?.headers);
      if (url === `http://g1:7777/apps/v1/apps/${APP}`) return Response.json({ app: { app_id: APP, healthy: true } });
      if (url.startsWith("http://g1:7777/apps/v1/apps/")) return Response.json({ error: "no such app" }, { status: 404 });
      asked.push({ url, method: init?.method ?? "GET", body: init?.body ? Buffer.from(init.body as Uint8Array).toString() : "", host: headers.get("x-forwarded-host") });
      if (url.startsWith(`http://g1:7777/a/${APP}/`)) return new Response("hits: 30", { status: 201, headers: { "content-type": "text/plain", "x-app": "yes" } });
      return new Response("static", { status: 200, headers: { "content-type": "text/plain" } });
    }) as typeof fetch,
  });
  const srv = await listen((req, res) => { void handler(req, res); });
  t.after(() => srv.server.close());
  const port = Number(new URL(srv.url).port);
  const call = (method: string, host: string, path: string, body?: string) => new Promise<{ status: number; text: string; app?: string }>((resolve, reject) => {
    const req = httpRequest({ host: "127.0.0.1", port, method, path, headers: { host, ...(body ? { "content-type": "text/plain" } : {}) } }, (res) => {
      let text = ""; res.on("data", (d) => { text += d; }); res.on("end", () => resolve({ status: res.statusCode ?? 0, text, ...(res.headers["x-app"] ? { app: String(res.headers["x-app"]) } : {}) }));
    });
    req.on("error", reject); req.end(body);
  });

  assert.deepEqual(await call("POST", "demo.killer", "/cgi-bin/count?x=1", "+1"), { status: 201, text: "hits: 30", app: "yes" });
  assert.deepEqual(asked.at(-1), { url: `http://g1:7777/a/${APP}/cgi-bin/count?x=1`, method: "POST", body: "+1", host: "demo.killer" });
  assert.equal((await call("GET", "demo.killer", "/")).status, 201);
  // A static site is still a static site: GET from /s/, no POST.
  assert.deepEqual(await call("GET", "blue.eggs", "/"), { status: 200, text: "static" });
  assert.equal(asked.at(-1)!.url, `http://g1:7777/s/${SITE}/`);
  assert.equal((await call("POST", "blue.eggs", "/", "x")).status, 405);
});

test("a static site is not held up by a gateway that is slow to say it is not an app", async (t) => {
  const APP = "a4188f880e3f3b5383b5";
  const sites = { site: async (name: string) => (name === "demo.killer" ? APP : name === "blue.eggs" ? SITE : null) };
  let lookups = 0;
  let release!: () => void;
  const slow = new Promise<void>((r) => { release = r; });
  const handler = createEdgeHandler({
    sites,
    appWaitMs: 40,
    gateways: { pick: () => ["http://g1:7777", "http://g2:7777"], succeeded: () => {}, failed: () => {} },
    fetchImpl: (async (input: string | URL | Request) => {
      const url = String(input);
      if (url.endsWith(`/apps/v1/apps/${APP}`)) return Response.json({ app: { app_id: APP } });
      if (url.includes("/apps/v1/apps/")) {
        lookups++;
        // "Not an app" takes the gateway a long time: it asks the network first.
        await slow;
        return Response.json({ error: "no such app" }, { status: 404 });
      }
      if (url.includes(`/a/${APP}/`)) return new Response("app", { status: 200, headers: { "content-type": "text/plain" } });
      return new Response("static", { status: 200, headers: { "content-type": "text/plain" } });
    }) as typeof fetch,
  });
  const srv = await listen((req, res) => { void handler(req, res); });
  t.after(() => { release(); srv.server.close(); });
  const port = Number(new URL(srv.url).port);
  // fetch() will not send a Host of our choosing, so these go out by hand.
  const get = (host: string) => new Promise<{ text: string; ms: number }>((resolve, reject) => {
    const at = Date.now();
    const req = httpRequest({ host: "127.0.0.1", port, method: "GET", path: "/", headers: { host } }, (res) => {
      let text = ""; res.on("data", (d) => { text += d; }); res.on("end", () => resolve({ text, ms: Date.now() - at }));
    });
    req.on("error", reject); req.end();
  });

  // First visit: served as a site after the short wait, not after the gateway's answer.
  const first = await get("blue.eggs");
  assert.equal(first.text, "static");
  assert.ok(first.ms < 1000, `first request took ${first.ms} ms`);
  assert.equal(lookups, 2, "both gateways were asked at once");
  // While that answer is still out, later requests neither wait nor ask again.
  const second = await get("blue.eggs");
  assert.equal(second.text, "static");
  assert.ok(second.ms < 40 + 200, `second request took ${second.ms} ms`);
  assert.equal(lookups, 2);
  // An app is answered at once by the gateway that runs it, and served as an app.
  assert.equal((await get("demo.killer")).text, "app");
});

test("no gateway answers the app question: the name is a site, and the question is not asked on every request", async (t) => {
  const sites = { site: async () => SITE };
  let lookups = 0;
  const handler = createEdgeHandler({
    sites,
    gateways: { pick: () => ["http://g1:7777"], succeeded: () => {}, failed: () => {} },
    fetchImpl: (async (input: string | URL | Request) => {
      const url = String(input);
      if (url.includes("/apps/v1/apps/")) { lookups++; throw new Error("connect ECONNREFUSED"); }
      return new Response("static", { status: 200, headers: { "content-type": "text/plain" } });
    }) as typeof fetch,
  });
  const srv = await listen((req, res) => { void handler(req, res); });
  t.after(() => srv.server.close());
  const port = Number(new URL(srv.url).port);
  // fetch() will not send a Host of our choosing, so these go out by hand.
  const get = (host: string) => new Promise<{ text: string; ms: number }>((resolve, reject) => {
    const at = Date.now();
    const req = httpRequest({ host: "127.0.0.1", port, method: "GET", path: "/", headers: { host } }, (res) => {
      let text = ""; res.on("data", (d) => { text += d; }); res.on("end", () => resolve({ text, ms: Date.now() - at }));
    });
    req.on("error", reject); req.end();
  });
  for (let i = 0; i < 4; i++) assert.equal((await get("blue.eggs")).text, "static");
  assert.equal(lookups, 1);
});

test("a gateway that comes back mid-retry serves the request", async () => {
  let calls = 0;
  const handler = createEdgeHandler({
    sites: { site: async () => SITE },
    gateways: { pick: () => ["http://g1:7777"], succeeded: () => {}, failed: () => {} },
    sleep: async () => {},
    fetchImpl: (async () => {
      calls++;
      if (calls < 3) throw new Error("ECONNREFUSED");
      return new Response("back", { status: 200 });
    }) as typeof fetch,
  });
  const srv = await listen((req, res) => { void handler(req, res); });
  const port = Number(new URL(srv.url).port);
  const status = await new Promise<number>((resolve, reject) => {
    const req = httpRequest({ host: "127.0.0.1", port, path: "/", headers: { host: "blue.eggs" } }, (res) => { res.resume(); res.on("end", () => resolve(res.statusCode ?? 0)); });
    req.on("error", reject); req.end();
  });
  srv.server.close();
  assert.equal(status, 200);
  assert.equal(calls, 3);
});

test("fibonacci delays and the LRU of last good pages", () => {
  assert.deepEqual(fibonacciDelays(7, 100), [100, 100, 200, 300, 500, 800, 1300]);
  assert.deepEqual(fibonacciDelays(4, 5000, 9000), [5000, 5000, 9000, 9000]);
  assert.equal(fibonacciDelay(5, 5000, 300_000), 25_000);
  const lg = new LastGood({ maxEntryBytes: 4, maxBytes: 6 });
  lg.put("a", 200, {}, Buffer.from("aaa"));
  lg.put("b", 200, {}, Buffer.from("bbb"));
  lg.put("big", 200, {}, Buffer.from("too big"));
  assert.equal(lg.get("big"), null, "over the per-page cap: not kept");
  lg.get("a");
  lg.put("c", 200, {}, Buffer.from("ccc"));
  assert.equal(lg.get("b"), null, "least recently used went first");
  assert.ok(lg.get("a") && lg.get("c"));
});

test("last good copies outlive a restart when kept on disk", async (t) => {
  const dir = await tempDir("moshpit-edge-stale-");
  t.after(() => rm(dir, { recursive: true, force: true }));
  const a = new LastGood({ dir });
  await a.load();
  a.put("site/x", 200, { "content-type": "text/html" }, Buffer.from("<p>kept</p>"));
  await new Promise((r) => setTimeout(r, 50));
  const b = new LastGood({ dir });
  await b.load();
  const got = await b.recall("site/x");
  assert.equal(got?.body.toString(), "<p>kept</p>");
  assert.equal(got?.headers["content-type"], "text/html");
  assert.equal(await b.recall("site/never"), null);
});

test("a WebSocket to a name pointed at a c0mpute app is piped through a gateway's /a/<app>/", async (t) => {
  const APP = "b4188f880e3f3b5383b5";
  const seen: Array<{ url?: string; host: string; upgrade: string }> = [];
  const sockets: Array<import("node:stream").Duplex> = [];
  t.after(() => { for (const s of sockets) s.destroy(); });
  const gw = createServer((req, res) => {
    if (req.url === `/apps/v1/apps/${APP}`) { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ app: { app_id: APP } })); return; }
    if (req.url?.startsWith("/apps/v1/apps/")) { res.writeHead(404, { "content-type": "application/json" }); res.end("{}"); return; }
    res.writeHead(426); res.end("upgrade required");
  });
  gw.on("upgrade", (req: IncomingMessage, socket: import("node:stream").Duplex) => {
    sockets.push(socket);
    seen.push({ url: req.url, host: String(req.headers["x-forwarded-host"]), upgrade: String(req.headers.upgrade) });
    if (req.url === `/a/${APP}/nope`) { socket.end("HTTP/1.1 404 Not Found\r\ncontent-length: 2\r\n\r\nno"); return; }
    socket.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: abc\r\n\r\n");
    socket.on("data", (d: Buffer) => socket.write(Buffer.from(String(d).toUpperCase())));
  });
  await new Promise<void>((r) => gw.listen(0, "127.0.0.1", () => r()));
  t.after(() => { gw.closeAllConnections(); gw.close(); });
  const gwUrl = `http://127.0.0.1:${(gw.address() as AddressInfo).port}`;
  const sites = { site: async (name: string) => (name === "chat.app" ? APP : name === "blue.eggs" ? SITE : null) };
  // The first gateway refuses connections: the upgrade moves on to the next.
  const handler = createEdgeHandler({ sites, gateways: { pick: () => ["http://127.0.0.1:1", gwUrl], succeeded: () => {}, failed: () => {} } });
  const srv = await listen((req, res) => { void handler(req, res); });
  srv.server.on("upgrade", (req: IncomingMessage, socket: import("node:stream").Duplex, head: Buffer) => { sockets.push(socket); void handler.upgrade(req, socket, head); });
  t.after(() => { srv.server.closeAllConnections(); srv.server.close(); });
  const port = Number(new URL(srv.url).port);
  const open = (host: string, path: string) => new Promise<{ status: number; socket?: import("node:stream").Duplex; headers: Record<string, unknown> }>((resolve, reject) => {
    const r = httpRequest({ host: "127.0.0.1", port, path, agent: false, headers: { host, connection: "Upgrade", upgrade: "websocket", "sec-websocket-key": "dGhlIHNhbXBsZSBub25jZQ==", "sec-websocket-version": "13" } });
    r.on("upgrade", (res, socket) => resolve({ status: 101, socket, headers: res.headers }));
    r.on("response", (res) => { res.resume(); resolve({ status: res.statusCode ?? 0, headers: res.headers }); });
    r.on("error", reject);
    r.end();
  });

  const ws = await open("chat.app", "/ws?room=1");
  assert.equal(ws.status, 101);
  assert.equal(ws.headers["sec-websocket-accept"], "abc");
  assert.deepEqual(seen.at(-1), { url: `/a/${APP}/ws?room=1`, host: "chat.app", upgrade: "websocket" });
  ws.socket!.write("hello");
  assert.equal(await new Promise<string>((r) => ws.socket!.once("data", (d: Buffer) => r(String(d)))), "HELLO");
  ws.socket!.write("again");
  assert.equal(await new Promise<string>((r) => ws.socket!.once("data", (d: Buffer) => r(String(d)))), "AGAIN");
  ws.socket!.destroy();
  // The app answers without switching: that answer is passed on.
  assert.equal((await open("chat.app", "/nope")).status, 404);
  // Static sites and names that are not c0mpute take no upgrades.
  assert.equal((await open("blue.eggs", "/ws")).status, 400);
  assert.equal((await open("nobody.here", "/ws")).status, 421);
});
