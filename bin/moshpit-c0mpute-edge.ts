#!/usr/bin/env node
// The c0mpute edge: serves Moshpit names pointed at c0mpute sites over https.
// See lib/c0mpute-edge.ts for what it does and why, and the README's
// "c0mpute edge" section for how to run one.

import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { CertStore, GatewayPool, LastGood, SiteLookup, startEdge } from "../lib/c0mpute-edge.ts";
import { ChunkCache, SeqGuard } from "../lib/c0mpute-verify.ts";

/** `host:port` or `[v6]:port`, or null. */
export function hostPort(v: string | undefined): { host: string; port: number } | null {
  const m = String(v || "").trim().match(/^(?:\[([0-9a-fA-F:.]+)\]|([^:\s\[\]]+)):(\d{1,5})$/);
  if (!m) return null;
  const port = Number(m[3]);
  return port > 0 && port < 65536 ? { host: m[1] ?? m[2], port } : null;
}

export function edgeConfig(env: Record<string, string | undefined> = process.env) {
  const int = (v: string | undefined, d: number) => (v !== undefined && /^\d+$/.test(v) ? Number(v) : d);
  return {
    host: env.EDGE_HOST || "::",
    httpsPort: int(env.EDGE_HTTPS_PORT, 443),
    httpPort: int(env.EDGE_HTTP_PORT, 80),
    registryBase: env.MOSHPIT_REGISTRY_BASE || "https://pit.moshcode.sh",
    apiKey: env.MOSHPIT_API_KEY || "",
    certDir: env.EDGE_CERT_DIR || "/var/lib/moshpit/c0mpute-edge",
    // Our own gateways: served from as they answer. Every gateway discovered
    // from the node list is a stranger's and only ever gives verified reads.
    seeds: (env.C0MPUTE_GATEWAYS || "").split(/[\s,]+/).filter(Boolean),
    trusted: (env.C0MPUTE_TRUSTED_GATEWAYS || "").split(/[\s,]+/).filter(Boolean),
    // Verify every gateway, ours included.
    verifyAll: /^(1|true|yes|on)$/i.test(env.C0MPUTE_VERIFY_ALL || ""),
    // The public node list, for gateways that announce a URL. Empty disables
    // discovery and the edge uses the seeds alone.
    nodesUrl: env.C0MPUTE_NODES_URL === undefined ? "https://c0mpute.com/api/nodes" : env.C0MPUTE_NODES_URL || null,
    // Behind an SNI router (see the README): a PROXY protocol header on every
    // https connection, and where the names that are not c0mpute sites go.
    proxyProtocol: /^(1|true|yes|on)$/i.test(env.EDGE_PROXY_PROTOCOL || ""),
    fallback: hostPort(env.EDGE_FALLBACK),
    // Every round: /healthz on every gateway, and a HEAD of every app or site
    // served in the last day through each of ours (per gateway and app health).
    refreshMs: Math.max(5, int(env.C0MPUTE_REFRESH_SECONDS, 30)) * 1000,
    probeTimeoutMs: int(env.C0MPUTE_PROBE_TIMEOUT_MS, 4000),
    // How long a gateway may take to start answering before the next is tried.
    headersTimeoutMs: int(env.C0MPUTE_HEADERS_TIMEOUT_MS, 4500),
    // How long a request for an id not classified yet waits to learn whether it is an app
    // before it is served as a static site (the answer is taken when it arrives).
    appWaitMs: int(env.C0MPUTE_APP_WAIT_MS, 700),
    // Last good copy of every page, served stale when every gateway is down.
    // On disk so it survives a restart of the edge; "off" keeps it in memory only.
    staleDir: env.EDGE_STALE_DIR === "off" ? null : env.EDGE_STALE_DIR || `${env.EDGE_CERT_DIR || "/var/lib/moshpit/c0mpute-edge"}/stale`,
    // Verified chunks (immutable, by hash) and the highest verified seq per
    // site, so a restart neither refetches everything nor forgets the rollback floor.
    chunkDir: env.EDGE_CHUNK_DIR === "off" ? null : env.EDGE_CHUNK_DIR || `${env.EDGE_CERT_DIR || "/var/lib/moshpit/c0mpute-edge"}/chunks`,
    seqFile: `${env.EDGE_CERT_DIR || "/var/lib/moshpit/c0mpute-edge"}/site-seqs.json`,
  };
}

async function main() {
  const cfg = edgeConfig();
  const log = (line: string) => console.log(line);
  if (!cfg.apiKey) log("[edge] warning: MOSHPIT_API_KEY is not set; only certificates already on disk can be served");

  const gateways = new GatewayPool({ seeds: cfg.seeds, trusted: cfg.trusted, nodesUrl: cfg.nodesUrl, probeTimeoutMs: cfg.probeTimeoutMs, log });
  // Checks now, then every round; from here on only gateways that are up rotate.
  await gateways.start(cfg.refreshMs);
  if (!gateways.size) log("[edge] warning: no c0mpute gateways known yet (set C0MPUTE_GATEWAYS)");

  const lastGood = new LastGood({ dir: cfg.staleDir });
  await lastGood.load();
  const chunks = new ChunkCache({ dir: cfg.chunkDir });
  await chunks.load();
  const seqs = new SeqGuard({ file: cfg.seqFile });
  await seqs.load();
  const sites = new SiteLookup({ registryBase: cfg.registryBase });
  const certs = new CertStore({ dir: cfg.certDir, registryBase: cfg.registryBase, apiKey: cfg.apiKey, log });
  await startEdge({ sites, gateways, certs, host: cfg.host, httpsPort: cfg.httpsPort, httpPort: cfg.httpPort,
    proxyProtocol: cfg.proxyProtocol, fallback: cfg.fallback, lastGood, chunks, seqs, verifyAll: cfg.verifyAll, headersTimeoutMs: cfg.headersTimeoutMs, appWaitMs: cfg.appWaitMs, log });
  log(`[edge] serving c0mpute sites on https :${cfg.httpsPort}${cfg.httpPort ? ` and http :${cfg.httpPort}` : ""}; ${gateways.size} gateway(s) known (${gateways.pick(64).filter((g) => gateways.isUp(g)).length} up), probed every ${cfg.refreshMs / 1000} s${cfg.fallback ? `; other names to ${cfg.fallback.host}:${cfg.fallback.port}` : ""}`);
}

const invoked = (() => { try { return realpathSync(process.argv[1] ?? "") === fileURLToPath(import.meta.url); } catch { return false; } })();
if (invoked) {
  main().catch((e) => { console.error(`[edge] ${e.message}`); process.exit(1); });
}
