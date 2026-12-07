// The c0mpute edge: https://<moshpit name> for a site that lives on c0mpute.
//
// c0mpute keeps static sites alive peer to peer. Hosting nodes hold copies,
// and every c0mpute gateway serves any site at http://<gateway>:7777/s/<site>/,
// fetching chunks from whichever holder answers and checking each against its
// hash. What a gateway cannot do is answer https://blue.eggs: it speaks plain
// HTTP and holds no certificate for a Moshpit name.
//
// This is the piece that does. The registry resolves a name whose holder set
// `c0mpute=<site>` to this edge's hostname. The edge:
//
//   1. reads the SNI, asks the registry which site the name is, and presents a
//      leaf the Moshpit CA signs for the name (asked for on first use with the
//      edge's API key, which the registry honours only while the holder has the
//      name pointed at c0mpute);
//   2. maps https://blue.eggs/path to /s/<site>/path (/a/<app>/path for an
//      app) on a c0mpute gateway that is up for that site or app, fastest
//      first, failing over to the next on a refused connection, a timeout or
//      a 5xx. Every 30 s it HEADs every recently served app through each of
//      our gateways, so one that cannot reach an app's primary leaves the
//      rotation for that app, and rejoins on its own when it can again.
//
// Nothing on the c0mpute side is special about this: any gateway serves any
// site, so there is no c0mpute server on the path to lose. Gateways are
// discovered from seeds and from the public node list (nodes that announce a
// gateway URL), and the last good list is kept when discovery fails.
//
// Any c0mpute node may announce a gateway, so only our own (the seeds and
// C0MPUTE_TRUSTED_GATEWAYS) are proxied as they answer. A discovered gateway is
// a stranger's: from it the edge serves only what it has checked against the
// site owner's signature (lib/c0mpute-verify.ts), and a gateway that cannot
// give a verified read is skipped, never served from unverified.
//
// When every gateway fails a request the edge does not give up at once: it
// retries the round a few times on a Fibonacci schedule (a gateway restarting
// or re-executing for an update is back within seconds), then serves the last
// good copy of that page it saw (marked stale), and only then a 503 page with
// Retry-After. A failing gateway also sits out on a Fibonacci schedule.

import { execFile } from "node:child_process";
import { mkdir, readdir, readFile, rename, stat, unlink, writeFile } from "node:fs/promises";
import { createServer as createHttpServer, request as httpRequest, STATUS_CODES } from "node:http";
import type { IncomingMessage, Server as HttpServer, ServerResponse } from "node:http";
import { createServer as createHttpsServer, request as httpsRequest } from "node:https";
import type { Duplex } from "node:stream";
import type { Server as HttpsServer } from "node:https";
import { createHash, X509Certificate } from "node:crypto";
import { createSecureContext } from "node:tls";
import type { SecureContext, TLSSocket } from "node:tls";
import { join } from "node:path";
import type { Server as NetServer } from "node:net";
import { createSniFront } from "./sni-front.ts";
import { ChunkCache, SeqGuard, VerifyError, chunkLength, entryEtag, verifyChunk, verifyResolve } from "./c0mpute-verify.ts";
import { promisify } from "node:util";

const run = promisify(execFile);

/** A c0mpute site id: 20 lowercase hex. */
export const SITE_RE = /^[0-9a-f]{20}$/;

const NAME_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?\.[a-z0-9]([a-z0-9-]*[a-z0-9])?$/;

/** `label.tld`, lowercased, or null. Only the shape the registry holds. */
export function normalizeHost(input: string | undefined | null): string | null {
  const raw = String(input ?? "").trim().toLowerCase().replace(/\.$/, "");
  const host = raw.replace(/:\d+$/, "");
  return NAME_RE.test(host) ? host : null;
}

/* -------------------------------------------------------------- backoff */

/**
 * The first `n` Fibonacci multiples of `baseMs` (1, 1, 2, 3, 5, 8 ...), each
 * capped at `capMs`. The retry schedule everywhere in the edge.
 */
export function fibonacciDelays(n: number, baseMs: number, capMs = Number.MAX_SAFE_INTEGER): number[] {
  const out: number[] = [];
  let a = 1, b = 1;
  for (let i = 0; i < n; i++) {
    out.push(Math.min(capMs, a * baseMs));
    [a, b] = [b, a + b];
  }
  return out;
}

/** The `k`th (1-based) Fibonacci multiple of `baseMs`, capped. */
export function fibonacciDelay(k: number, baseMs: number, capMs = Number.MAX_SAFE_INTEGER): number {
  return fibonacciDelays(Math.max(1, Math.min(k, 60)), baseMs, capMs).at(-1)!;
}

/* ------------------------------------------------------------- gateways */

/** An http(s) origin with no path, or null. */
export function normalizeGateway(input: unknown): string | null {
  if (typeof input !== "string" || input.length > 300) return null;
  let url: URL;
  try { url = new URL(input.trim()); } catch { return null; }
  if (url.protocol !== "http:" && url.protocol !== "https:") return null;
  if (url.username || url.password) return null;
  return url.origin;
}

/**
 * Gateway origins out of a c0mpute node list (`/api/nodes` or an aggregator's
 * `/nodes`): every node that announces one in `gateway`.
 */
export function gatewaysFromNodes(payload: unknown): string[] {
  const nodes = (payload as { nodes?: unknown })?.nodes;
  if (!Array.isArray(nodes)) return [];
  const out = new Set<string>();
  for (const node of nodes) {
    const url = normalizeGateway((node as { gateway?: unknown })?.gateway);
    if (url) out.add(url);
  }
  return [...out];
}

type GatewayState = { url: string; healthy: boolean; rttMs: number; failures: number; downUntil: number };

/** One gateway's health for one app or site: can it reach that id's primary right now? */
type PairState = { healthy: boolean; rttMs: number; failures: number; downUntil: number; lastOkAt: number; lastError: string };

/** An id (app or site) the edge has served recently, and so keeps probing. */
type Watched = { id: string; host: string; kind: "app" | "site"; lastSeen: number };

export interface GatewayPoolOptions {
  /** Gateways to start from. Trusted (served from without verification) unless `trustSeeds` is false. */
  seeds?: string[];
  /** More gateways that are ours and served from without verification. */
  trusted?: string[];
  /** Default true: the seeds are our own gateways. */
  trustSeeds?: boolean;
  /** A node list to discover gateways from; null disables discovery. */
  nodesUrl?: string | null;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  now?: () => number;
  /** Per-id probes: how long one may take before it counts as down. Default 4 s. */
  probeTimeoutMs?: number;
  /** Per-id probes in flight at once. Default 8. */
  probeConcurrency?: number;
  /** Ids not served for this long stop being probed. Default 24 h. */
  watchTtlMs?: number;
  /** The most ids probed. Default 500 (least recently served out first). */
  watchMax?: number;
  log?: (line: string) => void;
}

/**
 * The gateways worth sending a request to, best first.
 *
 * Health is kept at two levels. Per gateway: `/healthz` answers (the process
 * is alive). Per gateway and app (or site): that gateway can reach that id's
 * primary, learned from a HEAD of `/a/<id>/` (`/s/<id>/` for a site) every
 * probe round for every id served in the last day, and from real traffic in
 * between. A gateway that answers /healthz but cannot reach one app is taken
 * out of rotation for that app only.
 *
 * Once probing runs (`start()`), our own gateways rotate only while up: a
 * benched gateway (or gateway and app) is out until a probe, or a request it
 * gets as the last resort, succeeds, and then it rejoins on its own. Among
 * the gateways that are up, the fastest take turns (a 50 ms RTT band). When
 * none is up for an id, the benched ones are still returned, soonest-due
 * first, so a request has somewhere to go.
 */
export class GatewayPool {
  private states = new Map<string, GatewayState>();
  private pairs = new Map<string, Map<string, PairState>>();
  private watched = new Map<string, Watched>();
  private allDown = new Set<string>();
  private rechecks = new Set<string>();
  private seeds: string[];
  private trusted: Set<string>;
  private nodesUrl: string | null;
  private fetchImpl: typeof fetch;
  private timeoutMs: number;
  private probeTimeoutMs: number;
  private probeConcurrency: number;
  private watchTtlMs: number;
  private watchMax: number;
  private now: () => number;
  private log: (line: string) => void;
  private turn = 0;
  private probing = false;
  private timer: ReturnType<typeof setTimeout> | null = null;
  /** When the last full probe round finished, for the health page. */
  lastRoundAt = 0;

  constructor(opts: GatewayPoolOptions = {}) {
    const norm = (list: string[] | undefined) => (list ?? []).map(normalizeGateway).filter((u): u is string => Boolean(u));
    const extra = norm(opts.trusted);
    this.seeds = [...new Set([...norm(opts.seeds), ...extra])];
    this.trusted = new Set([...(opts.trustSeeds === false ? [] : norm(opts.seeds)), ...extra]);
    this.nodesUrl = opts.nodesUrl ?? null;
    this.fetchImpl = opts.fetchImpl ?? fetch;
    this.timeoutMs = opts.timeoutMs ?? 3000;
    this.probeTimeoutMs = opts.probeTimeoutMs ?? 4000;
    this.probeConcurrency = Math.max(1, opts.probeConcurrency ?? 8);
    this.watchTtlMs = opts.watchTtlMs ?? 24 * 3600 * 1000;
    this.watchMax = Math.max(1, opts.watchMax ?? 500);
    this.now = opts.now ?? Date.now;
    this.log = opts.log ?? (() => {});
    for (const url of this.seeds) this.ensure(url);
  }

  private ensure(url: string): GatewayState {
    let s = this.states.get(url);
    if (!s) {
      s = { url, healthy: true, rttMs: Number.MAX_SAFE_INTEGER, failures: 0, downUntil: 0 };
      this.states.set(url, s);
    }
    return s;
  }

  private pair(url: string, id: string): PairState {
    let byGw = this.pairs.get(id);
    if (!byGw) { byGw = new Map(); this.pairs.set(id, byGw); }
    let p = byGw.get(url);
    if (!p) {
      p = { healthy: true, rttMs: Number.MAX_SAFE_INTEGER, failures: 0, downUntil: 0, lastOkAt: 0, lastError: "" };
      byGw.set(url, p);
    }
    return p;
  }

  get size(): number { return this.states.size; }

  /**
   * True for our own gateways (seeds and C0MPUTE_TRUSTED_GATEWAYS). Anything
   * discovered from the node list is a stranger's, and the edge serves its
   * bytes only after checking them against the site owner's signature.
   */
  isTrusted(url: string): boolean { return this.trusted.has(url); }

  /** Benched means out until a success, not until a back-off runs out: our own gateways once probes run. */
  private strict(url: string): boolean { return this.probing && this.trusted.has(url); }

  private gatewayUp(s: GatewayState, now: number): boolean {
    return s.healthy || (!this.strict(s.url) && s.downUntil <= now);
  }

  private pairUp(url: string, id: string, now: number): boolean {
    const p = this.pairs.get(id)?.get(url);
    return !p || p.healthy || (!this.strict(url) && p.downUntil <= now);
  }

  /** Whether `url` is in rotation (for `id`, when given). */
  isUp(url: string, id?: string): boolean {
    const s = this.states.get(url);
    if (!s) return false;
    const now = this.now();
    return this.gatewayUp(s, now) && (!id || this.pairUp(url, id, now));
  }

  /** Rediscover and re-check every gateway. Never throws; a failed discovery keeps the old list. */
  async refresh(): Promise<void> {
    if (this.nodesUrl) {
      try {
        const res = await this.fetchImpl(this.nodesUrl, { signal: AbortSignal.timeout(this.timeoutMs) });
        if (res.ok) for (const url of gatewaysFromNodes(await res.json())) this.ensure(url);
      } catch { /* keep what we had */ }
    }
    await Promise.all([...this.states.values()].map((s) => this.check(s)));
  }

  private async check(s: GatewayState): Promise<void> {
    const started = this.now();
    try {
      const res = await this.fetchImpl(`${s.url}/healthz`, { signal: AbortSignal.timeout(this.timeoutMs) });
      await res.body?.cancel();
      if (!res.ok) throw new Error(String(res.status));
      s.rttMs = Math.max(0, this.now() - started);
      this.succeeded(s.url);
    } catch (e) {
      this.failed(s.url, undefined, `healthz: ${(e as Error).message}`);
    }
  }

  /** A good answer from `url` (for `id`, when given: that pair only). */
  succeeded(url: string, id?: string): void {
    if (id !== undefined) {
      if (!this.states.has(url)) return;
      const p = this.pair(url, id);
      const was = p.healthy;
      p.healthy = true;
      p.failures = 0;
      p.downUntil = 0;
      p.lastOkAt = this.now();
      p.lastError = "";
      if (!was) this.log(`[edge] ${this.label(id)} via ${url}: up again, back in rotation`);
      this.noteAllDown(id);
      return;
    }
    const s = this.states.get(url);
    if (!s) return;
    if (!s.healthy && this.trusted.has(url)) this.log(`[edge] gateway ${url}: up again, back in rotation`);
    s.healthy = true;
    s.failures = 0;
    s.downUntil = 0;
  }

  /**
   * A failure from `url`. With `id`, only that gateway and app sit out (the
   * gateway still serves every other app); without, the whole gateway does.
   * Longer each time: 5 s, 5 s, 10 s, 15 s, 25 s ... capped at 5 minutes.
   */
  failed(url: string, id?: string, why = ""): void {
    if (id !== undefined) {
      if (!this.states.has(url)) return;
      const p = this.pair(url, id);
      const was = p.healthy;
      p.failures += 1;
      p.healthy = false;
      p.downUntil = this.now() + fibonacciDelay(p.failures, 5_000, 300_000);
      p.lastError = why;
      if (was) this.log(`[edge] ${this.label(id)} via ${url}: DOWN${why ? ` (${why})` : ""}, out of rotation for this app`);
      this.noteAllDown(id);
      this.recheckSoon(url, id, p.downUntil - this.now());
      // No answer at all (not an HTTP status): the gateway itself may be gone.
      // Check its /healthz now, so a dead gateway leaves the rotation for every
      // app at once rather than costing one visitor per app until the next round.
      if (!/(^|: )(HEAD )?\d{3}$/.test(why)) this.checkSoon(url);
      return;
    }
    const s = this.states.get(url);
    if (!s) return;
    if (s.healthy && this.trusted.has(url)) this.log(`[edge] gateway ${url}: DOWN${why ? ` (${why})` : ""}, out of rotation`);
    s.failures += 1;
    s.healthy = false;
    s.downUntil = this.now() + fibonacciDelay(s.failures, 5_000, 300_000);
  }

  private label(id: string): string {
    const w = this.watched.get(id);
    return w ? `${w.host} (${id})` : id;
  }

  /** Log once when every trusted gateway is down for an id, and once when one is back. */
  private noteAllDown(id: string): void {
    const ours = [...this.trusted].filter((u) => this.states.has(u));
    if (!ours.length) return;
    const now = this.now();
    const none = ours.every((u) => !this.isUpAt(u, id, now));
    if (none && !this.allDown.has(id)) {
      this.allDown.add(id);
      this.log(`[edge] !!! ${this.label(id)}: EVERY gateway is down for it; serving last-resort gateways and stale copies until one recovers`);
    } else if (!none && this.allDown.delete(id)) {
      this.log(`[edge] ${this.label(id)}: a gateway is up for it again`);
    }
  }

  private isUpAt(url: string, id: string, now: number): boolean {
    const s = this.states.get(url);
    return Boolean(s && this.gatewayUp(s, now) && this.pairUp(url, id, now));
  }

  /**
   * Up to `n` gateways to try, in order. Those up (for `id`, when given)
   * first, fastest first and rotating within the same 50 ms band; then any
   * that are benched, soonest-due first, so a request still has somewhere to
   * go when every gateway has had a bad minute.
   */
  pick(n = 3, id?: string): string[] {
    const now = this.now();
    const all = [...this.states.values()];
    const rtt = (s: GatewayState) => {
      const p = id === undefined ? undefined : this.pairs.get(id)?.get(s.url);
      return p && p.rttMs !== Number.MAX_SAFE_INTEGER ? p.rttMs : s.rttMs;
    };
    const due = (s: GatewayState) => {
      const p = id === undefined ? undefined : this.pairs.get(id)?.get(s.url);
      return Math.max(s.healthy ? 0 : s.downUntil, p && !p.healthy ? p.downUntil : 0);
    };
    const up = all.filter((s) => this.gatewayUp(s, now) && (id === undefined || this.pairUp(s.url, id, now)));
    const down = all.filter((s) => !up.includes(s)).sort((a, b) => due(a) - due(b));
    const band = (s: GatewayState) => Math.floor(Math.min(rtt(s), 3_600_000) / 50);
    up.sort((a, b) => band(a) - band(b) || a.failures - b.failures);
    if (up.length > 1) {
      const lead = up.filter((s) => band(s) === band(up[0]));
      const k = this.turn++ % lead.length;
      up.splice(0, lead.length, ...lead.slice(k), ...lead.slice(0, k));
    }
    return [...up, ...down].slice(0, n).map((s) => s.url);
  }

  /* ---------------------------------------------------------- per-id probes */

  /**
   * Note that `host` (id `id`, an app or a static site) was just served, so it
   * is probed through every gateway from now on (for a day after its last
   * visit). A new id is probed at once once probing runs.
   */
  watch(id: string, host: string, kind: "app" | "site"): void {
    const known = this.watched.get(id);
    if (known) this.watched.delete(id);
    this.watched.set(id, { id, host, kind, lastSeen: this.now() });
    this.prune();
    if ((!known || known.kind !== kind) && this.probing) void this.probeId(id);
  }

  /** The ids being probed, least recently served first. */
  watching(): string[] { return [...this.watched.keys()]; }

  private prune(): void {
    const cutoff = this.now() - this.watchTtlMs;
    for (const [id, w] of this.watched) {
      if (w.lastSeen < cutoff || this.watched.size > this.watchMax) {
        this.watched.delete(id);
        this.pairs.delete(id);
        this.allDown.delete(id);
      }
    }
  }

  /** One HEAD through one gateway for one id. Updates that pair; never throws. */
  async probePair(url: string, id: string): Promise<boolean> {
    const w = this.watched.get(id);
    if (!w || !this.states.has(url)) return false;
    const started = this.now();
    try {
      const res = await this.fetchImpl(`${url}/${w.kind === "app" ? "a" : "s"}/${id}/`, {
        method: "HEAD", redirect: "manual", signal: AbortSignal.timeout(this.probeTimeoutMs),
        headers: { "user-agent": "moshpit-c0mpute-edge probe", "x-forwarded-host": w.host },
      });
      await res.body?.cancel();
      // A gateway that cannot reach the app answers 502-504; any other answer
      // is the app's own (a site's 5xx is the gateway's, sites have no code).
      if (w.kind === "app" ? res.status >= 502 && res.status <= 504 : res.status >= 500) throw new Error(`HEAD ${res.status}`);
      const p = this.pair(url, id);
      const ms = Math.max(0, this.now() - started);
      p.rttMs = p.rttMs === Number.MAX_SAFE_INTEGER ? ms : Math.round(p.rttMs * 0.5 + ms * 0.5);
      this.succeeded(url, id);
      return true;
    } catch (e) {
      const msg = (e as Error).name === "TimeoutError" ? `no answer in ${this.probeTimeoutMs} ms` : (e as Error).message;
      this.failed(url, id, `probe: ${msg}`);
      return false;
    }
  }

  /** Probe one id through every one of our gateways. */
  probeId(id: string): Promise<boolean[]> {
    return Promise.all([...this.trusted].filter((u) => this.states.has(u)).map((u) => this.probePair(u, id)));
  }

  /**
   * Probe every watched id through every one of our gateways, a few at a
   * time. A gateway whose /healthz failed is skipped: it is out for every app
   * anyway, and HEADs that each wait out the timeout would only delay the
   * round (its apps are probed again in the round after it answers).
   */
  async probeAll(): Promise<void> {
    this.prune();
    const jobs: Array<[string, string]> = [];
    const live = [...this.trusted].filter((u) => this.states.get(u)?.healthy);
    for (const id of this.watched.keys()) for (const url of live) jobs.push([url, id]);
    let next = 0;
    const worker = async () => { while (next < jobs.length) { const [u, id] = jobs[next++]; await this.probePair(u, id); } };
    await Promise.all(Array.from({ length: Math.min(this.probeConcurrency, jobs.length) }, worker));
    this.lastRoundAt = this.now();
  }

  private checking = new Set<string>();

  /** One /healthz of `url` now (one at a time per gateway), once probes run. */
  private checkSoon(url: string): void {
    const s = this.states.get(url);
    if (!s || !this.probing || !this.trusted.has(url) || !s.healthy || this.checking.has(url)) return;
    this.checking.add(url);
    void this.check(s).finally(() => this.checking.delete(url));
  }

  /** After a request benches a pair, look again when its back-off runs out rather than wait for the round. */
  private recheckSoon(url: string, id: string, ms: number): void {
    if (!this.probing || !this.trusted.has(url) || !this.watched.has(id)) return;
    const key = `${url} ${id}`;
    if (this.rechecks.has(key)) return;
    this.rechecks.add(key);
    const t = setTimeout(() => { this.rechecks.delete(key); if (this.probing) void this.probePair(url, id); }, Math.max(1000, ms));
    t.unref?.();
  }

  /**
   * Check every gateway (/healthz, discovery) and every watched id through
   * each of ours now, then again every `intervalMs` (±10 %, so edges sharing
   * gateways do not probe in step). From here on our own gateways rotate only
   * while up.
   */
  async start(intervalMs: number): Promise<void> {
    this.probing = true;
    const round = async () => {
      try { await this.refresh(); await this.probeAll(); } catch { /* never stop probing */ }
    };
    const schedule = () => {
      if (!this.probing) return;
      this.timer = setTimeout(() => { void round().finally(schedule); }, Math.round(intervalMs * (0.9 + Math.random() * 0.2)));
      this.timer.unref?.();
    };
    await round();
    schedule();
  }

  stop(): void {
    this.probing = false;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
  }

  /** Gateway and gateway-by-app state, for ops (/.edge/health on the local port). */
  snapshot() {
    const now = this.now();
    const iso = (t: number) => (t ? new Date(t).toISOString() : null);
    return {
      now: iso(now),
      probing: this.probing,
      lastRoundAt: iso(this.lastRoundAt),
      gateways: [...this.states.values()].map((s) => ({
        url: s.url, trusted: this.trusted.has(s.url), up: this.gatewayUp(s, now), healthy: s.healthy,
        rttMs: s.rttMs === Number.MAX_SAFE_INTEGER ? null : s.rttMs, failures: s.failures, downUntil: iso(s.healthy ? 0 : s.downUntil),
      })),
      apps: [...this.watched.values()].reverse().map((w) => ({
        id: w.id, host: w.host, kind: w.kind, lastSeen: iso(w.lastSeen),
        everyGatewayDown: this.allDown.has(w.id),
        gateways: [...this.trusted].filter((u) => this.states.has(u)).map((u) => {
          const p = this.pairs.get(w.id)?.get(u);
          return {
            url: u, up: this.isUpAt(u, w.id, now), healthy: p ? p.healthy : null,
            rttMs: p && p.rttMs !== Number.MAX_SAFE_INTEGER ? p.rttMs : null, failures: p?.failures ?? 0,
            lastOkAt: iso(p?.lastOkAt ?? 0), lastError: p?.lastError || null,
          };
        }),
      })),
    };
  }
}

/* ---------------------------------------------------------------- sites */

export interface SiteLookupOptions {
  registryBase?: string;
  fetchImpl?: typeof fetch;
  ttlMs?: number;
  missTtlMs?: number;
  now?: () => number;
}

/** Which c0mpute site a name is, from the registry, cached briefly. */
export class SiteLookup {
  private cache = new Map<string, { site: string | null; until: number }>();
  private registryBase: string;
  private fetchImpl: typeof fetch;
  private ttlMs: number;
  private missTtlMs: number;
  private now: () => number;

  constructor(opts: SiteLookupOptions = {}) {
    this.registryBase = (opts.registryBase ?? "https://pit.moshcode.sh").replace(/\/+$/, "");
    this.fetchImpl = opts.fetchImpl ?? fetch;
    this.ttlMs = opts.ttlMs ?? 60_000;
    this.missTtlMs = opts.missTtlMs ?? 30_000;
    this.now = opts.now ?? Date.now;
  }

  async site(name: string): Promise<string | null> {
    const host = normalizeHost(name);
    if (!host) return null;
    const hit = this.cache.get(host);
    if (hit && hit.until > this.now()) return hit.site;
    let site: string | null = null;
    try {
      const res = await this.fetchImpl(`${this.registryBase}/api/moshpit/resolve?name=${encodeURIComponent(host)}`,
        { signal: AbortSignal.timeout(4000) });
      if (res.ok) {
        const json = (await res.json()) as { c0mpute?: unknown };
        site = typeof json.c0mpute === "string" && SITE_RE.test(json.c0mpute) ? json.c0mpute : null;
      } else {
        await res.body?.cancel();
      }
    } catch {
      // A registry outage keeps serving what was known rather than dropping
      // every site at once.
      if (hit) return hit.site;
      return null;
    }
    this.cache.set(host, { site, until: this.now() + (site ? this.ttlMs : this.missTtlMs) });
    if (this.cache.size > 10_000) this.cache.delete(this.cache.keys().next().value as string);
    return site;
  }
}

/* --------------------------------------------------------- certificates */

export interface CertStoreOptions {
  dir: string;
  registryBase?: string;
  apiKey?: string;
  fetchImpl?: typeof fetch;
  /** Renew when fewer than this many ms remain. */
  renewBeforeMs?: number;
  now?: () => number;
  log?: (line: string) => void;
}

type Loaded = { context: SecureContext; notAfter: number };

/**
 * Leaves for the names this edge serves, kept on disk and asked of the
 * registry's CA on first use. One request in flight per name; a renewal runs
 * in the background while the current leaf keeps being served.
 */
export class CertStore {
  private mem = new Map<string, Loaded>();
  private pending = new Map<string, Promise<Loaded | null>>();
  private opts: Required<Omit<CertStoreOptions, "apiKey">> & { apiKey: string };

  constructor(opts: CertStoreOptions) {
    this.opts = {
      registryBase: "https://pit.moshcode.sh",
      fetchImpl: fetch,
      renewBeforeMs: 10 * 24 * 3600 * 1000,
      now: Date.now,
      log: () => {},
      apiKey: "",
      ...opts,
    };
    this.opts.registryBase = this.opts.registryBase.replace(/\/+$/, "");
  }

  private paths(name: string) {
    return { cert: join(this.opts.dir, `${name}.crt`), key: join(this.opts.dir, `${name}.key`) };
  }

  /** A context for `name`, issuing one if needed. Null when none can be had. */
  async context(name: string): Promise<SecureContext | null> {
    const now = this.opts.now();
    const have = this.mem.get(name) ?? (await this.fromDisk(name));
    if (have && have.notAfter > now) {
      if (have.notAfter - now < this.opts.renewBeforeMs) void this.issueOnce(name);
      return have.context;
    }
    return (await this.issueOnce(name))?.context ?? null;
  }

  private async fromDisk(name: string): Promise<Loaded | null> {
    const p = this.paths(name);
    try {
      const [cert, key] = await Promise.all([readFile(p.cert, "utf8"), readFile(p.key, "utf8")]);
      const loaded = { context: createSecureContext({ cert, key }), notAfter: Date.parse(new X509Certificate(cert).validTo) };
      this.mem.set(name, loaded);
      return loaded;
    } catch {
      return null;
    }
  }

  private issueOnce(name: string): Promise<Loaded | null> {
    let p = this.pending.get(name);
    if (!p) {
      p = this.issue(name).catch((e: Error) => { this.opts.log(`[edge] cert ${name}: ${e.message}`); return null; })
        .finally(() => this.pending.delete(name));
      this.pending.set(name, p);
    }
    return p;
  }

  private async issue(name: string): Promise<Loaded> {
    if (!this.opts.apiKey) throw new Error("no MOSHPIT_API_KEY to ask the registry with");
    await mkdir(this.opts.dir, { recursive: true, mode: 0o700 });
    const { key, csr } = await makeCsr(name);
    const [label, tld] = name.split(".");
    const res = await this.opts.fetchImpl(`${this.opts.registryBase}/api/moshpit/tlds/${encodeURIComponent(tld)}/certs`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${this.opts.apiKey}` },
      body: JSON.stringify({ label, csr }),
      signal: AbortSignal.timeout(15_000),
    });
    const body = (await res.json().catch(() => null)) as { chain?: string; error?: string } | null;
    if (res.status !== 201 || !body?.chain) throw new Error(`registry said ${res.status}${body?.error ? `: ${body.error}` : ""}`);
    const p = this.paths(name);
    // Key first, then the chain, each by rename, so a crash never leaves a
    // chain on disk next to a key it does not match.
    await writeFile(`${p.key}.tmp`, key, { mode: 0o600 });
    await writeFile(`${p.cert}.tmp`, body.chain, { mode: 0o644 });
    await rename(`${p.key}.tmp`, p.key);
    await rename(`${p.cert}.tmp`, p.cert);
    const loaded = { context: createSecureContext({ cert: body.chain, key }), notAfter: Date.parse(new X509Certificate(body.chain).validTo) };
    this.mem.set(name, loaded);
    this.opts.log(`[edge] issued ${name} until ${new Date(loaded.notAfter).toISOString()}`);
    return loaded;
  }
}

/** A fresh P-256 key and a CSR for `name`, by openssl (what setup-origin.sh uses). */
export async function makeCsr(name: string): Promise<{ key: string; csr: string }> {
  if (!normalizeHost(name)) throw new Error(`not a name: ${name}`);
  // Key and request both to stdout in one call: no temp file holding a
  // private key, and no /dev/stdin, which is not there for every process.
  const { stdout } = await run("openssl", ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
    "-nodes", "-keyout", "-", "-out", "-", "-subj", `/CN=${name}`]);
  const key = stdout.match(/-----BEGIN PRIVATE KEY-----[\s\S]+?-----END PRIVATE KEY-----\n?/)?.[0];
  const csr = stdout.match(/-----BEGIN CERTIFICATE REQUEST-----[\s\S]+?-----END CERTIFICATE REQUEST-----\n?/)?.[0];
  if (!key || !csr) throw new Error("openssl did not produce a key and a request");
  return { key, csr };
}

/* ------------------------------------------------------------- serving */

/** Response headers worth passing back from a gateway. */
const PASS_HEADERS = ["content-type", "content-length", "etag", "last-modified", "cache-control", "content-encoding"];

/** Headers that belong to one connection, never passed on to or from an app. */
const HOP_HEADERS = new Set(["connection", "keep-alive", "proxy-connection", "transfer-encoding", "te", "trailer", "upgrade", "proxy-authorization", "proxy-authenticate"]);

/** The most of a request body taken for an app (it is held to retry another gateway). */
const APP_BODY_MAX = 32 * 1024 * 1024;

export interface EdgeHandlerOptions {
  sites: Pick<SiteLookup, "site">;
  /**
   * `isTrusted` says which gateways are ours; a pool without it is taken to be
   * all ours (the edge before any node could be a gateway).
   */
  gateways: Pick<GatewayPool, "pick" | "succeeded" | "failed"> & Partial<Pick<GatewayPool, "isTrusted" | "watch" | "snapshot">>;
  /** Verify trusted gateways too (C0MPUTE_VERIFY_ALL). */
  verifyAll?: boolean;
  /** Highest verified seq per site (rollback guard). In memory by default. */
  seqs?: SeqGuard;
  /** Verified chunks by hash. None (no cache) by default. */
  chunks?: ChunkCache;
  now?: () => number;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  /**
   * How long a gateway may take to start answering before the edge moves on
   * to the next one (the last one tried gets the full timeout). Default 4.5 s:
   * a dead or unreachable gateway never costs a visitor more than that.
   */
  headersTimeoutMs?: number;
  /**
   * How long a request for an id the edge has not classified yet waits to
   * learn whether it is an app. Past that it is served as a static site and
   * the answer is taken when it arrives. Default 700 ms: a gateway answers
   * for an app it runs in a few ms, but can take many seconds to say an id is
   * NOT an app (it asks the network first), and that wait must not sit in
   * front of every static site.
   */
  appWaitMs?: number;
  attempts?: number;
  /** Extra rounds over the gateways after the first fails, Fibonacci spaced. Default 6 (~10 s, a gateway restart). */
  retries?: number;
  /** The first retry's wait; later ones are Fibonacci multiples. Default 500 ms. */
  retryBaseMs?: number;
  /** Last good copies to serve when every gateway fails; null disables. */
  lastGood?: LastGood | null;
  sleep?: (ms: number) => Promise<void>;
  log?: (line: string) => void;
}

/** One page as a gateway last served it. */
type Kept = { status: number; headers: Record<string, string>; body: Buffer; at: number };

/**
 * The last good copy of each page, so a visitor gets the site (marked stale)
 * instead of an error while every gateway is down. In memory, least recently
 * used out first, bounded per page and in total.
 */
export class LastGood {
  private pages = new Map<string, Kept>();
  private bytes = 0;
  readonly maxEntryBytes: number;
  readonly maxBytes: number;
  readonly maxDiskBytes: number;
  private dir: string | null;
  private now: () => number;

  /**
   * `dir` keeps every copy on disk too, so they outlive a restart of the edge
   * (the moment they are most needed is right after one). Pruned oldest first
   * past `maxDiskBytes` on `load()`.
   */
  constructor(opts: { maxEntryBytes?: number; maxBytes?: number; maxDiskBytes?: number; dir?: string | null; now?: () => number } = {}) {
    this.maxEntryBytes = opts.maxEntryBytes ?? 4 * 1024 * 1024;
    this.maxBytes = opts.maxBytes ?? 128 * 1024 * 1024;
    this.maxDiskBytes = opts.maxDiskBytes ?? 1024 * 1024 * 1024;
    this.dir = opts.dir ?? null;
    this.now = opts.now ?? Date.now;
  }

  static key(site: string, path: string): string { return `${site}${path}`; }

  get size(): number { return this.pages.size; }

  private file(key: string): string {
    return join(this.dir!, `${createHash("sha256").update(key).digest("hex")}.page`);
  }

  /** Create the directory and prune it to `maxDiskBytes`, oldest first. Never throws. */
  async load(): Promise<void> {
    if (!this.dir) return;
    try {
      await mkdir(this.dir, { recursive: true });
      const files = await Promise.all((await readdir(this.dir)).filter((f) => f.endsWith(".page"))
        .map(async (f) => ({ f, st: await stat(join(this.dir!, f)) })));
      files.sort((a, b) => b.st.mtimeMs - a.st.mtimeMs);
      let total = 0;
      for (const { f, st } of files) {
        total += st.size;
        if (total > this.maxDiskBytes) await unlink(join(this.dir, f)).catch(() => {});
      }
    } catch { /* no disk copies, memory only */ }
  }

  get(key: string): Kept | null {
    const k = this.pages.get(key);
    if (!k) return null;
    this.pages.delete(key);
    this.pages.set(key, k);
    return k;
  }

  /** From memory, else from disk (and back into memory). */
  async recall(key: string): Promise<Kept | null> {
    const hit = this.get(key);
    if (hit || !this.dir) return hit;
    try {
      const raw = await readFile(this.file(key));
      const nl = raw.indexOf(10);
      const meta = JSON.parse(raw.subarray(0, nl).toString("utf8")) as { key: string; status: number; headers: Record<string, string>; at: number };
      if (meta.key !== key) return null;
      const body = raw.subarray(nl + 1);
      this.remember(key, { status: meta.status, headers: meta.headers, body, at: meta.at });
      return this.pages.get(key) ?? null;
    } catch {
      return null;
    }
  }

  put(key: string, status: number, headers: Record<string, string>, body: Buffer): void {
    if (body.length > this.maxEntryBytes) return;
    const kept = { status, headers, body, at: this.now() };
    this.remember(key, kept);
    if (this.dir) {
      const file = this.file(key);
      const tmp = `${file}.${process.pid}.${Math.random().toString(36).slice(2)}`;
      const head = Buffer.from(`${JSON.stringify({ key, status, headers, at: kept.at })}\n`);
      writeFile(tmp, Buffer.concat([head, body])).then(() => rename(tmp, file)).catch(() => { unlink(tmp).catch(() => {}); });
    }
  }

  private remember(key: string, kept: Kept): void {
    const old = this.pages.get(key);
    if (old) { this.bytes -= old.body.length; this.pages.delete(key); }
    this.pages.set(key, kept);
    this.bytes += kept.body.length;
    while (this.bytes > this.maxBytes && this.pages.size) {
      const [k, v] = this.pages.entries().next().value as [string, Kept];
      this.pages.delete(k);
      this.bytes -= v.body.length;
    }
  }
}

const FAIL_PAGE = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Back in a moment</title><meta http-equiv="refresh" content="30">
<body style="background:#070806;color:#edf2e4;font-family:monospace;padding:14vh 24px;text-align:center">
<h1 style="color:#a6ff1a">back in a moment</h1>
<p>no c0mpute gateway could serve this site just now; the network is healing itself.</p>
<p>this page retries on its own every 30 seconds.</p></body>
`;

/** The gateway URL for a request path on a site. */
export function upstreamUrl(gateway: string, site: string, path: string): string {
  const rel = path.startsWith("/") ? path : `/${path}`;
  return `${gateway}/s/${site}${rel}`;
}

/** An HTTP handler serving c0mpute sites by Host, for both the http and https servers. */
export function createEdgeHandler(opts: EdgeHandlerOptions) {
  const fetchImpl = opts.fetchImpl ?? fetch;
  const timeoutMs = opts.timeoutMs ?? 10_000;
  const headersTimeoutMs = opts.headersTimeoutMs ?? 4_500;
  const appWaitMs = opts.appWaitMs ?? 700;
  const attempts = opts.attempts ?? 3;
  const retries = opts.retries ?? 6;
  const delays = fibonacciDelays(retries, opts.retryBaseMs ?? 500, 10_000);
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const lastGood = opts.lastGood === undefined ? new LastGood() : opts.lastGood;
  const log = opts.log ?? (() => {});
  const now = opts.now ?? Date.now;
  const verifyAll = Boolean(opts.verifyAll);
  const seqs = opts.seqs ?? new SeqGuard();
  const chunks = opts.chunks ?? new ChunkCache();
  // Gateways that cannot do verified reads just now (no resolve route yet, or
  // caught lying), and until when they sit those out.
  const unverifiable = new Map<string, number>();
  const trusted = (gw: string) => !verifyAll && (opts.gateways.isTrusted ? opts.gateways.isTrusted(gw) : true);
  // A fetch that gives up when the answer has not started within `headersMs`
  // (and on the whole exchange, body included, after `totalMs`).
  const fetchQuick = async (url: string, init: RequestInit, headersMs: number, totalMs: number): Promise<Response> => {
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(new Error(`no answer in ${headersMs} ms`)), Math.min(headersMs, totalMs));
    try {
      return await fetchImpl(url, { ...init, signal: AbortSignal.any([ctl.signal, AbortSignal.timeout(totalMs)]) });
    } finally {
      clearTimeout(t);
    }
  };
  const sittingOut = (gw: string) => (unverifiable.get(gw) ?? 0) > now();
  const sitOut = (gw: string, ms: number, why: string) => {
    if (!sittingOut(gw)) log(`[edge] ${gw}: no verified reads for ${Math.round(ms / 1000)} s: ${why}`);
    unverifiable.set(gw, now() + ms);
  };
  // Whether an id is a c0mpute app, as our own gateways answer /apps/v1/apps/<id>;
  // kept 5 min for an app, 1 min for a site (an app deployed under a name shows up soon).
  //
  // The answer is never waited for more than appWaitMs. A gateway says "yes"
  // for an app it runs at once, but "no" can take 6 to 14 s, and asked in
  // front of every request with the headers timeout that was three timeouts
  // per page load, with nothing kept because no gateway ever answered in time.
  // So: every gateway is asked at once with the full timeout, a request that
  // cannot wait is served as a site, and an answer past its date is used while
  // a fresh one is fetched behind it.
  const appKinds = new Map<string, { app: boolean; until: number }>();
  const appLookups = new Map<string, Promise<boolean | null>>();
  const askGateways = (id: string): Promise<boolean | null> => {
    const running = appLookups.get(id);
    if (running) return running;
    const gws = opts.gateways.pick(64, id).filter(trusted).slice(0, attempts);
    const one = async (gw: string): Promise<boolean> => {
      const r = await fetchQuick(`${gw}/apps/v1/apps/${id}`, { headers: { accept: "application/json" } }, timeoutMs, timeoutMs);
      // Only the gateway's own answer about this very id counts: {"app": {"app_id": id, ...}}.
      const answer = r.status === 200 ? await r.json().catch(() => null) as { app?: { app_id?: unknown } } | null : (await r.body?.cancel(), null);
      if (r.status !== 200 && r.status !== 404) throw new Error(`status ${r.status}`);
      return answer?.app?.app_id === id;
    };
    // The first gateway to answer decides; null when none did.
    const lookup = (gws.length ? Promise.any(gws.map(one)) : Promise.reject(new Error("no gateway")))
      .then((app) => {
        appKinds.set(id, { app, until: now() + (app ? 300_000 : 60_000) });
        return app as boolean | null;
      })
      .catch(() => {
        // Nobody answered. Keep what was known (or "a site") briefly, so the
        // next requests do not each start the same doomed round.
        appKinds.set(id, { app: appKinds.get(id)?.app ?? false, until: now() + 15_000 });
        return null;
      })
      .finally(() => appLookups.delete(id));
    appLookups.set(id, lookup);
    return lookup;
  };
  const isApp = async (id: string): Promise<boolean> => {
    const known = appKinds.get(id);
    if (known && known.until > now()) return known.app;
    const lookup = askGateways(id);
    // An old answer is still the best guess; the new one lands behind this request.
    if (known) return known.app;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const waited = await Promise.race([
      lookup,
      new Promise<"late">((resolve) => { timer = setTimeout(() => resolve("late"), appWaitMs); }),
    ]);
    clearTimeout(timer);
    if (waited === "late") {
      // Serve it as a site now. If the answer turns out to be "app" it replaces
      // this within seconds; until then later requests do not wait again.
      if (!appKinds.has(id)) appKinds.set(id, { app: false, until: now() + 60_000 });
      return false;
    }
    return waited ?? appKinds.get(id)?.app ?? false;
  };

  /**
   * A WebSocket (any HTTP Upgrade) to a name pointed at a c0mpute app: the
   * upgrade goes to one of our own gateways at /a/<app>/<path>, and once the
   * gateway answers 101 the two connections are piped together byte for
   * byte (the gateway carries it to the app over a libp2p stream, c0mpute
   * issue #753). A gateway that cannot be reached, or answers 502-504 before
   * switching, is passed over. Static sites take no upgrades.
   */
  async function upgrade(req: IncomingMessage, socket: Duplex, head: Buffer): Promise<void> {
    socket.on("error", () => {});
    const refuse = (status: number, text: string) => {
      const body = `${text}\n`;
      socket.end(`HTTP/1.1 ${status} ${STATUS_CODES[status] ?? ""}\r\ncontent-type: text/plain; charset=utf-8\r\ncache-control: no-store\r\nconnection: close\r\ncontent-length: ${Buffer.byteLength(body)}\r\n\r\n${body}`);
    };
    const host = normalizeHost(req.headers.host);
    if (!host) return refuse(400, "this edge serves Moshpit names pointed at c0mpute sites");
    const sni = (req.socket as TLSSocket).servername;
    if (typeof sni === "string" && sni && normalizeHost(sni) !== host) return refuse(421, "misdirected request");
    const app = await opts.sites.site(host);
    if (!app) return refuse(421, `${host} does not point at a c0mpute site`);
    // Wait for the real answer here: an upgrade to a site is refused anyway,
    // so there is no static page to hurry out.
    const known = appKinds.get(app);
    const isAnApp = known && known.until > now() ? known.app : ((await askGateways(app)) ?? known?.app ?? false);
    if (!isAnApp) return refuse(400, `${host} is a static site; it takes no WebSockets`);
    opts.gateways.watch?.(app, host, "app");
    const path = (req.url || "/").startsWith("/") ? (req.url || "/") : "/";
    const headers: Record<string, string> = {};
    for (const [name, value] of Object.entries(req.headers)) {
      if (value === undefined || HOP_HEADERS.has(name) || name === "host") continue;
      headers[name] = Array.isArray(value) ? value.join(", ") : value;
    }
    headers.connection = "upgrade";
    headers.upgrade = String(req.headers.upgrade ?? "websocket");
    headers["x-forwarded-host"] = host;
    headers["x-forwarded-proto"] = (req.socket as TLSSocket).encrypted ? "https" : "http";
    const order = opts.gateways.pick(64, app).filter(trusted).slice(0, attempts);
    type Answer = { up: IncomingMessage; socket: Duplex; head: Buffer } | { res: IncomingMessage } | { err: Error };
    for (const gw of order) {
      const last = gw === order[order.length - 1];
      const url = new URL(`${gw}/a/${app}${path}`);
      const answer = await new Promise<Answer>((resolve) => {
        const send = url.protocol === "https:" ? httpsRequest : httpRequest;
        // A connection of its own: it becomes the WebSocket, or closes after a refusal.
        const r = send(url, { method: "GET", headers, agent: false, timeout: last ? Math.max(timeoutMs, 30_000) : headersTimeoutMs });
        r.on("upgrade", (up, s, h) => resolve({ up, socket: s, head: h }));
        r.on("response", (res) => resolve({ res }));
        r.on("timeout", () => r.destroy(new Error(`no answer in ${last ? Math.max(timeoutMs, 30_000) : headersTimeoutMs} ms`)));
        r.on("error", (err) => resolve({ err }));
        r.end();
      });
      if ("err" in answer) {
        opts.gateways.failed(gw, app, answer.err.message);
        log(`[edge] ${host} (app upgrade) via ${gw}: ${answer.err.message}`);
        continue;
      }
      if ("res" in answer) {
        const res = answer.res;
        const status = res.statusCode ?? 502;
        const unreachable = status >= 502 && status <= 504;
        if (unreachable) opts.gateways.failed(gw, app, String(status));
        if (unreachable && !last) {
          res.resume();
          continue;
        }
        if (!unreachable) opts.gateways.succeeded(gw, app);
        // The app (or a gateway too old to stream) answered without switching:
        // pass that answer on and close.
        let out = `HTTP/1.1 ${status} ${res.statusMessage || STATUS_CODES[status] || ""}\r\n`;
        for (let i = 0; i < res.rawHeaders.length; i += 2) {
          const name = res.rawHeaders[i].toLowerCase();
          if (HOP_HEADERS.has(name) || name === "content-length") continue;
          out += `${res.rawHeaders[i]}: ${res.rawHeaders[i + 1]}\r\n`;
        }
        socket.write(`${out}x-c0mpute-gateway: ${url.host}\r\nconnection: close\r\n\r\n`);
        res.pipe(socket);
        res.on("error", () => socket.destroy());
        return;
      }
      opts.gateways.succeeded(gw, app);
      const { up, socket: upstream, head: upHead } = answer;
      // The request's timeout was for the answer; a WebSocket may sit quiet.
      upstream.setTimeout?.(0);
      let out = "HTTP/1.1 101 Switching Protocols\r\n";
      for (let i = 0; i < up.rawHeaders.length; i += 2) out += `${up.rawHeaders[i]}: ${up.rawHeaders[i + 1]}\r\n`;
      socket.write(`${out}\r\n`);
      if (upHead.length) socket.write(upHead);
      if (head.length) upstream.write(head);
      upstream.on("error", () => socket.destroy());
      socket.on("close", () => upstream.destroy());
      upstream.on("close", () => socket.destroy());
      socket.pipe(upstream);
      upstream.pipe(socket);
      return;
    }
    refuse(503, "no c0mpute gateway could reach this app just now; try again in a moment");
  }

  return Object.assign(async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const send = (status: number, text: string) => {
      res.writeHead(status, { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" });
      res.end(req.method === "HEAD" ? undefined : `${text}\n`);
    };

    const host = normalizeHost(req.headers.host);
    // Ops: gateway and gateway-by-app health, only to a local caller asking by
    // address (the front proxies only ever pass Moshpit names through).
    if (!host && (req.url === "/.edge/health" || req.url === "/.edge/health/") && opts.gateways.snapshot && !req.headers["x-forwarded-for"]) {
      const remote = req.socket.remoteAddress ?? "";
      if (remote === "127.0.0.1" || remote === "::1" || remote === "::ffff:127.0.0.1") {
        res.writeHead(200, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
        res.end(req.method === "HEAD" ? undefined : `${JSON.stringify(opts.gateways.snapshot(), null, 2)}\n`);
        return;
      }
    }
    if (!host) return send(400, "this edge serves Moshpit names pointed at c0mpute sites");

    // Over TLS, the name asked for in the handshake and the Host must agree:
    // the certificate presented was for the SNI, and serving another name's
    // site under it would be serving a page the certificate does not vouch for.
    const sni = (req.socket as TLSSocket).servername;
    if (typeof sni === "string" && sni && normalizeHost(sni) !== host) return send(421, "misdirected request");

    const site = await opts.sites.site(host);
    // 421, not 404: "this server does not answer for that name", which a front
    // proxy can tell apart from a c0mpute site's own 404 (and park the name).
    if (!site) return send(421, `${host} does not point at a c0mpute site`);

    const path = (req.url || "/").startsWith("/") ? (req.url || "/") : "/";

    // The id may be a c0mpute app (a backend, /a/<id>/) rather than a static
    // site: the name then serves the app, every method, from our own gateways.
    if (await isApp(site)) {
      opts.gateways.watch?.(site, host, "app");
      return serveApp(site);
    }
    opts.gateways.watch?.(site, host, "site");

    if (req.method !== "GET" && req.method !== "HEAD") {
      res.setHeader("allow", "GET, HEAD");
      return send(405, "static site: GET and HEAD only");
    }

    const key = LastGood.key(site, path);
    const conditional = Boolean(req.headers["if-none-match"]);

    // One pass over the gateways; true when a response was sent.
    const tryRound = async (): Promise<boolean> => {
      // Gateways that cannot serve a verified read just now are passed over,
      // not counted against `attempts`.
      const order = opts.gateways.pick(64, site).filter((gw) => trusted(gw) || !sittingOut(gw)).slice(0, attempts);
      for (const gw of order) {
        if (!trusted(gw)) {
          if (await serveVerified(gw, order)) return true;
          continue;
        }
        let upstream: Response;
        try {
          upstream = await fetchQuick(upstreamUrl(gw, site, path), {
            method: req.method,
            headers: {
              ...(conditional ? { "if-none-match": String(req.headers["if-none-match"]) } : {}),
              ...(req.headers["accept-encoding"] ? { "accept-encoding": String(req.headers["accept-encoding"]) } : {}),
            },
            redirect: "manual",
          }, gw === order[order.length - 1] ? timeoutMs : headersTimeoutMs, timeoutMs);
        } catch (e) {
          opts.gateways.failed(gw, site, (e as Error).message);
          log(`[edge] ${host} via ${gw}: ${(e as Error).message}`);
          continue;
        }
        if (upstream.status >= 500) {
          await upstream.body?.cancel();
          opts.gateways.failed(gw, site, String(upstream.status));
          log(`[edge] ${host} via ${gw}: ${upstream.status}`);
          continue;
        }
        opts.gateways.succeeded(gw, site);
        const headers: Record<string, string> = { "x-c0mpute-gateway": new URL(gw).host };
        for (const h of PASS_HEADERS) {
          const v = upstream.headers.get(h);
          if (v !== null) headers[h] = v;
        }
        res.writeHead(upstream.status, headers);
        if (req.method === "HEAD" || !upstream.body) {
          await upstream.body?.cancel();
          res.end();
          return true;
        }
        // Keep a copy of a full 200 for the day every gateway is down.
        const keep = lastGood && upstream.status === 200 && !headers["content-encoding"] ? [] as Buffer[] : null;
        let kept = 0;
        const reader = upstream.body.getReader();
        try {
          for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            if (keep) {
              kept += value.length;
              if (kept <= lastGood!.maxEntryBytes) keep.push(Buffer.from(value));
            }
            if (!res.write(value)) await new Promise((r) => res.once("drain", r));
          }
        } catch {
          res.destroy();
          return true;
        }
        res.end();
        if (keep && kept <= lastGood!.maxEntryBytes) lastGood!.put(key, 200, headers, Buffer.concat(keep));
        return true;
      }
      return false;
    };

    // An app: its answers are live, not signed files, so only our own gateways
    // carry it (nothing to verify from a stranger's). The request goes as it
    // came, body and all, to /a/<app>/<path>; a gateway that cannot be reached
    // or answers 502-504 is passed over while nothing has been sent.
    async function serveApp(app: string): Promise<void> {
      const method = req.method || "GET";
      let body: Buffer | undefined;
      if (method !== "GET" && method !== "HEAD") {
        const parts: Buffer[] = [];
        let size = 0;
        for await (const chunk of req) {
          size += (chunk as Buffer).length;
          if (size > APP_BODY_MAX) return send(413, "request body too large");
          parts.push(chunk as Buffer);
        }
        body = Buffer.concat(parts);
      }
      const headers: Record<string, string> = {};
      for (const [name, value] of Object.entries(req.headers)) {
        if (value === undefined || HOP_HEADERS.has(name) || name === "host") continue;
        headers[name] = Array.isArray(value) ? value.join(", ") : value;
      }
      headers["x-forwarded-host"] = host!;
      headers["x-forwarded-proto"] = (req.socket as TLSSocket).encrypted ? "https" : "http";
      const order = opts.gateways.pick(64, app).filter(trusted).slice(0, attempts);
      // A read can be asked of the next gateway when this one is slow to start
      // answering; anything else gets the full time (it may have been acted on).
      const idempotent = method === "GET" || method === "HEAD" || method === "OPTIONS";
      const appTimeout = Math.max(timeoutMs, 30_000);
      for (const gw of order) {
        const last = gw === order[order.length - 1];
        let upstream: Response;
        try {
          upstream = await fetchQuick(`${gw}/a/${app}${path}`, {
            method, headers, ...(body ? { body: new Uint8Array(body) } : {}), redirect: "manual",
          }, idempotent && !last ? headersTimeoutMs : appTimeout, appTimeout);
        } catch (e) {
          opts.gateways.failed(gw, app, (e as Error).message);
          log(`[edge] ${host} (app) via ${gw}: ${(e as Error).message}`);
          continue;
        }
        const unreachable = upstream.status >= 502 && upstream.status <= 504;
        if (unreachable) opts.gateways.failed(gw, app, String(upstream.status));
        if (unreachable && !last) {
          await upstream.body?.cancel();
          log(`[edge] ${host} (app) via ${gw}: ${upstream.status}`);
          continue;
        }
        if (!unreachable) opts.gateways.succeeded(gw, app);
        const out: Record<string, string | string[]> = { "x-c0mpute-gateway": new URL(gw).host, "x-c0mpute-app": app };
        upstream.headers.forEach((value, name) => {
          if (!HOP_HEADERS.has(name) && name !== "set-cookie") out[name] = value;
        });
        const cookies = upstream.headers.getSetCookie?.() ?? [];
        if (cookies.length) out["set-cookie"] = cookies;
        res.writeHead(upstream.status, out);
        if (method === "HEAD" || !upstream.body) {
          await upstream.body?.cancel();
          res.end();
          return;
        }
        const reader = upstream.body.getReader();
        try {
          for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            if (!res.write(value)) await new Promise((r) => res.once("drain", r));
          }
          res.end();
        } catch {
          res.destroy();
        }
        return;
      }
      res.writeHead(503, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "retry-after": "30" });
      res.end(method === "HEAD" ? undefined : FAIL_PAGE);
    }

    // A stranger's gateway: take nothing from it on its word. Ask for the
    // owner-signed evidence, check it (lib/c0mpute-verify.ts) and send only
    // bytes whose hashes the signed manifest names. False when nothing was
    // sent and the next gateway should be tried.
    async function serveVerified(gw: string, others: string[]): Promise<boolean> {
      const reqPath = path.split(/[?#]/)[0] || "/";
      let answer: unknown;
      try {
        const r = await fetchQuick(`${gw}/hosting/v1/sites/${site}/resolve?path=${encodeURIComponent(reqPath)}`, {
          redirect: "manual",
        }, headersTimeoutMs, timeoutMs);
        if (r.status >= 500) {
          await r.body?.cancel();
          opts.gateways.failed(gw, site!, String(r.status));
          log(`[edge] ${host} via ${gw} (verified): ${r.status}`);
          return false;
        }
        if (r.status !== 200) {
          // 404: a gateway older than the resolve route (c0mpute < 0.3.5), or
          // one that does not know the site. Either way, no verified read.
          await r.body?.cancel();
          sitOut(gw, 300_000, `resolve answered ${r.status}`);
          return false;
        }
        answer = await r.json();
      } catch (e) {
        if (e instanceof SyntaxError) { sitOut(gw, 300_000, "resolve answer is not JSON"); return false; }
        opts.gateways.failed(gw, site!, (e as Error).message);
        log(`[edge] ${host} via ${gw} (verified): ${(e as Error).message}`);
        return false;
      }
      let resolved: ReturnType<typeof verifyResolve>;
      try {
        resolved = verifyResolve(site!, reqPath, answer, seqs.min(site!));
      } catch (e) {
        const msg = e instanceof VerifyError ? e.message : String(e);
        log(`[edge] ${host}${reqPath} via ${gw}: REJECTED: ${msg}`);
        sitOut(gw, 600_000, `failed verification (${msg})`);
        return false;
      }
      opts.gateways.succeeded(gw, site!);
      seqs.note(site!, resolved.record.seq);

      const base: Record<string, string> = {
        "x-c0mpute-gateway": new URL(gw).host,
        "x-c0mpute-verified": "1",
        "x-content-type-options": "nosniff",
      };
      const entry = resolved.entry;
      if (!entry) {
        res.writeHead(404, { ...base, "content-type": "text/plain; charset=utf-8", "cache-control": "public, max-age=60" });
        res.end(req.method === "HEAD" ? undefined : "not found");
        return true;
      }
      const etag = entryEtag(entry);
      const headers: Record<string, string> = {
        ...base,
        "content-type": /^[\x20-\x7e]{1,255}$/.test(entry.content_type) ? entry.content_type : "application/octet-stream",
        "content-length": String(entry.size),
        etag,
        "cache-control": "public, max-age=60",
      };
      if (resolved.status === 200 && conditional && String(req.headers["if-none-match"]).split(/\s*,\s*/).includes(etag)) {
        delete headers["content-length"];
        res.writeHead(304, headers);
        res.end();
        return true;
      }
      if (req.method === "HEAD") {
        res.writeHead(resolved.status, headers);
        res.end();
        return true;
      }

      // Chunks from anywhere: the hash makes the source irrelevant. The
      // gateway that resolved first, then the others still in the running.
      const sources = [gw, ...others, ...opts.gateways.pick(64, site!)]
        .filter((o, i, all) => all.indexOf(o) === i && !sittingOut(o));
      const chunk = async (i: number): Promise<Buffer | null> => {
        const hash = entry.chunks[i];
        const want = chunkLength(entry.size, i);
        const cached = await chunks.get(hash);
        if (cached && cached.length === want) return cached;
        for (const src of sources) {
          if (sittingOut(src)) continue;
          try {
            const r = await fetchImpl(`${src}/hosting/v1/sites/${site}/chunks/${hash}`, { redirect: "manual", signal: AbortSignal.timeout(timeoutMs) });
            if (r.status !== 200) { await r.body?.cancel(); continue; }
            const bytes = Buffer.from(await r.arrayBuffer());
            verifyChunk(bytes, hash, want);
            chunks.put(hash, bytes);
            return bytes;
          } catch (e) {
            if (e instanceof VerifyError) {
              log(`[edge] ${host}${reqPath} chunk from ${src}: REJECTED: ${e.message}`);
              sitOut(src, 600_000, `served a bad chunk (${e.message})`);
            }
          }
        }
        return null;
      };

      // The first chunk before the status line, so a file whose chunks cannot
      // be had falls through to the next gateway (and then the stale copy).
      const first = await chunk(0);
      if (!first) {
        log(`[edge] ${host}${reqPath}: no gateway had a good copy of chunk 0 of ${resolved.path}`);
        return false;
      }
      res.writeHead(resolved.status, headers);
      const keep = lastGood && resolved.status === 200 && entry.size <= lastGood.maxEntryBytes ? [first] : null;
      if (!res.write(first)) await new Promise((r) => res.once("drain", r));
      for (let i = 1; i < entry.chunks.length; i++) {
        const next = await chunk(i);
        if (!next) {
          // Every byte sent so far was checked; the rest cannot be had. Cut
          // the response short rather than send anything unverified.
          log(`[edge] ${host}${reqPath}: chunk ${i} of ${resolved.path} unavailable mid-file`);
          res.destroy();
          return true;
        }
        keep?.push(next);
        if (!res.write(next)) await new Promise((r) => res.once("drain", r));
      }
      res.end();
      if (keep) lastGood!.put(key, 200, headers, Buffer.concat(keep));
      return true;
    }

    if (await tryRound()) return;
    for (const ms of delays) {
      if (res.destroyed || req.socket.destroyed) return;
      await sleep(ms);
      if (await tryRound()) return;
    }

    const stale = lastGood ? await lastGood.recall(key) : null;
    if (stale) {
      log(`[edge] ${host}${path}: every gateway failed ${delays.length + 1} rounds; serving the last good copy`);
      const headers: Record<string, string> = { ...stale.headers, "x-c0mpute-stale": "1",
        "cache-control": "no-store", "content-length": String(stale.body.length) };
      delete headers["content-encoding"];
      res.writeHead(stale.status, headers);
      res.end(req.method === "HEAD" ? undefined : stale.body);
      return;
    }
    log(`[edge] ${host}${path}: every gateway failed ${delays.length + 1} rounds; no copy kept`);
    res.writeHead(503, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "retry-after": "30" });
    res.end(req.method === "HEAD" ? undefined : FAIL_PAGE);
  }, { upgrade });
}

/* --------------------------------------------------------------- servers */

export interface EdgeServerOptions extends EdgeHandlerOptions {
  certs: Pick<CertStore, "context">;
  host?: string;
  httpsPort?: number;
  /** 0 disables plain HTTP. */
  httpPort?: number;
  /**
   * Behind an SNI router that prepends a PROXY protocol header (v1 or v2) to
   * every connection it hands the https port.
   */
  proxyProtocol?: boolean;
  /**
   * Where to splice TLS connections for names that are not c0mpute sites,
   * instead of refusing them: the origin that owned them before the router
   * started sending them here. See lib/sni-front.ts.
   */
  fallback?: { host: string; port: number } | null;
}

/**
 * Start the edge: https (SNI picks the leaf) and, unless disabled, plain http
 * serving the same sites. Plain http is served rather than redirected, for the
 * reason moshpit-origin.conf gives: a visitor who has not installed the Moshpit
 * root gets a working page over http instead of a certificate error.
 */
export async function startEdge(opts: EdgeServerOptions): Promise<{ https: HttpsServer | NetServer; http: HttpServer | null; close(): Promise<void> }> {
  const handler = createEdgeHandler(opts);
  const onRequest = (req: IncomingMessage, res: ServerResponse) => {
    handler(req, res).catch(() => { try { res.destroy(); } catch { /* gone */ } });
  };
  const onUpgrade = (req: IncomingMessage, socket: Duplex, head: Buffer) => {
    handler.upgrade(req, socket, head).catch(() => { try { socket.destroy(); } catch { /* gone */ } });
  };

  const https = createHttpsServer({
    SNICallback: (servername, cb) => {
      const name = normalizeHost(servername);
      if (!name) return cb(new Error("not a Moshpit name"));
      // Only names the registry says are c0mpute sites: an arbitrary SNI must
      // not make this edge ask the CA for anything.
      opts.sites.site(name)
        .then((site) => (site ? opts.certs.context(name) : null))
        .then((ctx) => (ctx ? cb(null, ctx) : cb(new Error(`no certificate for ${name}`))))
        .catch((e: Error) => cb(e));
    },
  }, onRequest);
  https.on("upgrade", onUpgrade);

  // In front of the TLS server when the edge shares :443 with an origin: the
  // TLS server itself never listens, it is handed the sockets that are ours.
  const front = opts.proxyProtocol || opts.fallback
    ? createSniFront({
      proxyProtocol: Boolean(opts.proxyProtocol),
      fallback: opts.fallback ?? null,
      serves: async (sni) => {
        const name = normalizeHost(sni);
        return Boolean(name && (await opts.sites.site(name)));
      },
      terminate: (socket) => { https.emit("connection", socket); },
      log: opts.log,
    })
    : null;

  const listen = (server: HttpServer | HttpsServer | NetServer, port: number) => new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, opts.host ?? "::", () => { server.off("error", reject); resolve(); });
  });

  const outer = front ?? https;
  await listen(outer, opts.httpsPort ?? 443);
  let http: HttpServer | null = null;
  if (opts.httpPort !== 0) {
    http = createHttpServer(onRequest);
    http.on("upgrade", onUpgrade);
    await listen(http, opts.httpPort ?? 80);
  }
  return {
    https: outer,
    http,
    close: async () => {
      if (front) https.close();
      await Promise.all([outer, http].filter(Boolean).map((s) => new Promise<void>((r) => s!.close(() => r()))));
    },
  };
}
