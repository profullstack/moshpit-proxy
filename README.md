# moshpit-proxy

Registry-pinned TLS for Moshpit names. The origin's key is checked against what
the registry published for that name — not against a certificate authority,
because no certificate authority will ever vouch for `.moshpit`.

## Why not just get a certificate

You can't, and it isn't a matter of persuasion. The CA/Browser Forum Baseline
Requirements banned certificates for non-IANA names: issuance stopped in
November 2015 and existing ones were revoked by October 2016. A CA in a browser
root store that issued for `.moshpit` would be distrusted for doing it. The rule
is the penalty.

So the trust has to come from somewhere else. It comes from the registry, which
already knows who owns each name — a stronger claim than domain validation ever
made, since it proves registry ownership rather than momentary control of a
socket.

## The three topologies, and which one this implements

| | Gateway sees | |
|---|---|---|
| A. Gateway terminates TLS | everything | simplest, but the gateway is a designed-in MITM |
| **B. Gateway SNI-passthrough** | **hostname only** | **implemented here** |
| C. Registry returns origin IP | nothing | leaks origin IPs, breaks NAT'd sites |

A central terminating gateway and end-to-end encryption are mutually exclusive.
This is topology B: nginx routes on the SNI without a private key, so the
session that terminates at the origin is genuinely end-to-end.

## Clients

### TronBrowser — the path with none of this

[tronbrowser.dev](https://tronbrowser.dev) has built-in Moshpit support. It
resolves names and verifies registry pins natively, so it needs **no DNS
configuration, no local proxy, and no root certificate**. Nothing in this
package is required to browse Moshpit from TronBrowser.

Everything below exists for stock browsers, which cannot be taught to check a
registry pin — there is no certificate-validation API in any browser extension
model.

### Stock browsers — this proxy

```
browser --TLS--> proxy --TLS--> gateway (ssl_preread) --TCP--> origin
        local CA        registry-pinned key
```

The right-hand session is the real one. The left-hand session exists only to say
the result in the one language a browser accepts.

```sh
npm start                      # or: node bin/moshpit-proxy.ts
```

Pair it with [`moshpit-dns`](https://github.com/moshcoder/moshpit-dns), which
points `.moshpit` names at loopback. The deployed unit is
`systemd/moshpit-dns.service` below.

| Variable | Default | |
|---|---|---|
| `MOSHPIT_PROXY_PORT` | `8443` | 443 needs privileges; the installer moves it |
| `MOSHPIT_PROXY_HOST` | `127.0.0.1` | |
| `MOSHPIT_GATEWAY_HOST` | `pit.moshcode.sh` | |
| `MOSHPIT_REGISTRY_BASE` | `https://pit.moshcode.sh` | |
| `MOSHPIT_PROXY_TLDS` | `moshpit` | comma-separated |
| `MOSHPIT_PROXY_PINS` | `~/.moshpit/pins.json` | overrides, win over the registry |
| `MOSHPIT_PROXY_TOFU` | off | see below |
| `MOSHPIT_PROXY_DIR` | `~/.moshpit` | |

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/profullstack/moshpit-proxy/main/install.sh | sh
```

Installs under `~/.local`, needs no root for the code, and finishes by setting up
your browsers — asking once, in plain language, before it changes anything:

```
  Moshpit needs to add a security key to this
  computer so your browser trusts .moshpit sites.
  It only works for .moshpit and cannot affect any
  other website.

  Continue? [Y/n]
```

`--no-trust` installs the code only. `--uninstall` removes both.

Already have the code? `moshpit-trust` does the browser setup on its own, and
`moshpit-trust --status` says what is set up without changing anything. It is
idempotent — running it twice is a no-op, not a duplicate.

> **Nothing in this section applies to [TronBrowser](https://tronbrowser.dev)**,
> which verifies registry pins natively. No setup, no proxy, no local root.

## Trusting the local root

`moshpit-trust` automates everything below; this section is what it does and why,
for anyone who would rather do it by hand or wants to know what changed.

The proxy generates a root on first run at `~/.moshpit/ca/ca.crt` and prints its
fingerprint. Two things make installing it a much smaller ask than a shared CA:

1. **The key never leaves this machine.** Compromising Moshpit's infrastructure
   does not forge certificates for you.
2. **It carries a critical `nameConstraints` extension** permitting only the
   Moshpit TLDs and excluding every other name form. Even holding the key, the
   worst reachable outcome is forging a name you already control.

That second property is tested, not asserted — `tests/ca.test.ts` signs a
`www.google.com` certificate with the root and checks that openssl rejects it
with `permitted subtree violation`.

```sh
# Linux (NSS: Chrome, Chromium, Edge)
certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n "Moshpit Local CA" -i ~/.moshpit/ca/ca.crt
# macOS
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ~/.moshpit/ca/ca.crt
```

`C,,` is server-trust only — not code signing, not mail.

**Firefox is not covered by either command.** It carries its own NSS database per
profile on every platform, including macOS, so the keychain does nothing for it:

```sh
certutil -d sql:~/.mozilla/firefox/<profile> -A -t "C,," -n "Moshpit Local CA" -i ~/.moshpit/ca/ca.crt
```

On current Ubuntu the default Firefox is the snap, whose profiles live under
`~/snap/firefox/common/.mozilla/firefox/` instead. `moshpit-trust` covers the
snap and flatpak paths as well, which is most of why doing this by hand tends to
half-work.

`certutil` itself is not installed by default on Debian or Ubuntu — the command
above fails on a machine that *does* have the store it points at. Install
`libnss3-tools` (Debian/Ubuntu), `nss-tools` (Fedora/RHEL) or `nss` (Arch, brew).

Node, Python and Java keep their own trust stores — `NODE_EXTRA_CA_CERTS`,
`certifi`, `cacerts` respectively. Installing into the OS store does not cover
them, and neither does `moshpit-trust`.

## Serving a name (site operators)

On the box that will host the name — a VPS, a droplet, anything with a public
address:

```sh
sudo sh scripts/setup-origin.sh chovy.hacker
```

Generates a key and self-signed certificate, writes an nginx server block from
`nginx/moshpit-origin.conf`, reloads, connects back to itself to prove the name
now answers with the key it just made, and prints the pin to publish. `--dry-run`
shows what it would do.

Self-signed is the design, not a shortcut: no CA will issue for a Moshpit TLD, so
identity comes from the registry rather than an issuer. Nothing about the
certificate is checked except the key, so an expensive one and this one are worth
exactly the same here.

**The failure this is built to prevent:** a name with no matching server block
falls through to nginx's default vhost, which answers with a certificate for some
other name entirely. The browser reports an invalid certificate and the site looks
broken, when what is broken is one missing `server_name`. The script connects back
and checks, rather than trusting that a clean `nginx -t` means the name resolves
to the right block.

### One command, including the registry

`setup-origin.sh` stops at printing the pin because publishing it needs an
account. With an API key it does not stop:

```sh
MOSHPIT_API_KEY=... sh scripts/setup-origin.sh chovy.hacker \
  --target dev.profullstack.com
```

Key, certificate, nginx block, reload, verify, **publish the pin, set the
target, and read it back from the registry** — the whole of "serve this name".
Get a key at [app.moshcode.sh/settings](https://app.moshcode.sh/settings).

This works because `/api/moshpit` accepts a bearer token as well as a cookie
session, so nothing here needs a browser. Without a key the script behaves
exactly as before and prints the pin for you to paste.

The read-back at the end is the point. A `201` means the write was accepted;
only a read proves the endpoint clients actually query returns it, and a pin
that was accepted but is not served leaves the name refused with nothing to
show for it.

**`--target` will not take an IPv4 literal**, because the registry refuses one
by design — an A record on a small host is leased, NATed or shared, and a name
pointed at one goes stale silently. Use a hostname: the address behind it is
resolved normally, which is also how a name reaches IPv4-only clients.

Nothing is proxied on the server side. `moshpit-proxy` runs on the *visitor's*
machine — it is the thing that checks the pin on behalf of a browser that cannot.

### Hosting names for other people (a Moshpit server)

`scripts/moshpit-host.sh` is the one-time setup for a customer's name on a shared box:
their account (key-only), `~/apps/<name>/public`, and `setup-origin.sh` with that
folder as the webroot and this box as the target, signed with the box's key in
`/etc/moshpit/renew.env` (so the name must be held by that key's account).

```sh
sudo sh scripts/moshpit-host.sh alice shop.alice --key "ssh-ed25519 AAAA... alice@laptop"
```

From then on the customer deploys from their own machine with
`moshcode deploy shop.alice --user alice`, which rsyncs the site into that folder and
runs its `deploy.sh`, if any, inside the box's `deploy-gate`.

## Publishing a pin (site operators)

```sh
npx moshpit-pin ./origin.crt        # from a file
npx moshpit-pin scrambled.eggs:443  # from what a live server presents
```

`setup-origin.sh` prints this for you. Until the pin is published every client
refuses the name — there is no TOFU and no unauthenticated mode, because the pin
stands exactly where a certificate authority would.

Publish the result at [app.moshcode.sh/pit](https://app.moshcode.sh/pit) — sign
in, open the **Yours** tab, and use **Key pins** on the TLD.

Not `/pit/dns`, which this file used to say. That page is the instructions for
pointing a *machine's resolver* at Moshpit — it has no pin form on it, so the
old link sent operators somewhere they could never finish the job.

The same page is where a name's **points at** target lives, which is the other
half of making a name reachable.

Keep the previous pin listed alongside the new one while rotating — the client
accepts any pin in the list, so a key can change without a flag day.

The pin is `SHA-256(SubjectPublicKeyInfo)`, base64 — the RFC 7469 format, so
`openssl x509 -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256`
prints the same string. `tests/spki.test.ts` asserts we agree with openssl.

## c0mpute edge

`bin/moshpit-c0mpute-edge.ts` serves Moshpit names whose holders pointed them at
a static site on [c0mpute](https://c0mpute.com), so `https://blue.eggs` works
with no server of the holder's anywhere:

```sh
c0mpute hosting publish ./public --name blog        # prints the site id
moshcode name c0mpute blue.eggs <site_id>           # one registry write
```

A c0mpute gateway serves any site at `http://<gateway>:7777/s/<site_id>/`, but
it speaks plain HTTP and holds no certificate for a Moshpit name. The edge is
the one hop that does:

```
browser --TLS (Moshpit CA leaf)--> edge --HTTP--> any healthy c0mpute gateway --libp2p--> hosting nodes
```

- The registry resolves a name with a c0mpute site to the edge's hostname
  (`MOSHPIT_C0MPUTE_EDGE` on the registry), so every resolver already deployed
  (the bridge, `dns.moshcode.sh`, TronBrowser) reaches it unchanged.
- On the first handshake for a name the edge asks the registry which site it
  is, generates a key, and asks the Moshpit CA for a leaf with its own API key.
  The registry signs for the edge account (`MOSHPIT_C0MPUTE_EDGE_USERS`) only
  while the holder has the name pointed at c0mpute. An SNI that is not a c0mpute
  name never reaches the CA. Leaves are kept in `EDGE_CERT_DIR` and renewed in
  the background inside their last ten days.
- `https://blue.eggs/path` becomes `/s/<site_id>/path` on the fastest healthy
  gateway, failing over to the next on a refused connection, a timeout or a 5xx.
  Gateways come from `C0MPUTE_GATEWAYS` and from the public node list (nodes
  that announce a gateway URL), re-checked every 30 s; the last good list is
  kept when discovery fails. No c0mpute server is on the path: any gateway can
  serve any site.
- Only gateways that are up rotate, and "up" is per app. Every round
  (`C0MPUTE_REFRESH_SECONDS`, 30 s, jittered) the edge checks each gateway's
  `/healthz` and sends a `HEAD /a/<app>/` (`/s/<site>/` for a static site)
  through each of our gateways for every name it served in the last day (500 at
  most), 4 s timeout, 8 at a time. A gateway that answers /healthz but cannot
  reach one app's primary (502-504 or no answer) is out of rotation for that app
  only; a request that fails the same way benches the pair at once and it is
  re-probed when its back-off runs out. A benched gateway rejoins by itself on
  its next good probe. When no gateway is up for an app the benched ones are
  still tried as a last resort (and the edge logs `EVERY gateway is down`).
  Among the gateways that are up, the fastest for that app take turns. A
  gateway that has not started answering in 4.5 s
  (`C0MPUTE_HEADERS_TIMEOUT_MS`) is left for the next; the last one tried
  gets the full timeout, and so does any app request that is not a read.
  `curl http://127.0.0.1:$EDGE_HTTP_PORT/.edge/health` (local callers only)
  lists the gateway and gateway-by-app state as JSON.
- Only our own gateways (`C0MPUTE_GATEWAYS`, `C0MPUTE_TRUSTED_GATEWAYS`) are
  proxied as they answer. Any c0mpute node can announce a gateway, so a
  discovered one is a stranger's and gives only verified reads: the edge asks it
  for `/hosting/v1/sites/<site>/resolve?path=...` (the owner-signed record, the
  manifest and the file the path resolves to) and checks the ed25519 signature,
  the site id, the manifest and parts by blake3, the path resolution (no
  skipped candidate) and every chunk (`/hosting/v1/sites/<site>/chunks/<hash>`,
  from any gateway) against its hash, the same rules as c0mpute's
  `hosting/site.rs`. A record older than the highest seq already verified for
  the site is refused (rollback). A gateway without those routes (c0mpute
  before 0.3.5) or that fails a check sits out verified reads; the edge never
  falls back to its unverified bytes. Verified responses carry
  `x-c0mpute-verified: 1`; verified chunks are cached on disk by hash.
- When every gateway fails, the edge retries the round on a Fibonacci schedule
  (0.5, 0.5, 1, 1.5, 2.5, 4 s), long enough to ride out a gateway restart or
  self-update. If they are still down it serves the last good copy of the page
  (4 MiB per page, 128 MiB in memory, also on disk in `EDGE_STALE_DIR` so it
  survives a restart, 1 GiB, marked `x-c0mpute-stale: 1`),
  and only then a 503 page with `Retry-After: 30` that reloads itself. A failing
  gateway sits out 5 s, 5 s, 10 s, 15 s, 25 s ... up to 5 minutes.
- Plain `http://` serves the same sites rather than redirecting, for the reason
  `nginx/moshpit-origin.conf` gives: a visitor without the Moshpit root gets a
  page instead of a certificate error.
- WebSockets (any HTTP `Upgrade`) to a name pointed at a c0mpute **app** go to
  one of our own gateways at `/a/<app>/<path>`; once the gateway answers 101 the
  two connections are piped byte for byte (the gateway carries them to the app
  over a libp2p stream, c0mpute #753). A gateway that cannot be reached or
  answers 502-504 before switching is passed over; any other answer (the app's
  404, or a gateway too old to stream) is passed on. Static sites take no
  upgrades (400).

| Variable | Default | |
|---|---|---|
| `MOSHPIT_API_KEY` | | the edge account's key; required to issue leaves |
| `MOSHPIT_REGISTRY_BASE` | `https://pit.moshcode.sh` | |
| `C0MPUTE_GATEWAYS` | | seed gateways, comma-separated (`http://host:7777`) |
| `C0MPUTE_TRUSTED_GATEWAYS` | | more gateways of ours, served without verification |
| `C0MPUTE_VERIFY_ALL` | off | `1`: verify our own gateways too |
| `EDGE_CHUNK_DIR` | `$EDGE_CERT_DIR/chunks` | verified chunk cache (1 GiB); `off` disables |
| `C0MPUTE_REFRESH_SECONDS` | `30` | probe round: /healthz plus a HEAD per gateway and recent app |
| `C0MPUTE_PROBE_TIMEOUT_MS` | `4000` | one probe's timeout |
| `C0MPUTE_HEADERS_TIMEOUT_MS` | `4500` | how long a gateway may take to start answering before the next is tried |
| `C0MPUTE_NODES_URL` | `https://c0mpute.com/api/nodes` | gateway discovery; empty disables |
| `EDGE_CERT_DIR` | `/var/lib/moshpit/c0mpute-edge` | |
| `EDGE_HTTPS_PORT` / `EDGE_HTTP_PORT` | `443` / `80` | `EDGE_HTTP_PORT=0` disables http |
| `EDGE_HOST` | `::` | listen address (`127.0.0.1` behind a router) |
| `EDGE_PROXY_PROTOCOL` | off | `1`: expect a PROXY protocol header (v1 or v2) on https |
| `EDGE_FALLBACK` | | `host:port` to splice every TLS connection that is not a c0mpute name to |

It wants 80 and 443 to itself: run it on its own box or address, not behind the
origin nginx (which would answer with its own default certificate).

**Sharing :443 with an origin.** On a box whose :443 already belongs to an SNI
router (nginx `stream {}` with `ssl_preread`), the router cannot know which
Moshpit names are c0mpute sites, since any holder can point one at c0mpute at
any time. Route every Moshpit-shaped name the router has no other route for to
the edge, and give the edge the old destination as `EDGE_FALLBACK`. The edge
reads the PROXY header and the ClientHello's server name without terminating
anything, terminates TLS only for names the registry says are c0mpute sites,
and splices every other connection to the fallback byte for byte, PROXY header
included, so names the box serves itself answer exactly as before. Over plain
http a name that is not a c0mpute site gets `421 Misdirected Request` (a
site's own missing page is a 404), so the box's :80 server can intercept the
421 and do what it did before, such as parking the name:

```
EDGE_HOST=127.0.0.1
EDGE_HTTPS_PORT=8456
EDGE_HTTP_PORT=8457          # the box's :80 server proxies Moshpit names here
EDGE_PROXY_PROTOCOL=1
EDGE_FALLBACK=127.0.0.1:8444 # the router's old default backend
```
`systemd/moshpit-c0mpute-edge.service` runs it with its variables in
`/etc/moshpit/c0mpute-edge.env`. Several edges behind one `MOSHPIT_C0MPUTE_EDGE`
hostname (several A/AAAA records) is how it gets redundancy.

## Gateway

`nginx/moshpit-gateway.conf` — there is no `ssl_certificate` directive anywhere
in it, which is the point. Requires `ngx_stream_module` with `ssl_preread`
(already compiled into stock Debian/Ubuntu nginx).

```sh
node scripts/gen-upstreams.ts   # writes the SNI->origin map, reloads nginx
```

The map is regenerated on a timer rather than looked up per connection, so the
registry is not on the path of every TCP handshake.

## Parking (a name that is claimed but points nowhere)

`nginx/moshpit-parking.conf` — the block that answers for names with no origin.

A claimed name with no target resolves to an address rather than NXDOMAIN,
because it is a name waiting to be pointed somewhere rather than an error. That
address has to answer, and until now it did not: it was the gateway host, which
is a Railway deployment, and Railway routes by an explicit list of custom
domains. A Moshpit ending can never be on that list, so the edge answered every
parked name with its own 404 before the request reached any app of ours:

```sh
curl -L http://scrambled.eggs/      # 301 -> https, then Railway's "Not Found"
```

This block turns the `Host` back into a name and 302s to that name's page in the
Pit. Install it on the box the resolver parks names at:

```sh
cp nginx/moshpit-parking.conf /etc/nginx/conf.d/
nginx -t && systemctl reload nginx
```

and point the resolver's gateway at that box — `MOSHPIT_GATEWAY_HOST`, or
`MOSHPIT_GATEWAY_A` / `MOSHPIT_GATEWAY_AAAA` to pin the addresses directly.

It claims names with a regex `server_name` rather than being a `default_server`,
because a box worth hosting parking on already has one — the userdir vhost, the
ACME responder — and a second is `nginx -t` failing with "a duplicate default
server", which blocks every later reload including certbot's. nginx tries a
regex only after every exact and wildcard name and before the default server, so
existing vhosts keep their own traffic and parking still catches what nothing
else claimed.

It stays on port 80 for the reason `moshpit-origin.conf` gives at length: a
parked name has no key and no pin, so a redirect to HTTPS trades a working page
for an unverifiable certificate. `/.well-known/acme-challenge/` is carved out to
the usual webroot, since the same regex matches ordinary two-label domains and
an http-01 challenge must not be redirected. Those clearnet domains are sent to
the Pit's front door rather than to a name page — real TLDs are claimed as
endings too, and silently redirecting a domain that already works is
indistinguishable from a hijack.

## Caddy local-service template

The gateway above is for reaching other people's names. `caddy/Caddyfile` is
for the opposite case: services running on *this* machine that you want
reachable under a suffix you own. A moshpit wildcard DNS record
(`*.chovy.hacker`, set alongside your pin at
[app.moshcode.sh/pit/dns](https://app.moshcode.sh/pit/dns)) points every
subdomain at this machine's address; Caddy answers TLS for each of them and
reverse-proxies to a local port. Every subdomain defaults to
`localhost:8080`; individual names are overridden to other ports with a
two-line `handle` block, either in the template or as a drop-in under
`/etc/caddy/moshpit.d/`.

The certificate comes from Caddy's internal CA, for the same reason the proxy
mints its own root: the CA/Browser Forum ban leaves no public option, so the
trust anchor is a key that never leaves the machine. Trust it in your browser
once, exactly as with `~/.moshpit/ca/ca.crt`.

```sh
sudo cp caddy/Caddyfile /etc/caddy/Caddyfile   # or merge the block into yours
sudo mkdir -p /etc/caddy/moshpit.d             # per-service overrides live here
sudo systemctl reload caddy                    # or: caddy reload
```

To host another suffix, copy the site block and replace the name — the
template marks the spots. To route one subdomain elsewhere, see
`caddy/examples/app.chovy.hacker.caddy`. The nginx config is untouched by any
of this: it terminates nothing and never sees these connections.

## Post-quantum status

- **Key exchange** — `X25519MLKEM768`, free from OpenSSL 3.5+ and on by default
  in current Chrome and Firefox. This is the leg that matters, because
  harvest-now-decrypt-later only threatens confidentiality.
- **Authentication** — a normal certificate chain is authenticated by RSA or
  ECDSA signatures, which Shor's algorithm breaks. A pin is authenticated by a
  hash; Grover's only halves preimage resistance, so SHA-256 still leaves ~128
  bits. **The pinning design is already post-quantum on the authentication side,
  with no ML-DSA and no chain bloat.**

Because both ends of the trust decision are ours, server keys can move to ML-DSA
whenever we like — no CA, no root program, no CA/B ballot. Browsers don't
support PQ signatures in TLS yet, but the proxy terminates for the browser, so
the proxy↔origin leg can run ML-DSA before the public web can.

### It is on by default, and that is measured

The proxy configures no groups at all — the origin leg uses Node's defaults.
On Node 24 against OpenSSL 3.5 those defaults already put the hybrid first and
send a real ML-KEM key share in the first flight. Read off the wire from the
ClientHello the proxy actually sends:

```
supported_groups: X25519MLKEM768, x25519, secp256r1, x448, secp384r1, ...
key_share sent  : X25519MLKEM768(1216B), x25519(32B)
```

### The gap was that nobody could tell when it didn't happen

An origin on OpenSSL 3.0–3.4 — what Ubuntu 22.04 and 24.04 still ship — has no
ML-KEM, so the handshake silently falls back to `x25519` and succeeds. The
session is fine against every adversary that exists today and decryptable by one
that doesn't yet. Nothing said so, which made the guarantee unobservable.

Every upstream leg is now classified and counted:

```
[proxy] ok scrambled.eggs (registry) TLSv1.3 hybrid-pq
[proxy] warn old.eggs: origin has no ML-KEM, fell back to classical/X25519
...
[proxy] 41 post-quantum, 3 classical
```

`MOSHPIT_PROXY_REQUIRE_PQ=1` turns the fallback into a refusal. **Leave it off
until the counters say the grid is ready** — switching it on today takes every
pre-3.5 origin offline.

Node exposes no binding for `SSL_get_negotiated_group()`, so the group is read
through `getEphemeralKeyInfo()`, which cannot represent a hybrid KEM and returns
`{}` for one while naming any classical group. That is an inference from an
absence, so it is never trusted on faith: two loopback handshakes at startup
prove both halves of the mapping, the result is printed, and enforcement refuses
to engage if the proof fails. See `lib/pq.ts`.

## Why Node and not Bun

The rest of the Moshpit stack is Bun. This is not, and the reason is specific
rather than aesthetic. Bun 1.3.14 cannot do dynamic SNI:

- `tls.createServer({ SNICallback })` — **the callback is never invoked.** Bun
  silently serves the default certificate instead, or fails the handshake if
  there isn't one.
- `new TLSSocket(sock, { isServer: true, secureContext })` — never completes the
  handshake, so peeking the ClientHello and wrapping the socket by hand doesn't
  work either.
- A single wildcard certificate is not a way out: `*.moshpit` is a wildcard
  directly beneath a TLD and every TLS stack rejects it, by the same rule that
  makes `*.com` invalid.
- `getPeerCertificate()` returns a stub with no `raw`, so there is nothing to
  compute a pin from.

A proxy that mints a certificate per name needs all of the above. Node 24
supports every part of it and runs the TypeScript directly via type stripping,
so there is no build step. If Bun's `node:tls` catches up, this moves back.

## Known limitations

- **ALPN is forced to `http/1.1`.** Raw bytes are piped between two independent
  TLS sessions, so the protocol must match on both ends, and the origin's choice
  isn't known until after the browser's handshake has committed. Mirroring it
  properly means probing the origin from `SNICallback` and answering
  `ALPNCallback` from cache. HTTP/3 would not survive a TCP proxy regardless.
- **iOS** needs the profile installed *and* a second toggle under Settings →
  General → About → Certificate Trust Settings.
- **Android 7+** does not trust user-installed CAs for app traffic by default.
  Browsers generally honour them; apps won't.
- **TOFU is off by default.** `MOSHPIT_PROXY_TOFU=1` accepts the first key seen
  for a name and holds it against later substitution. It is a rollout aid for
  bringing up a grid before the registry serves pins — not a security model.

## Tests

```sh
npm test        # node --test tests/*.test.ts
```

27 tests. The ones that matter are in `tests/proxy.test.ts`: they stand up a
real origin over real TLS and check that a vouched-for key gets through and a
substituted one is refused before any request byte leaves the machine.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Apache rather than MIT for a specific reason: this is protocol code meant to be
reimplemented — TronBrowser performs the same pin verification independently —
and Apache-2.0 carries an explicit patent grant where MIT is silent. Implement
the pin scheme however you like; the NOTICE covers naming.

Security policy and the trust model behind the local CA: [SECURITY.md](SECURITY.md).

## Resolving Moshpit names on a machine (`systemd/`)

`systemd/moshpit-dns.service` and `systemd/00-moshpit.conf` are the deployed
resolver setup, kept here because they were previously configured by hand on
each box and existed in no repository.

```sh
cp systemd/moshpit-dns.service /etc/systemd/system/
cp systemd/00-moshpit.conf     /etc/systemd/resolved.conf.d/
systemctl daemon-reload && systemctl enable --now moshpit-dns
systemctl restart systemd-resolved
```

The bridge runs as this machine's **primary** resolver, with no list of Moshpit
endings anywhere. That is not a shortcut — a per-TLD list cannot be made to work:

- **It does not scale.** `moshcode dns install --write` emits every claimed
  ending as a routing domain — 5,661 of them on one line. systemd-resolved caps
  search domains near 1090 and drops the rest alphabetically, logging thousands
  of `Failed to add search domain '~zoology': Argument list too long`. Endings
  past the cut are configured on disk and absent from the resolver.
- **Curating the list does not fix it either.** A routing domain selects a
  *scope*, and a scope tries its servers in order. With an upstream resolver in
  the same scope, `.hacker` goes there first, comes back NXDOMAIN, and
  systemd-resolved treats that as final — the bridge is never asked.

Sending every query to the bridge removes both problems. It answers Moshpit
names from the registry and forwards everything else upstream (`mode=clearnet`:
the ordinary internet owns any name it can answer; the registry is a backfill).

The drop-in is named `00-` so it is read first: systemd-resolved appends `DNS=`
in filename order and uses the first server, rotating only on *failure* — never
on NXDOMAIN. So any pre-existing resolvers stay listed as a genuine fallback for
if the bridge stops, rather than shadowing it.

**Do not set `MOSHPIT_DNS_CATCHALL=1` here.** It parks every unresolved name on
the registry's parking address, which on a machine's own resolver means
`github.com` resolves to a parking page. Correct startup logs say `mode=clearnet`.
If clearnet names start resolving to a `69.46.46.x` address, check for a stray
`moshcode dns start` bound to `127.0.0.1:5354` — a loopback bind beats the
service's `0.0.0.0` bind and wins every local query.
