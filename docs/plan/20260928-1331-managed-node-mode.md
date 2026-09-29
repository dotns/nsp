# 20260928-1331-managed-node-mode Managed node mode: center-authoritative users, credentials and settings

- **status**: implementing
- **createdAt**: 2026-09-28 13:31
- **approvedAt**: 2026-09-29 (the owner replied "proceed")
- **relatedTask**: 20260928-1331-managed-node-mode

Supersedes [20260522-0000-registry-center](20260522-0000-registry-center.md),
which covered node enrollment and WireGuard peers only. Its decisions
D1-D12 are carried over below where marked "(RC-Dn)".

## Context

### How "standalone" and "controlled" differ today

The same binary runs both ways; two independent switches decide:

- `control.enabled` (`NSP_CONTROL`) starts the outbound poller that
  POSTs `/config`, `/status`, `/report` to a center.
- `security.api` (`enabled` | `readonly` | `disabled`) sets the local
  admin surface; it is node-local and invisible to the center.

`docs/api-lockdown.md` recommends `readonly` or `disabled` plus
control as the fleet posture.

### What the control protocol can manage

| Resource | Carried by `/config` | Owner rule |
|---|---|---|
| Users | `id`, `name`, `note` only | `source` tag: `local` rows are API-owned, `control` rows are reconciler-owned |
| iptables rules | yes | `source` tag, same split |
| Settings singleton | `domain`, `wg_subnet`, `ss_listen_port`, `wg_listen_port` | both sides write; the center's value wins on its next tick |
| SS / WG / proxy grants and credentials | no | local API only |
| Per-user SS port, SS / WG rate limits | no | local API only |
| WG peers, IPAM, QUIC tunnel PSKs | no | local API and node-local IPAM |
| `expires_at` | no | local API only |
| DNS, split-tunnel settings | no | local API only |

Consequences:

1. **Managed users are unusable in the recommended posture.** The
   snapshot creates user shells, but credentials can only come from the
   local API, which `readonly` / `disabled` blocks.
2. **Ownership is inconsistent.** `PATCH` / `DELETE /api/users/:id`
   reject `control` rows, but every enable / rotate / rate / tunnel
   endpoint accepts them, so control-owned users get locally owned
   credentials the center never sees.
3. **Settings are double-written.** A local edit to a center-managed
   field is silently reverted on the next hash drift.
4. **Clients cannot be served from the center.** It knows neither the
   secrets nor the node's public endpoints and server keys.
5. **nsp-center cannot hold secrets yet**: master-key sealing is not
   wired (see nsp-center `docs/operations.md`).

### Relevant state on the node

- `users(id, name, note, source, expires_at, ss/wg/proxy_enabled)`
- `ss_credentials(user_id, psk_enc, port, rate_kbps)`: PSK generated on
  the node.
- `proxy_credentials(user_id, username, password_enc)`: generated on
  the node.
- `wg_peers(id, user_id, public_key, preshared_key_enc, allowed_ip,
  label, rate_kbps, tunnel_psk_enc, tunnel_enabled)`: IPAM is
  node-local; the server keypair lives in `server_config`.
- `settings`, `dns_settings`, `split_tunnel_settings`, `iptables_rules`.

## Proposal

### D-A. Two explicit deployment modes

- **Standalone** (control disabled): unchanged.
- **Managed** (node enrolled with a center): the center is the single
  authority for all *business* state. The node rejects business
  mutations from its local API with `409 managed_by_center`; reads
  stay available unless `security.api` locks them down.
- Business state: users, protocol grants and credentials, rate limits,
  expiry, WG peers and IPAM, QUIC tunnel PSKs, iptables user rules, and
  product settings (`domain`, `wg_subnet` slice, DNS, split tunnel).
- Host state stays node-local config (TOML / env / CLI): listen and
  bind addresses, TLS / ACME, master key, storage, backup, metrics,
  logging, `security.api`, obfuscation listener.
- The `source` column stays as a defence-in-depth invariant; in
  managed mode every business row is `control`.

### D-B. Enrollment (RC-D5, RC-D9)

- `POST /api/v1/nodes/register` with a bootstrap token the center
  issues per node from its admin API: single use, short-lived, stored
  only as a hash, consumed by a successful registration (O7). There is
  no center-wide bootstrap secret. The center issues `node_id` and a
  bearer token, persisted sealed on the node.
  `NSP_CONTROL_NODE_ID` / `NSP_CONTROL_TOKEN` are removed.
- Enrollment requires a node with no local business rows; `/register`
  is refused otherwise (O3). No in-place migration of standalone data.
- The register body and every `/status` carry the node's **service
  descriptor**: public host, SS / WG / SOCKS5 / HTTP / QUIC ports,
  WG server public key, SS server identity PSK, QUIC certificate pin,
  and capabilities. The center renders client configs from it (RC-D12).

### D-C. Rich user snapshot (replaces the separate `peers` section of RC)

Each user in `/config` carries its complete grant set, so one user is
one ownership, hash and delta unit:

```json
{
  "id": "01HZ...", "name": "alice", "note": null, "expires_at": 1767225600,
  "ss":    { "psk": "<b64 32B>", "port": 20001, "rate_kbps": 0 },
  "proxy": { "username": "alice-3f9c", "password": "<24 chars>" },
  "wg_peers": [
    { "id": "01HZ...", "label": "laptop", "public_key": "<b64>",
      "psk": "<b64|null>",
      "allowed_ip": "10.255.1.7", "rate_kbps": 0,
      "tunnel": { "psk": "<b64>" } }
  ]
}
```

- A missing grant means "disabled"; the node tears the protocol down
  for that user.
- The users hash covers every field above, including secrets, so any
  credential change is a content change. Delta `upsert` replaces the
  whole user; `delete` removes it and its grants.
- The node reconciles through the same drivers the local API uses
  today (SS reload, proxy reload, WG peer apply, tc rate rules, QUIC
  PSK resolver, expiry reconciler), so the data plane has one code
  path per protocol.
- Expiry is enforced on the node as today, so it holds during a
  center partition.

### D-D. Secret custody

- **SS PSK, proxy password, WG preshared key, QUIC tunnel PSK**: the
  center generates them (32 random bytes / 24 alphanumeric chars, the
  node's current formats), stores them sealed, and sends them over TLS.
  The node stores them sealed as today.
- **WG client private keys** never reach a server (RC-D4). The center
  UI generates the keypair in the browser and uploads only the public
  key; the center API also accepts a public key the end user supplies.
  This differs from standalone nsp today, where the node generates the
  client keypair when no public key is given, returns the private key
  once and never stores it (`resolve_client_keypair` in
  `crates/wg-driver`); the nsp SPA generates no keys.
- **Server-side keys** (WG server keypair, SS identity PSK, TLS / QUIC
  certificates) stay node-generated; only public material and the
  client-facing SS identity key are reported in the service
  descriptor.
- Prerequisite: nsp-center gains master-key sealing
  (`NSP_CENTER_MASTER_KEY`, XChaCha20-Poly1305, same scheme as nsp)
  before it stores any credential.

### D-E. IPAM and ports (RC-D8)

- The center slices a global WG pool per node (pushed as
  `settings.wg_subnet`) and allocates every peer's `allowed_ip` inside
  that slice. Node-local IPAM is used only in standalone mode.
- Users stay on the node's shared SS listener by default; the center
  assigns no port. It allocates a dedicated per-user SS port, from the
  node's port range reported in the service descriptor, only for a user
  that needs a rate limit or per-user traffic accounting, because the
  SS library counts and limits per listener, not per key (O6).

### D-F. Settings split

- Center-managed: `domain`, `wg_subnet`, DNS (`enabled`, upstreams,
  timeout), split tunnel (`enabled`, source, refresh interval, marks),
  QUIC obfuscation policy (`enabled`, `mode`, `max_conns`,
  `idle_timeout_secs`, `max_streams_per_conn`, Hello rate limits) (O4).
- Node-local: everything bound to the host (addresses, interfaces,
  every listen port including `ss_listen_port` and `wg_listen_port`,
  the SS port range, the obfuscation `listen` and loopback
  `upstream`). The node reports the effective ports in its service
  descriptor; they leave the center-managed settings (O10).
- The settings hash covers only the center-managed fields; the local
  API rejects writes to them in managed mode, removing the
  double-write.

### D-G. Delivery and latency (RC-D10)

- Grants, rotations and revocations must take effect within seconds
  (O1), so the first release ships the SSE doorbell from RC-D10: the node keeps an
  outbound SSE stream, the center sends `config_changed { cursor }`,
  and the node fetches `/config` at once. Cursor convergence stays the
  delivery ACK; periodic pull remains the floor when the stream is
  down.

### D-H. No protocol versioning (O5)

- No node is deployed under center management today, so the control
  protocol is rewritten in place under the existing `/api/v1` paths:
  no version bump, no compatibility layer, no dual-read of old fields.
  Old fields, env vars and code paths that the new protocol replaces
  are deleted, not deprecated.

## Risks

- **Secrets in the center.** The center becomes the highest-value
  target: it holds every user's SS / proxy / PSK secrets. Mitigation:
  sealing prerequisite, TLS-only transport, audit log on every issue /
  rotate, no plaintext in logs or `/status`.
- **Snapshot size.** Full snapshots now carry secrets for every user on
  a node. Delta sync keeps steady-state small; Full is only for
  bootstrap / reset.
- **Center outage.** Nodes keep serving their last applied state;
  onboarding and revocation wait for recovery. While the SSE stream is
  down, revocation latency falls back to the poll interval.
- **Partial apply.** One user's grant can fail (port collision, tc
  error) while others succeed. Per-user apply results must be reported
  through `/report` so the center can surface them. The cursor
  advances once the whole snapshot has been processed, so one failed
  user does not hold back the node; the center marks reported users
  as needing attention and fixes them with a new change (O8).
- **Behaviour change for current dual-channel users.** Mixed local +
  control business rows are no longer supported on a managed node.

## Scope

Work splits into tasks created on approval; the implementation
campaign creates one task record per work item in the repository that
owns it:

| # | Repo | Work | Size |
|---|---|---|---|
| 1 | nsp | Rewrite the protocol spec in `docs/control-center.md` + golden fixtures | M |
| 2 | nsp | Managed-mode switch, `/register`, bootstrap token, sealed identity, service descriptor, local business-write lock | M |
| 3 | nsp | Rich-user reconcile: SS / proxy / WG peers / tunnel PSK / rate / expiry through the existing drivers; per-user apply reporting | L |
| 4 | nsp | Settings split: DNS + split tunnel under center control; managed IPAM slice | M |
| 5 | nsp-center | Master-key sealing for stored secrets | S |
| 6 | nsp-center | Enrollment + bootstrap tokens, service-descriptor inventory | M |
| 7 | nsp-center | Grants model, secret issuance / rotation, IPAM and port allocation, rich-user snapshot builder + delta log | L |
| 8 | nsp-center | UI: grant editing, browser-side WG keygen, client config export (SS URL, proxy URL, WG conf, QUIC profile, QR) | M |
| 9 | nsp-center | Interop e2e: real nsp node + center, enroll → grant → client traffic → rotate → revoke | M |
| 10 | nsp + nsp-center | SSE doorbell: center stream endpoint, node client with reconnect, cursor dedupe and fetch rate limit | M |

Out of scope: end-user self-service portal, multi-center / multi-tenant,
peer migration between nodes, standalone → managed data migration.

## Alternatives

- **Keep the mixed model and add grants per source.** Rejected as the
  default: it keeps settings double-writes and makes every resource
  answer "who owns this field?". It remains possible later as an
  opt-in.
- **Separate `peers` / `ss` / `proxy` sections (RC shape).** Rejected:
  several hashes and delta logs per user, and a user delete must
  cascade across sections. Nesting grants under the user keeps one
  unit.
- **Node generates all secrets and reports them up.** Rejected: the
  center could not re-issue a config without a node round trip, and
  secrets would flow node → center over `/status`.
- **Center generates WG client keypairs.** Rejected (RC-D4): the
  private key would live on a server.

## Open Questions

(none; O1-O4 resolved, see Annotations)

## Annotations

User decisions, 2026-09-28:

- **O1 Latency: seconds.** Ship the SSE doorbell in the first release (D-G, scope 10).
- **O2 Strict.** Managed nodes reject all local business writes (D-A).
- **O3 Empty node required.** `/register` refuses a node with local
  business rows; no export / import tool (D-B).
- **O4 QUIC obfuscation policy moves to the center** (D-F).
- **O5 No compatibility.** No managed nodes are deployed; refactor the
  protocol in place without versioning or migration shims (D-H).
- **O6 Shared SS port by default.** Per-user SS ports are optional and
  assigned by the center only for rate limits or per-user accounting
  (D-E). Per-key accounting and limiting on a shared port is follow-up
  work through an upstream shadowsocks-rust change, tracked outside
  this plan.

User decisions, 2026-09-29 (the owner replied "proceed" after these
recommendations were presented):

- **O7 Per-node bootstrap tokens.** Single use, short-lived, issued by
  the center admin API; no `NSP_CENTER_BOOTSTRAP_TOKEN` (D-B).
- **O8 Cursor advances past per-user failures.** Failed users are
  reported through `/report` and surfaced by the center (Risks).
- **O9 WG client private keys stay in the browser.** The center can
  re-export a complete client config only when the user supplies the
  private key again, or after a rotation; the UI states this at first
  export. No `psk_valid_from`: WireGuard accepts one preshared key per
  peer, so a PSK rotation is a re-issue of the client config (D-C,
  D-D).
- **O10 Listen ports are node-local.** `ss_listen_port`,
  `wg_listen_port` and the SS port range come from node config and are
  reported in the service descriptor (D-F).
