# 20260522-0000-registry-center Registry-center: node enrollment + centralized peer/IPAM

- **status**: rejected
- **createdAt**: 2026-05-22 (pending exact time)
- **approvedAt**: (pending)
- **relatedTask**: 20260522-0000-registry-center-node-integration

## Context

### Existing control-center protocol

`docs/control-center.md` already defines a pull-only reverse API:

- Node POSTs `/api/v1/nodes/{node_id}/config`, `/status`, `/report` over
  HTTPS with a bearer token. NAT/firewall friendly.
- `/config` carries `cursor` plus `state.{settings,users,iptables}.hash`;
  server returns the smallest correct patch.
- **Source tagging** is the safety invariant: every user / iptables row
  carries `source ∈ {local, control, wg-driver}`. The control reconciler
  only touches `source=control`. Local rows are off-limits regardless of
  `mode` or operator `conflict_policy`.
- `node_id` is operator-supplied (`NSP_CONTROL_NODE_ID`); there is no
  registration handshake — the first `/config` is implicit registration.
- The protocol does **not** manage WG peers today. Peers live in
  `crates/wg-driver`, are user-scoped, and carry `id`, `user_id`,
  `public_key` (X25519), `allowed_ip` (IPv4 from `wg_subnet`), optional
  `psk`, `endpoint`, `keepalive`, `label`. IPAM is node-local. Keypair is
  either client-supplied or node-generated (`PeerSecrets::private_key`
  returned once).

### Node-side client

`crates/nsp/src/control.rs` is the node-side poller. It owns the cursor,
hashes the three sections, drives the reconciler, and exposes
`nsp::control::report(issue)` for event-driven `/report` push.

### What the user wants

> 增加一个注册中心的功能: 由中心直接管理和同步所有节点的 peer; 启动向注册中心注册节点;
> 注册节点管理和生成; 配置由注册中心推送, 以配置中心的配置为准.

The user has additionally instructed: **do not preserve backwards
compatibility for nodes already running the old control-center
protocol.** The new shape may break wire compatibility with currently
deployed nodes; operators will redeploy.

### Decisions already reached

| # | Question | Decision | Rationale |
|---|---|---|---|
| D1 | Extend or replace control-center protocol? | **Extend.** Add explicit registration + a `peers` section; keep pull-only model and source tagging. | User picked option A. Cursor/hash machinery and source tagging are load-bearing and worth reusing. |
| D2 | Peer ownership model | **P1 — center is authoritative.** Center owns global peer view and IPAM. Node `/api/users/:id/peers` create path may still produce `source=local` peers but center never touches them. | P2 is telemetry-only and does not satisfy "center is authoritative"; P3 breaks the cross-node client roaming story by giving each (user, node) pair a different pubkey/IP without a coordinating authority. Codex second opinion concurred. |
| D3 | Multi-node same-user pubkey/IP | **One per `(user, node)` pair.** Center allocates a distinct IP and stores a distinct pubkey per pairing. | Sharing one pubkey across nodes requires either pushing the client private key to multiple nodes (breaks "private key never leaves client") or single-node compromise → global compromise. Per-pair isolation scopes rotation/revocation. Client gets N configs — that is WireGuard's native model. |
| D4 | Client keypair generation | **Client generates keypair locally; uploads pubkey to center; center allocates IP and pushes the peer record to the node.** | Center-side keypair generation puts the private key on a server. Node-side keypair generation does not fit a center-authoritative model. Client-side generation keeps the private key on the user device end-to-end. |
| D5 | Node ID lifecycle | **Center signs and issues `node_id`.** No operator-supplied IDs. Old `NSP_CONTROL_NODE_ID` is removed. | Per user instruction, no backwards compatibility for pre-existing operator-supplied IDs. |
| D6 | Peer `source` field | **Add `source ∈ {local, control}` to peers.** Symmetric with user/iptables. Local-created peers stay local; center-issued peers are `control` and are read-only to the local admin API. | Preserves the existing source-tagging safety property and keeps the local admin path usable in offline / mixed scenarios. |
| D7 | Behavior when `NSP_CONTROL=false` | **Unchanged.** Node continues local IPAM and local peer creation exactly as today. The new model only activates when the registry client is enabled. | Single-node deployments must keep working without an external dependency. |
| D8 | IPAM split | **Center slices `wg_subnet` per node and pushes via existing `settings.wg_subnet`.** No new IPAM channel. Peer `allowed_ip` is filled by the center inside each node's slice. | Reuses the existing settings push pipeline. Zero new mechanism. |
| D9 | Registration endpoint shape | **Standalone `POST /api/v1/nodes/register`** (not a piggyback field on `/config`). Returns `{node_id, token, cursor: null}`. Subsequent `/config` uses the issued ID and token. | With D5 removing operator-supplied IDs, registration is a distinct lifecycle event and deserves a distinct endpoint. No legacy `/config`-as-registration path to preserve. |
| D10 | Config push latency + delivery guarantee | **SSE wake channel + `/config` pull fetch (feature-gated); cursor is the ACK.** Node opens an outbound SSE stream to the center; center pushes a lightweight `config_changed { cursor }` doorbell; node then GETs `/config` (the full cursor/hash/reconcile/source-tagging path is unchanged). Delivery is **not** guaranteed by SSE and does not need to be — it is guaranteed by the cursor convergence loop: the node echoes its applied cursor on every `/config` and `/status`, and the center treats `node_reported_cursor == current_cursor` as the delivery ACK. Periodic pull remains the floor when SSE is down. | SSE is node-initiated outbound, so it is equally NAT-friendly — the earlier "server-push breaks NAT" note was wrong. The doorbell carries only a signal (with target cursor for node-side dedupe), never config, so it can be lossy at zero correctness cost; the existing cursor mechanism supplies the ACK and final consistency. |
| D11 | PSK rotation | Peer record carries `psk_valid_from: <unix_ts>`. Node holds both old + new PSK; switches at `psk_valid_from`. Client picks up the new PSK on its own pull cycle. | Closes the handshake-break window when both ends rotate at different times. |
| D12 | Peer endpoint / keepalive ownership | **Center.** Node reports its own `public_host` and `wg_listen_port` during `/register` and at re-register or change; center stamps the per-peer `endpoint` value (server-side endpoint, for the client config) and policy-driven `keepalive`. | Endpoint is a global view concern: only the center can derive "client X should hit node Y at host:port." Keepalive is operator policy. |

## Proposal

The work splits along five concerns. Each gets one or more sub-tasks
(REG-002, REG-003, …) when this plan is approved; 20260522-0000-registry-center-node-integration tracks the
umbrella effort.

### 1. Registration handshake (`POST /api/v1/nodes/register`)

Request (node → center):

```json
{
  "version": "0.2.0",
  "hostname": "edge-tokyo-1",
  "public_host": "edge1.tokyo.example.com",
  "wg_listen_port": 51820,
  "capabilities": ["wg", "ss", "proxy", "iptables", "quic-tun"],
  "bootstrap_token": "<one-time, configured via NSP_REGISTRY_BOOTSTRAP_TOKEN>"
}
```

Response (center → node):

```json
{
  "node_id": "node-01HZ...",
  "token": "<long-lived bearer for /config, /status, /report>",
  "cursor": null
}
```

- One-time `bootstrap_token` is configured per node out of band; center
  validates it, mints a long-lived `token`, persists the issued
  `node_id`, and rotates `bootstrap_token` to single-use status.
- Issued `(node_id, token)` is stored on the node in
  `server_config.registry_node_id` / `registry_token` (encrypted at rest
  with the master key — same path as existing secrets).
- Re-registration (token rotation, host change, lost ID) is the same
  endpoint with the same `bootstrap_token` flow; the center may refuse
  if the slot is occupied unless `force: true` is set in the request.

### 2. Peers section in `/config`

`/config` request gains a fourth section in `state`:

```json
"peers": { "count": 12, "hash": "9af1..." }
```

Hash recipe (same family as `users.hash`):

```
sha256("peers\n" || ⊕ for p in peers (sorted by id):
       p.id || "\n" || p.user_id || "\n" || base64(p.public_key) || "\n"
       || p.allowed_ip || "\n" || enc(p.psk_b64) || "\n"
       || enc(p.endpoint) || "\n" || enc(p.keepalive)
       || "\n" || p.psk_valid_from || "\n")
```

Only `source=control` peers contribute (mirrors users hash).

`/config` response gains:

```json
"peers": [
  {
    "id":              "01HZ...",
    "user_id":         "01HZ-alice",
    "public_key":      "<base64 32B>",
    "allowed_ip":      "10.255.1.7",
    "psk":             "<base64 32B|null>",
    "psk_valid_from":  1748908800,
    "endpoint":        "edge1.tokyo.example.com:51820",
    "keepalive":       25,
    "label":           "alice-laptop"
  }
]
```

Same `mode: merge|replace` and `conflict_policy` semantics as `users`.
Delta shape (`{upsert, delete}`) also accepted.

### 3. Peer source tagging in the WG driver

- Add `source: PeerSource { Local, Control }` to the peer DB row
  (`db/migrations/<NNNN>_peer_source.sql`).
- Local admin API (`/api/users/:id/peers`) creates `Local`; refuses
  PATCH/DELETE on `Control` rows with `403 Forbidden`.
- `wg-driver` reconciler treats both sources identically when applying
  to the data plane; only persistence + API treat them differently.
- Peer-id collisions across sources are refused (mirror existing user
  behavior) and surfaced via `/report` with a new code
  `peer_id_conflict_local`.

### 4. Centralized IPAM (per-node slice)

- Center maintains a global subnet (e.g. `10.255.0.0/16`) and slices it
  per node (e.g. `10.255.1.0/24` for node A, `10.255.2.0/24` for node
  B). The slice is pushed to the node via the existing
  `settings.wg_subnet` channel — no new wire field.
- Node-local IPAM continues to exist but, when the registry client is
  active, allocates strictly within the pushed slice. Local peers
  (`source=local`) compete with control peers in the same slice; center
  is informed of node usage by hash drift on `/status` (no separate
  reservation channel for v1).
- A node-id-keyed reservation table on the center is sufficient to
  guarantee global non-overlap of `allowed_ip` for `source=control`
  peers; local peers are the operator's concern within their slice.

### 5. Client keypair flow (out-of-band of /config)

The center exposes (server-side; not implemented in nsp itself) a
**client onboarding endpoint** where a user device:

1. Generates an X25519 keypair locally.
2. POSTs `{user_id, node_id, public_key, label?}` to the center.
3. Receives `{allowed_ip, server_public_key, endpoint, keepalive,
   psk_b64?}` and assembles its own `wg-quick` config.

Center then records the peer and includes it in the next `/config`
response for the target node. The node sees a new control peer on its
next poll cycle (`<= 60s` worst case, sooner if center sets
`config_pending`).

This endpoint is **out of scope for the node-side work tracked by
20260522-0000-registry-center-node-integration**; it lives on the registry server. The plan documents it for
completeness but the deliverable here is the node + protocol contract.

### 6. PSK rotation window

- `psk_valid_from: <unix_ts>` on each peer record.
- When the node sees a new `psk` value with `psk_valid_from > now()` it
  loads the new key into a "pending PSK" slot, keeps the old one active,
  and switches at the cutover.
- When `psk_valid_from <= now()` the new key activates immediately (same
  behavior as today).
- Old key is dropped from the data plane the moment the new key
  activates; no third-state held.

### 7. Removing `NSP_CONTROL_NODE_ID`

- Delete the env / CLI / TOML knob.
- Replace with `NSP_REGISTRY_BOOTSTRAP_TOKEN` (one-time token, used by
  `/register`).
- Existing `NSP_CONTROL_URL` and `NSP_CONTROL_TOKEN` are repurposed: URL
  unchanged; `NSP_CONTROL_TOKEN` removed (issued by `/register`).
- `nsp` refuses to start with the registry client enabled if no
  `(node_id, token)` is persisted AND no bootstrap token is supplied.
- Migration: documented as **redeploy required**; no in-place upgrade
  path for nodes that were on the operator-ID model.

### 8. Documentation

- `docs/control-center.md` is updated end-to-end to v2 of the protocol:
  - New `/register` section.
  - `peers` added to all examples (`/config` request hashes, response
    sections, decision tree).
  - `node_id` description rewritten (center-issued, not operator-set).
  - Conflict policy table extended with peers.
  - Audit log entries for `control.peer.{create,update,delete}`.
- Update `README.md` "Reverse API (control center)" section to describe
  the registration flow.
- Update `crates/nsp/src/cli.rs` flag table in `README.md`.

## Risks

- **Wire break for deployed control-center users.** Per user
  instruction, no backwards compatibility. Mitigation: ship a release
  note and bump major version (`0.x.y` → `0.(x+1).0`) so consumers know
  to redeploy together with their center.
- **Center failure modes.** If the registry server is unreachable for
  long periods, control peers go stale but stay installed (no expiry on
  no-poll). New peer onboardings are blocked until the center recovers.
  Local peers are unaffected (this is the load-bearing property of
  D6/D7).
- **IPAM drift between center reservation and node-applied state.** A
  node restart that clears local DB during an outage could lose track of
  control peers. Mitigation: the next `/config` after recovery sends a
  Full snapshot under `mode: replace` and the node re-applies; cursor
  reset is the documented escape hatch.
- **PSK rotation under partition.** A node offline at the moment a PSK
  is rotated picks up both old + new from the next snapshot. With
  `psk_valid_from` it still cuts over at the correct wall-clock instant
  (assuming bounded clock skew). Clock-skew tolerance is **out of scope
  for v1** — operators must run NTP.
- **Source-collision attack surface.** Existing user / iptables
  collision rules already block control from overriding local. Peers
  must mirror this exactly; otherwise a malicious center could seize a
  local peer's `id`. Implementation must reuse the same enforcement path
  (REG-003 will use the same `users_skipped_local` counter family,
  renamed to a `_skipped_local` suffix per resource).
- **`config_pending` trigger storm.** If a misbehaving center sets
  `config_pending: true` on every `/status` response, the node spins.
  Mitigation: node-side rate limit on `config_pending`-induced fetches
  (min 5s between such fetches).
- **Removed compat with operator-ID nodes.** Anyone on the current
  control-center protocol cannot upgrade in place; this is by design but
  must be loud in release notes.

## Scope

### In scope (20260522-0000-registry-center-node-integration umbrella → split on approval)

| Sub-task | Area | Estimate |
|---|---|---|
| REG-002 | `/register` endpoint + bootstrap-token flow + `(node_id, token)` persistence | M |
| REG-003 | `peer.source` migration + admin API source-boundary enforcement + collision counters | S |
| REG-004 | `/config` peers section: request hash, response shape, full + delta, reconcile + audit | M |
| REG-005 | Node-side IPAM update to honor pushed `wg_subnet` slice when registry active | S |
| REG-006 | `psk_valid_from` two-phase activation in wg-driver | S |
| REG-007 | SSE wake channel: node-side outbound SSE client (`config_changed { cursor }` doorbell → immediate `/config` fetch), `Last-Event-ID` reconnect, dedupe-by-cursor, rate limiter, and clean fallback to periodic pull when the stream is down. Feature-gated; skipped entirely when latency requirement is "minutes" (see open question O1). | M |
| REG-008 | Remove `NSP_CONTROL_NODE_ID` + `NSP_CONTROL_TOKEN`; introduce `NSP_REGISTRY_BOOTSTRAP_TOKEN`; update CLI/env tables | XS |
| REG-009 | Documentation: `docs/control-center.md` v2, `README.md`, `nsp.example.toml` | S |
| REG-010 | Integration tests against a mock registry: register → first /config with peers → delta → PSK rotation → mode: replace | M |

S = small (≤ 1 day), M = medium (1–3 days), XS = trivial.

### Out of scope

- **Registry server implementation.** This plan covers the node side
  and the protocol contract. Center-side code lives in a separate
  repo / plan; the protocol doc gives that repo enough to implement
  against.
- **Client onboarding UI / portal.** The "user device generates keypair,
  POSTs to center" flow is documented in the protocol but not
  implemented here.
- **TLS-bound tokens / mutual auth.** Bearer tokens only, same as today.
- **Multi-tenant / multi-center node.** A node talks to one registry.
- **Peer migration between nodes** (move user A from node 1 → node 3
  without re-onboarding the client). Out of scope for v1.
- **Backwards compatibility with operator-ID protocol.** Removed by D5.

## Alternatives

These were considered and rejected; recorded for context.

- **B. Build a parallel registry protocol alongside control-center.**
  Rejected (D1, A): two overlapping reverse-API protocols on the same
  binary is more surface area than the merged design.
- **C. Replace control-center entirely with a new protocol.** Rejected
  (D1, A): even though backwards compat is not required, the existing
  cursor/hash/source-tagging design is correct and worth keeping —
  there is no design reason to throw it out.
- **P2. Node-authoritative peers, center mirrors.** Rejected (D2):
  user explicitly asked for "center is authoritative." This shape is
  telemetry, not configuration sync.
- **P3. Center owns placement matrix, node generates pubkey.**
  Rejected (D3, D4): every node generates a different pubkey for the
  same user, so one client config cannot roam across nodes; there is
  no central pubkey to give the user device.
- **Center generates client keypair and ships private key.** Rejected
  (D4): private key transiting the server is a hard line for
  privacy-sensitive operators.
- **Carry the config itself over a WebSocket / SSE message body**
  (center → node, full push). Rejected: this would require
  re-implementing ACK, retransmit, ordering, and dedupe on the push
  channel, and reconciling all of that with the cursor semantics —
  duplicated, conflicting machinery. The chosen design (D10) uses the
  long-lived connection only as a lossy doorbell and keeps config
  transfer on the idempotent `/config` pull path.
- **Reject any server-initiated push as "breaks NAT".** This was my
  original (incorrect) rejection. SSE and WebSocket are both
  node-initiated *outbound* long-lived connections; once established
  the center can stream down them without reaching into the node.
  They are exactly as NAT/firewall friendly as the existing pull. The
  real tradeoff is push latency vs. the center holding N connections
  + heartbeats + reconnect — see D10.
- **WebSocket instead of SSE for the wake channel.** Deferred, not
  hard-rejected. Config push is a one-way center → node concern
  (node → center already has `/status` + `/report`), which is exactly
  SSE's shape: plain HTTP, built-in `Last-Event-ID` reconnect, friendly
  through reverse proxies and the existing rustls path. WebSocket earns
  its extra complexity only if a future need for bidirectional realtime
  (e.g. center issues a one-shot command and awaits a receipt on the
  same socket) appears; no such need exists in v1.

## Open Questions

- **O1. Config-effect latency requirement.** Decides whether the SSE
  wake channel (REG-007) ships in v1 or is deferred:
  - **A — seconds** (kick/emergency revoke must take effect promptly):
    build the SSE wake channel in v1.
  - **B — minutes acceptable** (routine peer add/remove, config edits):
    v1 ships pure pull; REG-007 becomes a later increment that does not
    block the main line.
  Either way the delivery ACK is the same (cursor convergence, D10);
  only the doorbell timing differs. **Awaiting user decision.**

## Annotations

- 2026-09-29: superseded by [20260928-1331-managed-node-mode](20260928-1331-managed-node-mode.md), which reuses decisions D1-D12 where marked "(RC-Dn)".
