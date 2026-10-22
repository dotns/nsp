# API Reference

## WireGuard QUIC obfuscation

WireGuard QUIC obfuscation is disabled by default. When enabled, the
server runs a UDP QUIC/TLS gateway in front of the WireGuard UDP socket
and peers opt in one at a time. All endpoints require the normal admin
JWT unless the API is globally disabled.

`GET /api/status` includes `deployment_mode`, which is `standalone` when the
durable enrollment state is `none` and `managed` while enrollment is pending
or complete. This value does not depend on center connectivity. On a managed
node, authenticated business mutations return `409` with
`{"code":"managed_by_center"}` when the local API is enabled.

Standalone `PATCH /api/settings` uses the normal 2 MiB JSON body limit.
Managed requests use the same limit for ownership classification; larger
bodies return `413` with `{"code":"payload_too_large"}` before any settings
change. Login retains its separate 64 KiB limit.

`ss_listen_port` and `wg_listen_port` in `GET /api/settings` report the
ports in use, which come from the node configuration (`NSP_SS_PORT`,
`NSP_WG_PORT` or the TOML file). `PATCH /api/settings` accepts the current
values and rejects any other value with `400`.

| Method | Path | Body | Response |
| --- | --- | --- | --- |
| `GET` | `/api/wg/quic/status` | none | `200 { "enabled": bool, "listen": string, "mode": "auto" \| "datagram" \| "stream", "active_slots": number, "cert_source": string }` |
| `POST` | `/api/users/:id/wg/peers/:peer_id/tunnel` | none | `201 { "psk": string, "profile": WgTunnelProfile }` |
| `DELETE` | `/api/users/:id/wg/peers/:peer_id/tunnel` | none | `204` |
| `POST` | `/api/users/:id/wg/peers/:peer_id/tunnel/rotate` | none | `200 { "psk": string, "profile": WgTunnelProfile }` |
| `GET` | `/api/users/:id/wg/peers/:peer_id/profile?mode=quic` | none | `200 WgTunnelProfile` |
| `GET` | `/api/users/:id/wg/peers/:peer_id/profile.png?mode=quic` | none | `200 image/png` QR payload for the profile JSON |
| `GET` | `/api/assets/nsp-quic-tun?target=x86_64-unknown-linux-musl` | none | companion binary download, or `404 { "code": "not-yet-released", ... }` until the target is bundled |

`target` currently accepts `x86_64-unknown-linux-musl` and
`aarch64-unknown-linux-musl`; other values return `400`.

`WgTunnelProfile`:

```json
{
  "endpoint": "nsp.example.com:443",
  "sni": "nsp.example.com",
  "alpn": "nspwg/1",
  "pin": "<sha256 leaf cert pin, omitted for public ACME trust>",
  "psk": "<base64 PSK, present only on enable or rotate>",
  "mode": "auto",
  "local": "127.0.0.1:51820",
  "wg_quick": "[Interface]\nPrivateKey = <client-private-key>\nAddress = 10.66.66.2/32\nMTU = 1280\n..."
}
```

The PSK is returned only by enable and rotate responses. A profile read
afterward omits it, so clients must persist the one-shot value locally.
Generated `wg_quick` profiles point WireGuard at the companion's local
UDP socket and set `MTU = 1280` to reduce QUIC datagram PMTU edge cases.

Capacity and rate limits come from `[obfuscation]`: `max_conns` bounds
active gateway connections, `hello_rate_per_ip_per_min` caps Hello
attempts per source IP, and `hello_rate_global_per_min` caps aggregate
Hello attempts. Denied attempts are surfaced through Prometheus result
labels (`denied_busy`, `denied_rate`, `denied_auth`).

## WG-002 multi-peer per user

WireGuard users can own multiple device peers. The user remains the
billing, traffic, and expiry unit; each peer has its own key material,
`allowed_ip`, optional admin label, traffic samples, and rate cap.

New peer-collection endpoints live under `/api/users/:id/wg/peers`:

| Method | Path | Body | Response |
| --- | --- | --- | --- |
| `GET` | `/api/users/:id/wg/peers` | none | `200 WgPeerDto[]` in `created_at ASC` order |
| `POST` | `/api/users/:id/wg/peers` | `{ "public_key"?: string, "label"?: string }` | `201 WgEnableResponse` with one-shot secrets |
| `GET` | `/api/users/:id/wg/peers/:peer_id` | none | `200 WgPeerDto` |
| `PATCH` | `/api/users/:id/wg/peers/:peer_id` | `{ "label": string \| null }` | `204` |
| `DELETE` | `/api/users/:id/wg/peers/:peer_id` | none | `204` |
| `POST` | `/api/users/:id/wg/peers/:peer_id/rotate` | `{ "public_key"?: string }` | `200 WgEnableResponse` with rotated secrets |
| `GET` | `/api/users/:id/wg/peers/:peer_id/traffic` | query `since`, `limit` | `200 WgTrafficResponse` for that peer |
| `GET` | `/api/users/:id/wg/peers/:peer_id/rate` | none | `200 { "kbps": number }` |
| `PUT` | `/api/users/:id/wg/peers/:peer_id/rate` | `{ "kbps": number }` | `204` |

Labels are optional, trimmed, and limited to 64 Unicode scalar values.
Blank or `null` labels clear the label. Use `PATCH` for label-only
updates after creation.

The per-user cap is configured by `wireguard.max_peers_per_user`
in `nsp.toml` and defaults to `5`. The value must be between `1`
and `64`. Adding a peer beyond the configured cap returns:

```json
{ "code": "wg-max-peers-exceeded", "cap": 5 }
```

Back-compat endpoints remain available:

* `POST /api/users/:id/wg` keeps the idempotent legacy behavior:
  it creates the first unlabeled peer when none exists, otherwise
  returns the oldest existing peer without secrets. If the request
  body includes `label`, the endpoint returns
  `400 { "code": "wg-label-not-supported-on-legacy-endpoint", ... }`;
  use `POST /api/users/:id/wg/peers` for labeled creation.
* `GET /api/users/:id/wg` returns the oldest peer for clients that
  still expect a single peer.
* `DELETE /api/users/:id/wg` deletes all peers for the user.
* `POST /api/users/:id/wg/rotate` remains for single-peer users;
  multi-peer users should rotate through
  `POST /api/users/:id/wg/peers/:peer_id/rotate`.
* `GET /api/users/:id/wg/traffic` aggregates totals across all of
  the user's peers while returning samples for the oldest peer.
* `GET` / `PUT /api/users/:id/wg/rate` target the oldest peer for
  legacy clients. Prefer the per-peer rate endpoints above.
