# API Reference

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
