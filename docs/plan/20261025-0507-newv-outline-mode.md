# 20261025-0507-newv-outline-mode Serve newv outline nodes from the Shadowsocks driver

- **status**: completed
- **createdAt**: 2026-10-25 05:07
- **approvedAt**: 2026-10-25 05:35
- **relatedTask**: 20261025-0454-newv-outline-mode

## Context

Part of the newv OL migration series (see
`20261025-0507-ss-legacy-aead-keys`; this plan depends on it).

The newv outline container's management app (read on 124.71.35.6,
2026-10-25), to be reproduced faithfully:

- Settings from env: `LINE_SERVER_API` (pilot: `https://g.msskd.com`),
  `LINE_SECRET` (sent as header `APIKEY`), `MGMT_SECRET`,
  `ROUTE_ID=124.71.35.6:10001` (reported as `endpoint`), `LINE_TYPE`,
  `SS_START_PORT`/`SS_END_PORT` (11000-19999), `RATE=2`.
- Every 30 s: `GET {api}/v3/api/ol/node_info?host=<ROUTE_ID host>`. Live
  response on the pilot: `{code: 200, msg, data: {node_info: {group:
  "OLT221", linetype: "CN2XX-US"}, user_info: [[id, port, expire_time],
  ...]}}` (list form, 99 entries). For groups starting `EXPIRE_OLT` or
  `LIMIT_OLT`, or a linetype containing `xx2cn`, `user_info` is a dict
  `{user_group: [[id, port, expire], ...]}`.
  - Password = `md5_hex(MGMT_SECRET + id + group + port)`, `group` being
    `node_info.group`, or the dict key for the dict form.
  - Rate (Mbit/s): 2; 8 if linetype contains `vip`; 1 for
    `EXPIRE_OLT`/`LIMIT_OLT` groups.
  - Users are only added or updated; a user missing from the list stays
    until its `expire_time`.
- Every 10 s: `PUT {api}/v3/api/ol/line_info` `{endpoint, check_status,
  now_num, bandwidth, load}`. `check_status` = process 1 + DNS 2 +
  dedicated line 4 + network 8. `now_num` = distinct (uid, client IP) seen in
  the last 120 s. `bandwidth` = Mbit/s of the public interface's
  `tx_bytes`. `load` = loadavg15 / CPU count.
- Every 120 s: `POST {api}/v3/api/ol/traffic_info` `{endpoint, count, data:
  {uid: {transmit, receive}}}`, per-key byte increments (transmit = to the
  client, receive = from the client).
- Every 120 s: `POST {api}/v3/api/ol/online_client_ip` `{node: <host>,
  data: [[uid, client_ip, port], ...]}`.
- Rate shaping: tc on the container's egress, so **download only**. Upload is
  not limited, and it matters: the pilot's tunnel carried 631 GiB out vs
  60 GiB back over 66 days.
- DNS: outbound lookups go to a local coredns that forwards over DoT with a
  client certificate to `122.9.201.129` and `116.63.80.186`. The host's own
  resolver is the cloud's CN DNS, which poisons foreign names.
- A management host (`116.63.79.245`) logs in over SSH every 3 minutes and
  runs `docker exec <container> ... sync_user_info()` to force an immediate
  pull.

nsp today:

- The WG newv module (`crates/nsp/src/newv/{mod,push,report,metrics}.rs`)
  starts a push listener, a 600 s sweep of `newv-` users, metrics and a
  reporter (`mod.rs:52-112`), only when WireGuard runs (`main.rs:593-603`).
  `validate_newv` (`crates/core/src/config.rs:137-166`) requires
  `wireguard.enabled` and rejects `control.enabled`.
- Reusable from `report.rs`: `LineStatus`/`send_line` (PUT with `APIKEY`,
  87-131), `dns_probe`, `net_probe`, `TxRate` (52-80), `parse_loadavg`, the
  10 s HTTP client. `load` is the raw load average today (84). Bit 4 is never
  set.
- SS traffic totals per user are flushed every 5 s and readable through
  `SsTrafficRepo::get` (`crates/db/src/traffic.rs:494`); in
  shadowsocks-service `rx` = from the client, `tx` = to the client
  (`mon_stream.rs:56,74`). The comments at `crates/ss-driver/src/lib.rs:33-40`
  describe them the other way round.
- Client IPs are not tracked. TCP sees the peer after a successful handshake
  (`driver.rs:2815`), UDP at `send_to_upstream` (`2628`, before decryption).
- The global `[expiry]` sweep only switches SS off and keeps the port claim
  (`repo.rs:1197-1330`).
- SS shaping covers both directions (tc egress + IFB ingress,
  `driver.rs:2046-2083`; in-process limiter both ways, `shaper.rs:216-326`).
- SS outbound name lookups use each server's default (system) resolver
  (`driver.rs:3031`, `2943`). shadowsocks offers
  `DnsResolver::custom_resolver`/`hickory_resolver` and
  `ServerBuilder::set_dns_resolver`. nsp's DNS forwarder runs without
  WireGuard (`DnsDriver::spawn(cfg, Option<&WgDriver>)`), takes explicit
  binds and supports DoT with CA and client certificate per upstream.
- Backend calls are tested against a small axum server recording requests
  (`newv/report/tests.rs:66-88`). `md-5 0.10.6` is in `Cargo.lock`
  transitively.

## Proposal

1. **Config**: `newv.mode = "wg" | "ol"` (default `"wg"`, existing configs
   unchanged) and `[newv.ol]`: `api_url`, `mgmt_secret` (secret, env
   `NSP_NEWV_OL_MGMT_SECRET`), `rate_mbps = 2`, `vip_rate_mbps = 8`,
   `limited_rate_mbps = 1`, `bandwidth_interface` (empty = default-route
   interface), `sync_interval_secs = 30`. Reuses `route_id` (required),
   `line_api_key`, `dns_probe_name`, `net_probes`. OL validation requires
   `shadowsocks.enabled` and the fields above, not WireGuard or
   `verify_key`; still rejects `control.enabled`.
2. **Layout**: split `newv/mod.rs` into `newv/common.rs` (HTTP client,
   `TxRate`, probes, `LineStatus`, `send_line`) and `newv/wg.rs`; new
   `newv/ol/{api,sync,report}.rs`; `newv::spawn` picks the mode, OL gets the
   `SsDriver` and the optional `UpstreamTunnel`.
3. **Sync** (`ol/sync.rs`): pull every 30 s; pure `password(mgmt, id,
   group, port)` and `rate_mbps(group, linetype)`; build a plan (create /
   update / unchanged) and apply it in one `SsDriver::apply_legacy_users`
   call (plan 1). User id `newvol-<id>` (never `newv-`, which the WG sweep
   owns), name = backend id. A port held by another `newvol-` user moves to
   the new holder; a port outside the range or held by a non-OL user is
   skipped with a warning. Users missing from the list are kept; a 60 s sweep
   deletes `newvol-` users past `expires_at`, freeing their ports.
4. **Reports** (`ol/report.rs`): `line_info` every 10 s (bit 1 = SS driver
   not running, bit 2 = DNS probe, bit 4 = upstream tunnel not up from
   `UpstreamTunnel::status()` when configured, bit 8 = network probes;
   `now_num` from client activity; `load` divided by CPU count, a parameter
   of the shared helper). `traffic_info` every 120 s from `SsTrafficRepo`
   totals minus the previous report (kept in memory; the first report after
   start only records the baseline; a total that went down counts from 0;
   only non-zero entries). `online_client_ip` every 120 s.
5. **Client activity** (`ss-driver`): `client_activity(window) -> Vec<(user_id,
   port, IpAddr, last_seen)>` from a map updated after a TCP handshake and on
   UDP receive, pruned after 300 s. Fix the rx/tx comments.
6. **Download-only shaping**: `shadowsocks.limit_upload` (default `true`);
   OL nodes set `false`, which skips the IFB/ingress side and the in-process
   upload direction. Matches the old node.
7. **Clean DNS for SS lookups**: `shadowsocks.dns_server` (optional
   `SocketAddr`); when set, every SS server gets
   `set_dns_resolver(hickory_resolver(that server))` (feature `hickory-dns`
   of shadowsocks-service, same version). OL nodes point it at nsp's DNS
   forwarder bound to a loopback address, whose upstreams are the two DoT
   resolvers with the node's CA and client certificate.
8. **Docs**: an "OL mode" section in `docs/newv.md`.

The management host's `docker exec ... sync_user_info()` has no nsp
equivalent and needs none: the 30 s pull applies the same changes. Whether
the management side reacts to that command failing is checked on the pilot
(plan 5).

RED tests first (`newv/ol/tests.rs` unless noted):

- `node_info` parsing: list form (pilot shape), dict form, `EXPIRE_OLT`,
  `LIMIT_OLT`, `xx2cn`, `vip`.
- Password values equal the Python implementation's output.
- Request shapes of the GET (query, `APIKEY`) and the three reports.
- Traffic increments, including a total that goes down.
- Sync plan: create, update, unchanged, port moved between keys, missing
  key kept, expiry sweep frees the port.
- `crates/core`: validation matrix; old configs default to `"wg"`.
- `ss-driver`: client activity, rx/tx direction, `limit_upload = false`
  leaves upload unshaped, custom resolver is used.

## Risks

- A password change (group change) rebuilds the slot and drops that key's
  open connections, as the old SIGHUP reload did.
- Traffic lags up to 5 s; bytes not flushed before a slot rebuild or user
  deletion are lost.
- The two sweeps (global `[expiry]` and OL) can race on a port; a duplicate
  port error deletes the old holder and retries once.
- UDP client activity is recorded before authentication; documented.

## Scope

About 1,300 LOC: config ~150, newv split ~200 (moves), ol module ~550,
ss-driver activity/limit_upload/resolver ~200, tests ~400, docs ~60.

## Alternatives

- Separate `[newv_ol]` section instead of `mode`: duplicates shared fields.
- Read live per-port counters instead of the DB: they reset when a slot is
  rebuilt.
- Leave expiry to the global sweep: ports stay claimed after expiry.
- Keep upload limiting: stricter than the old node and would throttle the
  pilot's dominant upload traffic.

## Annotations

- 2026-10-25 owner: download-only shaping as a node-level switch (`shadowsocks.limit_upload`, default `true`; OL nodes set `false`) is accepted.
- 2026-10-25 coordinator, scope addition: the split driver only starts when
  the server-side WireGuard driver runs (`crates/nsp/src/main.rs`, "split
  tunnel enabled but wireguard is disabled; split driver will not start"),
  and `SplitDriver::reapply_routes()` returns early without a WG interface.
  OL nodes have no `[wireguard]`, so this plan also makes split start
  without WireGuard: ipset, policy rules/routes and the marker run, only the
  WG-ingress mangle rules are skipped, and `reapply_routes()` works on such
  nodes.
- 2026-10-25 coordinator clarifications during implementation: the shaper
  keeps its existing IFB capability probe; `limit_upload = false` only means
  no ingress/IFB shaping rules and no in-process upload limit. Every spec is
  validated before any old OL port holder is removed. Users whose
  `expire_time` has already passed are skipped on import, as the old node
  did.
