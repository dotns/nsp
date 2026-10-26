# 20261026-0226-userspace-wg-nsplane Run the userspace WireGuard backend on nsplane instead of gotatun

- **status**: implementing
- **createdAt**: 2026-10-26 02:26
- **approvedAt**: 2026-10-26 02:44
- **relatedTask**: 20261026-0226-userspace-wg-nsplane

## Context

Why:

- On the HK VMware hosts (userspace backend, 25 instances per host) a
  Gbit/s of client traffic costs 20-28 busy cores; on kernel-backend hosts
  3.6-5.2 (sar, 2026-10-25). Switching an HK instance to the kernel backend
  did not help, and a perf profile of 43.239.85.79 (2026-10-26 01:54 UTC)
  shows why: user time is 8-11%, the rest is softirq and netfilter work
  done once per inner packet. A BitTorrent string filter accounted for ~16%
  and is now gated on small packets; the per-packet path remains.
- gotatun (pinned 9fcc37b, 0.5.1; upstream HEAD 0.8.0 2026-10-23 alike)
  reads and writes the TUN one packet per system call, opens it without
  `IFF_VNET_HDR`, and sends UDP with `sendmmsg` but no `UDP_SEGMENT`. Every
  1300-byte inner packet then crosses the container netns, veth, host
  bridge, netfilter and NAT on its own.
- nsplane (`github.com/dotns/nsplane`, tag v0.19.1 = 00fc0e29, BSD-3-Clause,
  MSRV 1.95, nsp pins 1.96.0) opens the TUN with `IFF_VNET_HDR` + TSO4/6 +
  USO4/6 (falls back to TSO, then plain), splits super-packet reads,
  coalesces writes with `writev`, and drives UDP through quinn-udp with GRO,
  `UDP_SEGMENT` GSO and `recvmmsg`/`sendmmsg`. Published: 11 Gbit/s TCP for
  nsplane pairs vs 3.76 without offload (`docs/performance.md`).

The current backend (`crates/wg-driver/src/backend/`):

- `WgBackend` (`mod.rs:138-223`): `kind`, `up(BackendBringUp)`, `down`,
  `release`, `is_running`, `add_or_update_peer(BackendPeer)`,
  `remove_peer`, `supports_secondary_address`, `add/remove_secondary_address`,
  `set_interface_subnet`, `list_peer_stats -> Vec<BackendPeerStats>`
  (rx/tx bytes, last handshake age), `availability`, `eager_seed_peers`.
  `BackendKind` parses `kernel|userspace|auto` (`mod.rs:47-59`).
- `userspace.rs` (946 lines) + `lazy.rs` (1283) + `uapi.rs` (201): gotatun
  `Device` built from `TunDevice::from_name`, `UdpSocketFactory`, a private
  key and listen port; nsp then sets the address and MTU 1420 and brings
  the link up with the kernel backend's `ip` helpers. Production always
  runs lazy mode: peers are installed on their first handshake init (a
  wrapper on the UDP receive path parses it) and evicted after 180 s idle.
  A read-only UAPI socket answers `get=1`.
- Callers: peer apply/reconcile, traffic sampler (`traffic.rs`, 60 s),
  rate refresher (`rated_active_peers`, 10 s), newv metrics exporter
  (`crates/nsp/src/newv/metrics.rs`), tc baseline on wg0 + ifb, DNS
  secondary address. The upstream client (`upstream.rs`) is a separate
  gotatun use and is not behind `WgBackend`.

nsplane's embedding API (findings):

- `EngineBuilder::new(source, sink).transport(UdpTransport).private_key(..)
  .crypto_workers(n).build()` on the current tokio runtime; `Engine`
  aborts its tasks on drop; `EngineHandle` (Clone) does
  `add_or_update_peer(PeerConfig)`, `remove_peer`, `set_allowed_ips`,
  `set_preshared_key`, `set_keepalive`, `peers() -> Vec<PeerStats>`
  (`rx`/`tx` wire bytes, `last_handshake` age, `path`), `shutdown()`.
  `PeerConfig` fields left `None` keep their value; allowed IPs are added
  unless `replace_allowed_ips`.
- `Tun::create_with(name, TunOptions::new().offload(true))` + `split()`;
  it does not set addresses, MTU or link state (nsp already does that) and
  the device is removed when the fd closes. `UdpTransport::bind_with_offload`
  (`[::]:port` dual-stack), `set_fwmark`.
- Peer tables are hash maps; allowed IPs benchmarked at 10k entries. One
  owner task per engine runs routing, handshakes (~7-8k/s) and a 250 ms
  timer over all peers; optional crypto workers. Cookies under load
  (100/s per source IP, 1000/s global), roaming by authenticated source.
- `nsplane-uapi` serves the full `get`/`set` protocol.
- Pre-1.0 and fast-moving (0.17-0.19 within two days); no CI upstream.

## Proposal

Replace gotatun under the userspace backend with nsplane in one step; the
`userspace` kind keeps its name and config. Prove it on one instance by
image tag, then roll out.

1. **Dependency**: workspace git deps `nsplane`, `nsplane-tun` (and
   `nsplane-uapi` if used, see 4) at tag v0.19.1 rev 00fc0e29; check
   `cargo deny`, the musl release build (aws-lc-rs is already in the tree)
   and image size.
2. **No new backend kind**: `userspace` (and `auto`'s fallback) run on
   nsplane; config, `NSP_WG_BACKEND` and the deploy role are unchanged.
3. **`backend/userspace.rs` on nsplane, lazy peers as today** (required:
   peers are installed on their first handshake init and evicted after
   180 s idle; `eager_seed_peers() = false`):
   - `lazy.rs` moves from gotatun to nsplane: `LazyContext` (resolver,
     single-flight install, install guard, 60 s negative cache, 180 s
     eviction rule) installs through `EngineHandle` and parses inits with
     nsplane-noise; its tests build inits with nsplane-noise.
   - `LazyTransport<UdpTransport>`: a `Transport` that delegates to nsplane's
     `UdpTransport` and, on `recv`/`recv_batch`, hands each 148-byte
     handshake init of an unknown key (`nsplane_noise::...::parse_handshake_anon`
     with the server key) to `LazyContext::try_register`. The datagram still
     goes to the engine, which drops it as unknown; the client's retransmit
     5 s later completes, as with gotatun today.
   - Eviction task: every 60 s, `handle.peers()`; remove peers whose last
     handshake is older than 180 s, or that never completed one within
     180 s of install.
   - `up`: `Tun::create_with(iface, offload(true))`, `configure_link`
     (address, MTU 1420, up; shared helpers), `UdpTransport::bind_with_offload`
     on the listen port wrapped in `LazyTransport`, builder with the private
     key and no peers; keep `Engine` in the backend state.
   - `add_or_update_peer`: as today in lazy mode, install only peers that
     carry an endpoint, else clear the negative cache (`note_known`);
     `PeerConfig` with `replace_allowed_ips` for the /32, PSK, keepalive,
     endpoint only when given (keeps the learned one, as `upsert_peer` does).
     `remove_peer`: `remove_peer`.
   - `list_peer_stats`: `handle.peers()` mapped to `BackendPeerStats`
     (wire `rx`/`tx`, handshake age; `None` before the first handshake).
   - `down`/`release`: `handle.shutdown()` then drop the engine (closes the
     TUN fd, removing wg0); secondary address and subnet: the existing
     `ip` helpers; `availability`: `/dev/net/tun` + CAP_NET_ADMIN.
   - `crypto_workers`: none by default (one owner task per instance; a
     host runs up to ~30 instances of 20-200 Mbit/s each).
4. **UAPI**: keep nsp's read-only socket; answer `get=1` from
   `handle.peers()` + key/port (or `nsplane_uapi::Uapi::handle_request`
   for `get` only); `set` stays refused. Gotatun-only code goes: the
   `Weak` installer, the EBUSY retry for gotatun's async drop (kept only if
   the netns rapid stop/start test still needs it), `WgError::Gotatun`
   (renamed), the `tun` dev-dependency and its `deny.toml` exception if
   nothing else pulls `tun`.
5. **Tests**: unit tests for config mapping and stats mapping; the netns
   suite (`tests/netns.rs`, `#[ignore]`, root) run for `nsplane`: spawn and
   add peer, rapid stop/start releases wg0, secondary address, rate caps on
   the TUN (offload super-packets through HTB/ifb), handshake and traffic
   against a kernel peer, endpoint kept on update; the e2e userspace
   compose run with `NSP_WG_BACKEND=nsplane`.
6. **Trial**: deploy the new image to hk-19384 on 43.239.85.79 only
   (`nsp_image_tag` on that host), with hk-19389 on the current image
   (gotatun) as control; compare cores per Gbit/s, softirq, handshake
   success and peer counts over a peak; then one whole host, then the rest.
   Rollback: the previous image tag.
7. **Upstream client on nsplane, gotatun removed** (`upstream.rs`, 572
   lines, the split driver's single-peer client tunnel): its userspace path
   builds an nsplane engine (TUN with offload, `UdpTransport` on the
   configured listen port, no fwmark as today's `with_fwmark(0)`, one peer
   `0.0.0.0/0` with endpoint and keepalive; live update through
   `add_or_update_peer`, status from `handle.peers()`, `shutdown()` before
   the link-gone wait). The kernel path is unchanged. Then drop `gotatun`
   from the workspace (`Cargo.toml`, `Cargo.lock`), the `tun` dev-dependency
   and the `tun` licence exception in `deny.toml` if nothing else needs it.
   The only deployed upstream (outline nodes) uses
   `nsp_upstream_backend: kernel`; the role default is `auto`, which falls
   back to userspace without the kernel module.

## Risks

- **Lazy mode on a new engine**: the first handshake init of a peer is
  dropped while it installs (as today); the install round trip goes through
  the engine's command queue (64) and waits for in-flight crypto. Test the
  race paths `tests/driver_owned_ipam.rs` covers for gotatun against the
  nsplane installer.
- **Stats polling on the owner task**: `peers()` clones every peer on the
  data path; the 10 s rate refresher and 60 s sampler call it. Measure;
  if needed, cache per tick or use the `PeerStats` events.
- **Offload and the rest of the path**: TSO/USO super-packets through tc
  HTB on wg0, the ifb redirect, TCPMSS clamp, DNS DNAT, split-tunnel marks
  and the container's eth0 GSO; covered by the netns tests and the trial.
- **Kernel features**: USO needs Linux 6.2+ (HK Debian 13 6.12 yes;
  Debian 10/Ubuntu 20.04 hosts fall back to TSO or plain).
- **Upstream churn**: nsplane is pre-1.0 with no CI; pin a tag, upgrade
  deliberately.
- **Handshake floods**: as today, the lazy pre-parse runs a DH per unknown
  init before the engine's limiter (100/s per source, cookies); the 60 s
  negative cache bounds DB lookups.
- **Restart behaviour**: engine shutdown must release wg0 before the next
  `up` (today's EBUSY retry exists for gotatun's async drop).
- **Upstream client**: no deployed node runs its userspace path today
  (outline nodes use kernel); cover it with the upstream unit tests and an
  e2e run with `upstream.backend = userspace` before relying on `auto`.

## Scope

- nsp: `Cargo.toml`, `Cargo.lock`, `crates/wg-driver/Cargo.toml`,
  `backend/mod.rs`, `backend/userspace.rs` (rewritten), `backend/uapi.rs`,
  `backend/lazy.rs` (moved to nsplane), `src/lib.rs` (wiring only),
  `tests/netns.rs`, `tests/driver_owned_ipam.rs`, `crates/core/src/config.rs`
  (doc), `crates/nsp/src/cli.rs` (doc), README, `nsp.example.toml`, e2e
  compose/runner, `crates/wg-driver/src/upstream.rs` and its tests,
  `deny.toml`, docs/changelog. Estimate: ~1100-1500 lines incl. tests.
- deploy: none; the trial pins `nsp_image_tag` per host in the inventory.
- Steps 1-7 here.

## Alternatives

- **Add TUN offload and UDP GSO to gotatun** (fork or upstream): same
  gain, but ~1000+ lines of GSO split / GRO coalesce / checksum code that
  nsplane already has with benches; upstream shows no such work.
- **Add nsplane as a separate backend kind next to gotatun**: A/B by
  config, but two userspace engines to keep and wire; the image-tag trial
  gives the same A/B; rejected (user, 2026-10-26).
- **Eager peers on nsplane** (all DB peers loaded at `up`, like the kernel
  backend): less code, but 1000-3100 peers per instance always installed
  and different metrics semantics; rejected, lazy mode is required.
- **Gotatun with our own TUN offload** (2026-10-26 comparison): the read
  side (GSO split in `IpRecv::recv`) and UDP `UDP_SEGMENT` fit gotatun's
  traits, but write-side coalescing needs a batched `IpSend` and changes to
  the device's receive loop (`device/mod.rs:663` sends one packet per
  call), and the send loop still takes the device lock per packet; about
  1500-2500 lines in a fork 210 commits behind upstream (MPL-2.0). Kept as
  the fallback if nsplane fails the trial.

## Annotations

- 2026-10-26: lazy mode (install on handshake, evict after 180 s idle) is
  required on the new backend (user).
- 2026-10-26: no coexistence: nsplane replaces gotatun under `userspace`
  (user); the upstream client moves too and gotatun leaves the workspace
  (user).
- 2026-10-26: `00fc0e29` is the v0.19.1 tag object; the dependency pins
  its commit `afae107e`. Steps 1-5 and 7 are implemented; the trial
  (step 6) runs on hk-19384 (see the task notes).
