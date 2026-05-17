# Deferred PLAN-002 coverage

Items from the PLAN-002 coverage matrix that we cannot land in PLAN-002
phase 1 because they would need an `nsp` source change, a new compose
mode, or a tester-image change. Each line states the matrix item plus
the one-line reason the test is parked.

The constraint is set by PLAN-002:

- no edits to `crates/{nsp,api,core,db,*-driver,netctl}` source code,
- no new modes in `tests/e2e/src/runner.ts`,
- no new infra in phase 1.

Items move out of this file when the matching nsp / runner / tester
upgrade lands in a later PLAN-002 phase.

## A. Bootstrap & lifecycle

- Bootstrap idempotency on second boot — already exercised
  implicitly by `15-restart.test.ts` (the container restart there
  reuses the seeded settings row without re-running first-boot
  seeding).
- `nsp generate-key` 32-byte base64 output — needs the runner to run
  `nsp` as a sidecar `docker run` and capture stdout; not reachable
  from the tester container alone.
- Missing master key + `allow_insecure_no_master_key=false` startup
  fails — needs a new compose mode that boots without
  `NSP_MASTER_KEY`. Deferred to a future phase
  (`00b-startup-gates.test.ts`).
- Missing master key + insecure flag → starts but warns — same.
- Master key change between boots → previous secrets unreadable —
  needs a compose mode that swaps `NSP_MASTER_KEY` between boots
  while keeping the volume; deferred to a follow-up.

## B. Auth & JWT

- JWT TTL expiry → 401 after `NSP_JWT_TTL` seconds — would either
  require a new compose mode with a very short TTL or a multi-minute
  wait. Deferred to PLAN-002 phase 3 (lockdown overlays already plan a
  TTL override).

## D. Users

- User-source enum boundary (`UserSource::Local` vs `Control`) —
  already covered by the control phase `14-control-center.test.ts`
  ("local API refuses to mutate control-source users"). No follow-up
  needed.

## E. Shadowsocks

- Hot-swap on user enable when running → no client disconnects within
  debounce — needs a long-lived SS client session in the tester to
  observe the reload. The tester image lacks an SS client; deferred to
  PLAN-002 phase 2 (tester Dockerfile gets `sslocal` from
  shadowsocks-rust).
- Real TCP through SS-2022 to an in-network HTTP target — same; needs
  `sslocal` in the tester image.
- Wrong PSK from a forged client → connection rejected — same; needs a
  hand-rolled SS-2022 client or `sslocal` with a deliberately wrong
  PSK.

## F. WireGuard

- Real TCP throughput sanity (iperf3) over WG — tester image lacks
  `iperf3`. Deferred to PLAN-002 phase 2 (tester Dockerfile addition).
- Counter-reset recorded with `counter_reset=true` — requires forcing
  a peer-side counter rollover (kernel-driven), not reproducible
  through the API alone.
- IPAM exhaustion on tiny subnet → 409 / 503 — needs `wg_subnet` flip
  to a `/30` while peers exist; the existing subnet-conflict guard
  refuses the flip first, so a clean reproduction needs an nsp source
  change to allow forced exhaustion (or a new compose mode pre-seeded
  with a small subnet).
- Auto-backend probe selects userspace when `/sys/module/wireguard`
  is unavailable — phase 21 (`wg-userspace` mode) sets
  `NSP_WG_BACKEND=userspace` explicitly rather than relying on the
  `auto` fall-through. Hiding `/sys/module` from the nsp container
  (the only signal the kernel probe reads) needs either
  `--privileged` or a tmpfs mount on a directory the unprivileged
  runtime may refuse to mask depending on host config. The auto
  branch is covered by `crates/wg-driver/src/backend::tests` at the
  Rust layer; an end-to-end pin lands when the suite gains a
  privileged overlay.

## G. SOCKS5 + HTTP CONNECT proxy

- `block_private_destinations=true` rejects RFC1918 CONNECT — the
  driver default is `false`; flipping to `true` requires a new compose
  mode that sets `NSP_PROXY_BLOCK_PRIVATE=true` at startup. The
  matrix mandates no new modes in phase 1; deferred to phase 3.
- `max_inflight` saturation: N+1th conn parks until a slot frees —
  needs visibility into the configured `max_inflight` value (not
  exposed by the proxy status DTO) and a long-running concurrent
  connect loop. Deferred to phase 2 (tester gets `vegeta`).
- UDP ASSOCIATE → documented rejection — needs a raw SOCKS5 client
  (curl does not exercise the UDP path); deferred until the tester
  image grows a SOCKS5 lib or a hand-rolled probe lands.

## I. Settings & reload

(All items in matrix section I are implemented in phase 1.)

## O. Observability

- `/metrics` falls back to admin JWT when no token configured — needs
  a new compose mode booting without `NSP_METRICS_TOKEN`. Deferred to
  PLAN-002 phase 3.
- Gauge refresher cadence (`refresh_ms`) actually drives updates — no
  observable knob inside the suite without churning fixtures for at
  least one refresh tick; PLAN-002 phase 2 will pair this with the
  reconciler-cadence assertion via the existing
  `nsp_config_reload_total` counter delta.
- JSON log lines present under `NSP_JSON_LOGS=true` — needs a new
  compose mode and a way to read the nsp container stdout from the
  tester. Deferred to PLAN-002 phase 2 (runner exposes nsp stdout to
  the tester via a shared volume).

## L. Crypto / encryption-at-rest

- Restart with wrong master key → all driver applies fail (not
  crash) — needs a compose recipe that recreates the nsp container
  with a different `NSP_MASTER_KEY` while keeping the existing
  /work volume. Deferred together with the section A "master key
  change between boots" item.
- `MasterKey::disabled()` mode logs a warn and uses dev JWT key —
  needs a compose mode that boots without `NSP_MASTER_KEY` AND with
  `NSP_ALLOW_INSECURE_NO_MASTER_KEY=true`. Same blocker as above
  (`00b-startup-gates`).

## M. TLS

- ACME with Pebble (staging-like) → cert issued, ALPN-01 challenge
  solved on :443 — the `rustls-acme` version pinned in `Cargo.lock`
  (0.14.1) hardcodes the directory URL through
  `directory_lets_encrypt(production)`. `crates/nsp/src/tls/acme.rs`
  never exposes the underlying `AcmeConfig::directory` setter, so
  Pebble cannot be selected as the ACME CA without an nsp source
  edit (add an `acme.directory_url` config field + CLI / env
  override; thread through to `rustls_acme::AcmeConfig::directory`).
  PLAN-002 P5 still wires Pebble + an ACME-enabled nsp boot so the
  acceptor selection + env-knob parsing are pinned by
  `tests/e2e/src/19-tls.test.ts`; full issuance assertions land
  with the directory-override change.
- Cert rotation on ACME renewal does not drop existing API
  connections — same blocker as above. Even before rotation can be
  exercised, the first issuance must succeed against a CA the
  tester controls. Parked together with the previous item.

## N. Backup & restore

(Covered by `20-api-lockdown.test.ts` under the `api-disabled`
mode introduced in PLAN-002 phase 3.)

## Q. Crash recovery & restart contract

(All of section Q is implemented in `15-restart.test.ts`.)

## R. Negative / error paths

- Invalid JSON body → 400 with `application/problem+json` (RFC 7807
  shape) — axum's built-in `Json` extractor catches the syntax
  error before the handler runs and emits the framework default
  `400 text/plain`. Pinning the full problem+json shape on this
  path needs an nsp source change (custom `JsonRejection`
  handler in `api::error`). Phase 12 currently asserts only that
  the response is 4xx and mentions JSON; the full shape lands
  alongside the rejection-handler change in a follow-up.
- iptables manager unavailable (no `iptables` binary) → 503 — needs a
  new compose mode that mounts a stub PATH for nsp. Matrix flags it
  as a new mode; deferred to PLAN-002 phase 5.
