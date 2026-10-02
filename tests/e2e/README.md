# nsp end-to-end tests

Black-box test suite that brings up `nsp` plus a tester container on a
private run-scoped Docker bridge network, drives every
authenticated REST route, and proves the kernel WireGuard data plane
actually carries traffic.

## Architecture

```
                           e2e bridge (allocated /24)
   ┌─────────────────────────────────────────────────────────┐
   │  ┌──────────────┐                ┌──────────────────┐   │
   │  │     nsp      │  HTTP :8443    │     tester       │   │
   │  │ (kernel WG)  │◄───────────────│  bun test +      │   │
   │  │  wg0 10.99/24│                │  wg-tools        │   │
   │  │              │  WG :51820/udp │  (wgtest0)       │   │
   │  │              │◄═══════════════│  10.99.99.X      │   │
   │  └──────┬───────┘                └────────┬─────────┘   │
   │         │ outbound                       │ inbound      │
   │         │ POST /config /status           │ /__test__/*  │
   │         │ /report                        ▼              │
   │         │                       ┌──────────────────┐    │
   │         └──────────────────────►│   mock-control   │    │
   │                                 │      (Bun)       │    │
   │                                 │ :9090            │    │
   │                                 └──────────────────┘    │
   └─────────────────────────────────────────────────────────┘
```

All three containers carry `NET_ADMIN` (nsp + tester) and live on
the same private bridge; nothing is exposed to the host.

## Run isolation

The runner assigns one id to each invocation. Set `E2E_RUN_ID` to 1–16
lowercase letters, digits or hyphens to override it; invalid values are refused.
Otherwise the id is a short SHA-256 hash of the absolute repository root.
Repeated runs in one checkout reuse their id, allowing the pre-run sweep to
remove resources left by an interrupted run. Two different checkouts can run
at the same time without additional setup. Use different explicit ids if you
override the defaults; invocations using the same id must remain serial.

The compose project, containers, locally built image tags, named volumes,
network names and cleanup label values all include this id. The wrapper passes
these values to compose and the tester. Cleanup queries only `nsp.e2e=<id>`
and removes this run's containers, volumes and networks. Cleanup removes the
four scoped image tags without forcing removal after containers are gone,
including in the pre-build stale sweep, preserves the
BuildKit cache, and retains all image tags in `NO_BUILD=1` invocations because
they reuse images they did not build.

The wrapper creates the bridge before compose starts. It tries /24 pools in
`10.231.0.0/16` in a fixed cyclic order, starting from an offset derived from
the run id. Docker checks for overlapping pools; only overlap refusals advance
to the next candidate. Exhausting all 256 candidates is an error. Compose uses
the resulting external network. The node keeps host offset `.10` and the tester
`.30`; other static addresses retain their offsets as well. The selected subnet
and addresses are passed through the environment.

The host-side split-tunnel harness uses the same wrapper and a second allocated
external bridge:

```bash
E2E_MODE=split-tunnel bun run src/runner.ts
```

This runs the existing split-tunnel assertions with scoped resources. The
wrapper owns both external bridges and removes them after the harness exits.

## Phases

Each phase lives in its own `src/NN-name.test.ts` file. `bun test`
discovers tests recursively from CWD and runs files in alphabetical
order in a single process, so the `00-`–`12-` prefix locks the
execution sequence. State (alice/bob ids, server pubkey, generated
keypairs) is shared through `src/lib/ctx.ts` — a singleton module
that survives across test files because Bun loads every test file
into the same process.

`bunfig.toml` sets `concurrent = false` so tests within each file
also run serially.

| Phase | Subject |
|-------|---------|
| 0 | Bootstrap — `/api/healthz`, login, `/api/me`, `/api/status` |
| 1 | WireGuard control plane — `wg/status` reports `backend: kernel`, subnet seeded |
| 2 | Settings — get / patch (domain, wg_subnet round trip), reload, `deny_unknown_fields`, audit log |
| 3 | Users + per-user WG — CRUD, idempotent enable, rotate, caller-supplied pubkey, malformed-pubkey 400s |
| 4 | wg_subnet conflict 409 — peers outside the proposed range surface as `.conflicts` |
| 5 | Shadowsocks — protocol status, enable, rotate, QR PNG, stop/start, disable |
| 6 | iptables — driver baseline rules, `verify`, create / reconcile / delete, shell-injection rejected |
| 7 | WG stop → start cycle, peers persist |
| 8 | **Data plane** — bring up an in-kernel `wgtest0` inside the tester, install the registered peer config, ping `10.99.99.1`, assert rx/tx counters increment in the API, assert `wg show` reports a handshake |
| 9 | `/metrics` — bearer-token auth, scrape `nsp_wg_peers` + `nsp_http_requests_total` |
| 10 | Auth rotation — change password bumps `token_generation`, old JWT now 401, new password works |
| 11 | Cleanup — disable / cascade delete, reconciler converges peer count to 0 |
| 12 | Error hygiene — unknown user 404, unauthenticated 401 |
| 13 | **SOCKS5 + HTTP CONNECT proxy** — `/api/protocol/proxy/status`, enable returns both URLs sharing one credential pair, rotate replaces password, stop/start transitions, disable drops user count back to baseline. |
| 14 | **Managed enrollment** — a fresh node registers with a per-node token, rejects local business writes with 409, and retains ownership after restart and center outage. The default run verifies standalone writes remain available. |
| 25 | **WireGuard QUIC obfuscation** — *opt-in via `E2E_MODE=quic`*. Boots nsp with static TLS + QUIC obfuscation enabled, mounts the shipped `nsp-quic-tun` companion from the host release build, drives WG traffic through the QUIC bridge, and asserts profile pin/ALPN/PMTU plus prometheus counters, PSK rotation, disable reaping, and wrong-pin failure. |

## Layout

```
tests/e2e/
  docker-compose.yml     nsp + tester on an external run-scoped bridge
  Dockerfile.tester      oven/bun:1.3.12-alpine + wireguard-tools / iproute2
  docker-compose.quic.yml
                         QUIC obfuscation overlay; mounts nsp-quic-tun
  package.json           bun test + bun run e2e scripts, dev deps
  tsconfig.json          strict + noUncheckedIndexedAccess
  bunfig.toml            [test] concurrent = false (phases share state)
  README.md
  results/               JUnit reports (gitignored, recreated per run)
    junit.xml
  src/
    runner.ts            Bun wrapper: build, compose up/down, report path
    00-bootstrap.test.ts
    01-wg-control.test.ts
    02-settings.test.ts
    03-users-wg.test.ts
    04-subnet-conflict.test.ts
    05-shadowsocks.test.ts
    06-iptables.test.ts
    07-wg-lifecycle.test.ts
    08-data-plane.test.ts
    09-metrics.test.ts
    10-auth-rotation.test.ts
    11-cleanup.test.ts
    12-error-paths.test.ts
    13-control-center.test.ts
  mock-control/
    Dockerfile           oven/bun:alpine — single Bun process
    server.ts            Reverse-API mock + /__test__/* drive surface
    lib/
      ctx.ts             Module singleton: env, Client, ctx, bootstrap()
      client.ts          Typed HTTP wrapper (auth, JSON, status helpers)
      wait.ts            waitUntil / waitForApi polling helpers
      sh.ts              Bun.spawn wrapper + wg keygen + getent hosts
      predicates.ts      wgRunningIs / wgTotalPeersIs / ssRunningIs
      types.ts           DTO shapes the assertions read
```

Configs stay at the project root; everything code-shaped is under
`src/`. Adding a new phase or scenario is `touch src/NN-name.test.ts`
plus a new `describe` block — pick `NN` so it lands at the right spot
in the alphabetical sequence.

## Running

From `tests/e2e/`:

```bash
bun install                      # one-time, picks up @types/bun + tsc

# Default: phases 00-12 only. nsp boots without NSP_CONTROL,
# without the mock-control container, without the overlay env.
# Phase 13 self-skips.
bun run e2e

# Managed processing and supplied-credential traffic. The runner requests a
# per-node bootstrap token, selects the userspace WG server backend and
# builds its native release companion (or uses NSP_QUIC_TUN_BIN).
bun run e2e:control

# QUIC obfuscation smoke. Requires a host release companion at
# ../../target/release/nsp-quic-tun relative to tests/e2e, or set
# NSP_QUIC_TUN_BIN=/absolute/path/to/nsp-quic-tun. The suite mounts
# the binary into the tester instead of building it in Docker so this
# mode does not invoke cargo.
bun run e2e:quic

# Default + managed mode:
bun run e2e:all

NO_BUILD=1 bun run e2e           # skip rebuild, reuse this checkout's node image
```

The root Dockerfile uses BuildKit cache mounts for Cargo downloads and target
artifacts. Each image build cleans workspace package release artifacts before
compilation, so source changes rebuild even when the cached target directory
comes from another checkout. The final binary is copied out of the cache mount
before the build stage ends.

Or from the repo root:

```bash
E2E_MODE=control bun run tests/e2e/src/runner.ts
```

The runner reads `E2E_MODE` to pick a mode (`default` /
`managed` / `quic` / `control` / `all`).
Each mode has its own JUnit report at `results/junit-<mode>.xml`.

### Adding a runner mode

A runner mode is one entry in the `MODES` table at the top of
`runner.ts`. Each entry is `{ tag, composeFiles, env }` —
`composeFiles` lists the YAMLs to layer (the base + any overlays),
and `env` is injected into both compose and the tester. Use it to
add e.g. a `control-fast` mode with a sub-second tick, or a
`control-readonly-api` mode that combines the control overlay
with a `security.api = readonly` env override.

Requirements:
- Docker ≥ 24 with compose v2, on PATH.
- Bun ≥ 1.3 on PATH.
- The host's `wireguard` kernel module loaded (`sudo modprobe
  wireguard`). Both the server and the tester reach into the same
  module via netlink in their respective network namespaces.
- The nsp container is granted `NET_ADMIN` (compose handles this);
  the tester is too — it brings up its own kernel WG interface in
  phase 8.

`runner.ts` exits with the tester's exit code. On failure it dumps
the last 200 lines of `nsp` logs and tears the compose project down
even on Ctrl-C / unhandled error.

## Test reports

Each run writes a JUnit XML report to `tests/e2e/results/junit.xml`
(gitignored). The tester container produces it via
`bun test --reporter=junit --reporter-outfile=/results/junit.xml`,
and docker-compose bind-mounts `./results` over `/results` so the
file is on the host when the tester exits. CI tools like GitHub
Actions, GitLab, and Jenkins know how to render JUnit XML directly.

Per-phase reporting falls out for free: every phase file has its own
`describe` block, so the JUnit `<testsuite>` elements line up with
phase boundaries.

## Iterating on tests

Use the wrapper to prepare names and allocate the external network. Direct
compose commands require the environment supplied by the wrapper; fixed project
names and manually chosen subnets are no longer supported. For a focused
protocol run, choose its documented runner mode. For the resource allocation
unit checks, Docker is not required:

```bash
bun test src/lib/run-scope.test.ts
```

## Polling

State transitions (`wg/start`, `wg/stop`, reconciler convergence,
counter updates) are checked with `waitUntil(timeoutMs, predicate, {
label })` rather than fixed `setTimeout` calls — failures point at the
predicate that timed out so triage is straightforward.

## Managed control acceptance

The managed mode runs `14-control-center.test.ts` and `27-managed-traffic.test.ts`.
The processing suite checks full/delta outcomes, isolated user rejection and
correction, durable report redelivery, incomplete receipt recovery, completed-item
preservation and reset/noop cursors. A deliberately long 30-second configuration
interval demonstrates prompt event delivery and periodic delivery while the event
stream rejects authentication, including preservation of the local write lock.
The private mock exposes `/__test__/events` controls for `emit`, `stall`, `drop`
and `reject` (0, 401 or 503). Rust in-process stream tests cover parser bounds,
coalescing, serialized fetch/application, in-flight wakes, redirects and reconnect
convergence independently of Docker. Traffic uses credentials supplied by the
mock center for Shadowsocks through sslocal, SOCKS5, HTTP CONNECT, WireGuard and
WireGuard over QUIC. Rotation rejects superseded credentials; revocation and
expiry during an outage remain effective through restart until an extension.

The enrolled WG server must report the userspace backend. The packet client
requires `ip`, `wg`, working WG client netlink and `ping`; QUIC requires the
`nsp-quic-tun` companion and a descriptor advertising its certificate pin and
profile. These prerequisites fail explicitly when unavailable. Required managed
scenarios contain no quarantine or skip branches. Container names and network
addresses come from the run scope.
