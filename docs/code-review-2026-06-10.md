# nsp Security & Code Review — Final Report

**Project:** `nsp` — single-binary control plane (Rust workspace) managing WireGuard, Shadowsocks, and SOCKS5/HTTP-CONNECT proxy users behind a JWT-authenticated REST API with an embedded admin SPA.
**Scope:** 17 review units (10 per-crate/component + 7 cross-cutting), with medium-and-above findings independently adversarially verified.
**Verification outcome:** of the verified medium+ findings, those that survived are recorded as `confirmed` or `needs-info`; 8 findings were refuted and dropped.

---

## 1. Executive Summary

**Overall risk rating: Medium.**

`nsp` is a well-engineered, security-conscious codebase. The cryptographic foundation, authentication wiring, concurrency model, and privileged-command construction are all above average for a project of this size and ambition. Algorithms are pinned, secrets use `secrecy`/`zeroize`, every external tool is invoked via `argv` (no shell), the reconciler/single-writer architecture is disciplined and well-tested, and the supply chain is hardened (one SHA-pinned git dep, pure-Rust crypto/TLS, committed lockfiles, `#![forbid(unsafe_code)]` everywhere except two audited blocks).

The risk rating is driven by a small number of genuine security gaps in the data plane and the dev/insecure path — not by systemic rot. The single most important issue is an **SSRF filter bypass via IPv4-mapped IPv6 addresses** (`proxy-1`), which fully defeats the proxy's loopback/metadata destination filter for any authenticated proxy user. The dev-mode **hardcoded JWT signing key** (`xc-secrets-1`) is a latent full-auth-bypass that is correctly fail-closed by default but lacks a loopback guardrail.

**Most important takeaways:**

1. **One real High remains: SSRF bypass (`proxy-1`).** `::ffff:127.0.0.1` / `::ffff:169.254.169.254` are not canonicalized before classification, reaching the colocated admin API and cloud IMDS. Verified end-to-end (connects to a v4 listener on Linux). Fix is small and should ship first.
2. **The dev/insecure no-master-key path is the riskiest configuration shape.** A compiled-in JWT key (`xc-secrets-1`) plus no loopback-bind enforcement (`xc-secrets-2`) plus plaintext-at-rest means one operator misconfiguration on a public bind = full admin compromise. Fail-closed by default, but the guardrails are only log lines.
3. **No rate-limiting anywhere on the control plane (`api-core-2`, `core-4`).** `/api/auth/login` runs a full argon2 verify per request with no throttle, enabling online brute-force and a trivial argon2-CPU-exhaustion DoS. `ApiError::RateLimited` exists but is never constructed.
4. **Data-plane DoS surfaces are under-defended.** Pre-auth connection-slot exhaustion in the proxy (`proxy-2`) and slowloris slot exhaustion in the QUIC tunnel (`quic-tun-1`); neither has a pre-auth handshake budget separate from the long idle timeout.
5. **The iptables rule API is a blocklist, not an allowlist (`netctl-1`).** `--modprobe=<prog>` survives the shell-metacharacter filter and runs as root. For the single admin this is mostly already-root-equivalent power, but the **control-center vector** (validated by emptiness only) is a genuine least-privilege gap.
6. **Two authorization-consistency seams.** `/metrics` skips the `token_generation` revocation check the main API enforces (`xc-authz-1`/`nsp-1`), so a revoked admin token still scrapes metrics for its TTL; and the control/local **source-ownership guard is applied only to user PATCH/DELETE**, not to protocol enable/rotate/rate handlers (`api-core-1`).
7. **Secret-handling discipline is strong at the key layer but stops at the ciphertext boundary.** Master/data/JWT keys zeroize and redact; decrypted per-user plaintexts (PSKs, passwords, WG client keys) are returned as bare `Vec`/`[u8;32]`/`String` and never scrubbed (`xc-secrets-3`, `ss-5`, `wg-4`).

No Critical findings. The architecture is sound; the work is hardening a strong foundation, not repairing a broken one.

---

## 2. Findings by Severity

### Severity table (material findings — confirmed/needs-info)

| id | Title | Adj. severity | Category | Location |
|----|-------|---------------|----------|----------|
| `proxy-1` | SSRF bypass via IPv4-mapped IPv6 (`::ffff:127.0.0.1`) | **High** | security | `crates/proxy-driver/src/driver.rs:221-247` |
| `xc-secrets-1` | Dev mode uses hardcoded compiled-in JWT signing key | **High** | security | `crates/core/src/crypto.rs:93-98` |
| `api-core-2` / `core-4` | No rate-limiting on `/api/auth/login` (argon2 brute-force + CPU DoS) | **Medium** | security | `crates/api/src/routes.rs:87-107` |
| `proxy-2` | Inflight permit acquired before auth → pre-auth slot exhaustion | **Medium** | security | `crates/proxy-driver/src/socks5.rs:72-100` |
| `quic-tun-1` | No handshake-phase timeout → slowloris slot exhaustion | **Medium** | security | `crates/quic-tun/src/server.rs:754-815` |
| `xc-secrets-2` | Dev/insecure mode does not constrain admin API bind to loopback | **Medium** | security | `crates/nsp/src/main.rs:96-106` |
| `netctl-1` | iptables spec allows arbitrary option injection (`--modprobe`) | **Medium** | security | `crates/netctl/src/manager.rs:93-111` |
| `xc-authz-1` / `nsp-1` | `/metrics` JWT gate skips `token_generation` revocation | **Medium** | security | `crates/nsp/src/observability/route.rs:99-114` |
| `api-core-1` | Protocol enable/rotate/rate handlers bypass source-ownership guard | **Low** (orig. Med) | security | `crates/api/src/users.rs` (multiple) |
| `api-services-1` | Privileged mutations / lifecycle transitions not audited | **Low** (orig. Med) | security | `crates/api/src/{ss,iptables,dns,split_tunnel,wg,proxy}.rs` |
| `netctl-2` | iptables `reconcile()` TOCTOU prune race (no apply lock) | **Low** (orig. Med) | implementation | `crates/netctl/src/manager.rs:268-318` |
| `netctl-3` | `reconcile()` prune cannot match nsp-tagged rules (quoted comment) | **Low** (orig. Med) | implementation | `crates/netctl/src/manager.rs:301-313` |
| `netctl-4` | SSH-guard false-negatives (`multiport --ports`, ranges) | **Low** (orig. Med) | implementation | `crates/netctl/src/ssh_guard.rs:63-86` |
| `dns-1` | Upstream responses relayed with no ID/question cross-check | **Low** (orig. Med) | security | `crates/dns-driver/src/forwarder.rs:33-83` |
| `xc-2 (concurrency)` | Disable/expire does not terminate live proxy sessions | **Low / needs-info** | security | `crates/proxy-driver/src/{socks5,http}.rs`, `expiry.rs` |
| `xc-1 (supplychain)` | CI actions on mutable refs (`dtolnay/rust-toolchain@master`) | **Low** (orig. Med) | security | `.github/workflows/ci.yml:20,101,120,145` |
| `xc-2 (supplychain)` | `ci.yml` has no top-level `permissions:` block | **Low** (orig. Med) | security | `.github/workflows/ci.yml` |
| `xc-3 (supplychain)` | Bare root `Dockerfile` runs as root, no `--locked`; built by e2e | **Low** (orig. Med) | security | `Dockerfile:19-21,24-40` |

---

### Critical / High — detailed

#### `proxy-1` — SSRF filter bypass via IPv4-mapped IPv6 addresses (High, security)
**Location:** `crates/proxy-driver/src/driver.rs:221-247`; decode paths `socks5.rs:229-233`, `socks5.rs:289-316`, shared by `http.rs:131`.
**What & why:** `DestinationPolicy::blocks` classifies the raw `IpAddr` without canonicalizing IPv4-in-IPv6. For a mapped address the V6 arm's predicates (`is_loopback`, `is_unspecified`, the `fe80::/10` and `fc00::/7` prefix tests) are all false because `segments()[0] == 0x0000`. Verified with `rustc`: `blocks()` returns `false` for `::ffff:127.0.0.1`, `::ffff:169.254.169.254`, and `::ffff:10.0.0.1` in both default and `block_private=true` modes; the literal survives `to_socket_addrs()` as a V6 `SocketAddr`; and on Linux `TcpStream::connect("[::ffff:127.0.0.1]:port")` actually connects to a `127.0.0.1` listener (dual-stack `bindv6only=0`). Both reachable paths — SOCKS5 `ATYP_IPV6` and any host resolving to a mapped address via `lookup_host` — feed the filter unmodified. The filter is on by default and is the sole control stopping an authenticated proxy user from reaching the colocated admin API on `127.0.0.1` and cloud IMDS at `169.254.169.254` (credential theft on AWS/GCP/Azure). The proxy may be internet-exposed.
**Remediation:** In `blocks()`, when the address is V6 call `v6.to_ipv4_mapped()` (and consider `to_ipv4()`); if `Some(v4)`, classify the unmapped V4 address. Equivalently normalize at the `ATYP_IPV6` decode and after `lookup_host`. Add tests for `::ffff:127.0.0.1`, `::ffff:169.254.169.254`, `::ffff:10.0.0.1` (the existing `socks5_blocks_loopback_by_default` covers only plain V4).

#### `xc-secrets-1` — Insecure-no-master-key path uses a hardcoded compiled-in JWT signing key (High, security)
**Location:** `crates/core/src/crypto.rs:93-98`; consumed at `state.rs:88`, `routes.rs:104/140`, `observability/route.rs:107`.
**What & why:** With `NSP_ALLOW_INSECURE_NO_MASTER_KEY=true` and no master key, `jwt_key()` returns the constant `JwtKey(*b"nsp/dev/jwt-key/no-master/v1!!!!")`, exposed raw via `as_bytes()`. Both issue and decode use it. Because the key is published in the open-source binary, any client who can reach the API can replicate `issue_jwt("admin", tgen, ttl, hardcoded_key)` with `tgen = i64::MAX` (the middleware only rejects `tgen < current`), forging a valid admin JWT and bypassing login entirely. The mode is gated — `main.rs:103` hard-fails at startup unless the flag is explicitly set — so defaults/production are immune. But nothing pins the bind to loopback in this mode (see `xc-secrets-2`), so one misconfiguration on a reachable host yields full admin compromise of a root/CAP_NET_ADMIN daemon. The qualitatively dangerous part is the deterministic *auth-signing* key; the coupled plaintext-at-rest degradation is the documented, acceptable dev effect.
**Remediation:** In no-master-key mode, derive the JWT key from a per-process random 32 bytes generated at startup instead of a constant (cost: restarts invalidate sessions, forged tokens become impossible). Additionally refuse to bind a non-loopback admin address when `encryption_enabled()` is false (or require a second explicit override). Keep plaintext-at-rest as the only effect of the flag.

---

### Medium — detailed

#### `api-core-2` / `core-4` — No rate-limiting on login or admin password verification (Medium, security)
**Location:** `crates/api/src/routes.rs:87-107`; primitive at `crates/core/src/auth.rs:41-45`.
**What & why:** `login()` performs a full argon2id verify on every `POST /api/auth/login` with no attempt counter, lockout, delay, or per-IP throttle. No rate limiter is wired into the router (`governor` is used only in data-plane crates), and there is no `tower` timeout/concurrency/body-limit layer. Default bind is `0.0.0.0:443` with `ApiMode::Enabled`, so an internet-exposable admin API is reachable unauthenticated at `/login`. Two vectors: unbounded online brute-force (throttled only by argon2 CPU cost), and a cheap unauthenticated argon2-CPU/memory-exhaustion DoS (each attempt forces ~19 MiB + KDF work with no concurrency cap). `ApiError::RateLimited` is defined and maps to 429 but has **zero construction sites** — the response shape is ready but unused. argon2id and the single-admin model blunt online guessing; the trivial DoS keeps this above low.
**Remediation:** Add a per-IP and global token-bucket throttle plus exponential backoff/lockout after N failures in front of `/login`; add a router-level `tower` request-timeout and concurrency-limit layer. Wire `ApiError::RateLimited`.

#### `proxy-2` — Inflight permit acquired before authentication (Medium, security)
**Location:** `crates/proxy-driver/src/socks5.rs:72-100`, `http.rs:52-69`; semaphore `driver.rs:401,998-999`.
**What & why:** Both listeners call `inflight.try_acquire_owned()` on `accept()` before any handshake/auth; the owned permit is held for the whole connection. The pre-auth window is bounded only by `HANDSHAKE_TIMEOUT` (10s). With a single global `Arc<Semaphore>` shared across both listeners (default 4096) and no per-source-IP or per-user cap, an unauthenticated slowloris attacker stalling the handshake can pin up to 4096 permits (churning every 10s), and `try_acquire_owned` then drops every legitimate connection at accept with no credentials. There is also no per-user fairness, so one authenticated user can monopolize all slots. The data plane is the untrusted, user-facing port (default bind `0.0.0.0`); the proxy is disabled by default (operator opt-in).
**Remediation:** Use a much shorter pre-auth handshake budget than the connection budget, or a separate smaller semaphore for unauthenticated handshakes vs established tunnels; add per-source-IP and per-user connection caps. At minimum document that the cap is a memory/fd bound, not an availability guarantee.

#### `quic-tun-1` — No handshake-phase timeout enables slowloris slot exhaustion (Medium, security)
**Location:** `crates/quic-tun/src/server.rs:754-815`.
**What & why:** `handle_connection` runs the entire pre-auth handshake (`accept_bi` → `read_control_preamble` → `reserve_connection` → per-IP rate check → `Hello` read) with no operation-level deadline; the only bound on a stalled client is the QUIC idle timeout (default 60s). The slot is reserved *before* the Hello body is read, so a client that completes TLS, opens the bidi stream, writes the 2-byte preamble, then never sends a Hello holds a reserved slot until idle timeout. With `max_conns=1024` an attacker spreading partial handshakes across source IPs can pin slots and degrade availability. The gateway is a deliberately public QUIC listener; only a public TLS handshake is required, no PSK. **Mitigating reality:** the global Hello rate limiter (default `global_per_min=600`) is evaluated *before* the stall point, capping sustained concurrent stalls to ~600/1024 (~59%) — significant degradation, not total lockout.
**Remediation:** Wrap the pre-Hello handshake in an explicit short `tokio::time::timeout` (2–5s) independent of the data-plane idle timeout; reserve the slot only after a syntactically valid Hello; consider charging the per-IP limiter on accept.

#### `xc-secrets-2` — Dev/insecure mode does not constrain admin API bind to loopback (Medium, security)
**Location:** `crates/nsp/src/main.rs:96-106` (warn-only), bind at `main.rs:530-531`; default `0.0.0.0:443` (`config.rs:139`).
**What & why:** The no-master-key gate logs a warning and then binds whatever `config.http.listen` specifies; a workspace-wide search found no loopback enforcement for the admin listener. Combined with `xc-secrets-1`, the forgeable-token + plaintext-secret configuration can be served on `0.0.0.0` with only a log warning. README warns against the override for public deployments, and it defaults to false, so no shipped default is vulnerable — this is a missing guardrail/footgun.
**Remediation:** When `encryption_enabled()` is false, validate `config.http.listen.ip()` is loopback and refuse to start otherwise (or require an additional explicit override env var).

#### `netctl-1` — iptables rule spec allows arbitrary option injection (Medium, security)
**Location:** `crates/netctl/src/manager.rs:93-111`; exec at `crates/netctl/src/backend.rs:79-86`; control path `crates/nsp/src/control.rs:1515,1524-1535`.
**What & why:** `validate_tokens()` rejects only `; | \` $` per spec token and applies no option/table/chain allowlist. Tokens are split on whitespace and passed verbatim after `iptables -t <table> -A <chain>`. A token like `--modprobe=/tmp/x.sh` passes the filter and reaches argv; iptables runs the named program as root. Reachable from the admin HTTP API (`api/iptables.rs`, single-tier admin JWT, default `0.0.0.0:443`) and from the control-center poller (gated by emptiness-only `validate_iptables_rule`). **Severity nuance:** for the single fully-privileged admin this is largely already-root-equivalent power (the admin already commands a root daemon's firewall), so the headline RCE-from-admin escalation is mostly a restatement of existing capability. The genuinely escalating angle is the **control-center vector**: a compromised/malicious control center turns "declare firewall rules" into "run arbitrary programs as root."
**Remediation:** Replace the blocklist with an allowlist — fixed permitted tables (`filter`/`nat`/`mangle`) and built-in chains, and validate each spec token against an allowlist of safe match/target options (explicitly reject `--modprobe`, `--set-counters`-class options). Prefer a structured DTO (match conditions + target enum) over a raw spec string.

#### `xc-authz-1` / `nsp-1` — `/metrics` JWT gate skips token-generation revocation (Medium, security)
**Location:** `crates/nsp/src/observability/route.rs:99-114`; contrast `crates/api/src/routes.rs:140-147`.
**What & why:** In `AdminJwt` mode (the default when no metrics bearer token is set) the `/metrics` gate only validates signature/expiry and never compares `claims.tgen` to the current `SettingsRepo::token_generation()`. The main API rejects stale tokens. So after a password rotation that bumps `token_generation` to revoke a leaked token, that token is rejected on all `/api/*` routes but still authenticates against `/metrics` until natural TTL expiry (default 15 min). `/metrics` exposes per-peer ids/user-supplied names, traffic byte counters, and last-handshake ages — membership/usage intelligence. The route is on the same router/listener/TLS as `/api/*`. **Bounding:** the attacker must already hold a valid signed admin JWT; the residual exposure is read-only aggregate telemetry (no sealed secrets), time-bounded by TLS; the only revocation event missed is password rotation.
**Remediation:** Route `/metrics` through the shared `require_auth` (or a single factored verify function both call), so the `tgen` check applies and the two gates cannot drift.

---

### Low / needs-info — detailed

#### `xc-2 (xc-concurrency)` — Disable/expire does not terminate live proxy sessions (needs-info, security)
**Location:** `crates/proxy-driver/src/{socks5,http}.rs` relay paths; `crates/nsp/src/expiry.rs`.
**What & why:** **Proxy half confirmed:** SOCKS5/HTTP-CONNECT auth is evaluated once at handshake; the relay (`io::copy_bidirectional`) selects only on the listener-level cancel token, and `sync_from_db` swaps the auth map wholesale, so disable/rotate/expiry affect only *new* connections — an in-flight tunnel keeps relaying. There is no per-user revoke mechanism. **SS half refuted:** the reviewer's claim that SS is equivalent is wrong — `AppliedSlotState` slot equality includes the per-user `(name, psk)` set, so disabling/rotating a user changes the slot, triggering a rebuild/teardown that *does* cut live SS sessions (and collaterally co-tenant sessions on a shared port). The residual genuine gap is only live proxy TCP relays for disabled/expired users on a self-hosted root control plane — a bounded over-entitlement, not the broad "all proxy + SS" claim. Flagged **needs-info** because the finding as written is only half-substantiated.
**Remediation:** Track live proxy sessions per `user_id` (each relay knows `entry.user_id`) and cancel the per-user session set on disable/rotate/expiry via a `HashMap<String, CancellationToken>` or a revoked-id `watch` the relay selects on; have the expiry sweep notify the proxy driver to kill live sessions for changed ids, mirroring the WG live-peer removal. Document current behavior.

#### `api-core-1` — Protocol handlers bypass the control/local source-ownership guard (Low, security)
**Location:** `crates/api/src/users.rs` — `assert_locally_writable` (575) called only from `update_user` (616) and `delete_user` (649); not from `enable_ss`/`disable_ss`/`rotate_ss`, `enable_wg`/`create_wg_peer`/`disable_wg`/`delete_wg_peer`, `put_wg_rate`/`put_wg_peer_rate`, `enable_proxy`/`disable_proxy`/`rotate_proxy`.
**What & why:** Drivers don't re-check source either, and the reconciler's `upsert_user` only reconciles `name`/`note`, so an admin-applied protocol enablement/rate/peer on a control-owned user **persists** across ticks. The documented invariant ("admin can't subvert the control center's authority") is violated for protocol sub-resources. **Downgraded to Low** because the auth model has a single `"admin"` principal with no roles; "control" is the in-process poller, not a separate authenticated identity — so this is an integrity/authority-consistency drift bug, not a cross-trust-boundary escalation (the admin can already edit the SQLite file directly).
**Remediation:** Load the row and call `assert_locally_writable()` at the top of every protocol-mutating handler, or push the source check into the driver enable/rotate/disable entrypoints; add tests mirroring the existing PATCH/DELETE control-source tests.

#### `api-services-1` — Privileged mutations and lifecycle transitions are not audited (Low, security)
**Location:** `crates/api/src/{ss,iptables,dns,split_tunnel,wg,proxy}.rs`. Only `ss.rs:464` (`ss.port.clear_rejected`) appends an audit row.
**What & why:** Successful iptables create/delete/reconcile, DNS PUT, split-tunnel PUT/refresh, SS port/rate changes, and wg/ss/proxy start/stop emit no audit record; even `users.rs` create/delete/rotate emit nothing. **Downgraded to Low:** the single-actor model (`sub` is always `"admin"`) makes actor-attribution near-vacuous, and these mutations leave first-class evidence elsewhere (config rows in SQLite with timestamps, persisted iptables `StoredRule` rows, status + tracing). The missing log enables no attack — all endpoints are behind `require_auth` — it only weakens forensic reconstruction.
**Remediation:** Emit an `AuditRepo::append` on the success path of every mutating handler via a shared helper so new endpoints inherit it; record action, target, and sanitized detail.

#### `netctl-2` — iptables `reconcile()` TOCTOU prune race (Low, implementation)
**Location:** `crates/netctl/src/manager.rs:268-318`.
**What & why:** `DefaultManager` has no apply lock yet the same `Arc` is shared across the WG driver, control poller, and HTTP API. `reconcile()` snapshots persisted then live in two separate awaits; a concurrent `register()` that inserts a DB row and installs the kernel rule between snapshots leaves the new rule in `live` but not `persisted`, so the prune loop deletes the just-created rule. `ShellTcManager` guards this with `apply_lock`; iptables omits it. **Downgraded to Low:** the boot reconcile runs on a local manager before the server binds (so the reviewer's "runs at startup" aggravator is invalid); the only concurrent-reachable trigger is the admin `POST /api/iptables/reconcile`; and the loss is transient and self-healing (the DB row survives and is re-installed next reconcile).
**Remediation:** Add a `tokio::sync::Mutex apply_lock` held across `register`/`remove_by_source`/`remove_one_by_id`/`reconcile` (mirror `ShellTcManager`), or do reconcile's read+diff+apply in one critical section.

#### `netctl-3` — `reconcile()` prune cannot match nsp-tagged rules (Low, implementation)
**Location:** `crates/netctl/src/manager.rs:301-313`.
**What & why:** Prune builds delete tokens from `live_rule.spec.split_whitespace()`, which preserves the raw `iptables-save` text. iptables-save emits `--comment "nsp:user:abc"` *with literal quotes*, so the delete passes `"nsp:user:abc"` (quotes embedded) while the real kernel comment is the bare `nsp:user:abc`. The delete never matches and returns `Rejected`; reconcile logs a warning and skips. Because every installed rule carries a `--comment` tag, **every** stale nsp rule hits this — orphaned rules (post-crash, source change, partial register) accumulate and are never pruned. The unit test passes only because `MockBackend` matches a joined string with no quote semantics. The normal register/remove path is unaffected (it reconstructs the spec from the bare DB row). **Low** because reconcile is boot/admin-triggered on a root local control plane, not untrusted-reachable.
**Remediation:** Strip surrounding quotes from the comment token (or re-tokenize iptables-save respecting its quoting), or delete stale rules by reconstructing the spec from the parsed `comment_tag` rather than the raw save text. Add an integration test that mimics iptables-save quoting.

#### `netctl-4` — SSH-guard false-negatives (Low, implementation)
**Location:** `crates/netctl/src/ssh_guard.rs:63-86`.
**What & why:** `matches_ssh_port` only recognizes `--dport`/`--destination-port`/`--dports`/`--destination-ports` with an exact `22`/`ssh` token. `-m multiport --ports 22 -j DROP` (unhandled option) and `-p tcp --dport 0:1024 -j DROP` (range, exact-equality miss) both genuinely cut SSH but are not flagged, and `validate_tokens` permits both raw specs. **Low:** the guard is a best-effort, defense-in-depth net for an admin harming themselves, with `force=true` as the documented escape hatch; an admin already has unlimited equivalent self-lockout paths the guard never claimed to catch.
**Remediation:** Extend `matches_ssh_port` to recognize multiport `--port`/`--ports` and `low:high` ranges; keep the over-flagging bias since `force=true` exists.

#### `dns-1` — Upstream responses relayed with no ID/question cross-check (Low, security)
**Location:** `crates/dns-driver/src/forwarder.rs:33-83`.
**What & why:** `forward()` accepts a response solely on RCODE (NoError/NXDomain) and returns raw bytes verbatim, never comparing the response transaction ID or Question section to the query. **Bounded to hardening:** the UDP upstream uses a connected socket (kernel 5-tuple filter blocks off-path blind forgery), DoT validates the cert by default, and there is no local cache (no poisoning amplification, single-query blast radius). Against the named malicious-upstream actor the ID/question check provides essentially no protection (the upstream controls both fields). Residual benefit is defense-in-depth against an on-path source-spoofer and upstream cross-talk bugs.
**Remediation:** After parsing, reject a response unless its header ID equals the query ID and its Question section matches; both messages are already parsed, so the check is cheap.

#### Supply-chain CI/build (Low)
- **`xc-1`** — Third-party actions on mutable refs, worst is `dtolnay/rust-toolchain@master` (`.github/workflows/ci.yml:20,101,120,145`); zero SHA pins, no dependabot/renovate. A compromised action runs with the job `GITHUB_TOKEN`; `docker-image.yml` has `packages: write` to the registry, so a compromise there could push malicious images. Note: repo is self-hosted Gitea, and fork-PR tokens are read-only by default. **Fix:** SHA-pin all third-party actions (tag in trailing comment), replace `@master` at minimum, add dependabot/renovate.
- **`xc-2`** — `ci.yml` has no `permissions:` block, inheriting platform default token scope; `docker-image.yml` does it correctly. ci.yml never consumes the token, and the host is self-hosted Gitea (the github.com write-by-default premise is unverified here), so the risk is latent. **Fix:** add top-level `permissions: contents: read`.
- **`xc-3`** — The bare root `Dockerfile` creates an `nsp` user but never issues `USER nsp` and builds without `--locked`; both the `just e2e` smoke path and the full `bun run e2e` black-box suite tag `nsp:e2e` (the latter explicitly `docker build -f Dockerfile`), with `cap_add: NET_ADMIN` and no `user:` override — so the most-exercised image runs the privileged binary as root with unpinned deps. The production/published path (`Dockerfile.release`) is correctly hardened. **Fix:** add `--locked` and `USER nsp:nsp`, or point the harness at `Dockerfile.release`.

---

### Low / Info — compact summary (unverified reviewer notes, grouped)

**Secret lifecycle (consistency/hardening):**
- `core-1` AEAD seal/open uses no associated data (AAD) → ciphertexts not context-bound (DB-tamper relevant only). `core-2` HKDF `derive()` leaves un-zeroized key bytes on the stack. `core-3` master key arrives as plain `String` in `clap` args before becoming `SecretString` (latent; `ServeArgs` derives `Debug`). `core-5` dead-code zero-key fallback in `derive()` (predictable-key footgun if ever reached). `core-6` no master-key rotation path — rotating bricks all sealed secrets + JWT key.
- `xc-secrets-3` / `ss-5` / `wg-4` decrypted plaintexts (PSKs, passwords, WG client key) returned as bare `Vec`/`[u8;32]`/`String`, never zeroized — `DataKey::open` should return `Zeroizing<Vec<u8>>`. `xc-secrets-7` `PeerSecrets`/`TunnelSecrets` derive `Debug` over raw bytes (latent log leak). `xc-secrets-6` / `nsp-5` DB file and hourly backups + ACME cache created with default umask, not `0600`/`0700`.

**API error/validation hygiene:**
- `api-core-3` / `xc-secrets-4` internal sqlx/crypto/io error strings echoed into 500 `problem+json` `detail`. `api-core-4` admin password rotation accepts empty/weak passwords (inconsistent with bootstrap). `api-core-5` `update_user` does three non-transactional writes. `api-core-6` `list_users` unbounded (no pagination). `api-core-7` user-name validation allows control chars (no current sink). `api-core-8` disable_ss/disable_proxy notify reconciler before the not-found check. `xc-authz-3` `CreateUserRequest` lacks `deny_unknown_fields`.

**API services / SPA:**
- `api-services-2` embedded SPA served without auth/lockdown (by design; static bundle only). `api-services-3` DNS/split-tunnel PUT lack explicit handler-level size bounds (rely on axum body limit + driver validators). `api-services-3b` `ss.rs` `PortApiError` diverges from shared `ApiError`. `api-services-4` iptables `table`/`chain` not validated for leading-dash flag smuggling.

**Drivers (robustness):**
- WG: `wg-2` kernel never-handshaked peer reports ~55-year-old `last_handshake` (parity gap). `wg-3` `Ipam::mark_used` doesn't reject the server gateway addr (explicit-IP path not API-wired). `wg-5` X25519 DH per handshake-init-shaped packet before cache check (DoS CPU sink). `wg-6` `in_flight` single-flight entry leaks on resolve-task panic. `xc-5`/`xc-7` lazy stale-install returns `Ok(false)` after successful re-install; `add_user_peer` installs before DB insert (crash-window inconsistency). `xc-6` lazy negative cache unbounded between 60s sweeps.
- SS: `ss-2` per-user mutation-lock map unbounded. `ss-3` multi-user shared-listener traffic deltas silently dropped (accounting gap; not enforcement-wired). `ss-4` public `lock_user_mutation` + mutation methods share a non-reentrant lock (latent deadlock). `ss-6` `restore_previous_server` recomputes UDP mode from current marker. `ss-7` shared-port rate invariant is a debug-only assert. `xc-4` `do_swap` holds the state write lock across socket binds (status/metrics stall under contention).
- Proxy: `proxy-3` bytes pipelined after CONNECT headers discarded. `proxy-4` established tunnels have no idle/max-duration timeout (amplifies `proxy-2`). `proxy-5` doc says "per-listener" cap but it's global.
- Split: `split-1` `ipset restore` pipe-fill deadlock risk (stdin written before stdout/stderr drained). `split-2` `ReloadTransaction` Drop spawns detached rollback after lock release (panic-only). `split-3` `interface_cn`/`interface_default` not char-validated (argv, no injection). `split-4` file source produces unbounded CIDR vector. `split-5` SO_MARK EPERM silently fail-open (split routing bypassed; no metric).
- netctl: `netctl-5` `register()` batch non-atomic (partial install on mid-batch failure). `netctl-6` `is_missing_tc_object()` treats "invalid argument" as success. `netctl-7` `validate_device_name` allows leading-dash names (flag injection into ip/tc). `netctl-8` tc `delete()` always removes the shared class (transient intra-apply window).
- quic-tun: `quic-tun-2` 65536-byte upstream datagram tears down stream-mode bridge. `quic-tun-3` informational boundary note (PSK/pin delivery out of unit). `quic-tun-4` client resets backoff to floor on auth/rate denials.
- dns: `dns-2` UDP responses truncated at 4096 bytes (no TC/TCP fallback). `dns-3` open-resolver risk gated only by non-wildcard bind (no per-query source ACL). `dns-4` `tls_insecure` WARN logged per query.

**DB & migrations:**
- `db-1` `SsRepo::delete_user` whole-row delete under SS-only abstraction (latent cascade hazard; not API-wired). `db-2` traffic `record()` read-modify-write in DEFERRED tx (single-writer today). `db-3` `audit_log` has no rotation/pruning. `db-4` migration 0014 table-rebuild with `foreign_keys` ON (safe today, latent footgun). `db-5` constraint classification by substring message match. `db-6` no explicit `busy_timeout` (sqlx default 5s mitigates).

**Binary lifecycle:**
- `nsp-3` `panic = "abort"` orphans privileged kernel state on any panic. `nsp-4` shutdown closes the DB pool before aborting background tasks (inverted order; noisy, no corruption). `nsp-6` empty `Full` users list under prune/replace silently deletes all control users (no floor guard). `nsp-7` `node_id` interpolated raw into control URL path. `nsp-8` self-signed cert regenerated every restart (pin churn).

**Frontend:**
- `ui-2` i18next `escapeValue:false` (latent XSS footgun; no sink today). `ui-3` 403 responses don't clear the session. `ui-4` `buildUrl` resolves against window origin (bearer could follow an absolute path; not reachable today). `ui-5` clipboard copy of secrets not time-bounded.

**Cross-cutting netcmd / privilege:**
- `netcmd-3` WG `interface`/`wan_interface` interpolated into iptables specs without validation (root-config source). `netcmd-4` SSH-guard is best-effort and bypassable by construction. `netcmd-5` privileged binary runs the untrusted HTTP plane as root/CAP_NET_ADMIN with no cap drop / privsep — amplifies every other finding. `netcmd-6` `DesiredRoute.kind` unvalidated (kernel-sourced today). `xc-3 (concurrency)` control-plane writes bypass driver per-user locks (eventual-consistency window).

**Supply-chain (remaining):**
- `xc-4` cargo-deny `all-features=false` while CI tests `--all-features` (coverage blind spot). `xc-5` `unknown-git = "allow"` with no allowlist. `xc-6` declared MSRV 1.88 never built/tested (toolchain pinned 1.90). `xc-7` `.env` with a live (gitignored, never-committed) Gitea token in the working tree — **rotate the token**. `xc-8` decentralized per-crate `unsafe_code` forbiddance instead of `[workspace.lints]`.

---

## 3. Assessment by Dimension

### (a) Functional Design
The design is cohesive and the module boundaries are deliberate and largely documented. The recurring shape — **DB-as-single-source-of-truth + idempotent `sync_from_db` + `notify_reconciler`** — is applied uniformly across protocols and is the right abstraction for a low-throughput control plane. The API splits protocol lifecycle (`/api/protocol/*`) from user-scoped resources (`/api/users/:id/*`) so there is exactly one path to each user resource, which materially shrinks the authz surface. Error modeling is mostly a single typed `ApiError → RFC7807` boundary with dedicated machine-readable bodies for UI affordances. The clearest design weaknesses are *consistency* gaps rather than structural flaws: the source-ownership invariant is enforced per-handler instead of at a single choke point (`api-core-1`), `/metrics` re-implements a partial copy of the auth contract instead of reusing it (`xc-authz-1`), `ss.rs` carries a parallel `PortApiError` model (`api-services-3b`), and `db-1`'s legacy standalone-SS-user delete overlaps awkwardly with the per-protocol enable/disable model. List endpoints and audit coverage are opportunistic (`api-core-6`, `api-services-1`). None of these undermine the core lifecycle/reconcile correctness, which is solid.

### (b) Implementation Correctness
Correctness is high, and the hard parts are backed by adversarial tests (rollback paths, post-cancel listener-drop races, EADDRINUSE rebind, atomic limiter swap, multi-threaded reload atomicity). The standout is the **concurrency model**: each driver funnels every mutation through one serialization point (WG `peer_state` mutex with a stated lock order and IPAM invariant; SS/proxy a single debounced apply loop that is the sole writer to runtime state), which structurally eliminates the stale-reconciler-resurrects-rotated-secret race class. Cancellation-safety is handled deliberately (CancellationToken + JoinHandle, cancel-then-await). The recurring *implementation* defect pattern is at the **edges of otherwise-correct locking and reconcile**: (1) the iptables manager is the one subsystem that omits the apply lock its sibling `ShellTcManager` has, producing both a TOCTOU prune race (`netctl-2`) and a non-atomic batch register (`netctl-5`); (2) `reconcile()` cannot actually prune nsp-tagged rules because of quote handling (`netctl-3`); (3) several maps grow unbounded for the process lifetime (`ss-2`, `xc-6`, lock maps in `xc-concurrency`); (4) ordering inconsistencies between the two WG create paths and at shutdown (`xc-7`, `nsp-4`). Error-classification shortcuts (`netctl-6` "invalid argument" → success, `db-5` substring matching) are pragmatic but lossy. These are bounded, mostly self-healing, and several are gated behind admin-only triggers.

### (c) Security
The security posture is strong on the fundamentals and weaker on **data-plane DoS, the dev/insecure path, and a handful of normalization/consistency gaps**. JWT handling avoids the classic pitfalls (HS256 pinned on both ends, no alg confusion, stateless-friendly `token_generation` revocation). Auth coverage is uniform and auditable (one `router()` + one `protected_*` wrapper, with explicit negative tests). The CSRF/CORS posture is correct for a header-bearer API. Privileged command construction is injection-safe by construction (argv everywhere). Secret *key* hygiene is exemplary. The systemic weaknesses are:
- **Input normalization at trust boundaries.** The single High (`proxy-1`) is a missing IPv4-in-IPv6 canonicalization; the iptables surface is a blocklist rather than an allowlist (`netctl-1`); interface names and table/chain fields are under-validated (`netcmd-3`, `netctl-7`, `api-services-4`). All argv-based, so the blast radius is argument injection / filter bypass rather than shell RCE, but the pattern recurs.
- **No throttling on the control plane** (`api-core-2`) and **no pre-auth budget on the data plane** (`proxy-2`, `quic-tun-1`, `proxy-4`) — availability is consistently traded for simplicity, often documented but not enforced.
- **Secret plaintext stops being protected at the ciphertext boundary** (`xc-secrets-3`, `ss-5`, `wg-4`) and **internal error strings leak into 500 bodies** (`api-core-3`).
- **One process, one privilege level** (`netcmd-5`): the untrusted HTTP plane shares root/CAP_NET_ADMIN with the drivers, so any future API bug is a root bug — this is the structural multiplier behind the injection findings.
- **The dev/insecure mode** (`xc-secrets-1` + `xc-secrets-2`) is the sharpest edge: fail-closed by default, but a forgeable compiled-in JWT key with no loopback guardrail.

---

## 4. Architecture Assessment

**Strengths.**
- **Driver abstraction.** Each privileged tool sits behind a trait (`WgBackend`, `IpSetManager`/`PolicyManager`/`TcManager`/`IptablesBackend`, `SourceFetcher`, `PskResolver`) with in-memory mocks and pure, unit-tested plan builders that separate command construction from execution. This yields high test confidence on the exact rendered argv.
- **Reconciler / single-writer model.** A long-lived reconciler task plus per-driver serialization (WG mutex; SS/proxy sole-writer apply loops) makes the DB authoritative and most race classes unreachable. The `ReloadTransaction` two-phase commit with armed-step rollback (split-driver) and the two-phase fallible/infallible `apply()` (dns-driver) are genuinely careful designs.
- **Atomicity where it matters.** ipset rebuild swaps atomically at the kernel; policy routing is confined to a reserved priority band and an nsp table namespace so operator rules are never touched; expiry's chunked sweep re-applies its predicate inside each transaction for a precise partial-failure contract.
- **Supply chain.** One SHA-pinned git dep, pure-Rust crypto/TLS enforced by `deny.toml` bans, committed lockfiles, hardened release profile, `#![forbid(unsafe_code)]` everywhere except two audited libc blocks.

**Structural risks.**
- **No privilege separation (`netcmd-5`).** The single most consequential architectural property: the internet-exposable HTTP/parsing plane runs with the same root/CAP_NET_ADMIN authority as the netlink/iptables/tc/TUN drivers, with no cap drop, `no_new_privs`, or privsep helper. This converts any API memory-safety or logic bug into full host compromise and amplifies every injection/SSRF finding.
- **The iptables manager is the odd one out.** It alone among the reconcilers lacks an apply lock and an allowlist, accounting for a disproportionate share of the medium findings (`netctl-1/2/3/5`). Bringing it to parity with `ShellTcManager` and replacing the raw-spec contract with a structured DTO would close most of them at once.
- **`panic = "abort"` + orphaned kernel state (`nsp-3`).** No last-resort teardown means a panic anywhere can leave WG interfaces and iptables/tc/ipset rules behind, requiring manual cleanup before a clean restart.
- **Two Dockerfiles diverge (`xc-3`).** The most-exercised (e2e) image is the least hardened; the production image is correct. This invites drift.
- **Dev/insecure mode couples two degradations behind one flag** (`xc-secrets-1/2`) — the qualitatively worse one (auth-signing) rides along with the acceptable one (at-rest plaintext) and has no bind guardrail.

---

## 5. Prioritized Remediation Roadmap

### Now (ship first — exploitable or sharp-edged)
1. **`proxy-1`** — Canonicalize IPv4-mapped/compat IPv6 in `DestinationPolicy::blocks` (and at the SOCKS5 `ATYP_IPV6` decode / post-`lookup_host`); add the three mapped-address tests. *The only confirmed High; small, high-value.*
2. **`xc-secrets-1` + `xc-secrets-2`** — In no-master-key mode, derive a per-process random JWT key and refuse a non-loopback admin bind when `encryption_enabled()` is false. *Closes the dev-mode auth-bypass shape.*
3. **`api-core-2` / `core-4`** — Add per-IP + global login throttle / backoff and a router-level request-timeout + concurrency-limit layer; wire the already-defined `ApiError::RateLimited`.
4. **`netctl-1`** — Replace the iptables blocklist with a table/chain/option allowlist (explicitly reject `--modprobe`/`--set-counters`); harden the control-center `validate_iptables_rule`. Prefer a structured rule DTO.

### Next (defense-in-depth and consistency)
5. **`proxy-2` + `proxy-4`** and **`quic-tun-1`** — Add a short pre-auth handshake budget / separate small unauthenticated semaphore, per-source-IP/per-user caps, and tunnel idle/max-duration timeouts.
6. **`xc-authz-1` / `nsp-1`** — Route `/metrics` through the shared `require_auth` (or a factored verify fn) so the `tgen` revocation check applies.
7. **`netctl-2` + `netctl-5`** — Add `apply_lock` to `DefaultManager` and make `register` all-or-nothing. **`netctl-3`** — fix prune comment-token quoting. **`netctl-4`** — extend the SSH guard to multiport/ranges.
8. **`api-core-1`** — Centralize the source-ownership check across protocol handlers (resolve-and-authorize once), with tests.
9. **`api-core-3` / `xc-secrets-4`** — Render generic `detail` for `Internal/Core/Db/Dns` 500s; keep full text in logs. **`api-core-4`** — validate admin password rotation (reject empty/weak).
10. **`xc-secrets-3` / `ss-5` / `wg-4` / `xc-secrets-7`** — Return `Zeroizing<Vec<u8>>` from `DataKey::open`; wrap per-secret plaintexts and give `PeerSecrets`/`TunnelSecrets` redacting `Debug`.
11. **`dns-1`** — Add ID + question matching to accepted upstream responses.
12. **CI/build: `xc-1` / `xc-2` / `xc-3`** — SHA-pin actions (replace `@master`), add `permissions: contents: read` to `ci.yml`, bring the bare `Dockerfile` to parity (`--locked` + `USER nsp:nsp`) or drop it. **`xc-7`** — rotate the surfaced Gitea token.

### Later (robustness, ops, hygiene)
13. **`netcmd-5`** — Evaluate privilege separation (unprivileged HTTP plane + privileged IPC helper) or at minimum drop caps to CAP_NET_ADMIN and set `no_new_privs` after binding. *High-effort, highest structural payoff.*
14. **`api-core-1`/`api-services-1` audit + `db-3`** — Add audit-on-success via a shared helper and bound `audit_log` growth; bound the unbounded lock/negative-cache maps (`ss-2`, `xc-6`).
15. **`nsp-3` / `nsp-4` / `nsp-6`** — Best-effort teardown on abort (or `panic=unwind` for the binary), fix shutdown ordering, add an empty-`Full`-list floor guard for control prune/replace.
16. **`xc-secrets-6` / `nsp-5`** — Create DB/backups/ACME cache with explicit `0600`/`0700`.
17. **Driver robustness batch** — `split-1` pipe-drain, `netctl-6/7/8`, `wg-2/3/5/6`, `ss-3/4`, `dns-2/3`, `proxy-3`, `quic-tun-2`.
18. **Config/lint hygiene** — `core-1` (AAD), `core-6` (rotation procedure), `xc-4/5/6/8` (deny coverage, git allowlist, MSRV, `[workspace.lints]`), `ui-2/3/4`.

---

## 6. Coverage & Caveats

**Reviewed.** All 13 workspace crates (`core`, `api`, `db`, `wg-driver`, `ss-driver`, `proxy-driver`, `split-driver`, `netctl`, `quic-tun`, `dns-driver`, `nsp` binary) plus the React/TanStack admin SPA, with 7 cross-cutting passes (concurrency & races, authz consistency & isolation, secret lifecycle, netcmd injection & privilege, supply-chain/build). Coverage included auth/crypto, the JWT/`token_generation` revocation path, every API route module and middleware, all 18 migrations and the repository layer, the three data-plane drivers and their reconcile/apply loops, the privileged command-construction paths, the two `unsafe` blocks (sound), TLS/ACME/backup/control lifecycle, and the CI/Docker/dependency posture. Medium-and-above findings were independently adversarially verified against the source; 8 candidate findings were refuted and dropped.

**Verification confidence.** High for the confirmed items: `proxy-1`, `xc-secrets-1/2`, and `netctl-1/2/3` were checked against exact code locations, and `proxy-1`'s connect behavior was reproduced with `rustc` on Linux. Several mediums were *down-adjusted* on verification because their headline impact overstated a single-admin / already-root-equivalent / self-healing reality (`api-core-1`, `api-services-1`, `netctl-2/3/4`, `dns-1`, and the supply-chain trio) — the underlying defects are real and worth fixing, but their severity reflects the bounded blast radius.

**Caveats / not deeply covered.**
- **`xc-2 (concurrency)` is `needs-info`:** the proxy half (live TCP relays survive disable/expire) is confirmed; the SS-equivalence half is refuted by the slot-rebuild diff. Treat the remediation as proxy-scoped.
- **`proxy-1`'s v4-via-mapped connect is OS-dependent** (Linux dual-stack default); it holds on nsp's Linux-only target.
- **Low/info items are unverified reviewer notes**, not independently confirmed; they are retained for completeness but should be triaged before acting.
- **Out of scope / assumed-correct by units:** the actual PSK/cert-pin delivery via the WG profile/QR export route (assumed `require_auth`-gated per `quic-tun-3`), the vendored `gotatun`/`defguard` internals beyond the call sites followed, runtime behavior of `rustls-acme` against a live ACME endpoint, and the control-center server side of the outbound poller protocol.
- **The `.env` Gitea token** (`xc-7`) was confirmed never committed and not baked into any image, but it is live and now surfaced — rotate it regardless.
