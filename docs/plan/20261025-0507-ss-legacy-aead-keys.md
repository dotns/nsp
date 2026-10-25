# 20261025-0507-ss-legacy-aead-keys Serve legacy AEAD Shadowsocks keys with imported passwords

- **status**: implementing
- **createdAt**: 2026-10-25 05:07
- **approvedAt**: 2026-10-25 05:35
- **relatedTask**: 20261025-0454-ss-legacy-aead-keys

## Context

Part of the newv outline (OL) node migration. Plans in the series:

1. this plan: legacy AEAD keys with imported passwords
2. `20261025-0507-ss-udp-split-marking`: SS UDP under split marking
3. `20261025-0507-upstream-wg-tunnel`: nsp-owned upstream WireGuard tunnel
4. `20261025-0507-newv-outline-mode`: newv OL mode (depends on 1)
5. `20261025-0507-outline-node-migration`: deploy and migration (depends on 1-4)

What the OL nodes serve (survey of 124.71.35.6, 2026-10-25):

- outline-ss-server, one dedicated port per key in 11000-19999 (99 keys on
  the pilot), cipher `chacha20-ietf-poly1305` for every key, password = a
  32-hex string the backend derives.
- Outline clients (outline-sdk) support only `chacha20-ietf-poly1305` and
  `aes-{128,192,256}-gcm`; they cannot use SS-2022. Clients must keep
  working unchanged, so nsp has to serve these keys as they are.

nsp today:

- The cipher is fixed to `2022-blake3-aes-128-gcm`
  (`crates/ss-driver/src/driver.rs:172`). shadowsocks-service 1.25 is built
  with `default-features = false` and only `aead-cipher-2022`
  (`crates/ss-driver/Cargo.toml:41-44`); `cargo tree` confirms
  `shadowsocks-crypto/v1-aead` is off. The `aead-cipher` feature turns it on
  (chacha20-ietf-poly1305, aes-128-gcm, aes-256-gcm; shadowsocks-rust has no
  aes-192-gcm). hkdf, sha1 and md-5 are already in `Cargo.lock`.
- Keys are 16 random bytes sealed in `ss_credentials.psk_enc`
  (`driver.rs:913-927`). Migrations 0009/0010/0014/0016 give each credential
  an optional dedicated port (partial unique index, never equal to the shared
  port) and a rate that requires a port. The latest migration is 0023.
- `build_desired_slots` (`driver.rs:1785-1840`) builds one slot per port
  with `server_psk` and `users`; `build_service_config` (`3250-3270`) always
  attaches a user manager (EIH). Without a user manager the TCP path already
  relays without managed authentication (`2331`, `2457-2461`, `2844`), but
  `revoke_managed_sessions` errors on a slot without keys (`812-813`).
- Per-port rate limiting (in-process limiter `2183-2189`, tc classes
  `2005-2103`) and per-user traffic (`flush_ss_traffic`, credited when a slot
  has exactly one user, `3203`) key off the port, so they work unchanged for
  a slot with one legacy key.
- `crates/ss-driver/src/url.rs` writes only the 2022 form; its comment at
  160-162 wrongly says Outline clients parse 2022 links (the test only proves
  shadowsocks-rust parses them).
- There is no service layer: the WG newv module calls `UsersRepo` and the
  driver directly (`crates/nsp/src/newv/push.rs:232-272`).
- Replay: SIP004 replay checks are off by default
  (`ReplayAttackPolicy::Default` ignores them) and need the
  `security-replay-attack-detect` feature plus `Reject`. outline-ss-server
  runs with `--replay_history=10000`.

## Proposal

1. **Dependency features** (`crates/ss-driver/Cargo.toml`): add `aead-cipher`
   and `security-replay-attack-detect` to shadowsocks-service. No version
   change. `bloomfilter` gets added to `Cargo.lock` by the feature.
2. **Schema** (`migrations/0024_ss_legacy_method.sql`):
   - `ALTER TABLE ss_credentials ADD COLUMN method TEXT NOT NULL DEFAULT
     '2022-blake3-aes-128-gcm' CHECK (method IN ('2022-blake3-aes-128-gcm',
     'chacha20-ietf-poly1305', 'aes-128-gcm', 'aes-256-gcm'))`.
   - INSERT/UPDATE triggers in the 0016 style: a legacy method requires
     `port IS NOT NULL`. No table rebuild (a rebuild drops the 0016 triggers).
   - A legacy password is stored as sealed UTF-8 bytes in `psk_enc`, like
     the proxy `password_enc`; never in plaintext.
3. **Repo** (`crates/db/src/repo.rs`): `SsUserRow.method`;
   `SsRepo::upsert_legacy(user_id, method, psk_enc, port, rate_kbps)` in one
   transaction that also sets `ss_enabled = 1`; `enable_user`'s ON CONFLICT
   resets `method` to the default.
4. **Driver** (`crates/ss-driver/src/driver.rs`):
   - Replace `server_psk`/`users` in `SlotDesired`/`AppliedSlotState` with
     `enum SlotAuth { Eih { server_psk, users }, Legacy { method, user_id,
     password } }` (password redacted in `Debug`).
   - `build_desired_slots`: a legacy row gets its own slot; a legacy row
     without a port, or sharing its port, is an error for that row.
   - `build_service_config`: `Legacy` uses `ServerConfig::new(addr,
     password, method)` with no user manager.
   - One driver-wide `Context` with `ReplayAttackPolicy::Reject` for legacy
     slots.
   - `revoke_managed_sessions` skips legacy slots; `rotate_user` rejects
     legacy rows.
   - New `SsDriver::apply_legacy_users(specs)` and `remove_users(ids)`:
     one transaction and one apply for a whole batch, idempotent, slots whose
     inputs did not change are not rebuilt. Each spec is `{user_id, name,
     port, method, password: SecretString, rate_kbps, expires_at}`; port
     range / shared port / bindability checks move from `crates/api/src/ss.rs`
     (276-301) into the driver so both callers share them.
   - Refuse legacy keys while managed mode (`[control]`) is on: the center
     allocates dedicated ports and does not know imported keys.
5. **URLs** (`url.rs`): `build_legacy_ss_url` = SIP002
   `ss://<b64url_nopad(method:password)>@host:port#name`; client material
   carries `method`. Fix the 160-162 comment.
6. **Admin API**: `PUT .../ss/port` with `null` and `POST .../ss/rotate`
   return 409 for legacy rows. No new public endpoint; the importer is the
   internal call above.

RED tests first:

- `crates/ss-driver/tests/legacy_aead.rs` (extends the `single_user_auth.rs`
  harness): a chacha20-ietf-poly1305 client with a 32-hex password echoes
  over TCP and UDP; a wrong password fails; a replayed first flight is
  rejected.
- Driver unit tests: legacy slot built without a user manager; port shared
  with another key rejected; unchanged batch causes no rebuild.
- Repo tests: method CHECK, trigger rejects a legacy row without a port.
- URL golden test against shadowsocks-rust `ServerConfig::from_url`.

## Risks

- UDP legacy AEAD has no replay check upstream (commented out in
  `udprelay/aead.rs`); same as outline-ss-server's UDP.
- nsp closes the connection right after a failed handshake; outline-ss-server
  behaves differently, so probes can tell them apart. Not a regression for
  clients.
- Each legacy key is a listener (two with UDP): 99 on the pilot. Any change
  rebuilds only that slot.
- tc holds at most 4096 rate-limited ports (`crates/netctl/src/tc.rs:42-48`);
  fine for OL nodes (about 100 keys each), recorded for later.
- Upload limiting: nsp limits both directions per port; the OL node limited
  only download. Handled as a decision in the newv OL plan.

## Scope

About 750-900 LOC: migration ~40, repo ~150, driver ~250, url ~60,
Cargo.toml 2, tests ~250, api ~40.

## Alternatives

- Separate `ss_legacy_keys` table: duplicates the port triggers, rate and
  traffic handling. Rejected.
- Legacy keys on the shared port by trial decryption (Outline's approach):
  not supported by shadowsocks-rust. Rejected.
- Moving clients to 2022: Outline clients cannot. Rejected.
- Running outline-ss-server as a sidecar: loses nsp's limits, metrics and
  lifecycle. Rejected.

## Annotations

(none)
