# 20261022-1445-wg-configured-server-key Take the WireGuard server key from the configuration

- **status**: completed
- **createdAt**: 2026-10-22 14:45
- **approvedAt**: 2026-10-22 14:45
- **relatedTask**: 20261022-1445-wg-configured-server-key

## Context

- `WgDriver::load_or_generate_server_keys` (`crates/wg-driver/src/lib.rs`)
  opens the sealed `wg_server_private_key` setting or generates and stores a
  new key on first start. Nothing else can set it.
- Every newv node checked (19724, 19729, 19731 on 156.146.56.201) runs with
  `PRIVATE_WG0` unset, so with the fallback key in its start script; the
  backend's client configs carry its public key. A client of 19731 sent a
  handshake initiation every 5 s to the nsp instance and got no answer.
- `WgConfig` is built by struct literal in about 30 places, so the key goes
  in through a builder like `with_tc_manager`.

## Proposal

1. `WireguardConfig.private_key: Option<SecretString>` with
   `NSP_WG_PRIVATE_KEY`; `validate` requires base64 of 32 bytes.
2. `WgDriver::with_server_private_key([u8; 32])` before cloning.
3. `load_or_generate_server_keys`: with a configured key, store it sealed
   (and its public key) when the stored one is missing or different, log
   the public key, and use it. Otherwise unchanged.
4. `main` decodes the configured key and calls the builder.
5. Deploy role: `nsp_wg_private_key` passed as `NSP_WG_PRIVATE_KEY`.

Tests first: configuration validation; a driver started with a configured
key reports its public key, replaces a previously generated key, and keeps
it across a restart without the setting.

## Risks

- The newv key is in the newv image, so it is effectively public. Using it
  keeps today's exposure; rotating needs the backend and the clients.
- Replacing a stored key invalidates configs issued for the old one; only
  done when an operator sets the key.

## Scope

`crates/core/src/config.rs`, `crates/nsp/src/{cli,main}.rs`,
`crates/wg-driver/src/lib.rs`, tests, `docs/newv.md`; the deploy role.

## Alternatives

- Update the backend's line record to each nsp key: the backend uses one key
  for all lines; it would need per-line keys and new client configs.

## Annotations

- 2026-10-22 14:45: approved by the user after the 19731 handshake failure.
- 2026-10-22: implemented; the deploy role and port 19731 follow in the
  deploy repository.
