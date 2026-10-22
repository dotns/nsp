# 20261022-1445-wg-configured-server-key Take the WireGuard server key from the configuration

- **status**: completed
- **priority**: P0
- **owner**: main/2026-10-22-newv
- **createdAt**: 2026-10-22 14:45

## Description

newv nodes all run with one server key (the fallback in the newv start
script, public key `VPujWFTj…`), and the newv backend issues client configs
for it. An nsp instance generates its own key, so clients pushed through the
newv module never complete a handshake (seen on port 19731). Let the
configuration set the server private key.

Acceptance:

- `wireguard.private_key` (or `NSP_WG_PRIVATE_KEY`), base64 of 32 bytes,
  becomes the server key at start, replacing a different stored key.
- Without it, the stored or generated key is used as today.
- An invalid value fails configuration loading.

## ActiveForm

Taking the WireGuard server key from the configuration

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

Plan: `docs/plan/20261022-1445-wg-configured-server-key.md`.

- complete: Config key, validation, driver builder and key replacement with tests; nsp, core, wg-driver and api suites, fmt and workspace clippy pass.
