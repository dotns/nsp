# 20261025-0454-ss-legacy-aead-keys Serve legacy AEAD Shadowsocks keys with imported passwords

- **status**: completed
- **priority**: P1
- **owner**: main/2026-10-25
- **createdAt**: 2026-10-25 04:54

## Description

newv outline nodes serve chacha20-ietf-poly1305 keys, one dedicated port per key, with passwords the backend derives. Outline clients cannot speak SS-2022, so nsp must serve these keys unchanged.

Acceptance:

- A key with method chacha20-ietf-poly1305 and an imported password on a dedicated port accepts a stock legacy-AEAD client over TCP and UDP.
- Rate limiting and per-key traffic attribution work for such keys as for dedicated-port 2022 keys.
- Existing 2022 keys and the shared port behave exactly as before.

## ActiveForm

Adding legacy AEAD keys to the Shadowsocks driver

## Dependencies

- **blocked by**: (none)
- **blocks**: (see plan)

## Notes

Part of the newv outline (Shadowsocks) node migration; pilot host 124.71.35.6.

Plan: [docs/plan/20261025-0507-ss-legacy-aead-keys.md](../plan/20261025-0507-ss-legacy-aead-keys.md).

- complete: Implemented in 9c368c76 (BKD uy39gz9v): migration 0024, legacy slots, apply_legacy_users/remove_users, legacy URLs, replay protection; db/ss-driver/api suites and clippy passed.
