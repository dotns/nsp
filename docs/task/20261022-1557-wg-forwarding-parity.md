# 20261022-1557-wg-forwarding-parity Clamp tunnel TCP MSS and redirect client DNS like newv

- **status**: completed
- **priority**: P0
- **owner**: main/2026-10-22-newv
- **createdAt**: 2026-10-22 15:57

## Description

A newv client on nsp (port 19731) resolves and opens small connections but
stalls on downloads. newv clamps the MSS of every forwarded TCP SYN to 1300
(`TCPMSS --set-mss 1300` in FORWARD) and DNATs client UDP 53 to any address
outside 22.0.0.0/30 to its resolver; nsp does neither.

Acceptance:

- `wireguard.tcp_mss` clamps the MSS of SYNs entering and leaving the
  WireGuard interface.
- `wireguard.dns_redirect` sends client UDP 53 to non-local addresses to
  that address.
- Unset, the baseline rules stay as today.

## ActiveForm

Clamping tunnel MSS and redirecting client DNS

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

Plan: `docs/plan/20261022-1557-wg-forwarding-parity.md`.

- complete: MSS clamp and DNS redirect baseline rules, config/env, allowlist; netctl, core, wg-driver, nsp suites and workspace clippy pass.
