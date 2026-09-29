# Managed contract policy shapes

- **status**: completed
- **priority**: P1
- **owner**: managed contract work
- **createdAt**: 2026-09-29 08:01

## Description

Align managed DNS and split tunnel settings, service descriptor, and report outcomes with node policy and optional services. Verify fixtures, digest behavior, bootstrap input, registration cache behavior, and SS rate control.

## ActiveForm

Updating the managed contract and its vectors.

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

The vector test is written before the contract change; its failing result is stored outside the repository.

## Verification

The first focused vector run failed with `missing managed field dns.primary_upstreams`; evidence is stored outside the repository. The amended vector test passes with two tests, and the local API ownership test passes. The workspace format, Clippy, all-features Rust tests, UI typecheck, lint, and UI tests pass. The registration response header, nullable settings variants, conditional descriptor fields, report identities, SS rate rule, and signed firewall digest are covered by the vector test.
