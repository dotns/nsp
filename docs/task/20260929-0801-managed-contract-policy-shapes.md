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

## Policy validation

The node rejects zero or equal split tunnel marks, marks wider than u32, and refresh intervals outside 60..31536000 seconds. The reproduction assertions were incorporated into the managed vector test. QUIC u32 fields and enabled-service constraints use the same unsigned-integer predicate and require matching checks.

## Policy validation results

Before the validator change, `cargo test -p nsp --test managed_contract_vectors managed_settings_reject_invalid_split_tunnel_policy_values --locked` failed: `invalid split-tunnel policies accepted: ["zero China mark", "equal marks", "mark wider than u32", "refresh below minimum", "refresh above maximum"]`. The corresponding QUIC test failed for five u32 overflows, four enabled-service zero limits, and a global Hello limit below the per-IP limit.

After the validator and fixture changes, `cargo test -p nsp --test managed_contract_vectors --locked` passed all four tests. Invalid vectors cover both split marks, refresh bounds, all five QUIC u32 widths, enabled-service minima, and the Hello limit relation. Valid vectors cover the split and QUIC maximums and disabled QUIC zero limits.

## Current check result

The moved split tunnel and QUIC tests pass inside `managed_contract_vectors.rs` (four vector tests passed); `local_api_routes_have_ownership_classes` passes. The first workspace all-features Rust run stopped in `nsp-db` at `dns::tests::invalid_bind_string_falls_back_to_none` while opening the test database: `UNIQUE constraint failed: _sqlx_migrations.version`. Its log is `rework-self-check.log` in the external evidence directory; this is a known intermittent test-isolation failure. A complete rerun passed formatting, Clippy with warnings denied, all-features Rust tests, UI typecheck, lint, and all 62 UI tests. Its log is `self-check-rerun.log` in the same directory. The database test isolation is handled separately.

## Final verification

After the test database directories were made unique, the complete repository self-check passed: workspace formatting, Clippy with warnings denied, all-features Rust tests, UI typecheck, lint, and 62 UI tests. The successful output is `self-check-t9.log` in the external evidence directory. The managed contract implementation remains unchanged.
