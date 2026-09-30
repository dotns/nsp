# Managed policy projection

- **status**: blocked
- **priority**: P1
- **createdAt**: 2026-09-30 04:24

## Description

Apply complete managed settings and firewall policy to running drivers and persist the effective policy for restart, preserving host configuration and driver-owned firewall baselines. Implemented according to the [plan](../plan/20260930-0424-managed-policy-projection.md).

## Implementation

Managed-field merging validates all supplied fields and existing peer allocations before runtime mutation. Nullable initialization markers distinguish explicit null from an unset value. Effective-policy persistence publishes settings, DNS and split mirrors in one transaction. Startup hydrates before constructing drivers and preserves the host HTTP identity for TLS. Runtime application observes driver state for compensation and attempts every restoration after a failure. Firewall reconciliation maps stable contract identifiers to control-owned control rows, preserves baselines and skips unchanged rules. Machine failure identifiers come from a closed enum.

Allocation validation rejects network, gateway, broadcast, descriptor and prospective DNS secondary reservations before seeding native IPAM with existing leases. It performs no address allocation. Standalone IPAM behavior is unchanged.

Temporary database helpers retain `tempfile::TempDir` guards for their full lifetime. The DNS directory check verifies live uniqueness and cleanup. The forwarding fixture starts the real DNS listener before creating its client, preventing the client from claiming the selected listener port. Only the existing tempfile dependency was added to the DNS driver's development dependencies and lockfile dependency list; no package or version changed.

## Regression evidence

The first restart check failed with `cleared domain was reseeded`, exit 101, in `failing-first.log`. The shifted-subnet gateway regression failed with `subnet 10.0.0.8/29 admitted an invalid existing allocation`, exit 101, in `reserved-address-first.log`. A native-IPAM-only attempt retained that failure in `address-acceptance-v4.log`: idempotent lease seeding required an explicit reservation check. The forwarding fixture returned a runtime failure in `settings-acceptance-v5.log`, exit 101, before its socket creation order was corrected. These outputs remain preserved.

## Acceptance results

- `cargo test -p nsp managed_settings_apply --locked`: 5 passed, 0 failed, 0 ignored; exit 0. Observes real DNS forwarding, split policy state, QUIC gateway and status policy, persistence compensation, rejected fields, reopened storage, first-driver policy and explicit null hydration.
- `cargo test -p nsp managed_address_validation --locked`: 1 passed, 0 failed, 0 ignored; exit 0. Covers peer stranding, shifted gateway and descriptor reservations, and IPv6 rejection with persisted state unchanged.
- `cargo test -p nsp managed_firewall --locked`: 3 passed, 0 failed, 0 ignored; exit 0. Covers stable identity, unchanged-rule kernel call counts, baseline ownership, storage compensation and fixed serialized codes with varied credentials and diagnostic text.
- `cargo test -p nsp-split-driver managed_settings_apply --locked`: 1 passed, 0 failed, 0 ignored; exit 0. Exercises enabled routing, effective markers, staged settings and compensation through the actual split driver with mocked system boundaries.
- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --workspace --all-targets --locked -- -D warnings`: exit 0.
- `cargo test --workspace --all-features --locked`: 804 passed, 0 failed, 6 ignored; exit 0.
- `bun run typecheck`: exit 0.
- `bun run lint`: exit 0.
- `bun run test`: 84 passed across 16 files; exit 0.

The final command outputs and numeric exit statuses are retained in the corresponding `*-v6.log` and `*-v6.exit` files. The executed test artifacts are identified by SHA-256 in `tested-artifacts-v6.sha256`. UI setup completed successfully and the generated route tree was restored.

## Validation review

Storage-failure checks observe actual restored DNS and split state. QUIC compensation observes gateway limits and status, then reconstructs the gateway from reopened storage before any policy pull. All focused acceptance and complete verification commands passed on the final source. Transport consumption of the projector is a separate integration responsibility.

## Additional validation

Complete policy reconciliation must preserve firewall priority order, remove all absent control rows including rows without stable mappings, and restore WireGuard DNS address ownership on compensation. Production startup must retain an enrolled policy runtime. A nullable managed subnet must keep the WireGuard capability available with an empty reserved-address set. Behavior checks are retained in the existing policy test module before these corrections.

The five added behavior checks each ran once and failed with exit status 101. Their assertions expose priority inversion, retained unmapped control rows, retained DNS address ownership, rejected nullable-subnet descriptors and absent production startup. The original passing acceptance remains recorded above, but does not cover these failures.

The current backend interfaces cannot insert firewall rules at a position or remove a live WireGuard secondary address. Fixing ordering without changing retained rules requires extending `crates/netctl/src/manager.rs` and `crates/netctl/src/backend.rs`. Restoring actual secondary addresses requires extending `crates/wg-driver/src/backend/mod.rs` and the kernel implementation, with corresponding backend test support. Those files are outside the implementation scope. Corrections remain blocked until these interfaces are authorized; no production implementation has been changed in this correction.
