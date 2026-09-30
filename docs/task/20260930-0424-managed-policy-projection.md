# Managed policy projection

- **status**: done
- **priority**: P1
- **createdAt**: 2026-09-30 04:24

## Description

Apply complete managed settings and firewall policy to running drivers and persist the effective policy for restart, preserving host configuration and driver-owned firewall baselines. Implemented according to the [plan](../plan/20260930-0424-managed-policy-projection.md).

## Implementation

Managed-field merging validates supplied fields and existing peer allocations before runtime mutation. Nullable initialization markers distinguish explicit null from an unset value. Effective-policy persistence publishes settings, DNS and split mirrors in one transaction. Startup hydrates before driver construction, preserves the host TLS identity, and retains a policy runtime only for an enrolled identity. Runtime application snapshots effective driver state; compensation restores configuration and WG secondary address ownership, attempts every restoration, and emits fixed enum-based failure identifiers.

Firewall reconciliation maps stable identifiers to control-owned rows, removes all absent control rows including unmapped rows, inserts changed rules around retained successors in priority order and skips unchanged content. Positional insertion rejects successors from another source or chain. Mutations are serialized during position discovery and insertion. Missing mapped rules and compensation use priority-aware restoration. Standalone append/delete semantics and driver baselines remain intact.

WG compensation removes the live backend secondary address before publishing restored IPAM ownership, without restarting the interface. The kernel backend uses `ip addr del`; userspace explicitly rejects unsupported address removal. Nullable managed subnets retain the WG capability, public key and port with an empty reserved-address array. A later slice updates reservations from live WG state. No address allocation, schema or dependency changes were needed for these corrections.

Temporary database helpers retain `tempfile::TempDir` guards. Forwarding tests start the real listener before creating the client, and startup tests install the executable's TLS crypto provider before constructing the real split driver.

## Regression evidence

The initial restart check failed with `cleared domain was reseeded`, exit 101, in `failing-first.log`. The shifted-gateway check failed with `subnet 10.0.0.8/29 admitted an invalid existing allocation`, exit 101, in `reserved-address-first.log`.

Five additional checks each executed once before correction and failed with exit 101. Their assertions remain in the existing policy test module:

- Firewall priority: `priority 1 ACCEPT must precede priority 100 DROP`.
- Unmapped control removal: `a complete empty policy must remove the old control-owned rule`.
- DNS compensation: `a reverted DNS policy must not retain its new WireGuard address reservation`.
- Nullable restart: `a completed nullable subnet policy must permit the startup descriptor before the first pull`.
- Production startup: `no production module starts ManagedPolicy; live settings and firewall entry points are unreachable`.

Each output is retained in its behavior-named `*-first.log` with a numeric `*-first.exit`. The missing-rule ordering check additionally failed with `restored priority must precede retained control rules`, exit 101, in `reconcile-priority-first.log`. An initial startup fixture failed with `No provider set`; installing the production TLS crypto provider corrected the fixture without bypassing driver logic.

## Acceptance results

- `cargo test -p nsp managed_settings_apply --locked`: 7 passed, 0 failed, 0 ignored; exit 0. Covers live forwarding and policy, compensation including WG reservations, rejected fields, reopened storage and nullable restart.
- `cargo test -p nsp managed_address_validation --locked`: 1 passed, 0 failed, 0 ignored; exit 0. Covers peer stranding, reservations and IPv6 rejection.
- `cargo test -p nsp managed_firewall --locked`: 6 passed, 0 failed, 0 ignored; exit 0. Covers stable IDs, priority order and changes, retained identities and call counts, unmapped removal, baseline ownership, compensation and fixed serialized codes.
- `cargo test -p nsp-split-driver managed_settings_apply --locked`: 1 passed, 0 failed, 0 ignored; exit 0. Exercises enabled routing, staged settings and compensation.
- `cargo test -p nsp managed_policy_startup --locked`: 3 passed, 0 failed, 0 ignored; exit 0. Exercises the production start function with hydrated real drivers, absence of construction without enrollment, and null-to-slice descriptor reservations.
- `cargo test -p nsp-wg-driver managed_settings_apply --locked`: 1 passed, 0 failed, 0 ignored; exit 0. Observes live backend address removal and IPAM restoration, retained ownership after removal failure, and no interface restart.
- `cargo test -p nsp-netctl managed_firewall --locked`: 2 passed, 0 failed, 0 ignored; exit 0. Verifies source-scoped insertion and priority-aware missing-rule restoration around unchanged rows.
- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --workspace --all-targets --locked -- -D warnings`: exit 0.
- `cargo test --workspace --all-features --locked`: 815 passed, 0 failed, 6 existing ignored; exit 0.
- `bun run typecheck`: exit 0.
- `bun run lint`: exit 0.
- `bun run test`: 84 passed across 16 files; exit 0.

Final outputs and numeric exits are retained in `*-correction-v2.log` and `*-correction-v2.exit`. The executed source patch matches the final source, with its identity in `verified-source-correction-v2.sha256`. Test artifact hashes are in `tested-artifacts-correction-v2.sha256`; exact counts are in `acceptance-correction-v2.json`.

## Remaining validation

Ordered mutations require an isolated concurrency check: repeat `cargo test -p nsp -p nsp-netctl managed_firewall --locked -- --test-threads=8` 20 times. Transport consumption of the projector remains a separate integration responsibility.
