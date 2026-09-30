# Managed policy projection

- **status**: blocked
- **createdAt**: 2026-09-30 04:24

## Investigation

The settings singleton represents nullable values but startup reseeds cleared domain and subnet values from host configuration. DNS storage includes host binds and ports. Split settings include host interfaces. QUIC provides a live policy handle. Firewall storage accepts explicit row identifiers, but the running manager generates its own UUIDs, so contract identities require a separate source-scoped mapping.

## Proposal

Persist a complete effective managed policy independently of host configuration, with row presence distinguishing initialization from explicit null. Hydrate this policy before any driver or gateway starts. Validate every field and allocation before applying runtime settings, preserve host fields, and compensate runtime changes if persistence fails. Reconcile only control-owned firewall rules by stable identifier, skipping unchanged content and retaining driver baselines. Emit failure identifiers from a closed enum.

## Scope and risks

Changes span settings storage, runtime projection, startup hydration, QUIC wiring and focused Rust checks. Split apply currently persists its own settings; atomic effective-policy persistence must account for this side effect. Firewall reconciliation stores contract identities on control-owned rows while retaining manager UUIDs for kernel tags. Allocation validation rejects network, gateway, broadcast, descriptor and DNS secondary reservations explicitly, then seeds native IPAM with existing leases. Native lease seeding is idempotent and does not alone reject service reservations.

## Acceptance

Verify live DNS, split and QUIC changes; unchanged state after rejection; compensation after storage failure; restart preservation of nulls and host values; allocation validation; stable firewall identity and no operations for unchanged rules; fixed failure identifiers after serialization. Run focused acceptance and the complete Rust and UI checks.

## Results

The effective policy is persisted with atomic settings, DNS and split mirrors and is hydrated before driver construction. Host binds, ports, interfaces and TLS identity remain local. Runtime compensation restores observed DNS, split and QUIC state when storage fails. Stable firewall mappings preserve manager keys and driver ownership; unchanged rules produce no kernel operations. Failure codes serialize from fixed enum variants.

Focused acceptance passed: managed settings 5 tests, address validation 1 test, firewall reconciliation 3 tests, and enabled split routing 1 test, all with exit status 0. The complete format, Clippy, Rust workspace tests, UI typecheck, UI lint and UI tests all exited 0. Rust reported 804 passed, 0 failed and 6 ignored; UI reported 84 passed across 16 files. The executed test artifacts are identified in `tested-artifacts-v6.sha256`.

## Additional validation

Complete policy reconciliation must preserve firewall priority order, remove all absent control rows including rows without stable mappings, and restore WireGuard DNS address ownership on compensation. Production startup must retain an enrolled policy runtime. A nullable managed subnet must keep the WireGuard capability available with an empty reserved-address set. Behavior checks are retained in the existing policy test module before these corrections.

The five added behavior checks each ran once and failed with exit status 101. Their assertions expose priority inversion, retained unmapped control rows, retained DNS address ownership, rejected nullable-subnet descriptors and absent production startup. The original passing acceptance remains recorded above, but does not cover these failures.

The current backend interfaces cannot insert firewall rules at a position or remove a live WireGuard secondary address. Fixing ordering without changing retained rules requires extending `crates/netctl/src/manager.rs` and `crates/netctl/src/backend.rs`. Restoring actual secondary addresses requires extending `crates/wg-driver/src/backend/mod.rs` and the kernel implementation, with corresponding backend test support. Those files are outside the implementation scope. Corrections remain blocked until these interfaces are authorized; no production implementation has been changed in this correction.
