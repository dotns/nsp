# Managed policy projection

- **status**: done
- **createdAt**: 2026-09-30 04:24

## Investigation

Nullable settings were reseeded from host configuration during startup. DNS storage includes local binds and ports; split storage includes local interfaces. QUIC exposes a live policy handle. Firewall storage retains kernel keys independently of contract identifiers. Existing control rows can lack stable mappings. Appending rules by identifier or restoring a missing rule after survivors breaks priority order. DNS application can introduce a WireGuard secondary address that must be removed during compensation. A null managed subnet must retain the WireGuard capability before the first pull.

## Proposal

Persist the complete effective managed policy independently of host configuration, distinguishing initialization from explicit null. Hydrate before driver construction. Validate fields and existing allocations before applying runtime settings, preserve host fields, and compensate both driver configuration and secondary interface addresses if persistence fails. Retain one production policy runtime for an enrolled identity.

Reconcile all control rows by stable identity, remove absent rows regardless of mapping presence, and insert changed rules by priority around retained successors. Restrict positional insertion to control successors in the same table and chain. Serialize mutations during position discovery and insertion. Restore missing mapped rules with their original priority while preserving standalone append/delete semantics and baseline ownership. Emit fixed failure identifiers from a closed enum.

## Implementation

Effective policy persistence publishes settings, DNS and split mirrors atomically. Startup preserves the host TLS identity. Allocation validation excludes network, gateway, broadcast, descriptor and DNS secondary reservations before seeding native IPAM, without allocating addresses. Compensation restores effective DNS, split, WG and QUIC state and attempts every restoration. The kernel backend removes secondary addresses with `ip addr del`; userspace explicitly rejects unsupported address operations. Nullable descriptors retain WG port, public key and capability with an empty reserved-address list; the next slice reports live reservations.

## Acceptance

The five regression checks failed before correction and remain active. Corrected focused acceptance passed 7 managed-settings, 1 address-validation, 6 firewall, 1 enabled split-routing, 3 startup, 1 live WG address restoration and 2 netctl ordering checks; every command exited 0 with no ignored tests. Complete format, Clippy, Rust workspace tests, UI typecheck, UI lint and UI tests exited 0. Rust reported 815 passed, 0 failed and 6 existing ignored; UI reported 84 passed across 16 files.

Verification source identity and executed artifact hashes are retained in `verified-source-correction-v2.sha256` and `tested-artifacts-correction-v2.sha256`. Concurrency validation remains pending: repeat the focused firewall tests 20 times with eight test threads in an isolated checkout.
