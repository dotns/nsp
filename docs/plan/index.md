# nsp - Plan Index

> Updated: 2026-10-07

## Usage

Each plan is a single line linking to its detail file. All detailed information lives in `docs/plan/<timestamp>-<feature-slug>.md`.

### Format

- [ ] [**20260907-1440-add-endpoint Add endpoint**](20260907-1440-add-endpoint.md) `YYYY-MM-DD`

### Status Markers

| Marker | Meaning |
|--------|---------|
| `[ ]`  | Draft / Pending review |
| `[-]`  | Approved / Implementing |
| `[x]`  | Completed |
| `[~]`  | Rejected / Abandoned |
| `[d]`  | Deleted detail file; index entry retained |

### Rules

- Only update the checkbox marker; never delete the line or change its other content. If the detail file is deleted, mark the entry `[d]`.
- Record change history and deletion reasons in `docs/changelog.md`; update affected task and plan references.
- New plans append to the end.
- See each `<timestamp>-<feature-slug>.md` for full details, except `[d]` entries whose files have been deleted; consult `docs/changelog.md` for their history.

---

## Plans

- [~] [**20260522-0000-registry-center Registry-center: node enrollment + centralized peer/IPAM**](20260522-0000-registry-center.md) `2026-05-22`
- [x] [**20260928-1331-managed-node-mode Managed node mode: center-authoritative users, credentials and settings**](20260928-1331-managed-node-mode.md) `2026-09-28`
- [x] [**20260929-1114-managed-status-failures Managed status failures**](20260929-1114-managed-status-failures.md) `2026-09-29`
- [x] [**20260929-1145-stabilize-dns-listener-tests Stabilize DNS listener tests**](20260929-1145-stabilize-dns-listener-tests.md) `2026-09-29`
- [x] [**20260929-1301-managed-contract-core Managed contract core**](20260929-1301-managed-contract-core.md) `2026-09-29`
- [x] [**20260929-1031-managed-local-api-ownership Managed local API ownership**](20260929-1031-managed-local-api-ownership.md) `2026-09-29`
- [x] [**20260929-1650-unique-test-database-paths Unique test database paths**](20260929-1650-unique-test-database-paths.md) `2026-09-29`
- [x] [**20260929-1621-managed-node-ui Managed node UI**](20260929-1621-managed-node-ui.md) `2026-09-29`
- [x] [**20260929-1628-managed-control-state Managed control state**](20260929-1628-managed-control-state.md) `2026-09-29`
- [x] [**20260929-1628-shadowsocks-managed-keys Managed Shadowsocks keys**](20260929-1628-shadowsocks-managed-keys.md) `2026-09-29`
- [x] [**20260929-2000-clean-test-temporary-directories Clean test temporary directories**](20260929-2000-clean-test-temporary-directories.md) `2026-09-29`
- [x] [**20260929-2034-reject-empty-machine-codes Reject empty machine codes**](20260929-2034-reject-empty-machine-codes.md) `2026-09-29`
- [x] [**20260929-2151-path-safe-node-identifiers Path-safe node identifiers**](20260929-2151-path-safe-node-identifiers.md) `2026-09-29`
- [x] [**20260929-1609-managed-node-enrollment Managed node enrollment**](20260929-1609-managed-node-enrollment.md) `2026-09-29`
- [x] [**20260930-0223-isolate-docker-e2e-resources Isolate Docker end-to-end resources**](20260930-0223-isolate-docker-e2e-resources.md) `2026-09-30`
- [x] [**20260930-0032-managed-user-projection Managed user projection**](20260930-0032-managed-user-projection.md) `2026-09-30`
- [x] [**20260930-0424-managed-policy-projection Managed policy projection**](20260930-0424-managed-policy-projection.md) `2026-09-30`
- [x] [**20260930-0423-shadowsocks-user-session-cancellation Shadowsocks user session cancellation**](20260930-0423-shadowsocks-user-session-cancellation.md) `2026-09-30`
- [x] [**20260930-0723-shadowsocks-access-isolation Shadowsocks access isolation**](20260930-0723-shadowsocks-access-isolation.md) `2026-09-30`
- [x] [**20260930-1613-runtime-ipset Runtime ipset availability**](20260930-1613-runtime-ipset.md) `2026-09-30`
- [x] [**20260930-0943-managed-control-processing Managed control processing**](20260930-0943-managed-control-processing.md) `2026-09-30`
- [x] [**20261001-0455-test-fixture-ownership Test fixture ownership**](20261001-0455-test-fixture-ownership.md) `2026-10-01`
- [x] [**20261001-0131-managed-event-delivery Managed event delivery**](20261001-0131-managed-event-delivery.md) `2026-10-01`
- [x] [**20261001-1813-idempotent-ss-shaping Idempotent SS shaping**](20261001-1813-idempotent-ss-shaping.md) `2026-10-01`
- [x] [**20261001-2317-e2e-image-cleanup Remove run-owned end-to-end image tags**](20261001-2317-e2e-image-cleanup.md) `2026-10-01`
- [x] [**20261003-0410-wg-subnet-interface-address Re-address the WireGuard interface on a subnet change**](20261003-0410-wg-subnet-interface-address.md) `2026-10-03`
- [x] [**20261007-0900-managed-noop-cursor Accept the current cursor on a managed no-op response**](20261007-0900-managed-noop-cursor.md) `2026-10-07`
- [x] [**20261007-1840-wg-userspace-addressing Address the userspace WireGuard interface**](20261007-1840-wg-userspace-addressing.md) `2026-10-07`
- [x] [**20261022-0427-config-listen-ports Take listen ports from the node configuration**](20261022-0427-config-listen-ports.md) `2026-10-22`
- [x] [**20261022-1000-wg-peer-explicit-address Add WireGuard user peers with a caller-supplied address and no pre-shared key**](20261022-1000-wg-peer-explicit-address.md) `2026-10-22`
- [x] [**20261022-1009-newv-compat-module Serve the newv node contract from nsp as an optional module**](20261022-1009-newv-compat-module.md) `2026-10-22`
- [x] [**20261022-1445-wg-configured-server-key Take the WireGuard server key from the configuration**](20261022-1445-wg-configured-server-key.md) `2026-10-22`
- [x] [**20261022-1533-dns-newv-parity Resolve like newv: DoT client certificates, private CAs and static hosts**](20261022-1533-dns-newv-parity.md) `2026-10-22`
- [x] [**20261022-1557-wg-forwarding-parity Clamp tunnel TCP MSS and redirect client DNS like newv**](20261022-1557-wg-forwarding-parity.md) `2026-10-22`
- [x] [**20261022-1648-dns-reuse-and-cache Reuse DoT connections and cache DNS answers**](20261022-1648-dns-reuse-and-cache.md) `2026-10-22`
- [x] [**20261022-1819-wg-rate-active-peers Rate-limit only active WireGuard peers in tc**](20261022-1819-wg-rate-active-peers.md) `2026-10-22`
- [x] [**20261022-1946-wg-fast-exit Leave the WireGuard device to the network namespace on process exit**](20261022-1946-wg-fast-exit.md) `2026-10-22`
- [ ] [**20261023-0211-wg-userspace-parity Give the userspace WireGuard backend the newv node features**](20261023-0211-wg-userspace-parity.md) `2026-10-23`
- [x] [**20261023-0258-tc-fq-codel-leaf Keep latency low when a rate-limited peer fills its cap**](20261023-0258-tc-fq-codel-leaf.md) `2026-10-23`
- [x] [**20261023-1243-wg-lazy-no-eager-install Keep the lazy userspace backend lazy**](20261023-1243-wg-lazy-no-eager-install.md) `2026-10-23`
- [x] [**20261024-1606-dns-fallback-upstreams Fall back to backup DNS upstreams while the main ones fail**](20261024-1606-dns-fallback-upstreams.md) `2026-10-24`
- [x] [**20261025-0507-ss-legacy-aead-keys Serve legacy AEAD Shadowsocks keys with imported passwords**](20261025-0507-ss-legacy-aead-keys.md) `2026-10-25`
- [x] [**20261025-0507-ss-udp-split-marking Keep Shadowsocks UDP working under split-tunnel marking**](20261025-0507-ss-udp-split-marking.md) `2026-10-25`
- [x] [**20261025-0507-upstream-wg-tunnel Run an upstream WireGuard client tunnel owned by nsp**](20261025-0507-upstream-wg-tunnel.md) `2026-10-25`
- [x] [**20261025-0507-newv-outline-mode Serve newv outline nodes from the Shadowsocks driver**](20261025-0507-newv-outline-mode.md) `2026-10-25`
- [-] [**20261025-0507-outline-node-migration Migrate newv outline nodes to nsp**](20261025-0507-outline-node-migration.md) `2026-10-25`
- [x] [**20261025-1343-ss-lazy-tc-shaping Install Shadowsocks tc shaping lazily for active ports only**](plan/20261025-1343-ss-lazy-tc-shaping.md) `2026-10-25`
- [x] [**20261025-1343-ss-outline-compat-metrics Export outline-compatible shadowsocks_data_bytes metrics**](plan/20261025-1343-ss-outline-compat-metrics.md) `2026-10-25`
- [x] [**20261025-1700-split-cn-set-cache Start the split driver from a cached CN set**](20261025-1700-split-cn-set-cache.md) `2026-10-25`
- [-] [**20261026-0226-userspace-wg-nsplane Run the userspace WireGuard backend on nsplane instead of gotatun**](20261026-0226-userspace-wg-nsplane.md) `2026-10-26`
