# nsp - Task List

> Updated: 2026-11-10

## Usage

Each task is a single line linking to its detail file. All detailed information lives in `docs/task/<timestamp>-<feature-slug>.md`.

### Format

- [ ] [**20260907-1428-add-endpoint Add endpoint**](20260907-1428-add-endpoint.md) `P1`

### Status Markers

| Marker | Meaning |
|--------|---------|
| `[ ]`  | Pending |
| `[-]`  | In progress |
| `[x]`  | Completed |
| `[~]`  | Closed / Won't do |
| `[d]`  | Deleted detail file; index entry retained |

### Priority: P0 (blocking) > P1 (high) > P2 (medium) > P3 (low)

### Rules

- Only update the checkbox marker; never delete the line or change its other content. If the detail file is deleted, mark the entry `[d]`.
- Record change history and deletion reasons in `docs/changelog.md`; update affected dependency and plan references.
- New tasks append to the end.
- See each `<timestamp>-<feature-slug>.md` for full details, except `[d]` entries whose files have been deleted; consult `docs/changelog.md` for their history.

---

## Tasks

### Security review remediation (Now tier, from docs/code-review-2026-06-10.md)

- [x] [**20260610-0000-canonicalize-ipv4-mapped-proxy-filter Canonicalize IPv4-mapped IPv6 in proxy destination filter**](20260610-0000-canonicalize-ipv4-mapped-proxy-filter.md) `P0`
- [x] [**20260610-0000-per-process-dev-jwt-key Replace dev hardcoded JWT key with per-process key + loopback bind guard**](20260610-0000-per-process-dev-jwt-key.md) `P1`
- [x] [**20260610-0000-rate-limit-admin-login Rate-limit admin login and bound the auth request surface**](20260610-0000-rate-limit-admin-login.md) `P1`
- [x] [**20260610-0000-allowlist-iptables-rules Allowlist iptables rule tables/chains/options**](20260610-0000-allowlist-iptables-rules.md) `P1`

### Registry center (20260522-0000-registry-center)

- [~] [**20260522-0000-registry-center-node-integration Registry-center protocol + node-side integration**](20260522-0000-registry-center-node-integration.md) `P1`
- [x] [**20260928-1331-managed-node-mode Managed node mode: center-authoritative users, credentials and settings**](20260928-1331-managed-node-mode.md) `P1`

### End-to-end suite maintenance

- [x] [**20260929-0414-e2e-login-throttle Keep the docker end-to-end suite under the login throttle**](20260929-0414-e2e-login-throttle.md) `P1`
- [x] [**20260929-0509-e2e-offline-tools Stop the end-to-end suite installing tools from the network at test time**](20260929-0509-e2e-offline-tools.md) `P1`
- [x] [**20260929-0645-managed-control-contract Define the managed control contract**](20260929-0645-managed-control-contract.md) `P1`
- [x] [**20260929-0648-runtime-quic-policy Apply QUIC gateway policy at runtime**](20260929-0648-runtime-quic-policy.md) `P1`
- [x] [**20260929-0830-unique-test-database-directories Give each database unit test its own directory**](20260929-0830-unique-test-database-directories.md) `P1`
- [x] [**20260929-0909-select-newest-backup-snapshot Follow the newest hourly backup snapshot**](20260929-0909-select-newest-backup-snapshot.md) `P1`
- [x] [**20260929-0801-managed-contract-policy-shapes Align managed contract policy and descriptor shapes**](20260929-0801-managed-contract-policy-shapes.md) `P1`
- [x] [**20260929-1114-managed-status-failures Carry unresolved managed failures in status**](20260929-1114-managed-status-failures.md) `P1`
- [x] [**20260929-1145-stabilize-dns-listener-tests Stabilize DNS listener tests**](20260929-1145-stabilize-dns-listener-tests.md) `P1`
- [x] [**20260929-1301-managed-contract-core Add managed contract types and canonical hashes**](20260929-1301-managed-contract-core.md) `P1`
- [x] [**20260929-1031-managed-local-api-ownership Enforce managed ownership on the local API**](20260929-1031-managed-local-api-ownership.md) `P1`
- [x] [**20260929-1323-cache-e2e-cargo-build Cache Cargo dependencies in the end-to-end image build**](20260929-1323-cache-e2e-cargo-build.md) `P1`
- [x] [**20260929-1650-unique-test-database-paths Give the remaining test databases unique paths**](20260929-1650-unique-test-database-paths.md) `P1`
- [x] [**20260929-1621-managed-node-ui Show managed ownership in the node UI**](20260929-1621-managed-node-ui.md) `P1`
- [x] [**20260929-1628-managed-control-state Persist managed work, desired state, outcomes and reports**](20260929-1628-managed-control-state.md) `P1`
- [x] [**20260929-1628-shadowsocks-managed-keys Type managed Shadowsocks keys as 16-byte keys**](20260929-1628-shadowsocks-managed-keys.md) `P1`
- [x] [**20260929-2000-clean-test-temporary-directories Clean test temporary directories**](20260929-2000-clean-test-temporary-directories.md) `P1`
- [x] [**20260929-2034-reject-empty-machine-codes Reject empty machine codes**](20260929-2034-reject-empty-machine-codes.md) `P1`
- [x] [**20260929-2151-path-safe-node-identifiers Define path-safe node identifiers**](20260929-2151-path-safe-node-identifiers.md) `P1`
- [x] [**20260929-1609-managed-node-enrollment Enroll nodes with a per-node bootstrap token**](20260929-1609-managed-node-enrollment.md) `P1`
- [x] [**20260930-0003-inline-enrollment-tests Inline enrollment regression tests**](20260930-0003-inline-enrollment-tests.md) `P1`
- [x] [**20260930-0223-isolate-docker-e2e-resources Isolate Docker end-to-end resources**](20260930-0223-isolate-docker-e2e-resources.md) `P1`
- [x] [**20260930-0032-managed-user-projection Apply managed users through the existing drivers**](20260930-0032-managed-user-projection.md) `P1`
- [x] [**20260930-0424-managed-policy-projection Apply managed settings and firewall policy**](20260930-0424-managed-policy-projection.md) `P1`
- [x] [**20260930-0423-shadowsocks-user-session-cancellation Shadowsocks user session cancellation**](20260930-0423-shadowsocks-user-session-cancellation.md) `P1`
- [x] [**20260930-0723-shadowsocks-access-isolation Shadowsocks access isolation**](20260930-0723-shadowsocks-access-isolation.md) `P1`
- [x] [**20260930-1613-runtime-ipset Runtime ipset availability**](20260930-1613-runtime-ipset.md) `P1`
- [x] [**20260930-0943-managed-control-processing Managed control processing**](20260930-0943-managed-control-processing.md) `P1`
- [x] [**20261001-0455-test-fixture-ownership Test fixture ownership**](20261001-0455-test-fixture-ownership.md) `P1`
- [x] [**20261001-0131-managed-event-delivery Managed event delivery**](20261001-0131-managed-event-delivery.md) `P1`
- [x] [**20261001-1009-quic-listener-publication-lifetime QUIC listener publication lifetime**](20261001-1009-quic-listener-publication-lifetime.md) `P1`
- [x] [**20261001-1813-idempotent-ss-shaping Idempotent SS shaping**](20261001-1813-idempotent-ss-shaping.md) `P1`
- [x] [**20261001-2317-e2e-image-cleanup Remove run-owned end-to-end image tags**](20261001-2317-e2e-image-cleanup.md) `P1`
- [x] [**20261003-0248-quic-tun-client-diagnostics QUIC tunnel client diagnostics**](20261003-0248-quic-tun-client-diagnostics.md) `P2`
- [x] [**20261003-0410-wg-subnet-interface-address Re-address the WireGuard interface on a subnet change**](20261003-0410-wg-subnet-interface-address.md) `P1`
- [x] [**20261007-0900-managed-noop-cursor Accept the current cursor on a managed no-op response**](20261007-0900-managed-noop-cursor.md) `P1`
- [x] [**20261007-1840-wg-userspace-addressing Address the userspace WireGuard interface**](20261007-1840-wg-userspace-addressing.md) `P2`
- [x] [**20261008-0100-wg-userspace-mtu Set the userspace WireGuard interface MTU**](20261008-0100-wg-userspace-mtu.md) `P2`
- [x] [**20261022-0406-tc-net-devices List only network devices when reading tc state**](20261022-0406-tc-net-devices.md) `P0`
- [x] [**20261022-0427-config-listen-ports Take listen ports from the node configuration**](20261022-0427-config-listen-ports.md) `P0`
- [x] [**20261022-1000-wg-peer-explicit-address Add WireGuard user peers with a caller-supplied address and no pre-shared key**](20261022-1000-wg-peer-explicit-address.md) `P1`
- [x] [**20261022-1009-newv-compat-module Serve the newv node contract from nsp as an optional module**](20261022-1009-newv-compat-module.md) `P1`
- [ ] [**20261022-1259-duplicate-key-peer-rollback Keep the live peer when adding a duplicate public key fails**](20261022-1259-duplicate-key-peer-rollback.md) `P2`
- [x] [**20261022-1445-wg-configured-server-key Take the WireGuard server key from the configuration**](20261022-1445-wg-configured-server-key.md) `P0`
- [x] [**20261022-1533-dns-newv-parity Resolve like newv: DoT client certificates, private CAs and static hosts**](20261022-1533-dns-newv-parity.md) `P0`
- [x] [**20261022-1557-wg-forwarding-parity Clamp tunnel TCP MSS and redirect client DNS like newv**](20261022-1557-wg-forwarding-parity.md) `P0`
- [x] [**20261022-1648-dns-reuse-and-cache Reuse DoT connections and cache DNS answers**](20261022-1648-dns-reuse-and-cache.md) `P0`
- [x] [**20261022-1707-wg-tool-in-image Ship the wg tool in the release image**](20261022-1707-wg-tool-in-image.md) `P2`
- [x] [**20261022-1725-tc-apply-changed-only Apply only changed tc rules**](20261022-1725-tc-apply-changed-only.md) `P0`
- [x] [**20261022-1746-rate-push-cost Keep a rate-limited peer push from rewriting the whole tc state**](20261022-1746-rate-push-cost.md) `P0`
- [x] [**20261022-1819-wg-rate-active-peers Rate-limit only active WireGuard peers in tc**](20261022-1819-wg-rate-active-peers.md) `P0`
- [x] [**20261022-1835-sqlite-immediate-tx Take the SQLite write lock when a transaction begins**](20261022-1835-sqlite-immediate-tx.md) `P0`
- [x] [**20261022-1946-wg-fast-exit Leave the WireGuard device to the network namespace on process exit**](20261022-1946-wg-fast-exit.md) `P1`
- [ ] [**20261023-0211-wg-userspace-parity Give the userspace WireGuard backend the newv node features**](20261023-0211-wg-userspace-parity.md) `P1`
- [x] [**20261023-0258-tc-fq-codel-leaf Keep latency low when a rate-limited peer fills its cap**](20261023-0258-tc-fq-codel-leaf.md) `P1`
- [x] [**20261023-1243-wg-lazy-no-eager-install Keep the lazy userspace backend lazy**](20261023-1243-wg-lazy-no-eager-install.md) `P2`
- [x] [**20261023-1700-tc-class-quantum Set an explicit quantum on rate-limit classes**](20261023-1700-tc-class-quantum.md) `P3`
- [x] [**20261024-0215-stop-background-before-pool Stop background tasks before the database pool closes**](20261024-0215-stop-background-before-pool.md) `P3`
- [x] [**20261024-0610-stop-reconciler-before-pool Stop the reconciler before the database pool closes**](20261024-0610-stop-reconciler-before-pool.md) `P3`
- [x] [**20261024-1604-dns-fallback-upstreams Fall back to backup DNS upstreams while the main ones fail**](20261024-1604-dns-fallback-upstreams.md) `P1`
- [x] [**20261024-1604-userspace-wg-uapi Let wg show read the userspace WireGuard device**](20261024-1604-userspace-wg-uapi.md) `P2`
- [x] [**20261024-1630-dns-apply-readd-secondary Let a DNS config apply re-add the secondary address**](20261024-1630-dns-apply-readd-secondary.md) `P1`
- [x] [**20261025-0454-ss-legacy-aead-keys Serve legacy AEAD Shadowsocks keys with imported passwords**](20261025-0454-ss-legacy-aead-keys.md) `P1`
- [x] [**20261025-0454-ss-udp-split-marking Keep Shadowsocks UDP working under split-tunnel marking**](20261025-0454-ss-udp-split-marking.md) `P1`
- [x] [**20261025-0454-upstream-wg-tunnel Run an upstream WireGuard client tunnel owned by nsp**](20261025-0454-upstream-wg-tunnel.md) `P1`
- [x] [**20261025-0454-newv-outline-mode Serve newv outline nodes from the Shadowsocks driver**](20261025-0454-newv-outline-mode.md) `P1`
- [-] [**20261025-0454-outline-node-migration Migrate newv outline nodes to nsp**](20261025-0454-outline-node-migration.md) `P2`
- [x] [**20261025-1343-ss-lazy-tc-shaping Install Shadowsocks tc shaping lazily for active ports only**](20261025-1343-ss-lazy-tc-shaping.md) `P1`
- [x] [**20261025-1343-ss-outline-compat-metrics Export outline-compatible shadowsocks_data_bytes metrics**](20261025-1343-ss-outline-compat-metrics.md) `P1`
- [x] [**20261025-1700-split-cn-set-cache Start the split driver from a cached CN set**](20261025-1700-split-cn-set-cache.md) `P1`
- [x] [**20261026-0220-wg-baseline-rule-dedupe Replace the WG baseline iptables rules at start instead of adding another copy**](20261026-0220-wg-baseline-rule-dedupe.md) `P1`
- [-] [**20261026-0226-userspace-wg-nsplane Run the userspace WireGuard backend on nsplane instead of gotatun**](20261026-0226-userspace-wg-nsplane.md) `P1`
- [x] [**20261026-1321-drop-gotatun-remnants Drop the gotatun remnants**](20261026-1321-drop-gotatun-remnants.md) `P3`

- [x] [**20261030-1014-ol-vip-case Recognize VIP line types regardless of ASCII case**](20261030-1014-ol-vip-case.md) `P1`
- [x] [**20261110-0255-http-idle-connection-timeout Close idle connections on the plain HTTP listeners**](20261110-0255-http-idle-connection-timeout.md) `P0`
- [x] [**20261111-0420-newv-renewal-address-leased Converge IPAM before refusing a requested address**](20261111-0420-newv-renewal-address-leased.md) `P1`
- [x] [**20261121-0530-outline-metric-status-label Label outline traffic counters status="OK"**](20261121-0530-outline-metric-status-label.md) `P1`
- [x] [**20261121-0700-ss-relay-half-close-timeout Time out the half-closed phase of the SS TCP relay**](20261121-0700-ss-relay-half-close-timeout.md) `P2`
- [x] [**20261121-0730-ss-udp-relay-fragmentation Let the SS UDP relay fragment oversized datagrams**](20261121-0730-ss-udp-relay-fragmentation.md) `P2`
- [x] [**20261121-0900-ss-tc-activity-on-traffic Keep long-lived SS TCP connections active for lazy tc shaping**](20261121-0900-ss-tc-activity-on-traffic.md) `P2`
- [x] [**20261124-1400-newv-renewal-expiry-race Keep renewals pushed at the expiry from losing their peer**](20261124-1400-newv-renewal-expiry-race.md) `P1`
- [x] [**20261124-1500-sqlx-cancelled-begin Stop cancelled transaction starts from leaving pooled connections inside a transaction**](20261124-1500-sqlx-cancelled-begin.md) `P1`
- [x] [**20261124-1520-newv-push-latency Answer newv pushes without reading every peer**](20261124-1520-newv-push-latency.md) `P1`
