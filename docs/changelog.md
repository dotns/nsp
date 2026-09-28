# Changelog

## 2026-09-28 12:35 [decision]

Renamed plan and task records from `PREFIX-NNN` sequence IDs to the
`<timestamp>-<feature-slug>` format (UTC minute precision). Timestamps
come from each record's `createdAt`; records that carried only a date
use `0000`. Links in `docs/` and `README.md` now use the new IDs; code,
test and migration comments keep the old IDs, so use this table to
resolve them. IDs not listed here (for example `PLAN-005`, `PLAN-006`)
belong to records that were not carried over from the former monorepo.

| Old ID | New ID |
|---|---|
| `PLAN-017` | `20260522-0000-registry-center` |
| `REG-001` | `20260522-0000-registry-center-node-integration` |
| `SEC-001` | `20260610-0000-canonicalize-ipv4-mapped-proxy-filter` |
| `SEC-002` | `20260610-0000-per-process-dev-jwt-key` |
| `SEC-003` | `20260610-0000-rate-limit-admin-login` |
| `SEC-004` | `20260610-0000-allowlist-iptables-rules` |
