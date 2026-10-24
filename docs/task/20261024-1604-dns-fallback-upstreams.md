# 20261024-1604-dns-fallback-upstreams Fall back to backup DNS upstreams while the main ones fail

- **status**: completed
- **priority**: P1
- **owner**: main/2026-10-24
- **createdAt**: 2026-10-24 16:04

## Description

On 2026-10-24 (about 14:40-15:40 UTC) the DoT upstreams of the secondary
DNS group, 43.239.85.2 and 43.239.85.5, accepted TCP but never finished the
TLS handshake. Every query to 22.0.0.2 on 9 hosts (SG 201, HK 199, JP and
the six HK VMs, about 200 ports) waited out the 2.5 s query timeout and got
SERVFAIL, because a group races only its own upstreams and has no backup.

Each DNS group should take backup upstreams (for example 1.1.1.1) that are
used only while its main upstreams fail, and go back to the main ones
automatically once they answer again.

Acceptance:

- With healthy main upstreams, backup upstreams receive no client queries.
- While every main upstream of a group fails, its queries are answered by
  the backup upstreams within the query timeout.
- When the main upstreams answer again, the group returns to them without a
  restart or a config change.
- Configs without backup upstreams behave exactly as before.

Plan: [docs/plan/20261024-1606-dns-fallback-upstreams.md](../plan/20261024-1606-dns-fallback-upstreams.md).

## ActiveForm

Adding backup DNS upstreams

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes


- complete: Fallback tier, health, hedging and probing in dns-driver with tests; nsp-core, nsp-db, nsp-api, dns-driver and nsp suites, workspace clippy -D warnings and fmt pass.
