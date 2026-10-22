# 20261022-1009-newv-compat-module Serve the newv node contract from nsp as an optional module

- **status**: completed
- **priority**: P1
- **owner**: main/2026-10-22-newv
- **createdAt**: 2026-10-22 10:09

## Description

Add an optional, permanent nsp module that speaks the newv node contract:
accept peer pushes from the newv central backend and send the online-user
and line-status reports it expects, so newv WireGuard containers can be
replaced by nsp instances without changing the backend. Contract: deploy
repository, `docs/newv-migration.md`, "newv control-plane contract".

Acceptance:

- Disabled by default; enabling it together with managed mode is a
  configuration error.
- `add_peer` and `del_peer` behave as the newv `httpService` does for the
  same requests, verified against captured requests.
- Both reports are sent with the newv bodies and intervals.

## ActiveForm

Adding the newv compatibility module

## Dependencies

- **blocked by**: 20261022-1000-wg-peer-explicit-address
- **blocks**: (none)

## Notes

Plan: `docs/plan/20261022-1009-newv-compat-module.md`. The exact request
format is still to be captured; see the plan's open questions.

- 2026-10-22: configuration, validation and both reporters done and
  tested; the peer-push listener remains.

- complete: Push listener, reports, exporter metrics and sweep implemented with tests in crates/nsp/src/newv/; nsp, nsp-core, wg-driver and api suites, fmt and workspace clippy pass. Deploy role variables are follow-up work in the deploy repository.
