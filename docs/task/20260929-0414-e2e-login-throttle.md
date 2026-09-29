# 20260929-0414-e2e-login-throttle Keep the docker end-to-end suite under the login throttle

- **status**: completed
- **priority**: P1
- **owner**: coordinator-6qew
- **createdAt**: 2026-09-29 04:14

## Description

The docker end-to-end suite fails on main in every full-suite mode (default, control-keep, control-prune, wg-userspace: 15-18 failures each, with many dependent cases skipped). Every phase file logs in through `bootstrapClient()` in its own `beforeAll`, about thirty logins in one run from the tester's single source IP, while `POST /api/auth/login` has been limited to 10 attempts per source IP per minute since the Now-tier security fixes (`crates/api/src/throttle.rs`). From the eleventh login on the endpoint answers 429 and the phase aborts.

Acceptance: the suite reuses one admin session across phase files and logs in again only when that session is no longer accepted (for example after the password rotation phase or a restart that invalidates tokens); the login throttle itself is unchanged; `E2E_MODE=all` passes on main apart from quarantined cases.

## ActiveForm

Sharing one admin session across end-to-end phases.

## Dependencies

- **blocked by**: (none)
- **blocks**: 20260928-1331-managed-node-mode

## Notes

- Reproduced on main at 782633d3: `E2E_MODE=all` failed with repeated `POST /api/auth/login → HTTP 429` in default (16 fail), control-keep (18), control-prune (17) and wg-userspace (15); api-readonly, api-disabled, tls-static, tls-selfsign and tls-acme-staging passed.
- The same throttle broke the separate UI suite, which was fixed by logging in once per worker.
- The owner approved the fix on 2026-09-29 ("proceed").
- Implementation: `tests/e2e/src/lib/setup.ts` keeps one admin token per test process. `bootstrapClient()` checks it with `GET /api/me` and logs in again only on 401 (password rotation or token invalidation); any other status fails the phase. Each phase file still gets its own `Client`. The throttle in `crates/api/src/throttle.rs` is unchanged.
- Verification (2026-09-29, main at 782633d3 plus this change): `bun run typecheck` in `tests/e2e` clean. `E2E_MODE=all`: default 117 pass / 0 fail, control-keep 129 / 0, wg-userspace 111 / 0, api-readonly, api-disabled, tls-static, tls-selfsign and tls-acme-staging 0 fail; control-prune had one failure unrelated to login, phase 16 could not install `sqlite` from the Alpine mirror at test time, and a rerun of `E2E_MODE=control-prune` passed with 129 pass / 0 fail. That network dependency is tracked separately. Skipped cases are the quarantined ones plus cases gated off by the mode.

- complete: Suite shares one admin session; E2E_MODE=all passes apart from one mirror flake that passed on rerun.
