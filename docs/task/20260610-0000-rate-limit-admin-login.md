# 20260610-0000-rate-limit-admin-login Rate-limit admin login and bound the auth request surface

- **status**: completed
- **priority**: P1
- **owner**: ijs
- **createdAt**: 2026-06-10 00:00

## Description

Findings `api-core-2` / `core-4` (Medium). `POST /api/auth/login`
(`crates/api/src/routes.rs`) runs a full argon2id verify per request with
no throttle, no lockout, and no router-level limits. This enables online
brute-force and a cheap unauthenticated argon2-CPU/memory-exhaustion DoS.
`ApiError::RateLimited` is defined but never constructed.

Acceptance criteria:
- A login throttle (global + best-effort per-source-IP) caps attempt rate;
  exceeding it returns `429` (`ApiError::RateLimited`).
- The global cap bounds argon2 CPU/memory regardless of source IP.
- Client IP is wired through the serving path (ConnectInfo) so the per-IP
  limiter works in production and degrades to global-only in unit tests.
- The login body is read with an explicit small size cap.
- Existing api tests pass (`cargo test -p nsp-api`); the binary builds.

## ActiveForm

Adding login rate-limiting and bounding the auth request surface.

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

Linked report: `docs/code-review-2026-06-10.md` §2 (`api-core-2`/`core-4`).
Per-IP fairness is best-effort (a reverse proxy collapses source IPs); the
global cap is the DoS-critical control.
