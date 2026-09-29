# Managed local API ownership

- **status**: completed
- **priority**: P1
- **owner**: local API implementation
- **createdAt**: 2026-09-29 10:31

## Description

Persist enrollment ownership and reject local business mutations during pending and enrolled states while preserving local authentication maintenance and existing API lockdown behavior.

## ActiveForm

Implementing durable enrollment and local API ownership checks.

## Dependencies

- **blocked by**: (none)
- **blocks**: enrollment flow

## Notes

Investigation: protected routes share authentication middleware; settings PATCH combines business fields and admin password maintenance. The ownership check must span handler runtime effects and serialize against enrollment.

The focused test first failed because the durable enrollment repository and API state loader did not exist; its output is retained in the external failing-first log. The managed route matrix now checks every documented business mutation in pending and enrolled states, unchanged database and status snapshots, local password maintenance, login, reads, lockdown precedence, standalone behavior, and serialization of local writes with enrollment. The API status test checks both deployment modes from persisted state. Scoped format, Clippy, API, database, and binary tests, and UI checks passed. Workspace-wide verification remains for integration review.
