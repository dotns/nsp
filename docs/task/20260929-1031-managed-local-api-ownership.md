# Managed local API ownership

- **status**: completed
- **priority**: P1
- **owner**: local API implementation
- **createdAt**: 2026-09-29 10:31

## Description

Persist enrollment ownership and reject local business mutations during pending and enrolled states while preserving local authentication maintenance and existing API lockdown behavior.

## ActiveForm

Completed durable enrollment and local API ownership checks.

## Dependencies

- **blocked by**: (none)
- **blocks**: enrollment flow

## Notes

Investigation: protected routes share authentication middleware; settings PATCH combines business fields and admin password maintenance. The ownership check must span handler runtime effects and serialize against enrollment.

The focused test first failed because the durable enrollment repository and API state loader did not exist; its output is retained in the external failing-first log. The managed route matrix now checks every documented business mutation in pending and enrolled states, unchanged database and status snapshots, local password maintenance, login, reads, lockdown precedence, standalone behavior, and serialization of local writes with enrollment. The API status test checks both deployment modes from persisted state. Scoped format, Clippy, API, database, and binary tests, and UI checks passed. The complete workspace verification is recorded below.

The route inventory comes from mounted router builders rather than a copied route list. A focused omission test failed under the copied-list implementation and passes with the source-derived inventory. The complete matrix passes. The enrollment serialization test runs in the normal suite. Its control checks that an uncontended write acquires on the first poll. It then checks that an exclusive transition waits for an in-flight write and that a queued write remains blocked until the transition completes, when it receives `managed_by_center`.

The login endpoint retains a separate 64 KiB limit. A 65,537-byte standalone host settings update initially returned `413` in the ownership middleware; its failing output is retained externally. Standalone settings requests now reach the handler without a body pre-read and keep the default 2 MiB JSON limit. Managed settings requests use a 2 MiB classification limit and return `413 payload_too_large` above it with unchanged settings and status snapshots. In-limit JSON reaches the handler unchanged; standalone business settings, managed listener settings, and managed password maintenance succeed. Mixed business, host and password fields remain atomically rejected on managed nodes. The source-derived route classification matrix remains complete.

Oversized managed mixed business and password bodies return `413` before ownership classification. The moved standalone regression test and the complete route matrix pass. The deterministic enrollment serialization test replaces the longer profiling harness. The complete self-check result is recorded below.

## Final verification

The complete self-check passed: workspace formatting, strict Clippy, all-feature Rust workspace tests, UI typecheck, lint, and tests. The Rust run reported 716 passed and 6 ignored; the UI run reported 62 passed. The managed route matrix reported 11 passed and no ignored tests. The ownership transition race passed in the focused matrix, the all-feature workspace run, and the default-feature workspace run. The default-feature workspace run reported 716 passed and 3 ignored.
